//! WP1.1f-c: когерентность TLB БЕЗ ожидания под замком.
//!
//! Проблема 1.1f-b: `invalidate` ждал ack IPI под `KERNEL_MAP_LOCK` с IF=0.
//! Это безопасно ровно пока AP не исполняет задач; с задачами на AP — deadlock.
//!
//! Решение из двух половин:
//! * быстрый путь — IPI всем AP с поднятым LAPIC; обработчик делает `invlpg`
//!   и публикует свою эпоху. Никто никого не ждёт;
//! * гарантированный путь — глобальная `EPOCH` растёт при каждой правке
//!   таблиц; CPU, чья `tlb_epoch` отстала, делает полный сброс TLB в [`sync`].
//!
//! # Инвариант ранней загрузки (урок 1.1f-a и 1.1f-c)
//! [`invalidate`] вызывается из heap::init до установки GS. Пока per-CPU
//! не готов, достаточно локального invlpg: никакие AP не допущены.
//! После установки GS отправитель помечает свою эпоху и уведомляет
//! остальные доступные CPU (включая BSP, если отправитель — AP).
//!
//! Инварианты: обработчики и `sync` не берут замков и не печатают.
//! Ожидание ack осталось ТОЛЬКО в самотесте (BSP, замки не удерживаются).
//!
//! CR3-reload НЕ сбрасывает глобальные записи при CR4.PGE=1, а отображения
//! ядра глобальные — поэтому используется `cpu::flush_tlb_all` (снять/вернуть PGE).

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use crate::arch::{cpu, percpu};
use crate::interrupts::{apic, VECTOR_TLB, VECTOR_TLB_PROBE};
use crate::memory::{frame, paging};

const SLOTS: usize = percpu::CPU_SLOTS;

/// Logical slots index all receipts. Hardware IDs are used only at the IPI boundary.
fn irq_destination(slot: u32) -> Option<u32> {
    if slot as usize >= SLOTS { return None; }
    if slot != 0 && !crate::smp::is_ap_irq_ready(slot) { return None; }
    percpu::apic_for_slot(slot)
}
/// Бюджет ожидания ack в самотесте (не в тиках: возможен IF=0).
const ACK_SPINS: u64 = 50_000_000;

static REQ_ADDR: AtomicU64 = AtomicU64::new(0);
static EPOCH: AtomicU64 = AtomicU64::new(0);
static REQUESTS: AtomicU64 = AtomicU64::new(0);
static AP_FLUSHES: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];
/// WP1.1f-d: суммарный счётчик ленивых сбросов (агрегат per-CPU) — для совместимого
/// вывода в `stats`. Самотест [`self_test_sync`] считает по per-CPU `lazy_syncs`.
static LAZY_SYNCS: AtomicU64 = AtomicU64::new(0);

static PROBE_SEQ: AtomicU64 = AtomicU64::new(0);
static PROBE_SYNC: AtomicU32 = AtomicU32::new(0);
static PROBE_ACK: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];
static PROBE_VAL: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];

/// Единственный адрес, который читает probe-обработчик.
/// WP10.3.3: вынесен из окна образа ядра (верхние 2 ГиБ,
/// `0xFFFF_FFFF_8000_0000`..2^64) в свободный промежуток между
/// регионом стеков (`0xFFFF_E000…`) и окном ядра: при slide образ
/// не накроет тестовую страницу, резервировать слот не нужно.
const TEST_VA: u64 = 0xFFFF_F000_0000_0000;

/// Текущая глобальная эпоха таблиц ядра.
pub fn epoch() -> u64 {
    EPOCH.load(Ordering::Acquire)
}

/// Обработчик 0x41: инвалидировать страницу и отметить свою эпоху.
pub fn on_ipi() {
    // Эпоха читается ДО адреса: если успела прийти более новая правка,
    // сохранённая эпоха окажется старее, и sync() добьёт разницу позже.
    let e = EPOCH.load(Ordering::Acquire);
    let addr = REQ_ADDR.load(Ordering::Relaxed);
    if addr != 0 {
        cpu::invlpg(addr);
    }
    let pc = percpu::current();
    pc.tlb_epoch.store(e, Ordering::Release);
    if let Some(count) = AP_FLUSHES.get(pc.cpu_id as usize) {
        count.fetch_add(1, Ordering::Relaxed);
    }
    apic::eoi();
}

/// Обработчик 0x42 (только самотест): прочитать фиксированную тестовую страницу.
pub fn on_probe_ipi() {
    let seq = PROBE_SEQ.load(Ordering::Acquire);
    if PROBE_SYNC.load(Ordering::Relaxed) != 0 {
        sync();
    }
    // SAFETY: TEST_VA отображён самотестом до отправки IPI и остаётся
    // отображённым до ack; читается один фиксированный адрес.
    let v = unsafe { core::ptr::read_volatile(TEST_VA as *const u64) };
    let i = percpu::current().cpu_id as usize;
    if let Some(ack) = PROBE_ACK.get(i) {
        PROBE_VAL[i].store(v, Ordering::Relaxed);
        ack.store(seq, Ordering::Release);
    }
    apic::eoi();
}

/// Инвалидировать страницу ядра на всех CPU. Вызывается под KERNEL_MAP_LOCK,
/// в том числе на ранней загрузке. Подтверждения НЕ ждёт и не читает GS до его инициализации.
pub fn invalidate(virt: u64) {
    cpu::invlpg(virt);
    REQ_ADDR.store(virt, Ordering::Relaxed);
    EPOCH.fetch_add(1, Ordering::AcqRel);
    REQUESTS.fetch_add(1, Ordering::Relaxed);
    // WP1.1f-c-fix: отмечаем эпоху СВОЕГО CPU — локальный invlpg выполнен выше.
    // Без этого BSP навсегда отставал от EPOCH, и каждый sync() делал
    // полный сброс TLB (снятие/возврат PGE) вместо дешёвой проверки.
    // До percpu::init GS-база нулевая, поэтому читаем per-CPU только по флагу.
    if !percpu::ready() { return; }
    let pc = percpu::current();
    pc.tlb_epoch.store(epoch(), Ordering::Release);
    for slot in 0..SLOTS as u32 {
        if slot == pc.cpu_id { continue; }
        if let Some(id) = irq_destination(slot) {
            let _ = apic::send_ipi(id, VECTOR_TLB);
        }
    }
}

/// Догнать эпоху TLB. Вызывается планировщиком перед переключением задачи
/// (то есть заведомо после percpu::init). Без замков и без печати.
pub fn sync() {
    let e = EPOCH.load(Ordering::Acquire);
    let pc = percpu::current();
    if pc.tlb_epoch.load(Ordering::Acquire) != e {
        cpu::flush_tlb_all();
        pc.tlb_epoch.store(e, Ordering::Release);
        // WP1.1f-d: считаем ленивые сбросы per-CPU (этот CPU — свои), а глобальный
        // LAZY_SYNCS инкрементируем как агрегат для совместимого вывода.
        pc.lazy_syncs.fetch_add(1, Ordering::Relaxed);
        LAZY_SYNCS.fetch_add(1, Ordering::Relaxed);
    }
}

/// (запросов, удалённых инвалидаций, ленивых полных сбросов).
pub fn stats() -> (u64, u64, u64) {
    let mut f = 0u64;
    for a in AP_FLUSHES.iter() {
        f += a.load(Ordering::Relaxed);
    }
    (REQUESTS.load(Ordering::Relaxed), f, LAZY_SYNCS.load(Ordering::Relaxed))
}

/// Заставить AP прочитать тестовую страницу. `with_sync` — гонять ли эпоху.
fn probe(with_sync: bool) -> Option<u64> {
    let me = percpu::current().cpu_id;
    let (slot, id) = (1..SLOTS as u32).filter(|&s| s != me)
        .find_map(|s| irq_destination(s).map(|id| (s, id)))?;
    let i = slot as usize;
    PROBE_SYNC.store(u32::from(with_sync), Ordering::Relaxed);
    let seq = PROBE_SEQ.fetch_add(1, Ordering::AcqRel) + 1;
    if !apic::send_ipi(id, VECTOR_TLB_PROBE) {
        return None;
    }
    let mut spins = 0u64;
    while PROBE_ACK[i].load(Ordering::Acquire) != seq {
        core::hint::spin_loop();
        spins += 1;
        if spins >= ACK_SPINS {
            return None;
        }
    }
    Some(PROBE_VAL[i].load(Ordering::Relaxed))
}

/// Самотест когерентности TLB. Вызывать ПОСЛЕ smp::init.
pub fn self_test() -> Result<&'static str, &'static str> {
    if crate::smp::online_cpus() <= 1 {
        return Ok("tlb: no APs online, shootdown is local-only");
    }
    const A: u64 = 0x1111_2222_3333_4444;
    const B: u64 = 0xAAAA_BBBB_CCCC_DDDD;
    let flags = paging::flags::WRITABLE | paging::flags::GLOBAL | paging::nx();
    let kp = paging::kernel_pml4();

    let Some(f1) = frame::alloc_zeroed() else { return Err("tlb: no frame 1") };
    let Some(f2) = frame::alloc_zeroed() else {
        frame::free(f1);
        return Err("tlb: no frame 2");
    };

    let mut result = Err("tlb: map 1 failed");
    if paging::map_in(kp, TEST_VA, f1, flags).is_ok() {
        cpu::invlpg(TEST_VA);
        // SAFETY: TEST_VA только что отображён на f1 (WRITABLE).
        unsafe { core::ptr::write_volatile(TEST_VA as *mut u64, A) };
        if probe(true) != Some(A) {
            result = Err("tlb: AP cannot read the test page");
        } else {
            // Перепривязка БЕЗ shootdown: TLB AP всё ещё указывает на f1.
            let _ = paging::unmap_in(kp, TEST_VA);
            cpu::invlpg(TEST_VA);
            if paging::map_in(kp, TEST_VA, f2, flags).is_err() {
                result = Err("tlb: map 2 failed");
            } else {
                cpu::invlpg(TEST_VA);
                // SAFETY: TEST_VA отображён на f2 (WRITABLE).
                unsafe { core::ptr::write_volatile(TEST_VA as *mut u64, B) };
                let stale = probe(false) == Some(A);
                invalidate(TEST_VA);
                result = match probe(true) {
                    Some(B) if stale => Ok("tlb: shootdown coherent (stale TLB reproduced before shootdown)"),
                    Some(B) => Ok("tlb: shootdown coherent (emulator flushed eagerly, control inconclusive)"),
                    _ => Err("tlb: AP still sees a stale page after shootdown"),
                };
            }
        }
        let _ = paging::kernel_unmap(TEST_VA);
    }
    frame::free(f1);
    frame::free(f2);
    result
}


/// WP1.1f-c-fix: детерминированный тест гарантированного пути [`sync`].
///
/// Проверяет три свойства; прерывания на время теста на ЭТОМ CPU запрещены, а
/// счётчик ленивых сбросов взят per-CPU (`percpu::current().lazy_syncs`), поэтому
/// фоновые задачи на других CPU не ломают разницу между проверками:
/// 1. [`invalidate`] отмечает эпоху ЭТОГО CPU (иначе каждый следующий
///    [`sync`] делал бы полный сброс вместо дешёвой проверки);
/// 2. отстающая эпоха даёт РОВНО один полный сброс и догоняет эпоху;
/// 3. актуальная эпоха — [`sync`] без сброса (no-op).
pub fn self_test_sync() -> Result<&'static str, &'static str> {
    let irq = cpu::irq_save();
    let pc = percpu::current();
    // Произвольный канонический адрес: invlpg по нему безопасен,
    // таблицы страниц не трогаются.
    invalidate(0xFFFF_FF00_0000_0000);
    let e = epoch();
    if pc.tlb_epoch.load(Ordering::Acquire) != e {
        cpu::irq_restore(irq);
        return Err("tlb: invalidate did not mark own CPU epoch");
    }
    let s0 = pc.lazy_syncs.load(Ordering::Relaxed);
    pc.tlb_epoch.store(e.wrapping_sub(1), Ordering::Release);
    sync();
    let s1 = pc.lazy_syncs.load(Ordering::Relaxed);
    if pc.tlb_epoch.load(Ordering::Acquire) != e {
        cpu::irq_restore(irq);
        return Err("tlb: sync did not catch up the epoch");
    }
    if s1 != s0 + 1 {
        cpu::irq_restore(irq);
        return Err("tlb: sync did not count the lazy flush");
    }
    sync();
    let s2 = pc.lazy_syncs.load(Ordering::Relaxed);
    cpu::irq_restore(irq);
    if s2 != s1 {
        return Err("tlb: sync flushed a fresh epoch");
    }
    Ok("tlb sync: self-mark + stale flush + fresh no-op OK (per-CPU counter)")
}
