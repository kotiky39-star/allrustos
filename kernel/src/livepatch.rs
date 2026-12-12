//! WP3.2: live patching — горячая замена функций ядра без перезагрузки.
//!
//! Цель патча — функция с атрибутом `#[patchable_function_entry(entry_nops = 5)]`:
//! её первая инструкция — ОДИН 5-байтовый NOP (`0f 1f 44 00 xx`). Патч заменяет
//! его ОДНОЙ инструкцией `jmp rel32` (`e9 xx xx xx xx`) на замену. Поскольку
//! меняется ровно одна инструкция на одну той же длины, ни один CPU и ни одна
//! вытесненная задача не могут оказаться «внутри» изменяемых байтов: прерывание
//! или вытеснение всегда на границе инструкции (до NOP или после него). Затирать
//! обычный пролог (`push rbp; mov rbp, rsp`) так нельзя — задача, вытесненная
//! после `push rbp`, вернулась бы в середину `jmp`.
//!
//! Протокол записи (cross-modifying code):
//! 1. `smp::stop_machine` останавливает все остальные CPU в обработчике IPI
//!    (IF=0, без замков);
//! 2. `text_poke` пишет байты по адресу кода, сняв CR0.WP только на этом CPU
//!    при IF=0, и сверяет записанное;
//! 3. инициатор и каждый остановленный CPU выполняют `cpuid` (sync_core) и
//!    лишь затем возвращаются к своему коду; затем каждый вызывает probe цели —
//!    доказательство, что новый код виден на всех CPU.
//!
//! Замена вне досягаемости rel32 (±2 ГиБ; например, код модуля в
//! `0xFFFF_D000_…`) вызывается через thunk в `.text` ядра:
//! `jmp [rip+0]; .quad replacement` (16-байтовые слоты, изначально `int3`).
//! Патч из модуля закрепляет модуль (`lkm::pin`): пока патч активен, `rmmod`
//! получает EBUSY; откат патча снимает закрепление.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use abi::sys::errno;

use crate::arch::cpu;
use crate::memory::paging::{self, flags};
use crate::smp::{self, StopReport};
use crate::sync::SpinLock;

/// Длина патчабельного входа и трамплина `jmp rel32`.
const ENTRY_LEN: usize = 5;
/// Слот thunk: `ff 25 00 00 00 00` + адрес (8) + 2 × `int3`.
const THUNK_SIZE: usize = 16;
const THUNK_SLOTS: usize = 16;
const THUNK_AREA: usize = THUNK_SIZE * THUNK_SLOTS;

// Область thunk в `.text` ядра (R+X, рядом с кодом ядра — в досягаемости rel32).
core::arch::global_asm!(
    ".pushsection .text.livepatch_thunks, \"ax\", @progbits",
    ".balign 16",
    ".globl cos_lp_thunks",
    "cos_lp_thunks:",
    ".fill {size}, 1, 0xcc",
    ".popsection",
    size = const THUNK_AREA,
);

unsafe extern "C" {
    static cos_lp_thunks: u8;
}

fn thunk_addr(slot: usize) -> u64 {
    (&raw const cos_lp_thunks) as u64 + (slot * THUNK_SIZE) as u64
}

/// Занятые слоты thunk (бит на слот).
static THUNKS_USED: AtomicU32 = AtomicU32::new(0);

fn alloc_thunk() -> Option<usize> {
    loop {
        let used = THUNKS_USED.load(Ordering::Acquire);
        let slot = (!used).trailing_zeros() as usize;
        if slot >= THUNK_SLOTS {
            return None;
        }
        if THUNKS_USED.compare_exchange(used, used | (1 << slot), Ordering::AcqRel, Ordering::Acquire).is_ok() {
            return Some(slot);
        }
    }
}

fn free_thunk(slot: usize) {
    THUNKS_USED.fetch_and(!(1 << slot), Ordering::AcqRel);
}

// ─── Демонстрационная цель ──────────────────────────────────────────────────

/// Цель патча: 2x + 1 (lp_demo_answer(20) = 41).
#[patchable_function_entry(prefix_nops = 0, entry_nops = 5)]
#[inline(never)]
pub extern "C" fn lp_demo_answer(x: u64) -> u64 {
    x.wrapping_mul(2).wrapping_add(1)
}

/// Встроенная замена для самотеста: 2x + 2 (= 42).
#[inline(never)]
extern "C" fn lp_demo_fixed(x: u64) -> u64 {
    x.wrapping_mul(2).wrapping_add(2)
}

/// Probe цели: вызов ЧЕРЕЗ адрес функции (black_box не даёт свернуть вызов в
/// константу), поэтому исполняется именно текущий машинный код по адресу.
fn probe_demo() -> u64 {
    let f: extern "C" fn(u64) -> u64 = core::hint::black_box(lp_demo_answer);
    f(20)
}

/// Функция ядра, которую можно заменить на лету.
pub struct Patchable {
    pub name: &'static str,
    addr: *const (),
    /// Самопроверка: вызывает цель с фиксированным аргументом.
    probe: fn() -> u64,
}

// SAFETY: таблица неизменяема; адреса — функции ядра.
unsafe impl Sync for Patchable {}

/// Реестр патчабельных функций ядра.
pub static PATCHABLE: [Patchable; 1] =
    [Patchable { name: "lp_demo_answer", addr: lp_demo_answer as *const (), probe: probe_demo }];

/// Активный патч.
struct ActivePatch {
    target: &'static str,
    addr: u64,
    /// Исходные байты входа (5-байтовый NOP).
    saved: [u8; ENTRY_LEN],
    replacement: u64,
    thunk: Option<usize>,
    /// Модуль, чей код используется (закреплён).
    module: Option<String>,
    label: String,
}

static PATCHES: SpinLock<Vec<ActivePatch>> = SpinLock::new("livepatch", Vec::new());
/// Операции apply/revert сериализуются (stop_machine нельзя звать под SpinLock).
static BUSY: AtomicBool = AtomicBool::new(false);

struct BusyGuard;

impl BusyGuard {
    fn take() -> Result<Self, LpError> {
        if BUSY.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err() {
            return Err(LpError::new(errno::EBUSY, "another live patch operation is in progress"));
        }
        Ok(BusyGuard)
    }
}

impl Drop for BusyGuard {
    fn drop(&mut self) {
        BUSY.store(false, Ordering::Release);
    }
}

/// Ошибка с пояснением.
pub struct LpError {
    pub code: i64,
    pub detail: String,
}

impl LpError {
    fn new(code: i64, detail: &str) -> Self {
        LpError { code, detail: String::from(detail) }
    }
}

/// Результат apply/revert: как установлен переход и что вернули probe на всех CPU.
pub struct LpReport {
    pub target: &'static str,
    pub via: String,
    /// (APIC ID, значение probe) — инициатор первым.
    pub values: Vec<(u32, u64)>,
    pub stopped: usize,
}

impl LpReport {
    /// Все CPU вернули одно значение? Возвращает его.
    pub fn uniform(&self) -> Option<u64> {
        let first = self.values.first()?.1;
        self.values.iter().all(|&(_, v)| v == first).then_some(first)
    }
}

/// Читает `N` байт кода ядра.
fn read_code<const N: usize>(addr: u64) -> [u8; N] {
    let mut out = [0u8; N];
    for (i, b) in out.iter_mut().enumerate() {
        // SAFETY: адрес внутри отображённого кода ядра (проверен вызывающим).
        *b = unsafe { core::ptr::read_volatile((addr + i as u64) as *const u8) };
    }
    out
}

/// `text_poke`: запись в код ядра (R+X) со снятым CR0.WP и проверкой записанного.
/// Вызывается внутри stop_machine (остальные CPU стоят).
fn text_poke(addr: u64, bytes: &[u8]) -> bool {
    cpu::with_write_protect_disabled(|| {
        for (i, &b) in bytes.iter().enumerate() {
            // SAFETY: addr — проверенный адрес кода ядра; WP снят только на этом
            // CPU и только на время записи; остальные CPU остановлены.
            unsafe { core::ptr::write_volatile((addr + i as u64) as *mut u8, b) };
        }
    });
    cpu::serialize();
    (0..bytes.len()).all(|i| {
        // SAFETY: тот же диапазон, только чтение.
        unsafe { core::ptr::read_volatile((addr + i as u64) as *const u8) == bytes[i] }
    })
}

/// Вход — один 5-байтовый NOP `nopl disp8(%rax,%rax,1)`?
fn is_nop5(b: &[u8; ENTRY_LEN]) -> bool {
    b[0] == 0x0F && b[1] == 0x1F && b[2] == 0x44 && b[3] == 0x00
}

/// `jmp rel32` с адреса `from` на `to`, если смещение помещается в i32.
fn encode_jmp(from: u64, to: u64) -> Option<[u8; ENTRY_LEN]> {
    let rel = to.wrapping_sub(from + ENTRY_LEN as u64) as i64;
    let rel = i32::try_from(rel).ok()?;
    let r = rel.to_le_bytes();
    Some([0xE9, r[0], r[1], r[2], r[3]])
}

/// Адрес исполняемой памяти ядра (не USER, без NX)?
fn is_kernel_code(addr: u64) -> bool {
    paging::translate_in(paging::kernel_pml4(), addr)
        .is_some_and(|(_, f)| f & flags::USER == 0 && f & flags::NO_EXECUTE == 0)
}

fn report(target: &'static str, via: String, stop: StopReport) -> LpReport {
    let mut values = Vec::new();
    if let Some(v) = stop.own_probe {
        values.push((stop.initiator, v));
    }
    values.extend(stop.stopped.iter().map(|c| (c.apic_id, c.probe)));
    LpReport { target, via, values, stopped: stop.stopped.len() }
}

/// Устанавливает патч `target` → `replacement`.
fn apply(target: &str, replacement: u64, module: Option<String>, label: String) -> Result<LpReport, LpError> {
    let _busy = BusyGuard::take()?;
    let t = PATCHABLE
        .iter()
        .find(|p| p.name == target)
        .ok_or(LpError { code: errno::ENOENT, detail: format!("'{}' is not patchable", target) })?;
    if PATCHES.lock().iter().any(|p| p.target == t.name) {
        return Err(LpError { code: errno::EEXIST, detail: format!("{} is already patched", t.name) });
    }
    let addr = t.addr as u64;
    if !is_kernel_code(addr) || !is_kernel_code(replacement) {
        return Err(LpError::new(errno::EFAULT, "target or replacement is not kernel code"));
    }
    let saved: [u8; ENTRY_LEN] = read_code(addr);
    if !is_nop5(&saved) {
        return Err(LpError::new(errno::ENOEXEC, "entry is not a 5-byte NOP (patchable_function_entry)"));
    }
    // Прямой переход или через thunk (замена дальше ±2 ГиБ).
    let (jmp, thunk) = match encode_jmp(addr, replacement) {
        Some(jmp) => (jmp, None),
        None => {
            let slot = alloc_thunk().ok_or(LpError::new(errno::ENOMEM, "no free thunk slot"))?;
            let jmp = encode_jmp(addr, thunk_addr(slot)).expect("thunk area is in kernel .text");
            (jmp, Some(slot))
        }
    };
    let mut thunk_code = [0xCCu8; THUNK_SIZE];
    thunk_code[..6].copy_from_slice(&[0xFF, 0x25, 0, 0, 0, 0]);
    thunk_code[6..14].copy_from_slice(&replacement.to_le_bytes());
    let poked = smp::stop_machine(Some(t.probe), || {
        // Согласованность: никто не стоит строго внутри входа (по построению
        // невозможно — вход одна инструкция; проверка ловит неверную цель).
        if smp::stopped_inside(addr + 1, addr + ENTRY_LEN as u64) {
            return Err("a CPU was interrupted inside the patched entry");
        }
        let thunk_ok = thunk.is_none_or(|slot| text_poke(thunk_addr(slot), &thunk_code));
        if thunk_ok && text_poke(addr, &jmp) { Ok(()) } else { Err("text_poke read-back mismatch") }
    });
    let (poke, stop) = match poked {
        Ok(r) => r,
        Err(e) => {
            if let Some(slot) = thunk {
                free_thunk(slot);
            }
            return Err(LpError::new(errno::EBUSY, e));
        }
    };
    if let Err(e) = poke {
        // Не откатываем вслепую: состояние кода неизвестно — слот thunk
        // остаётся занятым (не будет переиспользован).
        return Err(LpError::new(errno::EIO, e));
    }
    let via = match thunk {
        Some(slot) => format!("thunk {} at {:#x}", slot, thunk_addr(slot)),
        None => String::from("direct jmp rel32"),
    };
    PATCHES.lock().push(ActivePatch { target: t.name, addr, saved, replacement, thunk, module, label });
    Ok(report(t.name, via, stop))
}

/// Патч встроенной заменой (самотест).
fn apply_builtin() -> Result<LpReport, LpError> {
    let replacement = lp_demo_fixed as extern "C" fn(u64) -> u64 as usize as u64;
    apply("lp_demo_answer", replacement, None, String::from("builtin lp_demo_fixed"))
}

/// `livepatch apply <target> <module>:<symbol>`: замена из загруженного модуля.
pub fn apply_from_module(target: &str, module: &str, symbol: &str) -> Result<LpReport, LpError> {
    let replacement = crate::lkm::pin(module, symbol).map_err(|e| LpError { code: e.code, detail: e.detail })?;
    let label = format!("{}:{}", module, symbol);
    apply(target, replacement, Some(String::from(module)), label).inspect_err(|_| crate::lkm::unpin(module))
}

/// Откатывает патч `target`: возвращает исходный NOP, чистит thunk, снимает закрепление модуля.
pub fn revert(target: &str) -> Result<LpReport, LpError> {
    let _busy = BusyGuard::take()?;
    let t = PATCHABLE
        .iter()
        .find(|p| p.name == target)
        .ok_or(LpError { code: errno::ENOENT, detail: format!("'{}' is not patchable", target) })?;
    let (addr, saved, thunk) = {
        let patches = PATCHES.lock();
        let p = patches
            .iter()
            .find(|p| p.target == t.name)
            .ok_or(LpError { code: errno::ENOENT, detail: format!("{} is not patched", t.name) })?;
        (p.addr, p.saved, p.thunk)
    };
    let (ok, stop) = smp::stop_machine(Some(t.probe), || {
        let entry_ok = text_poke(addr, &saved);
        entry_ok && thunk.is_none_or(|slot| text_poke(thunk_addr(slot), &[0xCC; THUNK_SIZE]))
    })
    .map_err(|e| LpError::new(errno::EBUSY, e))?;
    if !ok {
        return Err(LpError::new(errno::EIO, "text_poke read-back mismatch"));
    }
    let removed = {
        let mut patches = PATCHES.lock();
        let i = patches.iter().position(|p| p.target == t.name).expect("patch vanished under BUSY");
        patches.remove(i)
    };
    if let Some(slot) = removed.thunk {
        free_thunk(slot);
    }
    if let Some(module) = &removed.module {
        crate::lkm::unpin(module);
    }
    Ok(report(t.name, String::from("original 5-byte NOP restored"), stop))
}

/// Состояние патчабельных функций: (имя, адрес, активная замена, текущее значение probe).
pub fn status() -> Vec<(&'static str, u64, Option<(String, u64)>, u64)> {
    let patches = PATCHES.lock();
    let rows: Vec<_> = PATCHABLE
        .iter()
        .map(|t| {
            let active = patches.iter().find(|p| p.target == t.name).map(|p| (p.label.clone(), p.replacement));
            (t.name, t.addr as u64, active, t.probe)
        })
        .collect();
    drop(patches);
    rows.into_iter().map(|(name, addr, active, probe)| (name, addr, active, probe())).collect()
}

/// Самотест: 41 → (патч) 42 на всех CPU → (откат) 41 на всех CPU.
pub fn self_test() -> Result<String, String> {
    let before = probe_demo();
    if before != 41 {
        return Err(format!("lp_demo_answer(20) = {} before patching (want 41)", before));
    }
    let applied = apply_builtin().map_err(|e| format!("apply: {} ({})", errno::describe(e.code), e.detail))?;
    let patched = applied.uniform();
    let reverted = revert("lp_demo_answer").map_err(|e| format!("revert: {} ({})", errno::describe(e.code), e.detail))?;
    let restored = reverted.uniform();
    if patched != Some(42) || restored != Some(41) {
        return Err(format!("values after patch {:?}, after revert {:?}", applied.values, reverted.values));
    }
    Ok(format!(
        "lp_demo_answer(20) 41 -> 42 -> 41 on {} CPU(s), {}, stop_machine stopped {} CPU(s), CR0.WP {}",
        applied.values.len(),
        applied.via,
        applied.stopped,
        if cpu::write_protect_enabled() { "restored" } else { "LEFT OFF" }
    ))
}
