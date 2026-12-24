//! WP3.2: live patching — горячая замена функций ядра без перезагрузки.
//!
//! WP9.1: 5-байтовый NOP-вход есть у каждой функции ядра
//! (`-Zpatchable-function-entry=5` в Makefile), а цель находится по имени в
//! kallsyms ([`crate::kallsyms::find`]) — ручного реестра патчабельных функций нет.
//!
//! Первая инструкция цели — ОДИН 5-байтовый NOP (`0f 1f 44 00 xx`). Патч заменяет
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
//!
//! WP9.2: модуль-патч несёт метаданные `.cos_patch` (формат и парсер —
//! `abi::patch_meta`): каноническая цель, имя замены, хэш сигнатуры и
//! build-id ядра (штамп при сборке образа, `tools/stamp_patch.py`).
//! `livepatch apply <module>` берёт цели из метаданных; старая форма
//! `apply <fn> <mod>:<sym>` — валидируемый алиас: запись метаданных обязана
//! совпасть. Перед применением каждой записи ядро проверяет: цель есть в
//! реестре ожидаемых сигнатур ниже, хэш сигнатуры совпал, build-id совпал
//! с текущей сборкой. Любое несовпадение — `livepatch: ABI mismatch` до
//! изменения кода и без закрепления модуля. Цель вне реестра не патчится
//! вслепую: реестр v1 мал намеренно (типов Rust в ELF нет, генерация
//! реестра из исходников — отдельная тема), расширение — одна строка здесь
//! плюс метаданные в модуле. Встроенный самотест метаданных не несёт:
//! замена в том же образе ядра, сигнатура и build-id совпадают по построению.

//! WP9.3.1 (подэтап 1 из 4 карточки WP9.3): спящая демо-цель
//! [`lp_demo_wait`] и стенд `livepatch sleep-spawn|sleep-call|sleep-wake`
//! фиксируют ТЕКУЩУЮ семантику для задачи, спящей внутри патчабельной
//! функции: apply мгновенно переключает новые вызовы на замену, уже
//! вошедшая задача после пробуждения заканчивает старую версию.
//! Drain (отложенная выгрузка модуля при откате, пока замена есть на
//! чьём-то стеке) здесь ещё НЕТ — это подэтап 9.3.3; откат по-прежнему
//! сразу снимает pin, поэтому спящий внутри ЗАМЕНЫ пока не защищён.
//!
//! WP9.3.2 (подэтап 2 из 4): сканер стеков всех задач
//! ([`scan_stacks`], команда `livepatch stacks <цель|модуль>`) —
//! измерительный инструмент для drain: невыполняющиеся задачи
//! сканируются под SCHED по сохранённому RSP, выполняющиеся — внутри
//! stop_machine по опубликованным RBP/RIP CPU. Замена `lpsleep.ko`
//! теперь умеет спать внутри себя через стендовый экспорт
//! [`cos_lp_sleeper_wait`], поэтому спящий внутри замены виден
//! сканером как блокер. Поведение apply/revert не меняется.
//!
//! WP9.3.3 (подэтап 3 из 4, приёмка карточки): drain при откате.
//! `revert` мгновенно возвращает NOP (новые вызовы — старая версия),
//! но pin модуля и thunk удерживаются, пока сканер 9.3.2 показывает
//! задачи внутри образа модуля или thunk: `rmmod` в это время —
//! EBUSY, состояние патча `Draining` видно в `livepatch status`.
//! Завершение проверяет фоновая задача `lp-drain` (опрос раз в 50 мс
//! вне SCHED; финальный скан включает фазу stop_machine с RIP всех
//! CPU), по чистому скану — unpin, освобождение thunk и строка
//! `livepatch: drain complete for <module>, module unpinned`.
//! Модель (а) drain, не полный kpatch: новые вызовы сразу на новой
//! версии при apply и сразу на старой при revert; состояние между
//! версиями не мигрирует. Неполные сканы блокером не считаются:
//! известная причина — цепочка задачи из ring 3 обрывается на входе
//! в ядро, а кадры ядра ниже обрыва (где мог бы быть возврат в
//! модуль — код модуля только ring 0) сканируются до обрыва;
//! оборванная по глубине/naked цепочка внутри ядра могла бы спрятать
//! кадр — это ограничение записано в ROADMAP.
//!
//! WP9.3.4 (подэтап 4 из 4): hardening границ drain. Автомат
//! состояний патча вынесен в `abi::livepatch_state` (хост-тесты
//! переходов) — apply во время drain даёт EBUSY с причиной и
//! блокерами, повторный revert во время drain — EBUSY со статусом.
//! Kill задачи-блокера (`livepatch sleep-kill` на стенде): спящий
//! завершается изнутри ожидания, не возвращаясь через замену, —
//! становится зомби с кадром модуля на мёртвом стеке; сканер зомби
//! не сканирует, поэтому drain завершается и модуль выгружается.
//! Apply при спящем в старой функции + revert до пробуждения:
//! модуля ни на чьём стеке нет, drain завершается мгновенно в
//! самом `revert`, rmmod проходит при ещё спящем в старом коде.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use abi::sys::errno;

use crate::arch::cpu;
use crate::kallsyms;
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

// ─── Цель самотеста ────────────────────────────────────────────────────────

/// Цель самотеста: 2x + 1 (lp_demo_answer(20) = 41). Находится по имени в
/// kallsyms, как и любая другая функция.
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

/// WP9.3.1: спящая демо-цель. Блокируется, пока стенд не отпустит
/// (`livepatch sleep-wake`), затем возвращает 2x + 1 (для x = 20 → 41,
/// как `lp_demo_answer`). Задача, вошедшая сюда ДО патча, после
/// пробуждения продолжает именно это тело, даже если вход уже
/// переключён на замену из `lpsleep.ko` (2x + 2 = 42): возврат идёт
/// по адресу внутри старой функции, а не через вход. Это и есть
/// зафиксированная семантика до drain (9.3.3).
#[patchable_function_entry(prefix_nops = 0, entry_nops = 5)]
#[inline(never)]
pub extern "C" fn lp_demo_wait(x: u64) -> u64 {
    sleeper_wait_released();
    x.wrapping_mul(2).wrapping_add(1)
}

/// Ожидание отпускания стенда спящего — общее для старого тела
/// `lp_demo_wait` и замены через экспорт [`cos_lp_sleeper_wait`].
/// WP9.3.4: если задачу убили (`sleep-kill`), она завершается прямо
/// отсюда и НЕ возвращается через вызывающий кадр: при спящем внутри
/// замены кадр модуля остаётся на стеке зомби, что и доказывает, что
/// зомби не держит drain (сканер мёртвый стек не читает). Без этой
/// проверки убитая задача крутилась бы в цикле: `wait_on` убитую не
/// блокирует.
fn sleeper_wait_released() {
    loop {
        if crate::scheduler::current_killed() {
            crate::process::exit_current(abi::sys::EXIT_KILLED);
        }
        if SLEEP_RELEASED.load(Ordering::Acquire) {
            return;
        }
        // Условие перепроверяется под замком планировщика, поэтому
        // пробуждение между проверкой флага и сном не теряется.
        crate::scheduler::wait_on(sleep_wait_key(), || {
            !SLEEP_RELEASED.load(Ordering::Acquire)
        });
    }
}

// ─── WP9.3.1: стенд спящего ────────────────────────────────────────────────
// Команды `livepatch sleep-spawn|sleep-call|sleep-wake` — часть CLI
// livepatch (не отдельные shell-команды): спавн задачи, спящей внутри
// lp_demo_wait, новый вызов цели после патча и пробуждение с чтением
// результата. Стенд нужен и следующим подэтапам: сканер стеков (9.3.2)
// и drain (9.3.3) доказываются на этой же задаче.

/// Отпущен ли спящий. Ключ очереди ожидания — адрес этого флага
/// (как у e1000/AHCI): состояние `BlockedOn(ключ)` в снимке задач
/// доказывает, что задача спит именно внутри `lp_demo_wait` — других
/// ожидающих на этом ключе нет.
static SLEEP_RELEASED: AtomicBool = AtomicBool::new(false);
/// PID задачи-спящего (0 — стенд свободен).
static SLEEPER_PID: AtomicU32 = AtomicU32::new(0);
/// Результат спящего после пробуждения и флаг «вернулся».
static SLEEPER_RESULT: AtomicU64 = AtomicU64::new(0);
static SLEEPER_DONE: AtomicBool = AtomicBool::new(false);
/// WP9.3.4: спящий убит через `sleep-kill` (результата нет, задача —
/// зомби с кадром на мёртвом стеке; стенд снова свободен).
static SLEEPER_KILLED: AtomicBool = AtomicBool::new(false);
/// Значение нового вызова после патча (`sleep-call`), для итоговой строки.
static SLEEP_NEW_CALL: AtomicU64 = AtomicU64::new(0);
static SLEEP_NEW_CALL_DONE: AtomicBool = AtomicBool::new(false);
/// WP9.3.2: спящий вошёл в замену (spawn при применённом патче), а не
/// в старую функцию: итоговая строка `sleep-wake` обязана называть
/// то тело, в котором задача реально спала.
static SLEEPER_IN_REPLACEMENT: AtomicBool = AtomicBool::new(false);

/// WP9.3.2: экспорт ядра для замены `lpsleep.ko` (`cos_lp_sleeper_wait`
/// в `lkm::KERNEL_EXPORTS`, реестр §7.6): задача-спящий стенда
/// блокируется на том же ключе, что и в старой `lp_demo_wait`, пока
/// `sleep-wake` не отпустит. Любая другая задача проходит сразу —
/// иначе новый вызов после патча (`sleep-call` из оболочки) встал бы
/// внутри замены и стенд 9.3.1 перестал бы доказывать семантику.
/// Это стендовый экспорт, а не общий API ожидания модулей: общий
/// `cos_wait_on` появится, если понадобится модулям вне стенда.
pub extern "C" fn cos_lp_sleeper_wait() {
    let pid = crate::scheduler::current_pid();
    if pid == 0 || pid != SLEEPER_PID.load(Ordering::Acquire) {
        return;
    }
    sleeper_wait_released();
}

fn sleep_wait_key() -> u64 {
    &SLEEP_RELEASED as *const _ as u64
}

/// Спит ли задача стенда внутри `lp_demo_wait` прямо сейчас.
fn sleeper_blocked() -> bool {
    let pid = SLEEPER_PID.load(Ordering::Acquire);
    pid != 0
        && crate::scheduler::snapshot().iter().any(|t| {
            t.pid == pid
                && t.state == crate::scheduler::TaskState::BlockedOn(sleep_wait_key())
        })
}

/// Тело задачи-спящего: входит в цель и спит в ней до `sleep-wake`.
extern "C" fn sleeper_main(x: u64) {
    let value = lp_demo_wait(x);
    SLEEPER_RESULT.store(value, Ordering::Release);
    SLEEPER_DONE.store(true, Ordering::Release);
}

/// Ждёт условия не дольше ~5 с (опрос раз в 10 мс); false — таймаут.
fn wait_until(mut cond: impl FnMut() -> bool) -> bool {
    let deadline = crate::time::ticks() + 5 * crate::time::HZ;
    loop {
        if cond() {
            return true;
        }
        if crate::time::ticks() >= deadline {
            return cond();
        }
        crate::time::sleep_ms(10);
    }
}

/// `livepatch sleep-spawn`: задача входит в `lp_demo_wait(20)` и засыпает
/// внутри. Возвращается только когда снимок задач показывает её в
/// `BlockedOn(ключ стенда)` — сон внутри цели доказан, а не предположен
/// по задержке. Без патча спящий спит в старом теле (стенд 9.3.1);
/// при применённом патче — внутри замены из `lpsleep.ko`, которая с
/// 9.3.2 блокируется через экспорт `cos_lp_sleeper_wait` (стенд
/// сканера стеков и будущего drain). Если замена стендовый экспорт не
/// зовёт, задача не заблокируется и spawn честно откажет ниже.
pub fn sleeper_spawn() -> Result<u32, LpError> {
    if SLEEPER_PID.load(Ordering::Acquire) != 0 && !SLEEPER_DONE.load(Ordering::Acquire) {
        return Err(LpError::new(errno::EBUSY, "sleeper is already running (livepatch sleep-wake first)"));
    }
    let in_replacement = PATCHES
        .lock()
        .iter()
        .any(|p| p.target == "kernel::livepatch::lp_demo_wait" && matches!(p.state, PatchState::Active));
    SLEEPER_IN_REPLACEMENT.store(in_replacement, Ordering::Release);
    SLEEP_RELEASED.store(false, Ordering::Release);
    SLEEPER_DONE.store(false, Ordering::Release);
    SLEEPER_KILLED.store(false, Ordering::Release);
    SLEEP_NEW_CALL_DONE.store(false, Ordering::Release);
    let pid = crate::scheduler::spawn_kernel("lp-sleeper", sleeper_main, 20)
        .map_err(|code| LpError { abi_mismatch: false, code, detail: String::from("spawn lp-sleeper") })?;
    SLEEPER_PID.store(pid, Ordering::Release);
    if wait_until(sleeper_blocked) {
        Ok(pid)
    } else {
        // Не оставлять висящую задачу при падении шага: отпустить и
        // дождаться выхода, затем честный отказ.
        SLEEP_RELEASED.store(true, Ordering::Release);
        crate::scheduler::wake_on(sleep_wait_key());
        let _ = wait_until(|| SLEEPER_DONE.load(Ordering::Acquire));
        Err(LpError::new(errno::EIO, "sleeper did not block inside lp_demo_wait"))
    }
}

/// `livepatch sleep-call`: новый вызов `lp_demo_wait(20)` после патча.
/// Без патча вызов заблокировал бы оболочку, поэтому отказ; со патчем
/// замена отвечает сразу, а спящий обязан остаться заблокированным в
/// старом теле — это проверяется до и после вызова.
pub fn sleeper_new_call() -> Result<u64, LpError> {
    if !PATCHES.lock().iter().any(|p| {
        p.target == "kernel::livepatch::lp_demo_wait" && matches!(p.state, PatchState::Active)
    }) {
        return Err(LpError::new(
            errno::EINVAL,
            "lp_demo_wait is not patched; a new call would block in the old code",
        ));
    }
    if !sleeper_blocked() {
        return Err(LpError::new(errno::EINVAL, "no sleeper blocked inside lp_demo_wait"));
    }
    if SLEEPER_IN_REPLACEMENT.load(Ordering::Acquire) {
        return Err(LpError::new(
            errno::EINVAL,
            "sleeper is inside the replacement; sleep-call is the old-code bench (WP9.3.1)",
        ));
    }
    let value = lp_demo_wait(20);
    if !sleeper_blocked() {
        return Err(LpError::new(errno::EIO, "sleeper left lp_demo_wait during the new call"));
    }
    SLEEP_NEW_CALL.store(value, Ordering::Release);
    SLEEP_NEW_CALL_DONE.store(true, Ordering::Release);
    Ok(value)
}

/// `livepatch sleep-wake`: отпускает спящего и ждёт его возврата.
/// Возвращает (значение спящего, значение нового вызова, если
/// `sleep-call` уже был, спал ли спящий внутри замены).
pub fn sleeper_wake() -> Result<(u64, Option<u64>, bool), LpError> {
    if SLEEPER_PID.load(Ordering::Acquire) == 0 || SLEEPER_DONE.load(Ordering::Acquire) {
        return Err(LpError::new(errno::EINVAL, "no sleeper to wake (livepatch sleep-spawn first)"));
    }
    SLEEP_RELEASED.store(true, Ordering::Release);
    crate::scheduler::wake_on(sleep_wait_key());
    if !wait_until(|| SLEEPER_DONE.load(Ordering::Acquire)) {
        return Err(LpError::new(errno::EIO, "sleeper did not return from lp_demo_wait"));
    }
    let new_call = SLEEP_NEW_CALL_DONE
        .load(Ordering::Acquire)
        .then(|| SLEEP_NEW_CALL.load(Ordering::Acquire));
    Ok((
        SLEEPER_RESULT.load(Ordering::Acquire),
        new_call,
        SLEEPER_IN_REPLACEMENT.load(Ordering::Acquire),
    ))
}

/// Итог `livepatch sleep-kill` (WP9.3.4).
pub struct SleeperKillReport {
    pub pid: u32,
    /// Спал ли убитый внутри замены (иначе — в старом теле).
    pub in_replacement: bool,
    /// Блокеров внутри `lpsleep` по скану, сделанному пока убитый
    /// ещё зомби (оболочка не успела его забрать: она занята этой
    /// командой). `None` — спящий был в старом теле, модуль не
    /// сканировался.
    pub module_blockers: Option<usize>,
}

/// `livepatch sleep-kill` (WP9.3.4): убивает задачу-спящего, пока
/// она заблокирована внутри цели/замены. Обычный `kill` задачам ядра
/// запрещён (EPERM в `process::kill`), поэтому стенд зовёт
/// `scheduler::request_kill` напрямую — это путь выхода из drain,
/// который никогда не проснётся сам. Спящий завершается изнутри
/// ожидания и не возвращается через замену: кадр модуля остаётся на
/// стеке зомби. Возвращается, только когда снимок задач показывает
/// зомби; скан модуля делается в этот же момент (зомби ещё не
/// забран родителем-оболочкой), поэтому «0 блокеров» доказывает
/// именно пропуск зомби сканером, а не отсутствие задачи.
pub fn sleeper_kill() -> Result<SleeperKillReport, LpError> {
    let pid = SLEEPER_PID.load(Ordering::Acquire);
    if pid == 0 || SLEEPER_DONE.load(Ordering::Acquire) {
        return Err(LpError::new(errno::EINVAL, "no sleeper to kill (livepatch sleep-spawn first)"));
    }
    if crate::scheduler::request_kill(pid, abi::sys::EXIT_KILLED).is_none() {
        return Err(LpError::new(errno::ESRCH, "sleeper task is already gone"));
    }
    let zombie = wait_until(|| {
        crate::scheduler::snapshot().iter().any(|t| {
            t.pid == pid && matches!(t.state, crate::scheduler::TaskState::Zombie(_))
        })
    });
    if !zombie {
        return Err(LpError::new(errno::EIO, "sleeper did not become a zombie after kill"));
    }
    let in_replacement = SLEEPER_IN_REPLACEMENT.load(Ordering::Acquire);
    let module_blockers = if in_replacement {
        Some(scan_stacks("lpsleep")?.blockers.len())
    } else {
        None
    };
    SLEEPER_KILLED.store(true, Ordering::Release);
    SLEEPER_DONE.store(true, Ordering::Release);
    Ok(SleeperKillReport { pid, in_replacement, module_blockers })
}

// ─── WP9.3.2: сканер стеков всех задач ─────────────────────────────────────
// Измерительный инструмент модели согласованности: какие задачи прямо
// сейчас находятся внутри заданного диапазона кода (образ модуля —
// консервативно целиком, или старая цель по kallsyms до конца
// символа). Поведение системы не меняется: drain (отложенная
// выгрузка при откате) — подэтап 9.3.3, он будет потребителем.
//
// Три фазы, объединение результатов (консервативно: ложный блокер
// безопаснее пропущенного):
// 1. Под замком планировщика сканируются невыполняющиеся задачи по
//    сохранённому RSP: пока SCHED удержан, задача не диспетчеризуется
//    и не забирается reap, её стек неподвижен и отображён.
// 2. Выполняющиеся — внутри stop_machine по опубликованным в
//    on_stop_ipi RBP/RIP/PID каждого CPU (только атомики, INV-1);
//    инициатор сканирует и собственный стек по своему RBP. Внутри
//    действия замки не берутся и куча не трогается: припаркованный
//    CPU мог держать любой замок.
// 3. Повтор фазы 1: ловит задачу, которая в фазе 1 была посреди
//    переключения контекста (состояние уже «спит», RSP ещё не
//    опубликован) и потому не попала ни в фазу 1, ни в фазу 2.
// Порядок замков (INV-3): SLOTS модуля и SCHED берутся по одному и
// отпускаются до stop_machine; PATCHES сканер не берёт; под SCHED
// сканер не спит (ходок читает только память, глубина ограничена).
//
// Честные границы: задача, вошедшая в диапазон после своей фазы,
// может быть пропущена — сканер не останавливает мир на весь проход
// (drain 9.3.3 обязан пересканировать до чистого результата и делать
// финальную проверку внутри stop_machine). Инлайн и хвостовая
// рекурсия могут спрятать кадр; оборванная цепочка (naked, trap,
// ring 3) считается неполным сканом, а не чистым. Зомби не
// сканируются: их стек мёртв и возврата через диапазон не будет.

/// Предел глубины RBP-цепочки одного скана.
const SCAN_MAX_DEPTH: usize = 128;

/// Задача-блокер: на её стеке (или в её RIP) есть адрес из диапазона.
pub struct StackBlocker {
    pub pid: u32,
    /// Метка состояния (`TaskState::label`; выполняющаяся — `running`).
    pub state: &'static str,
}

/// Итог сканера стеков.
pub struct StackScanReport {
    pub blockers: Vec<StackBlocker>,
    /// Задач, чей скан неполон (оборванная цепочка, неизвестные
    /// границы): «не блокер» для них не доказано.
    pub incomplete: usize,
    /// Задач отсканировано (различных pid по всем фазам).
    pub scanned: usize,
}

/// Собранные под SCHED сведения о задаче для фазы stop_machine.
struct CollectedTask {
    pid: u32,
    stack_lo: u64,
    stack_hi: u64,
}

/// Слово стека по адресу, уже проверенному вызывающим на границы.
fn read_stack_word(addr: u64) -> Option<u64> {
    // SAFETY: адрес выровнен и внутри границ отображённого стека
    // задачи (проверено ходоком abi::stack_scan до вызова read либо
    // явной проверкой кадра switch_context ниже); стек неподвижен —
    // задача не выполняется под SCHED либо CPU припаркован в
    // stop_machine. Volatile: память могла измениться между фазами.
    Some(unsafe { core::ptr::read_volatile(addr as *const u64) })
}

/// Ходок по цепочке от `rbp` в границах стека задачи.
fn scan_chain(rbp: u64, stack_lo: u64, stack_hi: u64, target: (u64, u64)) -> abi::stack_scan::WalkOutcome {
    abi::stack_scan::scan_frames(
        rbp,
        stack_lo,
        stack_hi,
        target.0,
        target.1,
        SCAN_MAX_DEPTH,
        &mut read_stack_word,
    )
}

/// Скан невыполняющейся задачи по сохранённому RSP. Раскладка кадра
/// switch_context: [rsp+40] — сохранённый RBP вызывающего schedule,
/// [rsp+48] — адрес возврата в schedule.
fn scan_saved_stack(saved_rsp: u64, stack_lo: u64, stack_hi: u64, target: (u64, u64)) -> (bool, bool) {
    let frame_ok = saved_rsp & 7 == 0
        && saved_rsp >= stack_lo
        && saved_rsp.checked_add(56).is_some_and(|end| end <= stack_hi);
    if !frame_ok {
        return (false, false);
    }
    let ret = read_stack_word(saved_rsp + 48).unwrap_or(0);
    if abi::stack_scan::in_range(ret, target.0, target.1) {
        return (true, false);
    }
    let rbp = read_stack_word(saved_rsp + 40).unwrap_or(0);
    let out = scan_chain(rbp, stack_lo, stack_hi, target);
    (out.found, out.complete)
}

/// Учёт результата одного скана задачи в объединении фаз.
fn record_scan(
    pid: u32,
    state: &'static str,
    found: bool,
    complete: bool,
    blockers: &mut Vec<StackBlocker>,
    incomplete: &mut Vec<u32>,
    scanned: &mut Vec<u32>,
) {
    if !scanned.contains(&pid) {
        scanned.push(pid);
    }
    if found && !blockers.iter().any(|b| b.pid == pid) {
        blockers.push(StackBlocker { pid, state });
    }
    if !complete && !incomplete.contains(&pid) {
        incomplete.push(pid);
    }
}

/// Фаза под SCHED: собрать границы всех задач и отсканировать
/// невыполняющиеся прямо под замком.
fn scan_non_running(
    target: (u64, u64),
    collected: &mut Vec<CollectedTask>,
    blockers: &mut Vec<StackBlocker>,
    incomplete: &mut Vec<u32>,
    scanned: &mut Vec<u32>,
) {
    crate::scheduler::for_each_task_stack(&mut |t| {
        // WP9.3.4: зомби не сканируется даже если на его стеке остался
        // адрес возврата в модуль (kill внутри замены): задача уже
        // переключилась со стека и возврата через диапазон не будет,
        // иначе drain висел бы до reap родителем.
        if matches!(t.state, crate::scheduler::TaskState::Zombie(_)) {
            return;
        }
        match collected.iter_mut().find(|c| c.pid == t.pid) {
            Some(c) => {
                c.stack_lo = t.stack_lo;
                c.stack_hi = t.stack_hi;
            }
            None => collected.push(CollectedTask { pid: t.pid, stack_lo: t.stack_lo, stack_hi: t.stack_hi }),
        }
        if t.saved_rsp != 0 {
            let (found, complete) = scan_saved_stack(t.saved_rsp, t.stack_lo, t.stack_hi, target);
            record_scan(t.pid, if t.stopped { "stopped" } else { t.state.label() }, found, complete, blockers, incomplete, scanned);
        }
    });
}

/// Текущий RBP инициатора (его собственный стек в фазе stop_machine).
fn own_rbp() -> u64 {
    let rbp: u64;
    // SAFETY: чтение регистра RBP текущего CPU, память не трогается.
    unsafe {
        core::arch::asm!("mov {}, rbp", out(reg) rbp, options(nostack, preserves_flags));
    }
    rbp
}

/// `livepatch stacks <цель|модуль>`: задачи, находящиеся внутри
/// диапазона. Модуль ищется первым (весь образ), иначе символ
/// kallsyms (диапазон до конца символа/следующего символа).
pub fn scan_stacks(name: &str) -> Result<StackScanReport, LpError> {
    let target = if let Some(range) = crate::lkm::image_range(name) {
        range
    } else if let Some(addr) = kallsyms::find(name) {
        kallsyms::extent(addr).ok_or(LpError {
            abi_mismatch: false,
            code: errno::ENOENT,
            detail: format!("'{}' has no determinable extent in kallsyms", name),
        })?
    } else {
        return Err(LpError {
            abi_mismatch: false,
            code: errno::ENOENT,
            detail: format!("'{}' is neither a loaded module nor a kallsyms symbol", name),
        });
    };

    scan_range(target)
}

/// Скан одного диапазона кода (образ модуля, thunk, цель): три фазы
/// из комментария выше. Потребители — `livepatch stacks` и drain 9.3.3.
fn scan_range(target: (u64, u64)) -> Result<StackScanReport, LpError> {
    // Ёмкости — до SCHED и stop_machine: под замком и внутри
    // stop_machine аллокаций быть не должно.
    let mut collected: Vec<CollectedTask> = Vec::with_capacity(128);
    let mut blockers: Vec<StackBlocker> = Vec::with_capacity(128);
    let mut incomplete: Vec<u32> = Vec::with_capacity(128);
    let mut scanned: Vec<u32> = Vec::with_capacity(128);

    scan_non_running(target, &mut collected, &mut blockers, &mut incomplete, &mut scanned);

    // Фаза stop_machine: выполняющиеся задачи по опубликованным
    // кадрам CPU. Результаты — в фиксированный массив на стеке.
    let mut frames = [(0u32, 0u32, 0u64, 0u64); crate::arch::percpu::CPU_SLOTS];
    let mut results = [(0u32, false, false); crate::arch::percpu::CPU_SLOTS];
    let mut results_len = 0usize;
    let collected_ref = &collected;
    let stopped = smp::stop_machine(None, || {
        let n = smp::stopped_frames(&mut frames);
        for &(_slot, pid, rbp, rip) in &frames[..n] {
            let (found, complete) = match collected_ref.iter().find(|c| c.pid == pid) {
                Some(c) => {
                    let out = scan_chain(rbp, c.stack_lo, c.stack_hi, target);
                    (abi::stack_scan::in_range(rip, target.0, target.1) || out.found, out.complete)
                }
                // Задача появилась после фазы 1: границ нет, скан неполон.
                None => (abi::stack_scan::in_range(rip, target.0, target.1), false),
            };
            results[results_len] = (pid, found, complete);
            results_len += 1;
        }
        // Инициатор: собственный стек по своему RBP (его RIP — код
        // сканера, проверяется цепочка адресов возврата).
        let own_pid = crate::scheduler::current_pid();
        let (found, complete) = match collected_ref.iter().find(|c| c.pid == own_pid) {
            Some(c) => {
                let out = scan_chain(own_rbp(), c.stack_lo, c.stack_hi, target);
                (out.found, out.complete)
            }
            None => (false, false),
        };
        results[results_len] = (own_pid, found, complete);
        results_len += 1;
    });
    stopped.map_err(|e| LpError::new(errno::EBUSY, e))?;
    for &(pid, found, complete) in &results[..results_len] {
        record_scan(pid, "running", found, complete, &mut blockers, &mut incomplete, &mut scanned);
    }

    scan_non_running(target, &mut collected, &mut blockers, &mut incomplete, &mut scanned);

    blockers.sort_by_key(|b| b.pid);
    let incomplete = incomplete.iter().filter(|pid| !blockers.iter().any(|b| b.pid == **pid)).count();
    Ok(StackScanReport { blockers, incomplete, scanned: scanned.len() })
}

/// Адрес цели текущей операции: probe исполняется на всех CPU внутри
/// stop_machine, а `BUSY` сериализует операции (одна цель за раз).
static PROBE_ADDR: AtomicU64 = AtomicU64::new(0);

/// Probe для stop_machine: первый байт входа цели на каждом CPU после
/// сериализации (`0x0f` до патча, `0xe9` после). Не требует знания сигнатуры
/// функции, поэтому годится для любой цели из kallsyms.
fn probe_entry() -> u64 {
    let addr = PROBE_ADDR.load(Ordering::Acquire);
    u64::from(read_code::<1>(addr)[0])
}

/// Состояние патча (WP9.3.3): активен либо откачен и ждёт drain —
/// вход уже NOP, но pin/thunk удерживаются до чистого скана стеков.
/// Какие переходы разрешены, решает автомат `abi::livepatch_state`
/// (WP9.3.4); здесь только данные.
enum PatchState {
    Active,
    Draining {
        /// PID задач внутри модуля/thunk по последнему скану.
        blockers: Vec<u32>,
        /// Неполных сканов в последнем проходе (не блокеры, см. шапку).
        incomplete: usize,
    },
}

impl PatchState {
    fn phase(&self) -> abi::livepatch_state::PatchPhase {
        match self {
            PatchState::Active => abi::livepatch_state::PatchPhase::Active,
            PatchState::Draining { .. } => abi::livepatch_state::PatchPhase::Draining,
        }
    }

    /// «blocked by pid N, …» для пояснений отказов и статуса;
    /// пустая строка, если блокеров по последнему скану нет.
    fn blockers_suffix(&self) -> String {
        match self {
            PatchState::Draining { blockers, .. } if !blockers.is_empty() => format!(
                " (blocked by {})",
                blockers
                    .iter()
                    .map(|pid| format!("pid {}", pid))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            _ => String::new(),
        }
    }
}

/// Отказ автомата как `LpError`: errno и причина из
/// `abi::livepatch_state`, имя цели и блокеры добавляются здесь —
/// одно место на все пути apply/revert (WP9.3.4).
fn transition_refusal(
    target: &str,
    state: Option<&PatchState>,
    event: abi::livepatch_state::PatchEvent,
) -> Option<LpError> {
    let phase = state.map_or(abi::livepatch_state::PatchPhase::Absent, PatchState::phase);
    match abi::livepatch_state::transition(phase, event) {
        abi::livepatch_state::Transition::To(_) => None,
        abi::livepatch_state::Transition::Refuse { code, reason } => Some(LpError {
            abi_mismatch: false,
            code,
            detail: format!(
                "{} {}{}",
                target,
                reason,
                state.map_or(String::new(), PatchState::blockers_suffix)
            ),
        }),
    }
}

/// Активный патч.
struct ActivePatch {
    state: PatchState,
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

    /// Пользовательская операция (apply/revert из shell) ждёт
    /// освобождения BUSY ограниченное время: фоновая задача drain
    /// держит его на время скана стеков, и без ожидания повторный
    /// apply/revert во время drain получал общий EBUSY вместо
    /// причины с блокерами от автомата WP9.3.4 (гонка найдена
    /// проверочным прогоном общей сборки под нагрузкой).
    fn take_wait() -> Result<Self, LpError> {
        for _ in 0..1000 {
            match Self::take() {
                Ok(guard) => return Ok(guard),
                Err(_) => crate::time::sleep_ms(5),
            }
        }
        Self::take()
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
    /// WP9.2: отказ проверки ABI — оболочка печатает ровно
    /// `livepatch: ABI mismatch: <detail>` (приёмка карточки).
    pub abi_mismatch: bool,
}

impl LpError {
    fn new(code: i64, detail: &str) -> Self {
        LpError { code, detail: String::from(detail), abi_mismatch: false }
    }

    fn abi(detail: String) -> Self {
        LpError { code: errno::EINVAL, detail, abi_mismatch: true }
    }
}

/// Результат apply/revert: как установлен переход и что вернули probe на всех CPU.
pub struct LpReport {
    pub target: &'static str,
    /// Метка замены (`<module>:<symbol>` или `builtin …`); для отката — исходная.
    pub label: String,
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

fn report(target: &'static str, label: String, via: String, stop: StopReport) -> LpReport {
    let mut values = Vec::new();
    if let Some(v) = stop.own_probe {
        values.push((stop.initiator, v));
    }
    values.extend(stop.stopped.iter().map(|c| (c.apic_id, c.probe)));
    LpReport { target, label, via, values, stopped: stop.stopped.len() }
}

/// Адрес и каноническое имя функции ядра из kallsyms.
fn resolve(target: &str) -> Result<(&'static str, u64), LpError> {
    let addr = kallsyms::find(target)
        .ok_or(LpError { abi_mismatch: false, code: errno::ENOENT, detail: format!("'{}' is not in kallsyms", target) })?;
    let name = kallsyms::lookup(addr)
        .map(|(name, _)| name)
        .ok_or(LpError { abi_mismatch: false, code: errno::ENOENT, detail: format!("'{}' has no kallsyms name", target) })?;
    Ok((name, addr))
}

/// Устанавливает патч `target` → `replacement`.
fn apply(target: &str, replacement: u64, module: Option<String>, label: String) -> Result<LpReport, LpError> {
    let _busy = BusyGuard::take_wait()?;
    let (name, addr) = resolve(target)?;
    // WP9.3.4: повторный apply активной цели — EEXIST, во время
    // drain — EBUSY с причиной и блокерами (автомат abi).
    if let Some(e) = {
        let patches = PATCHES.lock();
        let state = patches.iter().find(|p| p.target == name).map(|p| &p.state);
        transition_refusal(name, state, abi::livepatch_state::PatchEvent::Apply)
    } {
        return Err(e);
    }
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
    PROBE_ADDR.store(addr, Ordering::Release);
    let poked = smp::stop_machine(Some(probe_entry), || {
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
    PATCHES.lock().push(ActivePatch {
        state: PatchState::Active,
        target: name,
        addr,
        saved,
        replacement,
        thunk,
        module,
        label: label.clone(),
    });
    Ok(report(name, label, via, stop))
}

/// Патч встроенной заменой (самотест).
fn apply_builtin() -> Result<LpReport, LpError> {
    let replacement = lp_demo_fixed as extern "C" fn(u64) -> u64 as usize as u64;
    apply("lp_demo_answer", replacement, None, String::from("builtin lp_demo_fixed"))
}

// ─── WP9.2: метаданные патча и проверка ABI ────────────────────────────────

/// Реестр ожидаемых сигнатур: каноническое имя цели в kallsyms →
/// каноническая строка сигнатуры (хэш — `abi::patch_meta::sig_hash`).
/// Цель вне реестра не патчится: типов Rust в ELF нет, и ядру неоткуда
/// узнать правильную сигнатуру, кроме этой таблицы.
const SIGNATURE_REGISTRY: &[(&str, &str)] = &[
    ("kernel::livepatch::lp_demo_answer", "extern \"C\" fn(u64) -> u64"),
    ("kernel::mouse::sensitivity", "extern \"C\" fn() -> u32"),
    // WP9.3.1: спящая цель, замена — lpsleep.ko.
    ("kernel::livepatch::lp_demo_wait", "extern \"C\" fn(u64) -> u64"),
];

/// Запись метаданных, прошедшая проверку ABI.
struct ValidatedPatch {
    /// Каноническое имя цели (из реестра/kallsyms).
    target: &'static str,
    replacement: String,
}

fn hex8(bytes: &[u8; 8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Читает и проверяет ВСЕ записи `.cos_patch` модуля: формат, реестр,
/// хэш сигнатуры, build-id текущей сборки, цель в kallsyms под тем же
/// каноническим именем. Ничего не закрепляет и код не трогает: отказ
/// здесь означает «патч не применён и модуль не закреплён».
fn validate_module(module: &str) -> Result<Vec<ValidatedPatch>, LpError> {
    let bytes = crate::lkm::patch_meta_bytes(module).map_err(|e| {
        // Нет/битые метаданные — это ABI mismatch; модуль не загружен
        // (ENOENT) и heap-модуль (EPERM) — обычные ошибки оператора.
        if e.code == errno::ENOEXEC {
            LpError::abi(e.detail)
        } else {
            LpError { abi_mismatch: false, code: e.code, detail: e.detail }
        }
    })?;
    let mut slots = [None; abi::patch_meta::MAX_RECORDS];
    let count = abi::patch_meta::parse(&bytes, &mut slots)
        .map_err(|e| LpError::abi(format!("module '{}': {}", module, e.describe())))?;
    let kernel_build_id = kallsyms::build_id_bytes();
    let mut out = Vec::new();
    for meta in slots[..count].iter().flatten() {
        let Some(&(target, sig)) = SIGNATURE_REGISTRY.iter().find(|&&(name, _)| name == meta.target)
        else {
            return Err(LpError::abi(format!(
                "target {} is not in the signature registry (module '{}')",
                meta.target, module
            )));
        };
        let expected = abi::patch_meta::sig_hash(sig);
        if meta.sig_hash != expected {
            return Err(LpError::abi(format!(
                "{} signature hash {:#018x} != expected {} ({:#018x}) in module '{}'",
                target, meta.sig_hash, sig, expected, module
            )));
        }
        if meta.build_id != kernel_build_id {
            return Err(LpError::abi(format!(
                "{} build-id {} != kernel build-id {} (module '{}' was built for another kernel build)",
                target,
                hex8(&meta.build_id),
                hex8(&kernel_build_id),
                module
            )));
        }
        match resolve(target) {
            Ok((name, _)) if name == target => {}
            _ => {
                return Err(LpError::abi(format!(
                    "target {} is not in kallsyms under that name (module '{}')",
                    target, module
                )));
            }
        }
        out.push(ValidatedPatch { target, replacement: String::from(meta.replacement) });
    }
    Ok(out)
}

/// `livepatch apply <module>` (WP9.2): цели и замены — из `.cos_patch`.
/// Все записи проверяются до первого изменения кода; затем все замены
/// закрепляются (pin на запись, снимается откатом) и применяются по
/// порядку. Если применение записи упадёт после успешных (например,
/// цель уже пропатчена — это проверяется заранее для всех), применённые
/// остаются: откат — явный `livepatch revert`.
pub fn apply_module(module: &str) -> Result<Vec<LpReport>, LpError> {
    let patches = validate_module(module)?;
    {
        // WP9.3.4: та же проверка автомата, что и в apply, но для
        // всех записей до первого pin: цель в drain — EBUSY с
        // причиной, а не общий EEXIST.
        let active = PATCHES.lock();
        for p in &patches {
            let state = active.iter().find(|a| a.target == p.target).map(|a| &a.state);
            if let Some(e) =
                transition_refusal(p.target, state, abi::livepatch_state::PatchEvent::Apply)
            {
                return Err(e);
            }
        }
    }
    // Закрепить все замены до применения: нет символа — ничего не применено.
    let mut addrs = Vec::new();
    for p in &patches {
        match crate::lkm::pin(module, &p.replacement) {
            Ok(addr) => addrs.push(addr),
            Err(e) => {
                for _ in &addrs {
                    crate::lkm::unpin(module);
                }
                return Err(LpError { abi_mismatch: false, code: e.code, detail: e.detail });
            }
        }
    }
    let mut reports = Vec::new();
    for (i, p) in patches.iter().enumerate() {
        let label = format!("{}:{}", module, p.replacement);
        match apply(p.target, addrs[i], Some(String::from(module)), label) {
            Ok(rep) => reports.push(rep),
            Err(e) => {
                // Снять закрепления ещё не применённых записей.
                for _ in i..patches.len() {
                    crate::lkm::unpin(module);
                }
                return Err(e);
            }
        }
    }
    Ok(reports)
}

/// `livepatch apply <target> <module>:<symbol>`: валидируемый алиас WP9.1.
/// Метаданные модуля обязаны содержать запись ровно на эту цель и замену
/// и пройти ту же проверку ABI; без метаданных путь закрыт.
pub fn apply_from_module(target: &str, module: &str, symbol: &str) -> Result<LpReport, LpError> {
    let patches = validate_module(module)?;
    let (canonical, _) = resolve(target)?;
    let Some(p) = patches.iter().find(|p| p.target == canonical && p.replacement == symbol) else {
        return Err(LpError::abi(format!(
            "module '{}' metadata has no record {} -> {}",
            module, canonical, symbol
        )));
    };
    let replacement = crate::lkm::pin(module, symbol)
        .map_err(|e| LpError { abi_mismatch: false, code: e.code, detail: e.detail })?;
    let label = format!("{}:{}", module, symbol);
    apply(p.target, replacement, Some(String::from(module)), label)
        .inspect_err(|_| crate::lkm::unpin(module))
}

/// Скан drain: образ модуля целиком плюс его thunk (задача могла
/// стоять на самом thunk). Объединение блокеров двух диапазонов.
fn drain_scan(module: &str, thunk: Option<usize>) -> Result<StackScanReport, LpError> {
    let range = crate::lkm::image_range(module).ok_or(LpError {
        abi_mismatch: false,
        code: errno::ENOENT,
        detail: format!("module '{}' vanished during drain", module),
    })?;
    let mut rep = scan_range(range)?;
    if let Some(slot) = thunk {
        let t = scan_range((thunk_addr(slot), thunk_addr(slot) + THUNK_SIZE as u64))?;
        for b in t.blockers {
            if !rep.blockers.iter().any(|x| x.pid == b.pid) {
                rep.blockers.push(b);
            }
        }
        rep.incomplete = rep.incomplete.max(t.incomplete);
        rep.scanned = rep.scanned.max(t.scanned);
    }
    rep.blockers.sort_by_key(|b| b.pid);
    Ok(rep)
}

/// Одна попытка завершить drain цели. Вызывающий держит BUSY.
/// Чистый скан (нет блокеров; финальная фаза скана — stop_machine с
/// RIP всех CPU вне модуля) → патч снимается, thunk чистится и
/// освобождается, pin модуля снимается, строка в журнал. Иначе
/// блокеры записываются в состояние для `livepatch status`.
fn try_complete_drain(name: &'static str) -> Result<bool, LpError> {
    let (module, thunk) = {
        let patches = PATCHES.lock();
        let Some(p) = patches.iter().find(|p| p.target == name) else {
            return Ok(true);
        };
        match (&p.state, &p.module) {
            (PatchState::Draining { .. }, Some(m)) => (m.clone(), p.thunk),
            _ => return Ok(true),
        }
    };
    let rep = drain_scan(&module, thunk)?;
    // WP9.3.4: переход по автомату — блокеры держат Draining,
    // чистый скан переводит в Absent (снятие патча ниже).
    let next = abi::livepatch_state::transition(
        abi::livepatch_state::PatchPhase::Draining,
        abi::livepatch_state::PatchEvent::DrainScan { blocked: !rep.blockers.is_empty() },
    );
    if next == abi::livepatch_state::Transition::To(abi::livepatch_state::PatchPhase::Draining) {
        if let Some(p) = PATCHES.lock().iter_mut().find(|p| p.target == name) {
            p.state = PatchState::Draining {
                blockers: rep.blockers.iter().map(|b| b.pid).collect(),
                incomplete: rep.incomplete,
            };
        }
        return Ok(false);
    }
    debug_assert_eq!(
        next,
        abi::livepatch_state::Transition::To(abi::livepatch_state::PatchPhase::Absent)
    );
    // Чисто: thunk больше никому не нужен (вход цели — NOP, на самом
    // thunk по скану никого нет), зачистить его под stop_machine до
    // освобождения слота, затем снять патч и pin.
    if let Some(slot) = thunk {
        let (ok, _stop) = smp::stop_machine(None, || text_poke(thunk_addr(slot), &[0xCC; THUNK_SIZE]))
            .map_err(|e| LpError::new(errno::EBUSY, e))?;
        if !ok {
            return Err(LpError::new(errno::EIO, "thunk text_poke read-back mismatch"));
        }
    }
    let removed = {
        let mut patches = PATCHES.lock();
        let Some(i) = patches.iter().position(|p| p.target == name) else {
            return Ok(true);
        };
        patches.remove(i)
    };
    if let Some(slot) = removed.thunk {
        free_thunk(slot);
    }
    crate::lkm::unpin(&module);
    crate::serial_println!("livepatch: drain complete for {}, module unpinned", module);
    Ok(true)
}

/// Фоновая задача drain: опрос раз в 50 мс вне SCHED, пока есть
/// откаченные патчи с блокерами. Спящий, который никогда не
/// проснётся, держит drain вечно — это правильно (форсировать
/// выгрузку нельзя), блокер виден в `livepatch status`.
static DRAIN_WORKER: AtomicBool = AtomicBool::new(false);

extern "C" fn drain_main(_x: u64) {
    loop {
        crate::time::sleep_ms(50);
        let Ok(_busy) = BusyGuard::take() else {
            continue;
        };
        let draining: Vec<&'static str> = PATCHES
            .lock()
            .iter()
            .filter(|p| matches!(p.state, PatchState::Draining { .. }))
            .map(|p| p.target)
            .collect();
        if draining.is_empty() {
            break;
        }
        for name in draining {
            // Ошибка скана не завершает drain: следующий опрос
            // повторит; состояние и блокеры остаются честными.
            let _ = try_complete_drain(name);
        }
    }
    DRAIN_WORKER.store(false, Ordering::Release);
    // Гонка выхода: revert мог добавить drain между последним
    // опросом и сбросом флага и не спавнить воркера, увидев флаг.
    // Перепроверка после сброса закрывает окно.
    if PATCHES.lock().iter().any(|p| matches!(p.state, PatchState::Draining { .. })) {
        spawn_drain_worker();
    }
}

fn spawn_drain_worker() {
    if DRAIN_WORKER
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
        && crate::scheduler::spawn_kernel("lp-drain", drain_main, 0).is_err()
    {
        DRAIN_WORKER.store(false, Ordering::Release);
    }
}

/// Откатывает патч `target`: возвращает исходный NOP под stop_machine.
/// Встроенная замена снимается сразу. Модульная (WP9.3.3): pin и thunk
/// удерживаются в состоянии Draining, пока сканер стеков не покажет,
/// что внутри модуля и thunk никого нет; завершение — сразу здесь,
/// если чисто, иначе фоновая задача `lp-drain`.
pub fn revert(target: &str) -> Result<LpReport, LpError> {
    let _busy = BusyGuard::take_wait()?;
    let (name, _) = resolve(target)?;
    let (addr, saved, thunk, module) = {
        let patches = PATCHES.lock();
        let p = patches.iter().find(|p| p.target == name);
        // WP9.3.4: нет патча — ENOENT, повторный revert во время
        // drain — EBUSY со статусом и блокерами (автомат abi).
        if let Some(e) = transition_refusal(
            name,
            p.map(|p| &p.state),
            abi::livepatch_state::PatchEvent::Revert {
                module: p.is_some_and(|p| p.module.is_some()),
            },
        ) {
            return Err(e);
        }
        let p = p.expect("automaton allowed revert without a patch");
        (p.addr, p.saved, p.thunk, p.module.clone())
    };
    PROBE_ADDR.store(addr, Ordering::Release);
    let (ok, stop) = smp::stop_machine(Some(probe_entry), || {
        let entry_ok = text_poke(addr, &saved);
        // Thunk модульного патча чистится только по завершении drain:
        // задача внутри замены вернётся через него/в модуль.
        entry_ok
            && (module.is_some()
                || thunk.is_none_or(|slot| text_poke(thunk_addr(slot), &[0xCC; THUNK_SIZE])))
    })
    .map_err(|e| LpError::new(errno::EBUSY, e))?;
    if !ok {
        return Err(LpError::new(errno::EIO, "text_poke read-back mismatch"));
    }
    if module.is_none() {
        let removed = {
            let mut patches = PATCHES.lock();
            let i = patches.iter().position(|p| p.target == name).expect("patch vanished under BUSY");
            patches.remove(i)
        };
        if let Some(slot) = removed.thunk {
            free_thunk(slot);
        }
        return Ok(report(name, removed.label, String::from("original 5-byte NOP restored"), stop));
    }
    let label = {
        let mut patches = PATCHES.lock();
        let p = patches.iter_mut().find(|p| p.target == name).expect("patch vanished under BUSY");
        p.state = PatchState::Draining { blockers: Vec::new(), incomplete: 0 };
        p.label.clone()
    };
    if try_complete_drain(name)? {
        return Ok(report(
            name,
            label,
            String::from("original 5-byte NOP restored; drain complete, module unpinned"),
            stop,
        ));
    }
    let blockers = {
        let patches = PATCHES.lock();
        match patches.iter().find(|p| p.target == name).map(|p| &p.state) {
            Some(PatchState::Draining { blockers, .. }) => blockers.clone(),
            _ => Vec::new(),
        }
    };
    spawn_drain_worker();
    let who = blockers
        .iter()
        .map(|pid| format!("pid {}", pid))
        .collect::<Vec<_>>()
        .join(", ");
    Ok(report(
        name,
        label,
        format!("original 5-byte NOP restored; draining, blocked by {}", who),
        stop,
    ))
}

/// Строка состояния патча для `livepatch status`.
pub struct PatchStatus {
    pub target: &'static str,
    pub addr: u64,
    pub label: String,
    pub replacement: u64,
    pub entry: u8,
    /// `None` — активен; `Some((блокеры, неполных сканов))` — drain.
    pub draining: Option<(Vec<u32>, usize)>,
}

/// Активные и откаченные-в-drain патчи.
pub fn status() -> Vec<PatchStatus> {
    let rows: Vec<_> = PATCHES
        .lock()
        .iter()
        .map(|p| {
            let draining = match &p.state {
                PatchState::Active => None,
                PatchState::Draining { blockers, incomplete } => {
                    Some((blockers.clone(), *incomplete))
                }
            };
            (p.target, p.addr, p.label.clone(), p.replacement, draining)
        })
        .collect();
    rows.into_iter()
        .map(|(target, addr, label, replacement, draining)| PatchStatus {
            target,
            addr,
            label,
            replacement,
            entry: read_code::<1>(addr)[0],
            draining,
        })
        .collect()
}

/// Самотест: 41 → (патч) 42 на всех CPU → (откат) 41 на всех CPU.
pub fn self_test() -> Result<String, String> {
    let expected = lp_demo_answer as *const () as u64;
    let addr = kallsyms::find("lp_demo_answer").ok_or("lp_demo_answer is not in kallsyms")?;
    if addr != expected {
        return Err(format!("kallsyms: lp_demo_answer at {:#x}, expected {:#x}", addr, expected));
    }
    // SAFETY: адрес из kallsyms; lp_demo_answer имеет ABI extern "C" fn(u64) -> u64.
    let target: extern "C" fn(u64) -> u64 = unsafe { core::mem::transmute(addr as usize) };
    // black_box: иначе LLVM знает, что addr == lp_demo_answer, и заменяет
    // косвенный вызов прямой функцией в обход патча.
    let call = |x: u64| core::hint::black_box(target)(x);
    let before = call(20);
    if before != 41 {
        return Err(format!("lp_demo_answer(20) = {} before patching (want 41)", before));
    }
    let applied = apply_builtin().map_err(|e| format!("apply: {} ({})", errno::describe(e.code), e.detail))?;
    let patched = call(20);
    let reverted = revert("lp_demo_answer").map_err(|e| format!("revert: {} ({})", errno::describe(e.code), e.detail))?;
    let restored = call(20);
    if patched != 42 || restored != 41 {
        return Err(format!(
            "values after patch {}, after revert {} (want 42 and 41)",
            patched, restored
        ));
    }
    // Каждый CPU после сериализации видит новый вход: e9 (jmp) или 0f (NOP).
    if applied.uniform() != Some(0xE9) || reverted.uniform() != Some(0x0F) {
        return Err(format!(
            "entry bytes after patch {:?}, after revert {:?}",
            applied.values, reverted.values
        ));
    }
    Ok(format!(
        "lp_demo_answer(20) 41 -> 42 -> 41 on {} CPU(s), {}, stop_machine stopped {} CPU(s), CR0.WP {}",
        applied.values.len(),
        applied.via,
        applied.stopped,
        if cpu::write_protect_enabled() { "restored" } else { "LEFT OFF" }
    ))
}
