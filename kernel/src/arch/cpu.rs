//! Инструкции процессора: MSR, регистры управления, CPUID, флаг прерываний.

use core::arch::asm;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

pub const MSR_APIC_BASE: u32 = 0x1B;
pub const MSR_EFER: u32 = 0xC000_0080;
pub const MSR_FS_BASE: u32 = 0xC000_0100;
pub const MSR_GS_BASE: u32 = 0xC000_0101;
pub const MSR_KERNEL_GS_BASE: u32 = 0xC000_0102;

const EFER_NXE: u64 = 1 << 11;
const CR0_WP: u64 = 1 << 16;
const CR4_PGE: u64 = 1 << 7;
const CR4_SMEP: u64 = 1 << 20;
const CR4_SMAP: u64 = 1 << 21;
const RFLAGS_IF: u64 = 1 << 9;

/// Обнаруженные возможности процессора (биты [`Feature`]).
static FEATURES: AtomicU32 = AtomicU32::new(0);

/// Возможности CPU, которые использует ядро.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum Feature {
    Apic = 1 << 0,
    Nx = 1 << 1,
    Pge = 1 << 2,
    Smep = 1 << 3,
    Tsc = 1 << 4,
    X2Apic = 1 << 5,
    /// WP10.1: Supervisor Mode Access Prevention.
    Smap = 1 << 6,
    /// WP13.4: MONITOR/MWAIT (CPUID.1:ECX[3]).
    Monitor = 1 << 7,
}

/// WP13.4: упакованный результат CPUID.5 (MONITOR/MWAIT):
/// [15:0] минимальный размер monitor line, [31:16] максимальный,
/// [39:32] ECX (бит 0 — расширения, бит 1 — interrupt-break),
/// [62:40] младшие 23 бита EDX (число подсостояний C0..C5),
/// бит 63 — лист 5 прочитан (иначе все нули TCG неотличимы от отсутствия).
static MWAIT_INFO: AtomicU64 = AtomicU64::new(0);
/// WP13.4: входы в idle по веткам (доказательство рабочего пути в cpuinfo).
static IDLE_MWAIT_ENTRIES: AtomicU64 = AtomicU64::new(0);
static IDLE_HLT_ENTRIES: AtomicU64 = AtomicU64::new(0);

/// WP13.4: отдельная выровненная линия MONITOR на каждый CPU-слот.
/// Пишется только `poke_idle` (пробуждение) — чужие записи не будят зря.
#[repr(align(64))]
struct MonitorLine {
    wake: AtomicU64,
    _pad: [u8; 56],
}
static MONITOR_LINES: [MonitorLine; crate::arch::percpu::CPU_SLOTS] =
    [const { MonitorLine { wake: AtomicU64::new(0), _pad: [0; 56] } };
        crate::arch::percpu::CPU_SLOTS];

/// WP13.4: режим простоя для cpuinfo.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IdleMode {
    /// MONITOR/MWAIT: сон в C1 (hint 0).
    Mwait { line_bytes: u32 },
    /// MONITOR/MWAIT не поддерживается.
    HltUnsupported,
}

/// WP13.4: текущий режим простоя по детекту CPUID.
pub fn idle_mode() -> IdleMode {
    if !has(Feature::Monitor) {
        return IdleMode::HltUnsupported;
    }
    let info = MWAIT_INFO.load(Ordering::Relaxed);
    if info & (1 << 63) == 0 {
        return IdleMode::HltUnsupported;
    }
    // Наша линия — 64 байта с выравниванием 64: она обязана попадать в
    // заявленный CPU диапазон [min, max], иначе MONITOR не взводим.
    // QEMU TCG отдаёт CPUID.5:EAX=EBX=0 — диапазон не заявлен, линия 64B.
    let min = (info & 0xFFFF) as u32;
    let max = ((info >> 16) & 0xFFFF) as u32;
    if min > 64 || (max != 0 && max < 64) {
        return IdleMode::HltUnsupported;
    }
    IdleMode::Mwait { line_bytes: 64 }
}

/// WP13.4: (входы в mwait, входы в hlt) с загрузки.
pub fn idle_entries() -> (u64, u64) {
    (
        IDLE_MWAIT_ENTRIES.load(Ordering::Relaxed),
        IDLE_HLT_ENTRIES.load(Ordering::Relaxed),
    )
}

/// WP13.4: запись в monitor line слота `slot` — будит его MWAIT, если
/// MONITOR уже взведён. Дополняет reschedule-IPI, не заменяет его:
/// запись до взведения MONITOR эффекта не имеет, IPI при этом уже в пути.
pub fn poke_idle(slot: u32) {
    if let Some(line) = MONITOR_LINES.get(slot as usize) {
        line.wake.fetch_add(1, Ordering::SeqCst);
    }
}

/// Результат CPUID.
#[derive(Clone, Copy, Debug, Default)]
pub struct CpuidResult {
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
}

/// Выполняет CPUID (rbx сохраняется вручную: LLVM резервирует его).
pub fn cpuid(leaf: u32, subleaf: u32) -> CpuidResult {
    let eax: u32;
    let ebx: u64;
    let ecx: u32;
    let edx: u32;
    // SAFETY: CPUID доступна на любом x86_64 и не имеет побочных эффектов;
    // rbx сохраняется и восстанавливается внутри блока.
    unsafe {
        asm!(
            "mov {rbx_save}, rbx",
            "cpuid",
            "xchg {rbx_save}, rbx",
            rbx_save = out(reg) ebx,
            inout("eax") leaf => eax,
            inout("ecx") subleaf => ecx,
            out("edx") edx,
            options(nostack, preserves_flags),
        );
    }
    CpuidResult { eax, ebx: ebx as u32, ecx, edx }
}

/// Читает MSR.
///
/// # Safety
/// MSR должен существовать на данном процессоре (иначе #GP).
pub unsafe fn rdmsr(msr: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: инвариант функции.
    unsafe { asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags)) };
    (u64::from(hi) << 32) | u64::from(lo)
}

/// Пишет MSR.
///
/// # Safety
/// MSR должен существовать, а значение — быть корректным для него.
pub unsafe fn wrmsr(msr: u32, value: u64) {
    // SAFETY: инвариант функции.
    unsafe {
        asm!("wrmsr", in("ecx") msr, in("eax") value as u32, in("edx") (value >> 32) as u32, options(nostack, preserves_flags))
    };
}

/// CR0.
pub fn read_cr0() -> u64 {
    let v: u64;
    // SAFETY: чтение CR0 в ring 0 не имеет побочных эффектов.
    unsafe { asm!("mov {}, cr0", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

/// # Safety
/// Значение должно сохранять работоспособность защищённого режима и страничной адресации.
pub unsafe fn write_cr0(v: u64) {
    // SAFETY: инвариант функции.
    unsafe { asm!("mov cr0, {}", in(reg) v, options(nostack, preserves_flags)) };
}

/// WP3.2: сериализующая инструкция (аналог `sync_core` в Linux). После неё
/// процессор заново выбирает инструкции и видит код, изменённый другим CPU
/// (протокол cross-modifying code, Intel SDM 8.1.3).
pub fn serialize() {
    let _ = cpuid(0, 0);
}

/// WP3.2: выполняет `f` со снятым CR0.WP на ЭТОМ процессоре — запись в
/// страницы ядра только для чтения (`text_poke`). Прерывания запрещены на всё
/// время (иначе обработчик выполнился бы без защиты от записи); исходный CR0
/// возвращается.
pub fn with_write_protect_disabled<R>(f: impl FnOnce() -> R) -> R {
    let irq = irq_save();
    let cr0 = read_cr0();
    // SAFETY: снимается только бит WP; PE/PG не трогаются. asm без `nomem` —
    // барьер компилятора: записи `f` не переедут за возврат WP.
    unsafe { write_cr0(cr0 & !CR0_WP) };
    let result = f();
    // SAFETY: возвращаем исходное значение CR0.
    unsafe { write_cr0(cr0) };
    irq_restore(irq);
    result
}

/// CR0.WP включён на этом процессоре.
pub fn write_protect_enabled() -> bool {
    read_cr0() & CR0_WP != 0
}

/// WP10.1: снимает RFLAGS.AC — доступ ядра к страницам пользователя снова
/// запрещён (SMAP). Вызывается на КАЖДОМ входе в ядро: AC пользователь может
/// выставить сам (`popf`), и без `clac` SMAP обходился бы через системный вызов.
#[inline]
pub fn clac() {
    if has(Feature::Smap) {
        // SAFETY: CLAC есть при CPUID.7.0:EBX.SMAP (проверено); меняет только AC.
        unsafe { asm!("clac", options(nostack)) };
    }
}

/// WP10.1: выполняет `f` с разрешённым доступом к памяти пользователя (STAC/CLAC).
/// Прерывание внутри окна снимает AC на входе (`clac`), а `iretq` возвращает
/// сохранённый AC = 1 — окно продолжается.
pub fn with_user_access<R>(f: impl FnOnce() -> R) -> R {
    let smap = has(Feature::Smap);
    if smap {
        // SAFETY: STAC есть при CPUID.7.0:EBX.SMAP; asm без nomem — барьер
        // компилятора: обращения `f` не выйдут за окно.
        unsafe { asm!("stac", options(nostack)) };
    }
    let result = f();
    if smap {
        // SAFETY: см. выше.
        unsafe { asm!("clac", options(nostack)) };
    }
    result
}

/// WP10.1: читает байт по `addr`, перехватывая #PF (как extable в Linux):
/// 0 — прочитан, 1 — произошёл #PF. Обработчик #PF переносит RIP с
/// `cos_probe_insn` на `cos_probe_fault` ([`fixup_probe`]).
///
/// # Safety
/// `addr` может быть недоступен — это и проверяется; иных побочных эффектов нет.
#[unsafe(naked)]
pub unsafe extern "C" fn probe_read(addr: u64) -> u64 {
    core::arch::naked_asm!(
        ".globl cos_probe_insn",
        "cos_probe_insn:",
        "movzx eax, byte ptr [rdi]",
        "xor eax, eax",
        "ret",
        ".globl cos_probe_fault",
        "cos_probe_fault:",
        "mov eax, 1",
        "ret",
    )
}

unsafe extern "C" {
    static cos_probe_insn: u8;
    static cos_probe_fault: u8;
    static cos_copy_user_insn: u8;
    static cos_copy_user_fault: u8;
}

/// 15.5 строка 18: копирование между ядром и памятью пользователя одной
/// инструкцией `rep movsb` с перехватом #PF (extable-стиль, как проба выше).
/// Возвращает число НЕ скопированных байт: 0 — всё скопировано, иначе
/// остаток на момент #PF (страницу снял/защитил соседний поток, либо она
/// demand/COW и обработчик не смог её поднять). До этого среза
/// `copy_*_user` проверяли диапазон заранее и копировали без перехвата:
/// при живых потоках (строка 3) гонка munmap/mprotect между проверкой и
/// копией давала #PF ядра и остановку системы вместо `-EFAULT`.
///
/// # Safety
/// Ровно одна из сторон — память пользователя текущего пространства,
/// другая — буфер ядра; диапазоны не перекрываются. Вызывать только
/// внутри [`with_user_access`]. Невалидный пользовательский адрес не UB:
/// #PF перехватывается [`fixup_copy_user`], но вызывающий обязан заранее
/// ограничить диапазон пользовательским окном (иначе ядро скопировало бы
/// свои же страницы).
#[unsafe(naked)]
pub unsafe extern "C" fn copy_user_bytes(dst: *mut u8, src: *const u8, len: usize) -> usize {
    core::arch::naked_asm!(
        "cld",
        "mov rcx, rdx",
        ".globl cos_copy_user_insn",
        "cos_copy_user_insn:",
        "rep movsb",
        "xor eax, eax",
        "ret",
        ".globl cos_copy_user_fault",
        "cos_copy_user_fault:",
        "mov rax, rcx",
        "ret",
    )
}

/// 15.5 строка 18: #PF ядра на инструкции копирования пользователя.
pub fn is_copy_user_insn(frame: &crate::arch::idt::TrapFrame) -> bool {
    frame.rip == &raw const cos_copy_user_insn as u64
}

/// 15.5 строка 18: переносит RIP с инструкции копирования на метку отказа;
/// `rcx` кадра (остаток `rep movsb`) становится возвращаемым значением.
pub fn fixup_copy_user(frame: &mut crate::arch::idt::TrapFrame) -> bool {
    if is_copy_user_insn(frame) {
        frame.rip = &raw const cos_copy_user_fault as u64;
        return true;
    }
    false
}

/// 15.5 строка 18: биты защиты ЭТОГО CPU фактически стоят (CR0.WP и, при
/// поддержке CPUID, CR4.SMEP/SMAP). AP вызывает после `init_features`:
/// раньше включение на AP тем же кодом принималось на веру, проверялся
/// только BSP (ограничение WP10.1).
pub fn protect_bits_ok() -> bool {
    if read_cr0() & CR0_WP == 0 {
        return false;
    }
    let cr4 = read_cr4();
    if has(Feature::Smep) && cr4 & CR4_SMEP == 0 {
        return false;
    }
    if has(Feature::Smap) && cr4 & CR4_SMAP == 0 {
        return false;
    }
    true
}

/// WP10.1: #PF ядра на инструкции пробы — переносит RIP на метку отказа.
pub fn fixup_probe(frame: &mut crate::arch::idt::TrapFrame) -> bool {
    if frame.rip == &raw const cos_probe_insn as u64 {
        frame.rip = &raw const cos_probe_fault as u64;
        return true;
    }
    false
}

/// CR2 — линейный адрес последней ошибки страницы.
pub fn read_cr2() -> u64 {
    let v: u64;
    // SAFETY: чтение CR2 не имеет побочных эффектов.
    unsafe { asm!("mov {}, cr2", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

/// CR3 — физический адрес текущего PML4.
pub fn read_cr3() -> u64 {
    let v: u64;
    // SAFETY: чтение CR3 не имеет побочных эффектов.
    unsafe { asm!("mov {}, cr3", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

/// # Safety
/// `pml4` должен быть корректным PML4, отображающим выполняющийся код, стек и данные ядра.
pub unsafe fn write_cr3(pml4: u64) {
    // SAFETY: инвариант функции.
    unsafe { asm!("mov cr3, {}", in(reg) pml4, options(nostack, preserves_flags)) };
}

/// CR4.
pub fn read_cr4() -> u64 {
    let v: u64;
    // SAFETY: чтение CR4 не имеет побочных эффектов.
    unsafe { asm!("mov {}, cr4", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

/// # Safety
/// Включаемые биты должны поддерживаться процессором (иначе #GP).
pub unsafe fn write_cr4(v: u64) {
    // SAFETY: инвариант функции.
    unsafe { asm!("mov cr4, {}", in(reg) v, options(nostack, preserves_flags)) };
}

/// Сбрасывает запись TLB для страницы.
pub fn invlpg(addr: u64) {
    // SAFETY: invlpg только инвалидирует TLB, корректность памяти не затрагивает.
    unsafe { asm!("invlpg [{}]", in(reg) addr, options(nostack, preserves_flags)) };
}

/// WP1.1f-c: полный сброс TLB, ВКЛЮЧАЯ глобальные записи.
///
/// Перезагрузка CR3 их не сбрасывает при CR4.PGE=1, а все отображения
/// ядра помечены GLOBAL. Архитектурный способ — кратковременно снять
/// PGE и вернуть его: это инвалидирует все записи TLB этого CPU.
pub fn flush_tlb_all() {
    let cr4 = read_cr4();
    // SAFETY: снятие PGE не меняет трансляцию, только сбрасывает TLB;
    // исходное значение CR4 возвращается той же последовательностью.
    unsafe {
        write_cr4(cr4 & !CR4_PGE);
        write_cr4(cr4);
    }
}

/// RFLAGS.
pub fn read_rflags() -> u64 {
    let v: u64;
    // SAFETY: pushfq/pop только читают флаги; используется стек ядра.
    unsafe { asm!("pushfq", "pop {}", out(reg) v, options(nomem, preserves_flags)) };
    v
}

/// Разрешены ли сейчас маскируемые прерывания.
pub fn interrupts_enabled() -> bool {
    read_rflags() & RFLAGS_IF != 0
}

/// Разрешает прерывания (IDT должна быть уже загружена).
pub fn enable_interrupts() {
    // SAFETY: IDT загружена в начале kernel_main до первого вызова.
    unsafe { asm!("sti", options(nomem, nostack)) };
}

/// Запрещает прерывания.
pub fn disable_interrupts() {
    // SAFETY: cli не нарушает инварианты памяти.
    unsafe { asm!("cli", options(nomem, nostack)) };
}

/// Ограниченная пауза между опросами виртуальных часов. Не измеряет время:
/// срок ожидания по-прежнему проверяется по HPET и PM после паузы.
#[cfg(feature = "wp87-exact")]
pub(crate) fn watchdog_pause() {
    for _ in 0..2048 {
        core::hint::spin_loop();
    }
}

/// Запрещает прерывания и возвращает их прежнее состояние.
pub fn irq_save() -> bool {
    let enabled = interrupts_enabled();
    disable_interrupts();
    enabled
}

/// Восстанавливает состояние, сохранённое [`irq_save`].
pub fn irq_restore(enabled: bool) {
    if enabled {
        enable_interrupts();
    }
}

/// Останавливает процессор до прерывания.
pub fn hlt() {
    // SAFETY: hlt безопасна в ring 0.
    unsafe { asm!("hlt", options(nomem, nostack, preserves_flags)) };
}

/// Единый путь простоя всех idle-контекстов (BSP/AP idle, ожидание
/// клавиатуры и sleep до планировщика): WP13.4 mwait при поддержке,
/// иначе hlt. Возвращается с разрешёнными прерываниями.
///
/// Пробуждение не теряется. MWAIT идёт при IF=1 и ECX=0: вариант
/// ECX=1 (interrupt-break, CPUID.5:ECX[1]) при IF=0 и при IF=1 в QEMU
/// TCG не выпускал CPU по прерыванию (AP в ARMED не просыпался от
/// IPI/таймера, shell не отвечал — focused-прогоны +monitor), а
/// ECX=0 при IF=1 будится прерыванием и в TCG, и на железе/KVM.
/// Interrupt-break нужен только паттерну IF=0, который мы не используем.
/// Гонка «прерывание между проверкой и MWAIT» закрыта тремя путями:
/// обработчик прерывания и `reschedule_cpu` пишут в monitor line
/// (`poke_idle`, взведённый MONITOR запоминает событие), а работа,
/// поставленная без прерывания, ловится проверкой need_resched после
/// взведения MONITOR (`scheduler::may_halt`: ready-очередь, PENDING_EXIT
/// и need_resched — тот же предикат, что WP8.7 exact проверяет при IF=0
/// перед HLT, поэтому tickless-семантика не меняется: лишних IRQ idle
/// не добавляет, таймер не перевооружается). Удалённое пробуждение
/// всегда шлёт reschedule-IPI.
pub fn idle_wait() {
    if matches!(idle_mode(), IdleMode::Mwait { .. }) {
        enable_interrupts();
        let slot = if crate::arch::percpu::ready() {
            crate::arch::percpu::current().cpu_id as usize
        } else {
            0
        };
        let line = &MONITOR_LINES[slot.min(MONITOR_LINES.len() - 1)];
        // SAFETY: MONITOR поддерживается (CPUID.1:ECX[3], idle_mode);
        // адрес — статическая выровненная линия этого CPU, RCX=RDX=0.
        unsafe {
            asm!(
                "monitor",
                in("rax") &raw const line.wake as u64,
                in("rcx") 0u64,
                in("rdx") 0u64,
                options(nostack, preserves_flags),
            );
        }
        core::sync::atomic::fence(Ordering::SeqCst);
        // Гонка lost-wakeup: работа уже поставлена на этот CPU без
        // ожидающего прерывания — не спим, планировщик подхватит её
        // на следующем обороте idle-цикла. Предикат may_halt во всех
        // профилях (ready/PENDING_EXIT/need_resched): аудит 2026-12-29
        // показал, что одного need_resched мало — IPI мог обработаться
        // раньше публикации context мигрирующей задачи.
        if crate::arch::percpu::ready() && !crate::scheduler::may_halt() {
            return;
        }
        IDLE_MWAIT_ENTRIES.fetch_add(1, Ordering::Relaxed);
        // SAFETY: MWAIT поддерживается; hint=0 — C1 (глубже без ACPI
        // _CST не идём: латентность выхода и APIC-таймер не проверены).
        // ECX=0: при IF=1 прерывание будит MWAIT (см. idle_wait).
        unsafe {
            asm!(
                "mwait",
                in("rax") 0u64,
                in("rcx") 0u64,
                options(nostack, preserves_flags),
            );
        }
        return;
    }
    // Аудит 2026-12-29 (зависание HLT): reschedule-IPI мог прийти между
    // schedule() и hlt — обработчик ставил need_resched и возвращался, а
    // CPU всё равно засыпал с готовой задачей в очереди; у AP таймер в
    // простое остановлен (stop_timer_ap), будить его было некому.
    // Проверка под IF=0 закрывает гонку: IPI до проверки виден по флагу,
    // IPI после неё останется pending до sti и разбудит hlt.
    disable_interrupts();
    // may_halt: need_resched, непустая runqueue этого CPU (задача могла
    // приехать миграцией, а IPI обработаться раньше публикации её
    // context — schedule выбрал idle и сбросил флаг) и необработанный
    // PENDING_EXIT. Для не-idle контекстов (клавиатура/sleep) may_halt
    // всегда true, поведение прежнее.
    if crate::arch::percpu::ready() && !crate::scheduler::may_halt() {
        enable_interrupts();
        return;
    }
    IDLE_HLT_ENTRIES.fetch_add(1, Ordering::Relaxed);
    // SAFETY: sti откладывает приём прерываний на одну инструкцию, поэтому
    // прерывание не может «проскочить» между sti и hlt.
    unsafe { asm!("sti", "hlt", options(nostack)) };
}

/// Атомарно разрешает прерывания и останавливается (без гонки «sti; hlt»).
pub fn enable_and_hlt() {
    #[cfg(feature="wp87-exact")]
    if crate::time::precise::active() {
        // После постановки задач в очередь schedule() может вернуться на старый стек idle.
        // Снова проверяем очередь при IF=0. Более поздний IPI уже ожидает к моменту HLT.
        disable_interrupts();
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        if !crate::scheduler::may_halt() {
            enable_interrupts();
            return;
        }
    }
    // WP8.7 witness-сборка доказывает выход именно из HLT по сохранённому
    // RIP, поэтому её аудит-путь остаётся на hlt и в mwait не переводится.
    #[cfg(feature="wp87-witness")]
    if crate::time::audit::idle_wait(){IDLE_HLT_ENTRIES.fetch_add(1, Ordering::Relaxed);return;}
    idle_wait();
}

/// Навсегда останавливает процессор.
pub fn halt_forever() -> ! {
    loop {
        disable_interrupts();
        hlt();
    }
}

/// Текущий RBP (для трассировки стека).
#[inline(always)]
pub fn read_rbp() -> u64 {
    let v: u64;
    // SAFETY: чтение регистра.
    unsafe { asm!("mov {}, rbp", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

/// База FS текущей задачи.
pub fn read_fs_base() -> u64 {
    // SAFETY: IA32_FS_BASE есть на любом x86_64.
    unsafe { rdmsr(MSR_FS_BASE) }
}

/// Устанавливает базу FS (TLS пользовательского процесса).
pub fn write_fs_base(value: u64) {
    // SAFETY: IA32_FS_BASE есть на любом x86_64; значение — канонический адрес
    // (проверяется вызывающим кодом для пользовательских значений).
    unsafe { wrmsr(MSR_FS_BASE, value) };
}

/// Проверяет наличие возможности.
pub fn has(feature: Feature) -> bool {
    FEATURES.load(Ordering::Relaxed) & feature as u32 != 0
}

/// Определяет возможности CPU и включает NX, WP, PGE, SMEP.
pub fn init_features() {
    let mut features = 0u32;
    let leaf1 = cpuid(1, 0);
    if leaf1.edx & (1 << 9) != 0 {
        features |= Feature::Apic as u32;
    }
    if leaf1.edx & (1 << 4) != 0 {
        features |= Feature::Tsc as u32;
    }
    if leaf1.edx & (1 << 13) != 0 {
        features |= Feature::Pge as u32;
    }
    if leaf1.ecx & (1 << 21) != 0 {
        features |= Feature::X2Apic as u32;
    }
    // WP13.4: MONITOR/MWAIT — CPUID.1:ECX[3]; параметры — CPUID.5
    // (EAX/EBX размеры monitor line, ECX расширения, EDX подсостояния).
    if leaf1.ecx & (1 << 3) != 0 && cpuid(0, 0).eax >= 5 {
        features |= Feature::Monitor as u32;
        let leaf5 = cpuid(5, 0);
        let info = (1u64 << 63)
            | u64::from(leaf5.eax & 0xFFFF)
            | u64::from(leaf5.ebx & 0xFFFF) << 16
            | u64::from(leaf5.ecx & 0xFF) << 32
            | u64::from(leaf5.edx & 0x007F_FFFF) << 40;
        MWAIT_INFO.store(info, Ordering::Relaxed);
    }
    let max_ext = cpuid(0x8000_0000, 0).eax;
    if max_ext >= 0x8000_0001 && cpuid(0x8000_0001, 0).edx & (1 << 20) != 0 {
        features |= Feature::Nx as u32;
    }
    if cpuid(0, 0).eax >= 7 && cpuid(7, 0).ebx & (1 << 20) != 0 {
        features |= Feature::Smap as u32;
    }
    if cpuid(0, 0).eax >= 7 && cpuid(7, 0).ebx & (1 << 7) != 0 {
        features |= Feature::Smep as u32;
    }
    FEATURES.store(features, Ordering::Relaxed);

    // SAFETY: включаем только биты, поддержка которых проверена через CPUID;
    // WP требуется для соблюдения запрета записи в R/O-страницы ядром.
    unsafe {
        if features & Feature::Nx as u32 != 0 {
            wrmsr(MSR_EFER, rdmsr(MSR_EFER) | EFER_NXE);
        }
        write_cr0(read_cr0() | CR0_WP);
        let mut cr4 = read_cr4() & !CR4_SMAP;
        if features & Feature::Smep as u32 != 0 {
            cr4 |= CR4_SMEP;
        }
        // WP10.1: ядро обращается к памяти ring 3 только внутри with_user_access.
        if features & Feature::Smap as u32 != 0 {
            cr4 |= CR4_SMAP;
        }
        write_cr4(cr4);
    }
}

/// Включает глобальные страницы (после установки таблиц с битом G).
pub fn enable_global_pages() {
    if has(Feature::Pge) {
        // SAFETY: PGE поддерживается (проверено CPUID).
        unsafe { write_cr4(read_cr4() | CR4_PGE) };
    }
}

/// Строка производителя CPU (12 байт).
pub fn vendor() -> [u8; 12] {
    let r = cpuid(0, 0);
    let mut v = [0u8; 12];
    v[0..4].copy_from_slice(&r.ebx.to_le_bytes());
    v[4..8].copy_from_slice(&r.edx.to_le_bytes());
    v[8..12].copy_from_slice(&r.ecx.to_le_bytes());
    v
}

/// Название модели CPU (48 байт, может отсутствовать).
pub fn brand() -> Option<[u8; 48]> {
    if cpuid(0x8000_0000, 0).eax < 0x8000_0004 {
        return None;
    }
    let mut b = [0u8; 48];
    for (i, leaf) in (0x8000_0002u32..=0x8000_0004).enumerate() {
        let r = cpuid(leaf, 0);
        let base = i * 16;
        b[base..base + 4].copy_from_slice(&r.eax.to_le_bytes());
        b[base + 4..base + 8].copy_from_slice(&r.ebx.to_le_bytes());
        b[base + 8..base + 12].copy_from_slice(&r.ecx.to_le_bytes());
        b[base + 12..base + 16].copy_from_slice(&r.edx.to_le_bytes());
    }
    Some(b)
}
