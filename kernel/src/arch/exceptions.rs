//! Обработка исключений процессора (векторы 0..=31).
//!
//! * #DB, #BP — диагностическое сообщение и продолжение работы;
//! * исключение в ring 3 — сообщение и завершение процесса (ядро живёт дальше);
//! * исключение в ядре — полный дамп (имя, код ошибки, CR2 для #PF, регистры,
//!   трассировка по цепочке RBP, содержимое стека) и остановка системы.
//!   Double fault приходит на собственном IST-стеке, поэтому переполнение
//!   стека ядра тоже даёт читаемый дамп.

use abi::boot::HHDM_BASE;

use crate::arch::cpu;
use crate::arch::gdt;
use crate::arch::idt::TrapFrame;

/// Имена исключений по номеру вектора.
pub const EXCEPTION_NAMES: [&str; 32] = [
    "Divide Error (#DE)",
    "Debug (#DB)",
    "Non-Maskable Interrupt (NMI)",
    "Breakpoint (#BP)",
    "Overflow (#OF)",
    "Bound Range Exceeded (#BR)",
    "Invalid Opcode (#UD)",
    "Device Not Available (#NM)",
    "Double Fault (#DF)",
    "Coprocessor Segment Overrun",
    "Invalid TSS (#TS)",
    "Segment Not Present (#NP)",
    "Stack-Segment Fault (#SS)",
    "General Protection Fault (#GP)",
    "Page Fault (#PF)",
    "Reserved (15)",
    "x87 Floating-Point Exception (#MF)",
    "Alignment Check (#AC)",
    "Machine Check (#MC)",
    "SIMD Floating-Point Exception (#XM)",
    "Virtualization Exception (#VE)",
    "Control Protection Exception (#CP)",
    "Reserved (22)",
    "Reserved (23)",
    "Reserved (24)",
    "Reserved (25)",
    "Reserved (26)",
    "Reserved (27)",
    "Hypervisor Injection Exception (#HV)",
    "VMM Communication Exception (#VC)",
    "Security Exception (#SX)",
    "Reserved (31)",
];

/// Обработчик исключений.
pub fn handle(frame: &mut TrapFrame) {
    let vector = frame.vector as usize;
    match vector {
        1 => {
            crate::println!("\x1b[33m[debug]\x1b[0m #DB at RIP={:#x}", frame.rip);
            return;
        }
        3 => {
            crate::println!(
                "\x1b[33m[breakpoint]\x1b[0m int3 at RIP={:#x} ({} mode), continuing",
                frame.rip.wrapping_sub(1),
                if frame.from_user() { "user" } else { "kernel" }
            );
            return;
        }
        _ => {}
    }
    if frame.from_user() {
        // WP5.1: сначала пробуем обработать #PF на запись в COW-страницу.
        if vector == 14 && crate::process::handle_cow_fault(frame) {
            return;
        }
        // WP5.2/15.5: #PF на отсутствие страницы внутри VMA — demand/file
        // страница или SIGBUS за EOF.
        if vector == 14 {
            match crate::process::handle_page_fault(frame) {
                crate::process::PageFault::Handled => return,
                crate::process::PageFault::Sigbus => {
                    crate::process::user_sigbus(frame);
                    return;
                }
                crate::process::PageFault::Unhandled => {}
            }
        }
        crate::process::user_fault(frame);
        return;
    }
    // WP10.1: #PF на пробе чтения — ожидаемый отказ, а не сбой ядра.
    if vector == 14 && crate::arch::cpu::fixup_probe(frame) {
        return;
    }
    // 15.5 строка 18: #PF ядра на инструкции copy_from/to_user. Страница
    // пользователя могла быть demand/COW/файловой (поднимаем тем же путём,
    // что и #PF ring 3, и повторяем rep movsb с сохранённых rcx/rsi/rdi)
    // либо её снял/защитил соседний поток между проверкой и копией —
    // тогда fixup и вызывающий получит -EFAULT, а не остановку системы.
    // Fault-in только когда copy_*_user явно разрешили (флаг per-CPU):
    // обработчики берут SCHED/mm замки, под взятым SCHED это дедлок.
    if vector == 14 && crate::arch::cpu::is_copy_user_insn(frame) {
        let cr2 = cpu::read_cr2();
        let no_faultin = crate::arch::percpu::ready()
            && crate::arch::percpu::current()
                .copy_no_faultin
                .load(core::sync::atomic::Ordering::Relaxed);
        // Быстрый путь: per-CPU маркер copy_user_raw, SCHED не нужен.
        // Раньше флаг читался только через SCHED.try_lock, и при занятом
        // SCHED инструкция повторялась: соседний поток с back-to-back
        // munmap/mmap (copytest race) почти не отпускал SCHED, копия
        // голодала миллионами повторных #PF (аудит 2026-12-29). С
        // маркером обработчик сразу идёт в fault-in и встаёт в MCS-очередь
        // SCHED наравне с соседом — прогресс гарантирован.
        let active = crate::arch::percpu::ready()
            && crate::arch::percpu::current()
                .copy_faultin_active
                .load(core::sync::atomic::Ordering::Relaxed);
        // Запасной путь (задача мигрировала посреди копии, маркер остался
        // на прежнем CPU): per-task флаг через try_lock; SCHED занят
        // другим CPU — повторяем инструкцию. Под взятым SCHED на этом
        // CPU (no_faultin) повтор был бы вечным, там сразу fixup.
        if !no_faultin && !active && crate::scheduler::current_copy_faultin().is_none() {
            return;
        }
        let faultin = !no_faultin
            && (active || crate::scheduler::current_copy_faultin() == Some(true));
        if faultin && cr2 < abi::sys::USER_END_ADDR {
            // Обработчики требуют бит U в коде ошибки; доступ ядра от
            // имени пользователя семантически тот же.
            let saved = frame.error_code;
            frame.error_code |= 0x04;
            let handled = crate::process::handle_cow_fault(frame)
                || matches!(
                    crate::process::handle_page_fault(frame),
                    crate::process::PageFault::Handled
                );
            frame.error_code = saved;
            if handled {
                return;
            }
        }
        if crate::arch::cpu::fixup_copy_user(frame) {
            return;
        }
    }
    kernel_fault(frame);
}

/// Краткое описание ошибки страницы по коду ошибки.
pub fn describe_page_fault(error: u64) -> (&'static str, &'static str, &'static str) {
    let cause = if error & 0x08 != 0 {
        "reserved bit set in page table"
    } else if error & 0x01 != 0 {
        "protection violation"
    } else {
        "page not present"
    };
    let access = if error & 0x10 != 0 {
        "instruction fetch"
    } else if error & 0x02 != 0 {
        "write"
    } else {
        "read"
    };
    let mode = if error & 0x04 != 0 { "user" } else { "kernel" };
    (cause, access, mode)
}

/// Фатальное исключение в режиме ядра: дамп и остановка.
fn kernel_fault(frame: &TrapFrame) -> ! {
    cpu::disable_interrupts();
    let stopped = crate::smp::halt_others();
    // SAFETY: все остальные CPU подтвердили остановку; этот код не вернётся,
    // поэтому принудительное освобождение замков вывода безопасно.
    unsafe {
        crate::console::force_unlock();
        crate::serial::force_unlock();
    }
    let vector = frame.vector as usize;
    crate::println!();
    crate::println!(
        "\x1b[1;37;41m CPU EXCEPTION \x1b[0m \x1b[1;31m#{} {}\x1b[0m, error code {:#x}",
        vector,
        EXCEPTION_NAMES[vector],
        frame.error_code
    );
    match vector {
        14 => {
            let (cause, access, mode) = describe_page_fault(frame.error_code);
            crate::println!("  CR2 = {:#018x}: {}, {} access, {} mode", cpu::read_cr2(), cause, access, mode);
        }
        10..=13 if frame.error_code != 0 => {
            let e = frame.error_code;
            let table = match (e >> 1) & 3 {
                0 => "GDT",
                2 => "LDT",
                _ => "IDT",
            };
            crate::println!("  selector index {} in {}{}", e >> 3, table, if e & 1 != 0 { ", external" } else { "" });
        }
        8 => {
            let (lo, hi) = gdt::ist_stack_range(gdt::IST_DOUBLE_FAULT);
            crate::println!("  running on IST1 stack {:#x}..{:#x} (likely kernel stack overflow)", lo, hi);
        }
        _ => {}
    }
    dump_registers(frame);
    crate::println!("Backtrace:");
    backtrace(frame.rbp, Some(frame.rip));
    dump_stack(frame.rsp);
    // WP3.3: дамп на диск (заголовок, регистры, трейс, стек, код, журнал).
    crate::crashdump::save_exception(frame, stopped);
    crate::println!("\x1b[1;31mSystem halted.\x1b[0m");
    cpu::halt_forever();
}

/// Печатает регистры из кадра.
pub fn dump_registers(f: &TrapFrame) {
    crate::println!("  RIP {:#018x}  CS  {:#06x}  RFLAGS {:#010x}", f.rip, f.cs, f.rflags);
    crate::println!("  RSP {:#018x}  SS  {:#06x}", f.rsp, f.ss);
    crate::println!("  RAX {:#018x}  RBX {:#018x}  RCX {:#018x}", f.rax, f.rbx, f.rcx);
    crate::println!("  RDX {:#018x}  RSI {:#018x}  RDI {:#018x}", f.rdx, f.rsi, f.rdi);
    crate::println!("  RBP {:#018x}  R8  {:#018x}  R9  {:#018x}", f.rbp, f.r8, f.r9);
    crate::println!("  R10 {:#018x}  R11 {:#018x}  R12 {:#018x}", f.r10, f.r11, f.r12);
    crate::println!("  R13 {:#018x}  R14 {:#018x}  R15 {:#018x}", f.r13, f.r14, f.r15);
    crate::println!(
        "  CR0 {:#018x}  CR2 {:#018x}  CR3 {:#018x}  CR4 {:#x}",
        cpu::read_cr0(),
        cpu::read_cr2(),
        cpu::read_cr3(),
        cpu::read_cr4()
    );
}

/// Проверяет по текущим таблицам страниц, отображён ли адрес (без обращения к нему).
pub fn is_mapped(addr: u64) -> bool {
    const PRESENT: u64 = 1;
    const HUGE: u64 = 1 << 7;
    const MASK: u64 = 0x000F_FFFF_FFFF_F000;
    let canonical = addr < 0x0000_8000_0000_0000 || addr >= 0xFFFF_8000_0000_0000;
    if !canonical {
        return false;
    }
    let mut table = cpu::read_cr3() & MASK;
    for (level, shift) in [39u64, 30, 21, 12].into_iter().enumerate() {
        let index = (addr >> shift) & 0x1FF;
        // SAFETY: таблицы страниц лежат в RAM, которая целиком отображена в HHDM;
        // читаем ровно одну запись внутри 4-КиБ таблицы.
        let entry = unsafe { core::ptr::read_volatile((HHDM_BASE + table + index * 8) as *const u64) };
        if entry & PRESENT == 0 {
            return false;
        }
        if (level == 1 || level == 2) && entry & HUGE != 0 {
            return true;
        }
        table = entry & MASK;
    }
    true
}

/// Собирает адреса возврата по цепочке сохранённых RBP (без печати и без кучи —
/// годится для пути паники). Возвращает число записанных в `out` кадров.
pub fn collect_backtrace(mut rbp: u64, out: &mut [u64]) -> usize {
    let mut n = 0;
    while n < out.len() {
        if rbp == 0 || rbp & 7 != 0 || !is_mapped(rbp) || !is_mapped(rbp + 8) {
            break;
        }
        // SAFETY: оба слова проверены is_mapped выше.
        let (next, ret) = unsafe { (*(rbp as *const u64), *((rbp + 8) as *const u64)) };
        if ret == 0 {
            break;
        }
        out[n] = ret;
        n += 1;
        if next <= rbp {
            break;
        }
        rbp = next;
    }
    n
}

/// Одна строка бэктрейса: адрес и, если есть kallsyms (WP4.8), `имя+смещение`.
/// Для адреса возврата имя ищется по `addr - 1`: после `call` в конце функции
/// адрес возврата может указывать уже на следующую функцию.
/// 15.5 строка 10: адрес внутри образа модуля символизируется снимком
/// его экспортов (`<модуль>:<экспорт>+<смещение>`) раньше kallsyms —
/// области не пересекаются, но имя модуля точнее сырого адреса.
pub fn print_frame(depth: usize, addr: u64, is_return: bool) {
    let probe = if is_return { addr.wrapping_sub(1) } else { addr };
    if let Some(sym) = crate::lkm::symbolize_frame(addr, is_return) {
        crate::println!("  #{:<2} {:#018x} {}", depth, addr, sym.as_str());
        return;
    }
    match crate::kallsyms::lookup(probe) {
        Some((name, off)) => {
            let off = off + u64::from(is_return);
            crate::println!("  #{:<2} {:#018x} {}+{:#x}", depth, addr, name, off)
        }
        None => crate::println!("  #{:<2} {:#018x}", depth, addr),
    }
}

/// Трассировка стека по цепочке сохранённых RBP (ядро собрано с frame pointers).
pub fn backtrace(rbp: u64, rip: Option<u64>) {
    if let Some(rip) = rip {
        print_frame(0, rip, false);
    }
    let mut frames = [0u64; 23];
    let n = collect_backtrace(rbp, &mut frames);
    for (depth, ret) in frames[..n].iter().enumerate() {
        print_frame(depth + 1, *ret, true);
    }
    if !crate::kallsyms::available() {
        crate::println!("  (resolve with: make addr2line ADDR=<address>)");
    }
}

/// Печатает 8 слов стека начиная с `rsp`.
pub fn dump_stack(rsp: u64) {
    crate::println!("Stack at {:#018x}:", rsp);
    for row in 0..4u64 {
        let addr = rsp + row * 16;
        if !is_mapped(addr) || !is_mapped(addr + 8) {
            crate::println!("  {:#018x}: <unmapped>", addr);
            break;
        }
        // SAFETY: оба слова проверены is_mapped выше.
        let (a, b) = unsafe { (*(addr as *const u64), *((addr + 8) as *const u64)) };
        crate::println!("  {:#018x}: {:#018x} {:#018x}", addr, a, b);
    }
}
