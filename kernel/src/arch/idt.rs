//! IDT, ассемблерные точки входа прерываний и диспетчер ловушек.
//!
//! Для каждого из 256 векторов сгенерирована заглушка: она кладёт в стек
//! фиктивный код ошибки (если CPU его не кладёт) и номер вектора, затем
//! переходит в общий `isr_common`. Тот при входе из ring 3 делает `swapgs`,
//! сохраняет все регистры общего назначения ([`TrapFrame`]) и вызывает
//! [`trap_dispatch`]. Выход — метка `trap_exit`: восстановление регистров,
//! `swapgs` при возврате в ring 3 и `iretq`. Тот же `trap_exit` используется
//! для первого входа новой задачи в user mode.

use core::arch::global_asm;
use core::mem::size_of;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::arch::gdt;
use crate::sync::StaticCell;
use super::idt_store::ApIdts;

/// Сохранённое состояние прерванного кода. Раскладка совпадает с порядком
/// `push` в `isr_common` и с кадром, который кладёт процессор.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct TrapFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rbp: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
    pub vector: u64,
    pub error_code: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

impl TrapFrame {
    /// Прерван ли пользовательский код (CPL 3).
    pub fn from_user(&self) -> bool {
        self.cs & 3 == 3
    }
}

const _: () = assert!(size_of::<TrapFrame>() == 22 * 8);
const _: () = assert!(size_of::<TrapFrame>() % 16 == 0);

global_asm!(
    ".pushsection .text.isr, \"ax\", @progbits",
    // Векторы без кода ошибки от CPU: кладём 0 для единообразия кадра.
    ".irp vec, 0,1,2,3,4,5,6,7,9,15,16,18,19,20,22,23,24,25,26,27,28,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63,64,65,66,67,68,69,70,71,72,73,74,75,76,77,78,79,80,81,82,83,84,85,86,87,88,89,90,91,92,93,94,95,96,97,98,99,100,101,102,103,104,105,106,107,108,109,110,111,112,113,114,115,116,117,118,119,120,121,122,123,124,125,126,127,128,129,130,131,132,133,134,135,136,137,138,139,140,141,142,143,144,145,146,147,148,149,150,151,152,153,154,155,156,157,158,159,160,161,162,163,164,165,166,167,168,169,170,171,172,173,174,175,176,177,178,179,180,181,182,183,184,185,186,187,188,189,190,191,192,193,194,195,196,197,198,199,200,201,202,203,204,205,206,207,208,209,210,211,212,213,214,215,216,217,218,219,220,221,222,223,224,225,226,227,228,229,230,231,232,233,234,235,236,237,238,239,240,241,242,243,244,245,246,247,248,249,250,251,252,253,254,255",
    "isr_stub_\\vec:",
    "    push 0",
    "    push \\vec",
    "    jmp isr_common",
    ".endr",
    // Векторы, для которых CPU сам кладёт код ошибки.
    ".irp vec, 8,10,11,12,13,14,17,21,29,30",
    "isr_stub_\\vec:",
    "    push \\vec",
    "    jmp isr_common",
    ".endr",
    ".global isr_common",
    "isr_common:",
    // [rsp] = вектор, [rsp+8] = код ошибки, [rsp+16] = RIP, [rsp+24] = CS.
    "    test qword ptr [rsp + 24], 3",
    "    jz 1f",
    "    swapgs",
    "1:",
    "    push rax",
    "    push rbx",
    "    push rcx",
    "    push rdx",
    "    push rsi",
    "    push rdi",
    "    push rbp",
    "    push r8",
    "    push r9",
    "    push r10",
    "    push r11",
    "    push r12",
    "    push r13",
    "    push r14",
    "    push r15",
    "    mov rdi, rsp",
    "    cld",
    "    call {dispatch}",
    ".global trap_exit",
    "trap_exit:",
    "    pop r15",
    "    pop r14",
    "    pop r13",
    "    pop r12",
    "    pop r11",
    "    pop r10",
    "    pop r9",
    "    pop r8",
    "    pop rbp",
    "    pop rdi",
    "    pop rsi",
    "    pop rdx",
    "    pop rcx",
    "    pop rbx",
    "    pop rax",
    "    add rsp, 16",
    // [rsp] = RIP, [rsp+8] = CS.
    "    test qword ptr [rsp + 8], 3",
    "    jz 2f",
    "    swapgs",
    "2:",
    "    iretq",
    ".popsection",
    // WP10.3.2: таблица абсолютных адресов заглушек — в .data.rel.ro, чтобы
    // линковщик -pie вынес их в R_X86_64_RELATIVE (.rela.dyn), а не отверг
    // как не-PIC релокации в .rodata; загрузчик применяет их до W^X ядра.
    ".pushsection .data.rel.ro.isr_table, \"aw\", @progbits",
    ".balign 8",
    ".global isr_stub_table",
    "isr_stub_table:",
    ".irp vec, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63,64,65,66,67,68,69,70,71,72,73,74,75,76,77,78,79,80,81,82,83,84,85,86,87,88,89,90,91,92,93,94,95,96,97,98,99,100,101,102,103,104,105,106,107,108,109,110,111,112,113,114,115,116,117,118,119,120,121,122,123,124,125,126,127,128,129,130,131,132,133,134,135,136,137,138,139,140,141,142,143,144,145,146,147,148,149,150,151,152,153,154,155,156,157,158,159,160,161,162,163,164,165,166,167,168,169,170,171,172,173,174,175,176,177,178,179,180,181,182,183,184,185,186,187,188,189,190,191,192,193,194,195,196,197,198,199,200,201,202,203,204,205,206,207,208,209,210,211,212,213,214,215,216,217,218,219,220,221,222,223,224,225,226,227,228,229,230,231,232,233,234,235,236,237,238,239,240,241,242,243,244,245,246,247,248,249,250,251,252,253,254,255",
    "    .quad isr_stub_\\vec",
    ".endr",
    ".popsection",
    dispatch = sym trap_dispatch,
);

unsafe extern "C" {
    /// Адреса 256 заглушек (из global_asm выше).
    static isr_stub_table: [u64; 256];
    /// Общий путь возврата из прерывания (ожидает RSP на [`TrapFrame`]).
    pub fn trap_exit() -> !;
}

/// Адрес `trap_exit` (для подготовки стеков новых пользовательских задач).
pub fn trap_exit_address() -> u64 {
    trap_exit as *const () as u64
}

/// Дескриптор шлюза IDT.
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct IdtEntry {
    offset_low: u16,
    selector: u16,
    ist: u8,
    type_attr: u8,
    offset_mid: u16,
    offset_high: u32,
    reserved: u32,
}

impl IdtEntry {
    const fn missing() -> Self {
        IdtEntry { offset_low: 0, selector: 0, ist: 0, type_attr: 0, offset_mid: 0, offset_high: 0, reserved: 0 }
    }

    /// Шлюз прерывания (IF сбрасывается при входе), с уровнем доступа `dpl`.
    fn interrupt_gate(handler: u64, ist: u8, dpl: u8) -> Self {
        IdtEntry {
            offset_low: handler as u16,
            selector: gdt::KERNEL_CS,
            ist,
            type_attr: 0x8E | (dpl << 5),
            offset_mid: (handler >> 16) as u16,
            offset_high: (handler >> 32) as u32,
            reserved: 0,
        }
    }
}

static BSP_IDT_READY: AtomicBool = AtomicBool::new(false);
static IDT: StaticCell<[IdtEntry; 256]> = StaticCell::new([IdtEntry::missing(); 256]);

#[repr(C, packed)]
struct IdtPointer {
    limit: u16,
    base: u64,
}

/// Заполняет и загружает IDT.
pub fn init() {
    // SAFETY: вызывается один раз при загрузке с запрещёнными прерываниями;
    // isr_stub_table определена в global_asm и содержит 256 адресов заглушек.
    unsafe {
        let stubs = &*core::ptr::addr_of!(isr_stub_table);
        let idt = &mut *IDT.get();
        for (vector, entry) in idt.iter_mut().enumerate() {
            let ist = match vector {
                2 => gdt::IST_NMI,
                8 => gdt::IST_DOUBLE_FAULT,
                18 => gdt::IST_MACHINE_CHECK,
                _ => 0,
            };
            // int3 и int 0x80 разрешены из ring 3.
            let dpl = if vector == 3 || vector == usize::from(abi::sys::SYSCALL_VECTOR) { 3 } else { 0 };
            *entry = IdtEntry::interrupt_gate(stubs[vector], ist, dpl);
        }
        let pointer = IdtPointer { limit: (size_of::<[IdtEntry; 256]>() - 1) as u16, base: idt.as_ptr() as u64 };
        core::arch::asm!("lidt [{}]", in(reg) &pointer, options(readonly, nostack, preserves_flags));
    }
    BSP_IDT_READY.store(true, Ordering::Release);
}

/// Единая точка входа из ассемблерной заглушки.
#[unsafe(no_mangle)]
extern "C" fn trap_dispatch(frame: &mut TrapFrame) {
    // WP10.1: AC мог выставить ring 3 (popf) — SMAP включается заново.
    crate::arch::cpu::clac();
    // NMI может попасть в окно swapgs; этот путь вообще не обращается к GS
    // и никогда не входит в планировщик с выделенного стека IST.
    if frame.vector == 2 {
        crate::smp::on_crash_nmi(frame);
        return;
    }
    // Только при замере: фиксируем вход подходящего системного вызова
    // до учёта прерывания и диспетчеризации, но после общего входа с CLAC
    // и отдельной обработки NMI, когда контекст уже известен.
    #[cfg(feature="wp87-witness")]
    let call=if frame.vector == u64::from(abi::sys::SYSCALL_VECTOR) {crate::time::audit::trap_in(frame)}else{None};
    crate::arch::percpu::current().interrupts.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    match frame.vector {
        0..=31 => crate::arch::exceptions::handle(frame),
        _ => crate::interrupts::dispatch(frame),
    }
    crate::interrupts::on_trap_exit(frame);
    #[cfg(feature="wp87-witness")]
    if let Some(nr)=call {crate::time::audit::trap_out(frame,nr);}
}

const _: () = assert!(size_of::<[IdtEntry; 256]>() == 4096);

pub(super) fn reserve_private_idts(count: usize) -> Result<ApIdts<IdtEntry>, &'static str> {
    if !BSP_IDT_READY.load(Ordering::Acquire) { return Err("BSP IDT is not initialized"); }
    // SAFETY: BSP_IDT_READY was released after the only write to the BSP
    // table; AP reservations clone the proven, now immutable gate template.
    let source = unsafe { &*IDT.get() };
    ApIdts::from_template(count, source).map_err(|_| "insufficient memory for AP IDT")
}

pub fn init_ap(slot: u32) -> bool {
    let Some(table) = super::ap_tables::idt(slot) else { return false; };
    let expected = IdtPointer { limit: 4095, base: table.as_ptr() as u64 };
    let mut actual = IdtPointer { limit: 0, base: 0 };
    // SAFETY: AP entry with IF=0, table initialized by BSP before INIT/SIPI
    // and fixed for the kernel lifetime. SIDT writes one packed pointer.
    unsafe {
        core::arch::asm!("lidt [{}]", in(reg) &expected, options(readonly, nostack, preserves_flags));
        core::arch::asm!("sidt [{}]", in(reg) &mut actual, options(nostack, preserves_flags));
    }
    actual.limit == expected.limit && actual.base == expected.base
}
/// Limit IDTR текущего процессора (самопроверка загрузки IDT).
pub fn current_idtr_limit() -> u16 {
    let mut p = IdtPointer { limit: 0, base: 0 };
    // SAFETY: sidt записывает 10 байт в локальную структуру.
    unsafe { core::arch::asm!("sidt [{}]", in(reg) &mut p, options(nostack, preserves_flags)) };
    p.limit
}
