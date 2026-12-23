//! GDT и TSS, per-CPU.
//!
//! Раскладка совместима с SYSRET: `0x08` код ядра, `0x10` данные ядра,
//! `0x18|3` данные user, `0x20|3` код user, `0x28` TSS (16 байт).
//! Каждый процессор имеет СОБСТВЕННЫЕ GDT/TSS/IST-стеки (слот по логическому номеру CPU):
//! RSP0 и IST не могут быть общими на SMP. BSP строит слот 0, AP — свой.
use core::arch::asm;
use crate::arch::percpu;
use super::gdt_store::{GDT_LIMIT, Slot, Tables};
pub const KERNEL_CS: u16 = 0x08;
pub const KERNEL_DS: u16 = 0x10;
pub const USER_DS: u16 = 0x18 | 3;
pub const USER_CS: u16 = 0x20 | 3;
pub const TSS_SELECTOR: u16 = super::gdt_store::TSS_SELECTOR;
pub const IST_DOUBLE_FAULT: u8 = 1;
pub const IST_NMI: u8 = 2;
pub const IST_MACHINE_CHECK: u8 = 3;
static BSP: Slot = Slot::zeroed();

fn slot(logical: u32) -> Option<&'static Slot> {
    if logical == 0 { Some(&BSP) } else { super::ap_tables::gdt(logical) }
}

#[repr(C, packed)]
struct DescriptorTablePointer { limit: u16, base: u64 }
/// Called on the owning CPU with IF clear, before GS or the scheduler uses the new slot.
fn install(selected: &Slot) -> bool {
    let p = selected.ptr();
    let pointer = DescriptorTablePointer { limit: GDT_LIMIT, base: p as u64 };
    let mut actual = DescriptorTablePointer { limit: 0, base: 0 };
    // SAFETY: selected is a distinct, lifetime-stable slot; it has no previous
    // hardware users. Reloading all segments and TR happens on that CPU before
    // scheduling. No Rust reference covers memory changed by hardware.
    unsafe {
        Tables::prepare(p);
        asm!(
            "lgdt [{ptr}]",
            "push {cs}",
            "lea {tmp}, [rip + 2f]",
            "push {tmp}",
            "retfq",
            "2:",
            "mov ds, {ds:x}",
            "mov es, {ds:x}",
            "mov ss, {ds:x}",
            "mov {tmp:e}, 0",
            "mov fs, {tmp:x}",
            "mov gs, {tmp:x}",
            "ltr {tss:x}",
            ptr = in(reg) &pointer,
            cs = in(reg) u64::from(KERNEL_CS),
            ds = in(reg) u64::from(KERNEL_DS),
            tss = in(reg) u64::from(TSS_SELECTOR),
            tmp = out(reg) _,
            options(preserves_flags),
        );
        asm!("sgdt [{}]", in(reg) &mut actual, options(nostack, preserves_flags));
        Tables::matches(p, actual.base, actual.limit, current_tr())
    }
}
pub fn init() {
    if !install(&BSP) {
        crate::serial::crash_notice(b"boot: BSP GDT/TSS register or descriptor verification failed");
        crate::arch::cpu::halt_forever();
    }
}
pub fn init_ap(logical: u32) -> bool {
    logical != 0 && slot(logical).is_some_and(install)
}
pub fn set_kernel_stack(top: u64) {
    let current = slot(percpu::current().cpu_id).expect("missing current CPU GDT");
    // SAFETY: this is the current CPU's existing pinned slot; only RSP0 is written.
    unsafe { Tables::set_rsp0(current.ptr(), top); }
}
pub fn ist_stack_range(index: u8) -> (u64, u64) {
    let current = slot(percpu::current().cpu_id).expect("missing current CPU GDT");
    // SAFETY: the storage lasts for the kernel lifetime and only addresses are computed.
    unsafe { Tables::stack_range(current.ptr(), index) }.expect("invalid architectural IST")
}
/// Текущий селектор TR (самопроверка загрузки TSS).
pub fn current_tr() -> u16 {
    let tr: u16;
    // SAFETY: str только читает регистр.
    unsafe { asm!("str {0:x}", out(reg) tr, options(nomem, nostack, preserves_flags)) };
    tr
}
