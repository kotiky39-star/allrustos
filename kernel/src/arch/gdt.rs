//! GDT и TSS, per-CPU.
//!
//! Раскладка совместима с SYSRET: `0x08` код ядра, `0x10` данные ядра,
//! `0x18|3` данные user, `0x20|3` код user, `0x28` TSS (16 байт).
//! Каждый процессор имеет СОБСТВЕННЫЕ GDT/TSS/IST-стеки (слот пула по APIC ID):
//! RSP0 и IST не могут быть общими на SMP. BSP строит слот 0, AP — свой.
use core::arch::asm;
use core::mem::size_of;
use crate::arch::percpu;
use crate::sync::StaticCell;
pub const KERNEL_CS: u16 = 0x08;
pub const KERNEL_DS: u16 = 0x10;
pub const USER_DS: u16 = 0x18 | 3;
pub const USER_CS: u16 = 0x20 | 3;
pub const TSS_SELECTOR: u16 = 0x28;
pub const IST_DOUBLE_FAULT: u8 = 1;
pub const IST_NMI: u8 = 2;
pub const IST_MACHINE_CHECK: u8 = 3;
const IST_STACK_SIZE: usize = 16 * 1024;
const IST_COUNT: usize = 3;
/// Число слотов per-CPU таблиц (по APIC ID).
pub const MAX_CPUS: usize = 32;
#[repr(C, packed(4))]
pub struct TaskStateSegment {
    reserved0: u32,
    rsp: [u64; 3],
    reserved1: u64,
    ist: [u64; 7],
    reserved2: u64,
    reserved3: u16,
    iomap_base: u16,
}
#[repr(C, align(16))]
struct IstStack([u8; IST_STACK_SIZE]);
struct CpuTables {
    gdt: [u64; 7],
    tss: TaskStateSegment,
    ist: [IstStack; IST_COUNT],
}
impl CpuTables {
    const fn new() -> Self {
        CpuTables {
            gdt: [0; 7],
            tss: TaskStateSegment { reserved0: 0, rsp: [0; 3], reserved1: 0, ist: [0; 7], reserved2: 0, reserved3: 0, iomap_base: 0 },
            ist: [const { IstStack([0; IST_STACK_SIZE]) }; IST_COUNT],
        }
    }
}
static CPUS: StaticCell<[CpuTables; MAX_CPUS]> = StaticCell::new([const { CpuTables::new() }; MAX_CPUS]);
fn tables() -> *mut CpuTables { CPUS.get() as *mut CpuTables }
const KERNEL_CODE_DESC: u64 = 0x00AF_9A00_0000_FFFF;
const KERNEL_DATA_DESC: u64 = 0x00CF_9200_0000_FFFF;
const USER_DATA_DESC: u64 = 0x00CF_F200_0000_FFFF;
const USER_CODE_DESC: u64 = 0x00AF_FA00_0000_FFFF;
#[repr(C, packed)]
struct DescriptorTablePointer { limit: u16, base: u64 }
/// Заполняет GDT/TSS/IST слота `index` (без загрузки регистров).
fn build(index: usize) {
    // SAFETY: index < MAX_CPUS проверен вызывающим; слот принадлежит этому CPU.
    unsafe {
        let c = &mut *tables().add(index);
        let mut ist = [0u64; 7];
        for (i, slot) in ist.iter_mut().take(IST_COUNT).enumerate() {
            *slot = core::ptr::addr_of!(c.ist[i]) as u64 + IST_STACK_SIZE as u64;
        }
        c.tss.ist = ist;
        c.tss.iomap_base = size_of::<TaskStateSegment>() as u16;
        let tss_base = &c.tss as *const TaskStateSegment as u64;
        let limit = (size_of::<TaskStateSegment>() - 1) as u64;
        let tss_low = (limit & 0xFFFF)
            | ((tss_base & 0xFF_FFFF) << 16)
            | (0x89u64 << 40)
            | (((limit >> 16) & 0xF) << 48)
            | (((tss_base >> 24) & 0xFF) << 56);
        let tss_high = tss_base >> 32;
        c.gdt = [0, KERNEL_CODE_DESC, KERNEL_DATA_DESC, USER_DATA_DESC, USER_CODE_DESC, tss_low, tss_high];
    }
}
/// Загружает GDTR/сегменты/TR слота `index` на ТЕКУЩЕМ процессоре.
fn load(index: usize) {
    // SAFETY: вызывается с запрещёнными прерываниями; после lgdt сразу
    // перезагружаются CS (дальним возвратом) и сегменты данных, затем ltr.
    unsafe {
        let c = &*tables().add(index);
        let pointer = DescriptorTablePointer { limit: (size_of::<[u64; 7]>() - 1) as u16, base: c.gdt.as_ptr() as u64 };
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
            "xor {tmp:e}, {tmp:e}",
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
    }
}
/// BSP: строит и загружает слот 0.
pub fn init() { build(0); load(0); }
/// AP: строит и загружает собственный слот (по APIC ID). Вызывать на AP до привязки GS.
pub fn init_ap(cpu_id: u32) {
    let i = cpu_id as usize;
    if i >= MAX_CPUS { return; }
    build(i); load(i);
}
/// RSP0 текущего процессора (стек ядра текущей задачи).
pub fn set_kernel_stack(top: u64) {
    let i = (percpu::current().cpu_id as usize).min(MAX_CPUS - 1);
    // SAFETY: поле rsp[0] упакованной структуры не выровнено; write_unaligned.
    unsafe {
        let c = &mut *tables().add(i);
        let field = core::ptr::addr_of_mut!(c.tss.rsp) as *mut u64;
        field.write_unaligned(top);
    }
}
/// Диапазон IST-стека `index` (1-based) ТЕКУЩЕГО процессора.
pub fn ist_stack_range(index: u8) -> (u64, u64) {
    let cpu = (percpu::current().cpu_id as usize).min(MAX_CPUS - 1);
    let i = usize::from(index.saturating_sub(1)).min(IST_COUNT - 1);
    // SAFETY: только вычисление адреса внутри статического пула.
    let c = unsafe { &*tables().add(cpu) };
    let bottom = core::ptr::addr_of!(c.ist[i]) as u64;
    (bottom, bottom + IST_STACK_SIZE as u64)
}
/// Текущий селектор TR (самопроверка загрузки TSS).
pub fn current_tr() -> u16 {
    let tr: u16;
    // SAFETY: str только читает регистр.
    unsafe { asm!("str {0:x}", out(reg) tr, options(nomem, nostack, preserves_flags)) };
    tr
}
