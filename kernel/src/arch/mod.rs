//! Архитектурно-зависимый код x86_64.

pub mod cpu;
pub mod exceptions;
pub mod gdt;
pub mod idt;
pub mod percpu;
pub mod port;
pub mod pci;
pub mod ap_trampoline;
