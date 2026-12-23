//! Общий ABI операционной системы COS.
//!
//! Единственный источник истины для трёх контрактов:
//! * [`boot`] — структура `BootInfo`, которую UEFI-загрузчик передаёт ядру;
//! * [`elf`]  — разбор заголовков ELF64 (используют и загрузчик, и ядро);
//! * [`net`]  — разбор сетевых заголовков ARP/IPv4/UDP;
//! * [`sys`]  — номера системных вызовов, флаги и коды ошибок (ядро <-> userland).
// WP4.3: хост-тесты (`make unit`) собираются со std.
#![cfg_attr(not(test), no_std)]

pub mod boot;
pub mod elf;
pub mod net;
pub mod sys;

// WP13.2: passive USB configuration descriptor formats.
pub mod usb;

// WP13.2: passive xHCI ring geometry and ownership bookkeeping.
pub mod xhci_ring;

// WP13.2: passive xHCI capability image and numeric configuration plan.
pub mod xhci_config;
