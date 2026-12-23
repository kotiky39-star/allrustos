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
// Kernel-side WP9.4 bookkeeping contract; no public C ABI yet.
pub mod module_alloc;
pub mod module_heap;
pub mod net;
pub mod sys;

pub mod cpuset;
pub mod ordinary_stop;
pub mod terminal_stop;
pub mod stop_wait;
pub mod ap_admission;

pub mod pm_sleep_plan;
