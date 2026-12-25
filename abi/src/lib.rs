//! Общий ABI операционной системы COS.
//!
//! Единственный источник истины для трёх контрактов:
//! * [`boot`] — структура `BootInfo`, которую UEFI-загрузчик передаёт ядру;
//! * [`elf`]  — разбор заголовков ELF64 (используют и загрузчик, и ядро);
//! * [`net`]  — разбор сетевых заголовков ARP/IPv4/UDP;
//! * [`sys`]  — номера системных вызовов, флаги и коды ошибок (ядро <-> userland).
// WP4.3: хост-тесты (`make unit`) собираются со std.
#![cfg_attr(not(test), no_std)]

// WP10.2: окна случайных баз userland (ASLR) и чистая арифметика выбора.
pub mod aslr;
pub mod boot;
// WP16.3: opt-in observation of the GPT volume EFI read kernel.elf from.
pub mod boot_source;
pub mod elf;
// 15.5 строка 10: явный ABI модулей ядра (набор символов; docs/module-abi.md).
pub mod module_abi;
// Kernel-side WP9.4 bookkeeping contract; no public C ABI yet.
pub mod module_alloc;
pub mod module_heap;
// WP9.2: формат `.cos_patch` и безопасный парсер метаданных live-патча.
pub mod patch_meta;
// WP9.3.2: ходок по RBP-цепочке стека для сканера live patch consistency.
pub mod stack_scan;
// WP9.3.4: автомат состояний патча (Absent/Active/Draining) и отказы переходов.
pub mod livepatch_state;
// WP9.7.1: валидация образа ядра для kexec без перехода (kexec --check).
// WP10.3.1: план KASLR — окно базы ядра, slide, энтропия.
pub mod kaslr;
pub mod kexec_check;
// WP9.7.2: план перехода kexec — синтез карты памяти/BootInfo, staging с откатом.
pub mod kexec_plan;
pub mod net;
// Реестр 15.5 строка 9: разбор USB-дескрипторов для xHCI и хост-тестов.
pub mod usb;
pub mod sys;
// WP11.1.3: раскладка статического TLS variant II (PT_TLS, TPOFF/DTPMOD/DTPOFF).
pub mod tls;
// WP11.1.4: учёт ссылок и каскад выгрузки `.so` (dlclose).
pub mod unload;

pub mod cpuset;
pub mod ordinary_stop;
pub mod terminal_stop;
pub mod stop_wait;
pub mod ap_admission;

pub mod pm_sleep_plan;

// WP16.3: narrow read-only GPT structure verification (slot-preview + kernel).
pub mod gpt_geometry;
