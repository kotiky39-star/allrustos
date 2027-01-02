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
// WP16.5.1: крипто-примитивы будущего TLS (SHA-256/HMAC/HKDF/ChaCha20-Poly1305/X25519).
pub mod crypto;
// WP16.5.3: разбор и валидация цепочки X.509 (подписи 16.5.2, хранилище
// корней и доверенное время — параметры вызывающего, WP16.5.4).
pub mod x509;
// WP16.5.5+16.5.6: TLS 1.3 клиент узкого профиля + record layer (не путать с tls — thread-local).
pub mod tls13;
// WP16.5.7: HTTPS-клиент HTTP/1.1 поверх tls13 (Session только из handshake).
pub mod https;
// WP16.5.4: интерфейсы доверия (бандл корней, доверенное время, энтропия,
// гейт перед TLS); боевых корней/времени в ОС нет — решения Максима.
pub mod trust;
// WP16.5.8a: ChaCha20-CSPRNG с fast key erasure поверх seed ядра
// (RDSEED/RDRAND); энтропию сам не добывает, без seed отказывает.
pub mod csprng;
// WP10.6.3: формат sidecar-базы владельца/mode поверх FAT (строгий разбор, CRC).
pub mod permdb;
pub mod boot;
// WP16.3: opt-in observation of the GPT volume EFI read kernel.elf from.
pub mod boot_source;
// WP16.4: boot-confirmation/rollback state machine (pure policy, two copies).
pub mod boot_control;
pub mod elf;
// 15.5 строка 10: явный ABI модулей ядра (набор символов; docs/module-abi.md).
pub mod module_abi;
// WP10.4: подпись модулей ядра (трейлер .ko, warn/enforce, доверенные ключи).
pub mod module_sig;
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
// WP16.2: signed release package verification (Ed25519, key rotation /
// revocation, anti-downgrade) for release-verify and WP16.3 stage-ab.
pub mod release;
// WP16.3: stage-control record (two CRC/generation copies in QAH-BOOTCTRL
// partition) written by stage-ab; WP16.4 boot_control is the trial/confirm
// state machine. Unifying the two records is the WP16.3/16.4 integration step.
pub mod stage_control;
// WP16.8: конвейер «просьба -> проверенное обновление» (манифест запроса
// внешней сборки, привязка diff/ревизия/артефакт, блокировки, показ и
// отдельное подтверждение; подпись только проверка WP16.2).
pub mod update_pipeline;
