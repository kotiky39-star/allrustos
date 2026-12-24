//! lpsleep.ko — замена спящей демо-цели `lp_demo_wait` для WP9.3
//! (стенд модели согласованности live patch).
//!
//! Старая версия блокируется внутри функции до `livepatch sleep-wake`
//! и возвращает 2x + 1. Эта замена возвращает 2x + 2; с WP9.3.2 она
//! сначала зовёт стендовый экспорт ядра `cos_lp_sleeper_wait`:
//! задача-спящий стенда блокируется внутри замены (её адрес возврата
//! лежит в образе модуля — сканер стеков `livepatch stacks lpsleep`
//! обязан её видеть), любая другая задача проходит сразу, поэтому
//! семантика 9.3.1 «новые вызовы уже идут в новую версию» не ломается.
//! Drain при откате — подэтап 9.3.3. Отдельный модуль, а не запись в
//! lpfix: смоуки WP9.2 не должны зависеть от стенда спящего.
#![no_std]

unsafe extern "C" {
    fn cos_log(ptr: *const u8, len: usize);
    fn cos_lp_sleeper_wait();
}

#[unsafe(no_mangle)]
pub extern "C" fn cos_module_init() -> i32 {
    let text = "lpsleep.ko: hotfix for lp_demo_wait ready (lp_demo_wait_v2: 2x + 2, sleeper bench wait)";
    // SAFETY: экспорт ядра; строка в образе модуля.
    unsafe { cos_log(text.as_ptr(), text.len()) };
    0
}

/// Новая версия `lp_demo_wait(x)`: стендовое ожидание спящего, затем
/// 2x + 2 (для x = 20 → 42). ABI совпадает с оригиналом.
#[unsafe(no_mangle)]
pub extern "C" fn lp_demo_wait_v2(x: u64) -> u64 {
    // SAFETY: экспорт ядра; блокирует только задачу-спящего стенда.
    unsafe { cos_lp_sleeper_wait() };
    x.wrapping_mul(2).wrapping_add(2)
}

// ─── WP9.2: метаданные .cos_patch ──────────────────────────────────────────
// Формат — abi::patch_meta (модуль собирается вне cargo и крейт abi не
// видит, поэтому раскладка продублирована; расхождение ловит парсер ядра
// и tools/stamp_patch.py). build-id до штампа при сборке образа —
// заполнитель "COSBUILD": незаштампованный модуль ядро отвергнет как
// ABI mismatch.
#[repr(C)]
pub struct PatchRecord {
    pub magic: [u8; 8],
    pub version: u32,
    pub record_len: u32,
    pub target: [u8; 56],
    pub replacement: [u8; 56],
    pub sig_hash: u64,
    pub build_id: [u8; 8],
    pub reserved: [u8; 16],
}

const fn name56(s: &str) -> [u8; 56] {
    let mut out = [0u8; 56];
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        out[i] = bytes[i];
        i += 1;
    }
    out
}

const fn record(target: &str, replacement: &str, sig_hash: u64, build_id: [u8; 8]) -> PatchRecord {
    PatchRecord {
        magic: *b"COSPATCH",
        version: 1,
        record_len: 160,
        target: name56(target),
        replacement: name56(replacement),
        sig_hash,
        build_id,
        reserved: [0; 16],
    }
}

/// Хэш сигнатуры: FNV-1a 64 канонической строки
/// `extern "C" fn(u64) -> u64` (abi::patch_meta::sig_hash).
#[unsafe(no_mangle)]
#[unsafe(link_section = ".cos_patch")]
pub static cos_patch_meta: [PatchRecord; 1] = [record(
    "kernel::livepatch::lp_demo_wait",
    "lp_demo_wait_v2",
    0x85bd_66d0_e242_2f46,
    *b"COSBUILD",
)];
