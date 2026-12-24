//! lpstale.ko — негативный модуль WP9.2: верная цель и сигнатура, но
//! build-id чужой сборки (Makefile его НЕ штампует). `livepatch apply
//! lpstale` → `livepatch: ABI mismatch` (build-id), код не изменён,
//! модуль не закреплён.
#![no_std]

unsafe extern "C" {
    fn cos_log(ptr: *const u8, len: usize);
}

#[unsafe(no_mangle)]
pub extern "C" fn cos_module_init() -> i32 {
    let text = "lpstale.ko: patch for another kernel build ready (must be refused)";
    // SAFETY: экспорт ядра; строка в образе модуля.
    unsafe { cos_log(text.as_ptr(), text.len()) };
    0
}

/// Верная замена `lp_demo_answer(x)`: 3x — но под чужую сборку ядра.
#[unsafe(no_mangle)]
pub extern "C" fn lp_demo_answer_stale(x: u64) -> u64 {
    x.wrapping_mul(3)
}


// ─── WP9.2: метаданные .cos_patch ──────────────────────────────────────────
// Формат — abi::patch_meta (модуль собирается вне cargo и крейт abi не
// видит, поэтому раскладка продублирована; расхождение ловит парсер ядра
// и tools/stamp_patch.py). Секция orphan, но rust-lld кладёт её в R
// PT_LOAD (проверено readelf), а символ cos_patch_meta даёт ядру адрес и
// размер массива. build-id до штампа при сборке образа — заполнитель
// "COSBUILD": незаштампованный модуль ядро отвергнет как ABI mismatch.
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

/// Верный хэш `extern "C" fn(u64) -> u64`, чужой build-id (не штампуется).
#[unsafe(no_mangle)]
#[unsafe(link_section = ".cos_patch")]
pub static cos_patch_meta: [PatchRecord; 1] = [record(
    "kernel::livepatch::lp_demo_answer",
    "lp_demo_answer_stale",
    0x85bd_66d0_e242_2f46,
    [0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef],
)];
