//! lpbad.ko — негативный модуль WP9.2: метаданные заявляют для
//! `lp_demo_answer` чужую сигнатуру `extern "C" fn(u32) -> u32` вместо
//! `extern "C" fn(u64) -> u64`. Build-id штампуется как у lpfix, поэтому
//! отказ доказывает именно проверку сигнатуры: `livepatch apply lpbad`
//! → `livepatch: ABI mismatch`, код цели не изменён, модуль не закреплён.
#![no_std]

unsafe extern "C" {
    fn cos_log(ptr: *const u8, len: usize);
}

#[unsafe(no_mangle)]
pub extern "C" fn cos_module_init() -> i32 {
    let text = "lpbad.ko: patch with wrong signature ready (must be refused)";
    // SAFETY: экспорт ядра; строка в образе модуля.
    unsafe { cos_log(text.as_ptr(), text.len()) };
    0
}

/// Замена с чужой сигнатурой: ядро обязано отказаться до её применения.
#[unsafe(no_mangle)]
pub extern "C" fn lp_demo_answer_bad(x: u32) -> u32 {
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

/// Хэш заявленной (чужой) сигнатуры `extern "C" fn(u32) -> u32`.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".cos_patch")]
pub static cos_patch_meta: [PatchRecord; 1] = [record(
    "kernel::livepatch::lp_demo_answer",
    "lp_demo_answer_bad",
    0x3bfa_3ca3_9028_5e62,
    *b"COSBUILD",
)];
