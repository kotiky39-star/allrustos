//! lpfix.ko — «горячее исправление» для WP3.2: модуль поставляет новую
//! версию функции ядра `lp_demo_answer`, а `livepatch apply` переключает на неё
//! вызовы без перезагрузки. Модуль лежит далеко от `.text` ядра (вне ±2 ГиБ),
//! поэтому переход идёт через thunk в ядре. Пока патч активен, модуль закреплён
//! и `rmmod` отвечает EBUSY.
//!
//! WP9.2: `.cos_patch` описывает оба патча (цель, замена, хэш сигнатуры,
//! build-id штампуется при сборке образа); `livepatch apply lpfix` берёт
//! цели из метаданных, ядро сверяет сигнатуры с реестром и build-id со
//! сборкой до изменения кода.
#![no_std]

unsafe extern "C" {
    fn cos_log(ptr: *const u8, len: usize);
}

#[unsafe(no_mangle)]
pub extern "C" fn cos_module_init() -> i32 {
    let text = "lpfix.ko: hotfix for lp_demo_answer ready (lp_demo_answer_v2: 3x)";
    // SAFETY: экспорт ядра; строка в образе модуля.
    unsafe { cos_log(text.as_ptr(), text.len()) };
    0
}

/// Новая версия `lp_demo_answer(x)`: 3x (для x = 20 → 60). ABI совпадает с оригиналом.
#[unsafe(no_mangle)]
pub extern "C" fn lp_demo_answer_v2(x: u64) -> u64 {
    x.wrapping_mul(3)
}

/// WP9.1: замена `mouse::sensitivity() -> u32` (та же сигнатура `extern "C"`):
/// смоук патчит функцию вне демо-цели и проверяет вывод `mouse` (250%).
#[unsafe(no_mangle)]
pub extern "C" fn lp_mouse_sensitivity_v2() -> u32 {
    250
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

/// Хэши сигнатур: FNV-1a 64 канонических строк (abi::patch_meta::sig_hash):
/// `extern "C" fn(u64) -> u64` и `extern "C" fn() -> u32`.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".cos_patch")]
pub static cos_patch_meta: [PatchRecord; 2] = [
    record(
        "kernel::livepatch::lp_demo_answer",
        "lp_demo_answer_v2",
        0x85bd_66d0_e242_2f46,
        *b"COSBUILD",
    ),
    record(
        "kernel::mouse::sensitivity",
        "lp_mouse_sensitivity_v2",
        0x1f2e_1576_7fad_b244,
        *b"COSBUILD",
    ),
];
