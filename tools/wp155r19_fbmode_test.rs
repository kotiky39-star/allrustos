//! 15.5 строки 19-22: хост-тест парсера запрошенного видеорежима
//! (`qah.fb=ШxВ` в LoadOptions и содержимое маркера `\QAH-FB`).
extern crate abi;

use abi::boot::{fb_mode_requested, parse_fb_mode_bytes};

fn utf16(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

#[test]
fn marker_bytes() {
    assert_eq!(parse_fb_mode_bytes(b"1280x720"), Some((1280, 720)));
    assert_eq!(parse_fb_mode_bytes(b" 1920x1080\n"), Some((1920, 1080)));
    assert_eq!(parse_fb_mode_bytes(b"640x480"), Some((640, 480)));
    assert_eq!(parse_fb_mode_bytes(b"3840x2160"), Some((3840, 2160)));
    // Мусор и выход за диапазон — не режим, stub останется на прежнем.
    assert_eq!(parse_fb_mode_bytes(b""), None);
    assert_eq!(parse_fb_mode_bytes(b"1280"), None);
    assert_eq!(parse_fb_mode_bytes(b"1280x"), None);
    assert_eq!(parse_fb_mode_bytes(b"x720"), None);
    assert_eq!(parse_fb_mode_bytes(b"1280X720"), None);
    assert_eq!(parse_fb_mode_bytes(b"1280x720junk"), None);
    assert_eq!(parse_fb_mode_bytes(b"639x720"), None);
    assert_eq!(parse_fb_mode_bytes(b"1280x479"), None);
    assert_eq!(parse_fb_mode_bytes(b"3841x720"), None);
    assert_eq!(parse_fb_mode_bytes(b"99999999999x720"), None);
    assert_eq!(parse_fb_mode_bytes(b"-1280x720"), None);
}

#[test]
fn load_options_token() {
    assert_eq!(fb_mode_requested(&utf16("qah.fb=1280x720")), Some((1280, 720)));
    assert_eq!(
        fb_mode_requested(&utf16("qah.live=1 qah.fb=800x600;quiet")),
        Some((800, 600))
    );
    assert_eq!(fb_mode_requested(&utf16("qah.live=1")), None);
    // Не отдельное слово — не токен.
    assert_eq!(fb_mode_requested(&utf16("xqah.fb=1280x720")), None);
    assert_eq!(fb_mode_requested(&utf16("qah.fb=1280x720x")), None);
    assert_eq!(fb_mode_requested(&utf16("qah.fb=12x12")), None);
    // Невалидный первый токен не блокирует валидный второй.
    assert_eq!(
        fb_mode_requested(&utf16("qah.fb=12x12 qah.fb=1024x768")),
        Some((1024, 768))
    );
    assert_eq!(fb_mode_requested(&[]), None);
}
