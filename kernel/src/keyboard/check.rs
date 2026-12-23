//! Самотест ввода для ktest input и ktest all. Использует собственные
//! декодеры, не читает очередь пользователя и не меняет его раскладку.

use super::{
    Key,
    decode::Decoder,
    line::{ShellLine, tty_key},
};
use alloc::string::String;

pub fn self_test() -> Result<(), &'static str> {
    let mut keys = Decoder::new();
    let mut shell = ShellLine::default();
    let mut tty = String::new();
    let mut window = String::new();
    // Alt+Shift, Shift+G, H B D T N, Alt+Shift, латинская точка.
    for byte in [
        0x38, 0x2a, 0xaa, 0xb8, 0x2a, 0x22, 0xa2, 0xaa, 0x23, 0xa3, 0x30, 0xb0, 0x20, 0xa0, 0x14,
        0x94, 0x31, 0xb1, 0x38, 0x2a, 0xaa, 0xb8, 0x34, 0xb4, 0x1c,
    ] {
        let Some(event) = keys.decode(byte) else {
            continue;
        };
        if let Some(c) = abi::sys::key_text(event.packed()) {
            window.push(c);
        }
        if event.pressed {
            shell.edit(event.key, |_| {});
            if tty_key(&mut tty, event.key, |_| {}) != (event.key == Key::Enter) {
                return Err("tty line completion");
            }
        }
    }
    if shell.text() != "Привет."
        || tty != "Привет.\n"
        || window != "Привет."
        || keys.layout() != "EN"
    {
        return Err("EN/RU input: shell, tty, EV_KEY");
    }
    Ok(())
}
