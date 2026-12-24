//! WP13.1: разбор LoadOptions для Live/RAM.
use abi::boot::live_ram_requested;

fn utf16(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

#[test]
fn token_alone_and_among_options() {
    assert!(live_ram_requested(&utf16("qah.live=1")));
    assert!(live_ram_requested(&utf16("qah.live=1\0")));
    assert!(live_ram_requested(&utf16("console=serial qah.live=1 quiet")));
    assert!(live_ram_requested(&utf16("quiet;qah.live=1")));
}

#[test]
fn absent_or_lookalike_tokens_do_not_enable() {
    assert!(!live_ram_requested(&[]));
    assert!(!live_ram_requested(&utf16("")));
    assert!(!live_ram_requested(&utf16("quiet")));
    assert!(!live_ram_requested(&utf16("qah.live=0")));
    assert!(!live_ram_requested(&utf16("qah.live=10")));
    assert!(!live_ram_requested(&utf16("xqah.live=1")));
    assert!(!live_ram_requested(&utf16("\\EFI\\BOOT\\BOOTX64.EFI")));
}
