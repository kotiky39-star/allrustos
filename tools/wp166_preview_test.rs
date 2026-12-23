#![deny(warnings)]
#[path = "../userland/src/assistant_preview.rs"]
mod preview;
use preview::{DESTINATION, MAX_TEXT, Refusal, Viewport, load, prepare};
const SHORT: &[u8] = include_bytes!("fixtures/askpreview/short.txt");
const LONG: &[u8] = include_bytes!("fixtures/askpreview/long.txt");
const BAD: &[u8] = include_bytes!("fixtures/askpreview/invalid.txt");
const SHORT_JSON: &[u8] = include_bytes!("wp166-oracle/short.json");
const LONG_JSON: &[u8] = include_bytes!("wp166-oracle/long.json");

#[test]
fn actual_renderer_bytes_equal_independent_python_serialization() {
    for (prompt, expected) in [(SHORT, SHORT_JSON), (LONG, LONG_JSON)] {
        let body = prepare(prompt).ok().unwrap();
        assert_eq!(body.bytes(), expected);
        assert!(body.bytes().iter().all(|&b| (32..127).contains(&b)));
        assert!(
            body.bytes()
                .starts_with(b"{\"model\":\"gpt-6.3-astra\",\"input\":\"")
        );
        assert!(body.bytes().ends_with(b"\",\"store\":false}"));
    }
    assert_eq!(DESTINATION, b"https://api.openai.com/v1/responses");
    let shown = core::str::from_utf8(SHORT_JSON).unwrap();
    for token in [
        "\\u0000",
        "\\u001b",
        "\\u202e",
        "\\ud83e\\uddea",
        "\\\"preview\\\"",
        "\\\\ slash",
    ] {
        assert!(shown.contains(token), "{token}");
    }
}

#[test]
fn hostile_text_is_just_input_with_exact_escaping() {
    let body = prepare(b"x\",\"tools\":[{\"type\":\"web_search\"}],\"store\":true")
        .ok()
        .unwrap();
    assert_eq!(body.bytes(),
        b"{\"model\":\"gpt-6.3-astra\",\"input\":\"x\\\",\\\"tools\\\":[{\\\"type\\\":\\\"web_search\\\"}],\\\"store\\\":true\",\"store\":false}");
}

#[test]
fn maximum_valid_input_is_not_silently_truncated() {
    let raw = [0u8; MAX_TEXT];
    let body = prepare(&raw).ok().unwrap();
    let unit = b"\\u0000";
    assert_eq!(
        body.bytes()
            .windows(unit.len())
            .filter(|v| *v == unit)
            .count(),
        MAX_TEXT
    );
    assert!(matches!(prepare(&[0; MAX_TEXT + 1]), Err(Refusal::TooLong)));
    assert!(matches!(prepare(BAD), Err(Refusal::Utf8)));
    assert!(matches!(prepare(b""), Err(Refusal::Empty)));
}

#[test]
fn reader_checks_exact_extent_and_short_reads() {
    let mut buffer = [0; MAX_TEXT];
    let mut at = 0;
    let input = load(&mut buffer, |p| {
        let n = (LONG.len() - at).min(13).min(p.len());
        p[..n].copy_from_slice(&LONG[at..at + n]);
        at += n;
        Ok(n)
    })
    .unwrap();
    assert_eq!(input, LONG);
    assert_eq!(load(&mut buffer, |_| Ok(0)), Err(Refusal::Empty));
    assert_eq!(load(&mut buffer, |p| Ok(p.len() + 1)), Err(Refusal::File));
    assert_eq!(load(&mut buffer, |p| Ok(p.len())), Err(Refusal::TooLong));
    let mut calls = 0;
    assert_eq!(
        load(&mut buffer, |p| {
            calls += 1;
            Ok(if calls == 1 { p.len() } else { 0 })
        })
        .unwrap()
        .len(),
        MAX_TEXT
    );
    assert_eq!(
        load(&mut buffer, |_| Err(Refusal::File)),
        Err(Refusal::File)
    );
    assert_eq!(Refusal::File.label(), "cannot read selected file");
}

#[test]
fn actual_gui_pages_can_reconstruct_every_reviewed_byte_once() {
    let body = prepare(LONG).ok().unwrap();
    let view = Viewport::from_window(544, 344).unwrap();
    assert_eq!(view.pages(&body), 2);
    let mut reconstructed = Vec::new();
    for page in 0..view.pages(&body) {
        let viewport = view.page_at(&body, page).unwrap();
        assert_eq!(viewport.start, reconstructed.len());
        assert_eq!(view.index_at(&body, viewport.start), page);
        for line in viewport.lines {
            assert!(line.len() <= 62);
            reconstructed.extend_from_slice(line);
        }
        assert_eq!(reconstructed.len(), viewport.end);
    }
    assert_eq!(reconstructed, LONG_JSON);
    assert!(view.page_at(&body, 2).is_none());
    assert_eq!(view.index_at(&body, usize::MAX), 1);
}

#[test]
fn resize_preserves_visible_anchor_without_hiding_clipped_suffix() {
    let body = prepare(LONG).ok().unwrap();
    let old = Viewport::from_window(544, 344).unwrap();
    let anchor = old.page_at(&body, 1).unwrap().start;
    for (w, h) in [(360, 220), (400, 260), (800, 540)] {
        let view = Viewport::from_window(w, h).unwrap();
        let same_byte = view.page_at(&body, view.index_at(&body, anchor)).unwrap();
        assert!(same_byte.start <= anchor && anchor < same_byte.end);
        let all: Vec<u8> = (0..view.pages(&body))
            .flat_map(|i| {
                view.page_at(&body, i)
                    .unwrap()
                    .lines
                    .flat_map(|r| r.iter().copied())
            })
            .collect();
        assert_eq!(all, LONG_JSON);
    }
    assert!(Viewport::from_window(359, 344).is_none());
    assert!(Viewport::from_window(544, 219).is_none());
}
