//! Проверка штатных декодеров, редакторов и FAT через make unit.
//! Не запускает ВМ. Каждое чтение с диска идёт после нового монтирования.

extern crate alloc;
#[path = "../kernel/src/keyboard/decode.rs"]
mod decode;
use decode::{Decoder, Key, KeyEvent, SerialDecoder};
#[path = "../kernel/src/keyboard/check.rs"]
mod check;
#[path = "../kernel/src/environment.rs"]
pub mod environment;
#[path = "../kernel/src/font.rs"]
pub mod font;
#[path = "../kernel/src/keyboard/line.rs"]
mod line;
#[path = "../userland/src/bin/notes/input.rs"]
mod notes;
#[path = "../kernel/src/shell_syntax.rs"]
mod shell_syntax;
#[path = "../kernel/src/syscall/user_files.rs"]
mod user_files;
#[path = "../kernel/src/console/utf8.rs"]
mod utf8;

use abi::sys::{EV_KEY, key_text};
use line::{ShellLine, tty_key};
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::process::Command;

fn feed(kb: &mut Decoder, codes: &[u8]) -> Vec<KeyEvent> {
    codes.iter().filter_map(|&code| kb.decode(code)).collect()
}

fn press(kb: &mut Decoder, scan: u8) -> KeyEvent {
    let event = kb.decode(scan).unwrap();
    let release = kb.decode(scan | 0x80).unwrap();
    assert!(event.pressed && !release.pressed);
    assert_eq!(key_text(release.packed()), None);
    event
}

fn toggle(kb: &mut Decoder) {
    feed(kb, &[0x38, 0x2a, 0xaa, 0xb8]);
}

#[test]
fn kernel_input_self_test() {
    check::self_test().unwrap();
}

#[test]
fn both_sides_both_orders_no_repeat_or_fake_printscreen_shift() {
    let mut kb = Decoder::new();
    assert_eq!(kb.layout(), "EN");
    feed(
        &mut kb,
        &[0x38, 0xe0, 0x2a, 0xe0, 0x37, 0xe0, 0xb7, 0xe0, 0xaa],
    );
    assert_eq!(kb.layout(), "EN");
    feed(&mut kb, &[0x2a, 0x2a, 0x38, 0x36, 0xaa, 0xb6, 0xb8]);
    assert_eq!(kb.layout(), "RU");
    feed(&mut kb, &[0x36, 0xe0, 0x38, 0xe0, 0xb8, 0xb6]);
    assert_eq!(kb.layout(), "EN");
    kb.decode(0x1d);
    toggle(&mut kb);
    kb.decode(0x9d);
    assert_eq!(kb.layout(), "EN");
    assert_eq!(press(&mut kb, 0x10).key, Key::Char('q'));
    assert_eq!(press(&mut kb, 0x47).key, Key::Char('7'));
    assert_eq!(feed(&mut kb, &[0xe0, 0x47])[0].key, Key::Home);
    assert_eq!(feed(&mut kb, &[0x38, 0x0f, 0x8f, 0xb8])[1].key, Key::Tab);
}

#[test]
fn full_alphabet_punctuation_and_caps_have_real_glyphs() {
    let mut kb = Decoder::new();
    toggle(&mut kb);
    let letters = [0x29]
        .into_iter()
        .chain(0x10..=0x1b)
        .chain(0x1e..=0x28)
        .chain(0x2c..=0x34);
    for (caps, shift) in [(false, false), (false, true), (true, false), (true, true)] {
        if shift {
            kb.decode(0x2a);
        }
        let text: String = letters
            .clone()
            .map(|scan| {
                let event = press(&mut kb, scan);
                let c = key_text(event.packed()).unwrap();
                assert_eq!(event.key, Key::Char(c));
                assert_ne!(font::glyph_char(c), &font::UNKNOWN_GLYPH);
                assert_ne!(font::glyph_char(c), &[0; 16]);
                c
            })
            .collect();
        assert_eq!(
            text,
            if caps ^ shift {
                "ЁЙЦУКЕНГШЩЗХЪФЫВАПРОЛДЖЭЯЧСМИТЬБЮ"
            } else {
                "ёйцукенгшщзхъфывапролджэячсмитьбю"
            }
        );
        let punctuation: String = (2..=13)
            .chain([0x2b, 0x35])
            .map(|scan| key_text(press(&mut kb, scan).packed()).unwrap())
            .collect();
        assert_eq!(
            punctuation,
            if shift {
                "!\"№;%:?*()_+/,"
            } else {
                "1234567890-=\\."
            }
        );
        if shift {
            kb.decode(0xaa);
        }
        if !caps && shift {
            press(&mut kb, 0x3a);
        }
    }
    assert_ne!(font::glyph_char('№'), &font::UNKNOWN_GLYPH);
    font::self_test().unwrap();
}

#[test]
fn shortcuts_keep_their_ascii_contract_in_both_layouts() {
    let mut kb = Decoder::new();
    assert_eq!(
        press(&mut kb, 0x1e).packed(),
        (EV_KEY << 56) | (0x1e << 16) | 0x161
    );
    for _ in 0..2 {
        kb.decode(0x1d);
        for (code, expected) in [
            (0x2e, 3u8),
            (0x1f, 19),
            (0x18, 15),
            (0x2f, 22),
            (0x16, 21),
            (0x20, 4),
        ] {
            let pressed = press(&mut kb, code);
            assert_eq!(pressed.key, Key::Char(expected as char));
            assert_eq!(pressed.packed() & 0xfff, 0x300 | u64::from(expected));
            assert_eq!(key_text(pressed.packed()), None);
        }
        kb.decode(0x9d);
        toggle(&mut kb);
    }
    let base = (EV_KEY << 56) | 0x100;
    for malformed in [
        0x80,
        0x7f,
        0xd800 << 32,
        0x110000 << 32,
        (0x451 << 32) | 65,
        65 << 32,
    ] {
        assert_eq!(key_text(base | malformed), None);
    }
    assert_eq!(key_text((1 << 56) | 0x141), None);
}

#[test]
fn serial_stream_resynchronizes_without_losing_control_keys() {
    let mut serial = SerialDecoder::new();
    let mut keys = Vec::new();
    for b in "аЁ№🍏".bytes().chain([
        0xd1, 0x1b, b'[', b'D', 0x1b, b'[', b'3', b'~', 0xf0, 0x90, 0x03, 0xff, 0x1b, b'a', 0xd0,
        0xd1, 0x91, 13,
    ]) {
        keys.extend(serial.push(b).into_iter().flatten().map(|x| x.key));
    }
    assert_eq!(
        keys,
        [
            Key::Char('а'),
            Key::Char('Ё'),
            Key::Char('№'),
            Key::Char('🍏'),
            Key::Left,
            Key::Delete,
            Key::Char('\x03'),
            Key::Escape,
            Key::Char('a'),
            Key::Char('ё'),
            Key::Enter
        ]
    );
}

#[test]
fn shell_edits_and_echo_use_scalar_columns_and_byte_capacity() {
    let mut s = ShellLine::default();
    let mut log = String::new();
    s.insert("AБВ", |_| {});
    s.edit(Key::Left, |_| {});
    s.edit(Key::Char('№'), |f| log.write_fmt(f).unwrap());
    assert_eq!(s.before(), "AБ№");
    assert_eq!(log, "№В\x1b[1D");
    s.edit(Key::Backspace, |_| {});
    s.edit(Key::Home, |_| {});
    s.edit(Key::Right, |_| {});
    s.edit(Key::Delete, |_| {});
    assert_eq!(s.text(), "AВ");
    s.edit(Key::Char('\x15'), |_| {});
    assert_eq!(s.before(), "");
    log.clear();
    s.redraw(|f| log.write_fmt(f).unwrap());
    assert_eq!(log, "В\x1b[1D");
    s.edit(Key::End, |_| {});
    s.replace("ёж", |_| {});
    s.edit(Key::Left, |_| {});
    s.replace("Б", |_| {});
    assert_eq!(s.before(), "Б");
    assert_eq!(line::common_prefix("задача", "забота"), "за");
    assert_eq!(line::common_prefix("а", "б"), "");
    s.replace(&"x".repeat(199), |_| {});
    s.edit(Key::Char('ё'), |_| panic!("нет места"));
    s.edit(Key::Char('y'), |_| {});
    assert_eq!(s.finish(), format!("{}y", "x".repeat(199)));
}

#[test]
fn tty_never_echoes_a_partial_character_and_counts_newline() {
    let mut t = String::new();
    let mut echo = Vec::new();
    for key in [
        Key::Char('ё'),
        Key::Char('Я'),
        Key::Backspace,
        Key::Char('№'),
        Key::Char('\x04'),
        Key::Char('\x15'),
    ] {
        assert!(!tty_key(&mut t, key, |b| echo.extend_from_slice(b)));
    }
    assert_eq!(echo, "ёЯ\x08 \x08№\x08 \x08\x08 \x08".as_bytes());
    assert!(tty_key(&mut t, Key::Char('\x04'), |_| {}));
    for _ in 0..511 {
        tty_key(&mut t, Key::Char('я'), |_| {});
    }
    tty_key(&mut t, Key::Char('ё'), |_| {
        panic!("на половину буквы эха нет")
    });
    tty_key(&mut t, Key::Char('!'), |_| {});
    assert!(tty_key(&mut t, Key::Enter, |_| {}));
    assert_eq!(t, format!("{}!\n", "я".repeat(511)));
    assert_eq!(t.len(), line::TTY_BYTES);
}

#[test]
fn notes_limits_keep_the_selection_and_filename_intact() {
    let mut data = *b"1234";
    assert!(notes::replace(&mut data, 4, (1, 2), "ё".as_bytes()).is_none());
    assert_eq!(&data, b"1234");
    assert_eq!(
        notes::replace(&mut data, 4, (1, 3), "ё".as_bytes()),
        Some((4, 3))
    );
    assert_eq!(&data, "1ё4".as_bytes());
    let mut dialog = notes::Dialog::new(notes::Mode::Open);
    assert!(dialog.mode == notes::Mode::Open);
    assert_eq!(dialog.path(), None);
    for c in "/папка/ёжЯ".chars() {
        dialog.push(c);
    }
    dialog.backspace();
    assert_eq!(dialog.visible(2), "ёж");
    assert_eq!(dialog.visible(0), "");
    assert_eq!(dialog.path().as_deref(), Some("/папка/ёж"));
    for _ in 0..1024 {
        dialog.push('я');
    }
    assert!(dialog.path().is_none());
}

#[test]
fn notes_paste_is_one_complete_edit_or_no_edit() {
    let mut doc = *b"1234";
    let tmp = "Ёж!".as_bytes();
    for count in [-1, 1, 3, 5, 6, i64::MAX] {
        assert!(notes::paste_text(tmp, count).is_err());
    }
    assert!(notes::paste_text(b"x\0yz", 3).is_err());
    assert_eq!(notes::paste_text(tmp, 0), Ok(&b""[..]));
    assert_eq!(notes::paste_text(b"a\nb\t!", 4), Ok(&b"a\nb\t"[..]));
    let text = notes::paste_text(tmp, 4).unwrap();
    assert_eq!(notes::replace(&mut doc, 4, (1, 4), text), None);
    assert_eq!(&doc, b"1234");
    assert_eq!(notes::replace(&mut doc, 4, (0, 4), text), Some((4, 4)));
    assert_eq!(&doc, "Ёж".as_bytes());
}

struct Image(File);

impl fat::BlockDevice for Image {
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; fat::SECTOR_SIZE]) -> fat::Result<()> {
        self.0
            .seek(SeekFrom::Start(lba * fat::SECTOR_SIZE as u64))
            .map_err(|_| fat::FatError::Io)?;
        self.0.read_exact(buf).map_err(|_| fat::FatError::Io)
    }
    fn write_sector(&mut self, lba: u64, buf: &[u8; fat::SECTOR_SIZE]) -> fat::Result<()> {
        self.0
            .seek(SeekFrom::Start(lba * fat::SECTOR_SIZE as u64))
            .map_err(|_| fat::FatError::Io)?;
        self.0.write_all(buf).map_err(|_| fat::FatError::Io)
    }
}

#[test]
fn ps2_notes_fat_remount_shell_cat() {
    // Физические клавиши: Alt+Shift, Shift+G H B D T N, запятая, пробел, Ё Ж !.
    let mut keys = Decoder::new();
    toggle(&mut keys);
    let mut bytes = [0; 128];
    let mut used = 0;
    for (shift, scan) in [
        (true, 0x22),
        (false, 0x23),
        (false, 0x30),
        (false, 0x20),
        (false, 0x14),
        (false, 0x31),
        (true, 0x35),
        (false, 0x39),
        (true, 0x29),
        (false, 0x27),
        (true, 0x02),
    ] {
        if shift {
            keys.decode(0x2a);
        }
        let ch = key_text(press(&mut keys, scan).packed()).unwrap();
        if shift {
            keys.decode(0xaa);
        }
        let mut encoded = [0; 4];
        let raw = ch.encode_utf8(&mut encoded).as_bytes();
        (used, _) = notes::replace(&mut bytes, used, (used, used), raw).unwrap();
    }
    assert_eq!(&bytes[..used], "Привет, Ёж!".as_bytes());
    let mut filename = notes::Dialog::new(notes::Mode::Save);
    let mut cat = ShellLine::default();
    let mut serial = SerialDecoder::new();
    for b in b"cat /docs/" {
        for event in serial.push(*b).into_iter().flatten() {
            cat.edit(event.key, |_| {});
        }
    }
    for scan in [0x31, 0x14, 0x2e, 0x31, 0x34, 0x14, 0x2d, 0x14] {
        if scan == 0x34 {
            toggle(&mut keys);
        }
        let event = press(&mut keys, scan);
        filename.push(key_text(event.packed()).unwrap());
        cat.edit(event.key, |_| {});
    }
    let path = filename.path().unwrap();
    assert_eq!(path, "/docs/тест.txt");
    let shell_syntax::Command::Simple {
        argv,
        redirect: None,
        background: false,
    } = shell_syntax::parse(&cat.finish(), &None).unwrap()
    else {
        panic!("команда cat");
    };
    assert_eq!(argv, ["cat", "/docs/тест.txt"]);
    remount(
        "wp122",
        |fs| {
            fs.mkdir_p("/docs").unwrap();
            fs.write_all(&path, &bytes[..used]).unwrap();
        },
        |fs| {
            let entry = fs.lookup(&argv[1]).unwrap();
            assert_eq!(entry.name, "тест.txt");
            assert_eq!(fs.read_all(&entry).unwrap(), "Привет, Ёж!".as_bytes());
        },
    );
}

#[test]
fn files_and_quoted_shell_paths_reopen_distinct_long_names() {
    // Одинаковое начало длиннее прежней 64-байтной ячейки Files.
    let prefix = "ю".repeat(38);
    let paths = [
        format!("/docs/{prefix}  Ёж 1.TxT"),
        format!("/docs/{prefix}  Ёж 2.txt"),
    ];
    remount(
        "wp114",
        |fs| {
            fs.mkdir_p("/docs").unwrap();
            for i in 0..130 {
                fs.write_all(&format!("/docs/file{i}.txt"), b"").unwrap();
            }
            for (i, path) in paths.iter().enumerate() {
                fs.write_all(path, &[i as u8; 2048]).unwrap();
            }
        },
        |fs| {
            let docs = fs.lookup("/docs").unwrap();
            let entries = fs.read_dir(&docs).unwrap();
            assert_eq!(entries.len(), 132);
            let mut rows = vec![0; abi::sys::READDIR_MAX];
            let n = user_files::listing(
                entries
                    .iter()
                    .map(|e| (e.is_dir(), e.size, e.name.as_str())),
                &mut rows,
                true,
            )
            .unwrap();
            let mut listing = core::str::from_utf8(&rows[..n]).unwrap().lines().skip(130);
            for (i, path) in paths.iter().enumerate() {
                let name = listing.next().unwrap().strip_prefix("F\t2048\t").unwrap();
                let argv =
                    user_files::arguments("notes".into(), format!("/docs/{name}"), true).unwrap();
                assert_eq!(argv, ["notes", path]);
                let cmd = format!("notes \"{path}\"");
                let shell_syntax::Command::Simple {
                    argv: quoted,
                    redirect: None,
                    background: false,
                } = shell_syntax::parse(&cmd, &None).unwrap()
                else {
                    panic!("ожидалась простая команда notes");
                };
                assert_eq!(argv, quoted);
                let file = fs.lookup(&argv[1]).unwrap();
                assert_eq!(fs.read_all(&file).unwrap(), [i as u8; 2048]);
            }
            assert!(listing.next().is_none());
        },
    );
}

fn remount(
    tag: &str,
    write: impl Fn(&mut fat::FatFs<Image>),
    verify: impl Fn(&mut fat::FatFs<Image>),
) {
    let dir = std::env::temp_dir().join(format!("cos-{tag}-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    for (bits, kib) in [("16", "16384"), ("32", "65536")] {
        let image = dir.join(format!("case-{bits}.img"));
        let formatted = Command::new("mkfs.fat")
            .args(["-F", bits, "-C"])
            .arg(&image)
            .arg(kib)
            .output()
            .unwrap();
        assert!(formatted.status.success(), "{formatted:?}");
        {
            let disk = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&image)
                .unwrap();
            let mut fs = fat::FatFs::mount(Image(disk)).unwrap();
            write(&mut fs);
            fs.sync().unwrap();
            fs.device().0.sync_all().unwrap();
        }
        {
            let mut fs = fat::FatFs::mount(Image(File::open(&image).unwrap())).unwrap();
            verify(&mut fs);
        }
        std::fs::remove_file(image).unwrap();
    }
    std::fs::remove_dir(dir).unwrap();
}
