//! texttest — 15.5 строка 5 «Текст, ввод и кадры» из ring 3:
//! кириллические имена файлов (FAT LFN: создание/чтение/удаление,
//! регистронезависимый поиск, длинное имя), невалидный UTF-8 в файле и
//! в window_text, окно с кириллическим заголовком и текстом.
//! Файл /docs/bad-utf8.txt намеренно остаётся: смоук откроет его в Notes
//! и удалит из shell.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use userland::open_flags::O_RDONLY;
use userland::{
    Args, create_new_file, create_window, destroy_window, directory, entry, errno, io, println,
    unlink, window_text,
};

entry!(main);

const NAME: &str = "/docs/кириллица-ё.txt";
const NAME_UPPER: &str = "/docs/КИРИЛЛИЦА-Ё.TXT";
const BAD: &str = "/docs/bad-utf8.txt";
/// Валидная кириллица + невалидные байты: файл обязан хранить их как есть.
const BODY: &[u8] = b"\xd0\x9f\xd1\x80\xd0\xb8\xd0\xb2\xd0\xb5\xd1\x82 \xff\xfe\xd0(\n";

fn check(ok: bool, label: &str, failures: &mut u32) {
    if ok {
        println!("  text: {} OK", label);
    } else {
        println!("  text: {} FAIL", label);
        *failures += 1;
    }
}

fn read_exact(path: &str, want: &[u8]) -> bool {
    let Ok(mut file) = io::File::open(path, O_RDONLY) else { return false };
    let mut buf = [0u8; 64];
    let read = file.read_bounded(&mut buf);
    let closed = file.close();
    matches!(read, Ok(n) if &buf[..n] == want) && closed.is_ok()
}

fn main(_args: Args) -> i32 {
    let mut failures = 0u32;
    // Повторный запуск вручную: прошлые артефакты не должны мешать.
    unlink(NAME);
    unlink(BAD);

    // Создание кириллического LFN и чтение обратно байт в байт.
    let created = create_new_file(NAME, BODY);
    check(created == Ok(BODY.len()), "cyrillic LFN create", &mut failures);
    check(read_exact(NAME, BODY), "cyrillic LFN read-back exact bytes", &mut failures);

    // Каталог отдаёт имя точно, без обрезки и замены букв.
    let listed = directory::read_dir("/docs")
        .map(|entries| entries.iter().any(|e| e.name == "кириллица-ё.txt" && !e.is_dir))
        .unwrap_or(false);
    check(listed, "readdir lists cyrillic name exactly", &mut failures);

    // Регистр не важен и для кириллицы: чтение по верхнему регистру,
    // дубликат в другом регистре запрещён.
    check(read_exact(NAME_UPPER, BODY), "uppercase cyrillic lookup", &mut failures);
    let duplicate = create_new_file(NAME_UPPER, b"dup");
    check(
        matches!(duplicate, Err(e) if e.cause == errno::EEXIST && !e.new_name_may_exist),
        "case-variant duplicate refused EEXIST",
        &mut failures,
    );

    // Длинное кириллическое имя: 200 букв + .txt = 204 единицы UTF-16
    // (408 байт) — внутри предела LFN 255, хотя байт больше 255.
    let long = format!("/docs/{}.txt", "я".repeat(200));
    unlink(&long);
    let long_ok = create_new_file(&long, b"long") == Ok(4)
        && read_exact(&long, b"long")
        && unlink(&long) == 0
        && io::File::open(&long, O_RDONLY).is_err();
    check(long_ok, "200-letter cyrillic name create/read/remove", &mut failures);

    // Невалидный UTF-8 в файле для Notes: байты сохраняются как есть.
    let bad_body: &[u8] = b"bad \xff\xd0\x28 utf8 \xe2\x82\n";
    let bad_ok = create_new_file(BAD, bad_body) == Ok(bad_body.len())
        && read_exact(BAD, bad_body);
    check(bad_ok, "invalid utf8 file bytes preserved", &mut failures);

    // Окно: кириллический заголовок и текст рисуются, невалидный UTF-8
    // в window_text отклоняется EINVAL, а не ломает окно/ядро.
    let win = create_window("кириллица", 240, 140, 320, 200);
    let mut window_ok = win >= 0;
    if window_ok {
        let id = win as u64;
        window_ok = window_text(id, 8, 48, "Привет, Ёжик".as_bytes(), 0) == 0
            && window_text(id, 8, 72, b"bad \xff\xd0", 0) == -errno::EINVAL
            && window_text(id, 8, 96, "после ошибки".as_bytes(), 0) == 0
            && destroy_window(id) == 0;
    }
    check(window_ok, "window cyrillic text, invalid utf8 EINVAL", &mut failures);

    // Удаление по имени в верхнем регистре; потом файла нет ни по
    // исходному имени, ни в каталоге.
    let removed = unlink(NAME_UPPER) == 0
        && io::File::open(NAME, O_RDONLY).is_err()
        && directory::read_dir("/docs")
            .map(|entries| entries.iter().all(|e| e.name != "кириллица-ё.txt"))
            .unwrap_or(false);
    check(removed, "cyrillic LFN remove by uppercase, gone", &mut failures);

    if failures == 0 {
        println!("TEXTTEST: ALL OK");
        0
    } else {
        println!("TEXTTEST: {} FAILURES", failures);
        1
    }
}
