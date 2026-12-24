//! WP14.2: хост-тест значков рабочего стола на настоящем kernel/src/icons.rs.
//! Поверхность заменена записывающим стабом: проверяются сами битмапы и
//! подключения (стол/заголовки/лаунчер), а не отрисовка в госте — её
//! покрывает тот же icons::self_test внутри `ktest desktop`.
#![allow(dead_code)]

pub mod gfx {
    /// Стаб Surface: запоминает поставленные пиксели.
    #[derive(Default)]
    pub struct Surface {
        pub pixels: Vec<(usize, usize, u32)>,
    }

    impl Surface {
        pub fn set_pixel(&mut self, x: usize, y: usize, rgb: u32) {
            self.pixels.push((x, y, rgb));
        }
    }
}

#[path = "../kernel/src/icons.rs"]
mod icons;

#[test]
fn used_bitmaps_are_nonempty_and_pairwise_distinct() {
    icons::self_test().unwrap();
    // Каталог используемых значков зафиксирован явно: новый подключённый
    // битмап обязан попасть в USED и в этот список одним изменением.
    let names: Vec<&str> = icons::USED.iter().map(|(name, _)| *name).collect();
    assert_eq!(
        names,
        ["folder", "file", "terminal", "note", "launcher", "brush", "gauge", "gear", "power"]
    );
    for (name, icon) in icons::USED {
        let lit: u32 = icon.iter().map(|row| row.count_ones()).sum();
        assert!(lit > 0, "{name}: empty bitmap");
    }
    for (i, (name, icon)) in icons::USED.iter().enumerate() {
        for (other_name, other) in &icons::USED[i + 1..] {
            assert_ne!(icon, other, "{name} and {other_name} share a silhouette");
        }
    }
}

#[test]
fn desk_kinds_and_titles_map_to_expected_silhouettes() {
    // Стол: файл/каталог/.elf/.txt различимы, .elf — терминал.
    assert!(std::ptr::eq(icons::for_desk_kind(0), &icons::FILE));
    assert!(std::ptr::eq(icons::for_desk_kind(1), &icons::FOLDER));
    assert!(std::ptr::eq(icons::for_desk_kind(2), &icons::TERMINAL));
    assert!(std::ptr::eq(icons::for_desk_kind(3), &icons::NOTE));
    // Лаунчер/панель/заголовки идут через for_title: Files — папка.
    assert!(std::ptr::eq(icons::for_title("files"), &icons::FOLDER));
    assert!(std::ptr::eq(icons::for_title("notes"), &icons::NOTE));
    assert!(std::ptr::eq(icons::for_title("paint"), &icons::BRUSH));
    assert!(std::ptr::eq(icons::for_title("sysinfo"), &icons::GAUGE));
    assert!(std::ptr::eq(icons::for_title("console"), &icons::TERMINAL));
    assert!(std::ptr::eq(icons::for_title("settings"), &icons::GEAR));
    assert!(std::ptr::eq(icons::for_title("shutdown"), &icons::POWER));
    assert!(std::ptr::eq(icons::for_title("no-such-window"), &icons::FILE));
}

#[test]
fn draw_lights_exactly_the_bitmap_pixels() {
    for (name, icon) in icons::USED {
        let mut surface = gfx::Surface::default();
        icons::draw(&mut surface, 3, 5, icon, 0xA0B0C0);
        let lit: u32 = icon.iter().map(|row| row.count_ones()).sum();
        assert_eq!(surface.pixels.len() as u32, lit, "{name}: drawn pixel count");
        assert!(
            surface.pixels.iter().all(|&(x, y, rgb)| (3..19).contains(&x)
                && (5..21).contains(&y)
                && rgb == 0xA0B0C0),
            "{name}: pixel outside the 16x16 cell or wrong color"
        );
    }
}
