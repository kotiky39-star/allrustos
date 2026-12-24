//! Сквозная проверка от записей VFS до выбора пути в Files.
use crate::{
    STATE, directory, errno,
    io::Error,
    user_files,
    view::{Target, View, label},
};
use abi::sys::{MAX_PATH_BYTES, READDIR_MAX};

fn set_dir(path: &str, entries: Vec<(bool, u32, String)>) {
    STATE.with_borrow_mut(|s| {
        s.dirs.insert(path.to_owned(), entries);
    });
}

#[test]
fn old_and_new_abi_preserve_their_argument_rules() {
    fn args(s: &str, single: bool) -> Result<Vec<String>, i64> {
        user_files::arguments("notes".into(), s.into(), single)
    }
    let path = "/docs/Ёж  тест &.TxT";
    assert_eq!(args(path, true).unwrap(), ["notes", path]);
    assert_eq!(args("", true).unwrap(), ["notes", ""]);
    assert_eq!(args("abc\0def", true), Err(errno::EINVAL));
    assert_eq!(
        args("--wp113-child", false).unwrap(),
        ["notes", "--wp113-child"]
    );
    assert_eq!(args("  a\tb   c", false).unwrap(), ["notes", "a", "b", "c"]);
    assert_eq!(args("", false).unwrap(), ["notes"]);
}

#[test]
fn complete_readdir_refuses_a_cut_record_but_legacy_returns_the_prefix() {
    let rows = [(true, 0, "a"), (false, u32::MAX, "Ёж.txt")];
    let expected = "D\t0\ta\nF\t4294967295\tЁж.txt\n";
    for cap in 0..=expected.len() {
        let mut buf = vec![0; cap];
        let result = user_files::listing(rows.into_iter(), &mut buf, true);
        let full = cap == expected.len();
        assert_eq!(result, if full { Ok(cap) } else { Err(errno::EFBIG) });
        let n = user_files::listing(rows.into_iter(), &mut buf, false).unwrap();
        assert_eq!(
            n,
            if full {
                cap
            } else if cap >= 6 {
                6
            } else {
                0
            }
        );
        assert_eq!(&buf[..n], &expected.as_bytes()[..n]);
    }
    for bad in ["a\tb", "a\nb", "a\rb", "a\0b"] {
        let mut buf = [0; 128];
        assert_eq!(
            user_files::listing([(false, 0, bad)].into_iter(), &mut buf, true),
            Err(errno::EINVAL)
        );
    }
}

#[test]
fn long_paths_have_no_silent_prefix_aliases() {
    let prefix = "ю".repeat(38);
    let name = format!("{prefix}  Ёж 1.TxT");
    let other = format!("{prefix}  Ёж 2.txt");
    let dir = format!("/{}/{}", "я".repeat(69), "ю".repeat(76));
    let mut list = (0..160)
        .map(|i| (false, i, format!("строка {i}.dat")))
        .collect::<Vec<_>>();
    list.push((false, 124, name.clone()));
    list.push((false, 125, other.clone()));
    set_dir(&dir, list.clone());
    let mut view = View::load(&dir).unwrap();
    assert_eq!(view.entries.len(), 162);
    view.select(usize::MAX, 10);
    assert_eq!((view.selected, view.top), (161, 152));
    assert_eq!(
        view.target(),
        Ok(Some(Target::Notes(format!("{dir}/{other}"))))
    );
    view.select(160, 10);
    let selected = format!("{dir}/{name}");
    assert_eq!(view.target(), Ok(Some(Target::Notes(selected.clone()))));
    list.reverse();
    set_dir(&dir, list);
    view.refresh(10).unwrap();
    assert_eq!((view.selected, view.top), (1, 1));
    assert_eq!(view.target(), Ok(Some(Target::Notes(selected))));
    assert_eq!(view.entries[1].size, 124);
    assert_eq!(label(&name, 20).chars().count(), 20);
    assert!(label(&name, 20).ends_with("1.TxT"));
    for cols in 0..=name.chars().count() + 2 {
        assert_eq!(
            label(&name, cols).chars().count(),
            cols.min(name.chars().count())
        );
    }
}

#[test]
fn refresh_and_up_errors_keep_the_old_location_and_selection() {
    set_dir(
        "/папка",
        vec![(false, 1, "readme".into()), (false, 2, "demo.ELF".into())],
    );
    let mut view = View::load("//a/.././папка/").unwrap();
    assert_eq!(view.cwd, "/папка");
    assert_eq!(view.target(), Ok(None));
    view.select(1, 1);
    let expected = Target::Program("/папка/demo.ELF".into());
    assert_eq!(view.up(2), Err(Error::Os(errno::ENOENT)));
    assert_eq!(view.cwd, "/папка");
    assert_eq!((view.selected, view.top), (1, 1));
    set_dir("/папка", vec![(false, 123, "a".repeat(225)); 300]);
    assert_eq!(view.refresh(2), Err(Error::Os(errno::EFBIG)));
    assert_eq!((view.selected, view.top), (1, 1));
    // Кандидат противоречил сам себе: stale-снимок блокирует действия
    // (target/scroll/select и обработчики в files.rs), пока F5 не удастся.
    // Место и выбор сохраняются, цель возвращается после успешного refresh.
    assert!(view.is_stale());
    assert_eq!(view.target(), Ok(None));
    set_dir(
        "/папка",
        vec![(false, 1, "readme".into()), (false, 2, "demo.ELF".into())],
    );
    view.refresh(2).unwrap();
    assert!(!view.is_stale());
    // Выбор тот же; top пересчитан reflow под 2 строки (обе записи видны).
    assert_eq!((view.selected, view.top), (1, 0));
    assert_eq!(view.target(), Ok(Some(expected)));
    set_dir(
        "/",
        vec![(false, 12, "file.txt".into()), (true, 0, "папка".into())],
    );
    view.up(2).unwrap();
    assert_eq!(view.cwd, "/");
    assert_eq!((view.selected, view.top), (1, 0));
    assert_eq!(view.target(), Ok(Some(Target::Directory("/папка".into()))));
    view.up(2).unwrap();
    set_dir("/", vec![]);
    view.refresh(0).unwrap();
    view.scroll(-128, 0);
    assert_eq!((view.selected, view.top), (0, 0));
    assert_eq!(view.target(), Ok(None));
    assert!(matches!(
        View::load("relative"),
        Err(Error::Os(errno::EINVAL))
    ));
}

#[test]
fn scrolling_never_selects_an_invisible_or_nonexistent_row() {
    set_dir(
        "/",
        (0..153).map(|i| (false, i, format!("{i}.txt"))).collect(),
    );
    let mut view = View::load("/").unwrap();
    for count in [153, 71, 2, 1, 0] {
        view.entries.truncate(count);
        for rows in [0, 1, 2, 8, 152, 200] {
            for index in [0, 1, 68, 96, 152, 999, usize::MAX] {
                view.select(index, rows);
                for delta in [0, -1, 2, i8::MIN, i8::MAX] {
                    view.scroll(delta, rows);
                    assert!(view.top <= view.selected && view.selected < view.top + rows.max(1));
                    assert!(view.selected < count.max(1));
                    assert!(view.top <= count.saturating_sub(rows.max(1)));
                }
            }
        }
    }
}

#[test]
fn exact_directory_and_path_boundaries() {
    let name = "x".repeat(251);
    set_dir("/", vec![(false, 0, name.clone()); 256]);
    assert_eq!(READDIR_MAX, 256 * (5 + name.len()));
    let listing = directory::read_dir("/").unwrap();
    assert_eq!(listing.len(), 256);
    let entry = &listing[0];
    let mut parent = format!("/{}", "a".repeat(192)).repeat(4);
    parent.truncate(MAX_PATH_BYTES - 1 - name.len());
    assert_eq!(entry.path(&parent).unwrap().len(), MAX_PATH_BYTES);
    assert_eq!(
        entry.path(&format!("{parent}a")),
        Err(Error::Os(errno::ENAMETOOLONG))
    );
    assert_eq!(entry.path("///").unwrap(), format!("/{name}"));
    assert_eq!(entry.path(""), Err(Error::Os(errno::EINVAL)));
    STATE.with_borrow_mut(|s| s.dirs.get_mut("/").unwrap()[0].2.push('x'));
    assert_eq!(directory::read_dir("/"), Err(Error::Os(errno::EFBIG)));
}

#[test]
fn clicking_rows_uses_the_accepted_16px_geometry() {
    use crate::view::{HEADER, Hit, Layout, ROW, TOP_Y};
    set_dir(
        "/docs",
        (0..70).map(|i| (false, i, format!("{i}.txt"))).collect(),
    );
    let mut view = View::load("/docs").unwrap();
    for (width, height) in [(240, 140), (480, 420), (1024, 800), (1440, 1600)] {
        let layout = Layout::new(width, height, view.entries.len());
        view.select(69, layout.rows);
        let hit = |x: usize, y: usize| layout.hit(&view, x as i32, y as i32);
        assert_eq!((HEADER, TOP_Y, ROW), (28, 40, 18));
        assert_eq!(layout.rows, (height.saturating_sub(48) / 18).max(1));
        assert_eq!(hit(30, HEADER), None);
        if (width, height) == (480, 420) {
            assert_eq!(layout.rows, 20);
        }
        assert_eq!(hit(30, TOP_Y), Some(Hit::Item(view.top)));
        assert_eq!(hit(layout.right, TOP_Y), None);
        assert_eq!(hit(30, TOP_Y + layout.rows * ROW), None);
        let last = (view.entries.len() - view.top) * ROW + TOP_Y - 1;
        assert_eq!(hit(layout.right - 1, last), Some(Hit::Item(69)));
        assert_eq!(hit(30, last + 1), None);
        assert_eq!(layout.hit(&view, -1, TOP_Y as i32), None);
        assert_eq!(layout.hit(&view, 10, -1), None);
    }
    set_dir("/", vec![]);
    let root = View::load("/").unwrap();
    let layout = Layout::new(480, 420, 0);
    assert_eq!(layout.hit(&root, 50, TOP_Y as i32), None);
}
