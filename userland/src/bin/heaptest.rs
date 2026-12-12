//! heaptest — проверка WP5.5: куча процесса (`alloc`) поверх mmap.
//!
//! 1. Vec<u64> на 100 000 элементов (рост через realloc крупных блоков).
//! 2. String и format!.
//! 3. 100 000 циклов Box::new/drop при 64 живых объектах — арены не растут.
//! 4. 16 крупных блоков по 1 МиБ: после освобождения память возвращена (munmap).
//! 5. BTreeMap: 10 000 вставок и удалений.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use userland::{entry, heap, println};

entry!(main);

fn check(what: &str, cond: bool) -> bool {
    if cond {
        println!("  {}: OK", what);
    } else {
        println!("  FAIL: {}", what);
    }
    cond
}

fn main(_args: userland::Args) -> i32 {
    let mut ok = true;

    // 1. Растущий вектор.
    let mut v: Vec<u64> = Vec::new();
    for i in 0..100_000u64 {
        v.push(i * 3);
    }
    let sum: u64 = v.iter().sum();
    ok &= check("Vec<u64> x100000", sum == 3 * (99_999 * 100_000 / 2) && v.len() == 100_000);
    drop(v);

    // 2. Строки.
    let mut s = String::new();
    for i in 0..100 {
        s.push_str(&format!("{},", i));
    }
    ok &= check("String/format!", s.starts_with("0,1,2,") && s.ends_with("98,99,") && s.len() == 290);
    drop(s);

    // 3. Малые блоки переиспользуются: арены не растут бесконечно.
    let before = heap::stats().arena_bytes;
    let mut window: Vec<Box<[u64; 4]>> = Vec::with_capacity(64);
    for i in 0..100_000u64 {
        if window.len() == 64 {
            let old = window.remove((i % 64) as usize);
            ok &= old[0] + 1 == old[1];
        }
        window.push(Box::new([i, i + 1, i + 2, i + 3]));
    }
    drop(window);
    let grown = heap::stats().arena_bytes - before;
    ok &= check(&format!("100000 small alloc/free (arenas +{} KiB)", grown / 1024), grown <= 128 * 1024);

    // 4. Крупные блоки возвращаются ядру.
    let large_before = heap::stats().large_bytes;
    let mut blocks: Vec<Vec<u8>> = Vec::new();
    for i in 0..16u8 {
        let mut b = Vec::with_capacity(1 << 20);
        b.resize(1 << 20, i);
        blocks.push(b);
    }
    let intact = blocks.iter().enumerate().all(|(i, b)| b[0] == i as u8 && b[(1 << 20) - 1] == i as u8);
    let peak = heap::stats().large_bytes - large_before;
    drop(blocks);
    let st = heap::stats();
    ok &= check(
        &format!("16 x 1 MiB (peak {} MiB, returned to the kernel)", peak >> 20),
        intact && peak >= 16 << 20 && st.large_bytes == large_before && st.munmap_failures == 0,
    );

    // 5. BTreeMap.
    let mut map = BTreeMap::new();
    for i in 0..10_000u32 {
        map.insert(i.wrapping_mul(2_654_435_761), i);
    }
    for i in (0..10_000u32).step_by(2) {
        map.remove(&i.wrapping_mul(2_654_435_761));
    }
    ok &= check("BTreeMap 10000 insert / 5000 remove", map.len() == 5_000);

    if ok {
        println!("HEAPTEST: ALL OK");
        0
    } else {
        println!("HEAPTEST: FAIL");
        1
    }
}
