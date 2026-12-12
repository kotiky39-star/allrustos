//! guidemo — демонстрация GUI из ring 3 (E1).
//!
//! Создаёт окно 400×300, рисует шахматный градиент через fill, висит.
//! Запуск: `guidemo` из shell.
#![no_std]
#![no_main]

use userland::{create_window, window_fill, destroy_window, println, entry, Args};

entry!(main);

fn main(_args: Args) -> i32 {
    println!("guidemo: creating window...");
    let id = create_window("guidemo", 100, 100, 400, 300);
    if id < 0 {
        println!("guidemo: create_window failed: {}", userland::error_text(id));
        return 1;
    }
    println!("guidemo: window created (id={}), drawing gradient...", id);

    // Шахматный градиент 20×20 клеток по 20×15 px.
    for row in 0..20 {
        for col in 0..20 {
            let x = (col * 20) as u32;
            let y = (row * 15) as u32;
            let rgb = if (row + col) % 2 == 0 {
                0x404040 // тёмно-серый
            } else {
                0xC0C0C0 // светло-серый
            };
            window_fill(id as u64, x, y, 20, 15, rgb);
        }
    }

    println!("guidemo: drawing complete, sleeping 10s...");
    userland::sleep_ms(10000);

    println!("guidemo: destroying window...");
    destroy_window(id as u64);
    println!("guidemo: done");
    0
}
