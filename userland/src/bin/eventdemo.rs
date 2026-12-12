//! eventdemo — демонстрация событий окна из ring 3 (E2a).
//!
//! Создаёт окно, poll'ит get_event: печатает motion/resize/button,
//! выходит по ЛКМ или закрытию окна. Запуск: `eventdemo` из shell.
#![no_std]
#![no_main]

use userland::{create_window, destroy_window, println, entry, Args};

entry!(main);

fn main(_args: Args) -> i32 {
    println!("eventdemo: creating window...");
    let id = create_window("eventdemo", 120, 120, 320, 200);
    if id < 0 {
        println!("eventdemo: create_window failed: {}", userland::error_text(id));
        return 1;
    }
    println!("eventdemo: click window to focus, move mouse; LMB or close = exit");

    loop {
        let ev = userland::get_event(id as u64);
        if (ev as i64) < 0 {
            println!("eventdemo: get_event failed: {}", userland::error_text(ev as i64));
            break;
        }
        let kind = ev >> 56;
        if kind == 0 {
            userland::sleep_ms(20);
            continue;
        }
        if kind == 1 {
            let x = ((ev >> 32) & 0xFFFF) as u16 as i16;
            let y = ((ev >> 16) & 0xFFFF) as u16 as i16;
            println!("eventdemo: motion {} {}", x, y);
        } else if kind == 3 {
            println!("eventdemo: resized");
        } else if kind == 2 {
            println!("eventdemo: button");
            if ev & 1 != 0 { break; }
        } else if kind == 4 {
            println!("eventdemo: closed");
            break;
        }
    }

    destroy_window(id as u64);
    println!("eventdemo: done");
    0
}
