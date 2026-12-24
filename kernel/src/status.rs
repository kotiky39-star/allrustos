//! Задача ядра `statusd`: мигание курсора и строка состояния (каждые 500 мс).
//!
//! Работает параллельно с оболочкой и пользовательскими процессами —
//! наглядная демонстрация вытесняющей многозадачности.

use alloc::format;

use crate::{console, keyboard, memory, rtc, scheduler, time};

/// Тело задачи.
pub extern "C" fn statusd(_arg: u64) {
    let mut phase = 0u64;
    loop {
        if scheduler::current_killed() {
            return;
        }
        console::blink();
        if phase % 2 == 0 {
            update();
        }
        phase += 1;
        time::sleep_ms(500);
    }
}

fn update() {
    let frames = memory::frame::stats();
    let used_mib = (frames.usable - frames.free) * 4 / 1024;
    let total_mib = frames.usable * 4 / 1024;
    let uptime_ms = time::uptime_ms();
    let up = uptime_ms / 1000;
    let now = rtc::now();
    let scroll_mark = if crate::console::view_offset() > 0 { " [SCROLL]" } else { "" };
    let left = format!(
        "QAH  |  {}  |  {} tasks  |  mem {} / {} MiB  |  fg pid {}{}",
        keyboard::layout(),
        scheduler::task_count(),
        used_mib,
        total_mib,
        scheduler::foreground(),
        scroll_mark
    );
    let right = format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}  up {}:{:02}:{:02}",
        now.year,
        now.month,
        now.day,
        now.hour,
        now.minute,
        now.second,
        up / 3600,
        up / 60 % 60,
        up % 60
    );
    console::set_status(&left, &right);
    // Keep this production renderer authoritative in both builds. A missing,
    // hung or restarting formatter cannot prevent or overwrite this update.
    #[cfg(feature = "wp116-statusd-restart")]
    {
        let sample = crate::status_service_wire::Sample {
            layout_ru: keyboard::layout() == "RU",
            scrolled: !scroll_mark.is_empty(),
            year: now.year,
            clock: [now.month,now.day,now.hour,now.minute,now.second],
            tasks: scheduler::task_count() as u32,
            foreground: scheduler::foreground(),
            uptime_ms,
            usable: frames.usable,
            free: frames.free,
        };
        if let Some(packet) = crate::status_service_wire::packet(sample) {
            scheduler::statusd_mirror(packet);
        }
    }
}
