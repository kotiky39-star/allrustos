//! Задача ядра `statusd`: мигание курсора каждые 500 мс, строка состояния раз в секунду.
//!
//! Публикация снимка в ring 3 и владение поверхностью будут отдельными
//! контрактами. Здесь форматируется типизированный снимок настоящих счётчиков.

use abi::status::StatusSnapshotV1;
use alloc::format;

use crate::{console, memory, rtc, scheduler, time};

/// Тело задачи.
pub extern "C" fn statusd(_arg: u64) {
    let mut refresh = true;
    let mut sequence = 1u64;
    loop {
        if scheduler::current_killed() {
            return;
        }
        console::blink();
        if refresh {
            update(snapshot(sequence));
            sequence = sequence.saturating_add(1);
        }
        refresh = !refresh;
        time::sleep_ms(500);
    }
}

/// Производитель v1. Доступ к устройствам и ядру только здесь, не у читателя.
pub(crate) fn snapshot(sequence: u64) -> StatusSnapshotV1 {
    let frames = memory::frame::stats();
    StatusSnapshotV1 {
        sequence,
        uptime_ms: time::uptime_ms(),
        usable_frames_4k: frames.usable as u64,
        free_frames_4k: frames.free as u64,
        rtc: rtc::try_now(),
        console_scrolled: console::view_offset() > 0,
        // Число задач ограничено слотовым лимитом планировщика (меньше u32::MAX).
        task_count: scheduler::task_count() as u32,
        foreground_pid: scheduler::foreground(),
    }
}

fn update(status: StatusSnapshotV1) {
    let used_mib = status.usable_frames_4k.saturating_sub(status.free_frames_4k) / 256;
    let total_mib = status.usable_frames_4k / 256;
    let up = status.uptime_ms / 1000;
    let now = status.rtc.unwrap_or_default();
    let scroll_mark = if status.console_scrolled { " [SCROLL]" } else { "" };
    let left = format!(
        "COS  |  {} tasks  |  mem {} / {} MiB  |  fg pid {}{}",
        status.task_count,
        used_mib,
        total_mib,
        status.foreground_pid,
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
}
