//! sysinfo: провайдер текстового снимка состояния системы (E3).
//!
//! Окно рисует userland-приложение `/bin/sysinfo.elf`; ядро только собирает
//! данные (`snapshot_lines`) и отдаёт их текстом через `SYS_SYSINFO`.
//! Замок WINDOWS здесь не участвует вовсе: scheduler и memory берут свои.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::memory;
use crate::scheduler;
use crate::{rtc, time};


/// Собирает снимок в строки. Вызывается БЕЗ замка WINDOWS.
fn snapshot_lines() -> Vec<String> {
    let f = memory::frame::stats();
    let h = memory::heap::stats();
    let now = rtc::now();
    let tasks = scheduler::snapshot();

    let mut v: Vec<String> = Vec::new();
    v.push(String::from("COS system snapshot"));
    v.push(String::from(""));
    v.push(format!("uptime     : {} s", time::uptime_ms() / 1000));
    v.push(format!("local time : {:02}:{:02}:{:02}", now.hour, now.minute, now.second));
    v.push(String::from(""));
    v.push(format!("physical   : {} MiB total", f.usable / 256));
    v.push(format!("             {} MiB free", f.free / 256));
    v.push(format!("heap       : {} MiB mapped", h.mapped / (1024 * 1024)));
    v.push(format!("             {} KiB used", h.used / 1024));
    v.push(format!("             {} free blocks", h.free_blocks));
    v.push(format!("heap ops   : {} allocs", h.allocs));
    v.push(format!("             {} frees", h.frees));
    v.push(String::from(""));
    v.push(format!("tasks      : {}", tasks.len()));
    for t in tasks.iter() {
        v.push(format!("  {:<16} {} ticks", t.name, t.cpu_ticks));
    }
    v
}








/// E3: заполняет буфер текстовым снимком системы (UTF-8, строки через '\n').
/// Возвращает число записанных байт. Данные собираются БЕЗ замка WINDOWS.
pub fn snapshot_text(out: &mut [u8]) -> usize {
    let lines = snapshot_lines();
    let mut n = 0usize;
    for (i, line) in lines.iter().enumerate() {
        if i > 0 {
            if n >= out.len() { break; }
            out[n] = b'\n';
            n += 1;
        }
        let b = line.as_bytes();
        let take = b.len().min(out.len().saturating_sub(n));
        out[n..n + take].copy_from_slice(&b[..take]);
        n += take;
        if n >= out.len() { break; }
    }
    n
}
