//! Системный clipboard (A1). SpinLock живёт ЗДЕСЬ, а не в syscall.rs.
//!
//! WP10.6.2: буфер обмена — по владельцу. У каждого uid свой слот:
//! процесс читает и пишет только буфер своего uid, чужие данные не видны
//! и не затираются (GUI-приложения одной сессии делят uid и буфер).
//! Root привилегии здесь не имеет: его слот — uid 0, как у всех.
//! Число слотов ограничено; при переполнении вытесняется самый старый
//! по записи слот (его владелец увидит пустой буфер).
use alloc::vec::Vec;
use crate::sync::SpinLock;
pub const MAX_CLIPBOARD: usize = 64 * 1024;
/// Максимум одновременных владельцев: 16 * 64 КиБ = 1 МиБ потолка.
const MAX_OWNERS: usize = 16;
/// Слоты (uid, данные) в порядке записи: последний — самый свежий.
static CLIPBOARD: SpinLock<Vec<(u32, Vec<u8>)>> = SpinLock::new("clipboard", Vec::new());

pub fn set(uid: u32, data: &[u8]) {
    let data = &data[..data.len().min(MAX_CLIPBOARD)];
    let mut slots = CLIPBOARD.lock();
    slots.retain(|(owner, _)| *owner != uid);
    if slots.len() >= MAX_OWNERS {
        slots.remove(0);
    }
    let mut buf = Vec::new();
    buf.extend_from_slice(data);
    slots.push((uid, buf));
}

/// Копирует буфер владельца `uid` в `out`; нет слота — 0 байт (пусто).
pub fn get(uid: u32, out: &mut [u8]) -> usize {
    let slots = CLIPBOARD.lock();
    let Some((_, buf)) = slots.iter().find(|(owner, _)| *owner == uid) else {
        return 0;
    };
    let n = out.len().min(buf.len());
    out[..n].copy_from_slice(&buf[..n]);
    n
}
