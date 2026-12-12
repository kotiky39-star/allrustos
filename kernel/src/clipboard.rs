//! Системный clipboard (A1). SpinLock живёт ЗДЕСЬ, а не в syscall.rs.
use alloc::vec::Vec;
use crate::sync::SpinLock;
pub const MAX_CLIPBOARD: usize = 64 * 1024;
static CLIPBOARD: SpinLock<Vec<u8>> = SpinLock::new("clipboard", Vec::new());
pub fn set(data: &[u8]) {
    let data = &data[..data.len().min(MAX_CLIPBOARD)];
    let mut b = CLIPBOARD.lock();
    b.clear();
    b.extend_from_slice(data);
}
pub fn get(out: &mut [u8]) -> usize {
    let b = CLIPBOARD.lock();
    let n = out.len().min(b.len());
    out[..n].copy_from_slice(&b[..n]);
    n
}
