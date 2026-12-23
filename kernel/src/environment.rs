//! Task-owned immutable snapshots of exported shell variables.
use alloc::{collections::BTreeMap, string::String, sync::Arc};
use abi::sys::errno;

pub type Snapshot = Option<Arc<BTreeMap<String, String>>>;

pub const MAX_NAME: usize = 64;
const MAX_VALUE: usize = 1024;
const MAX_ENTRIES: usize = 64;

pub fn valid_name(name: &str) -> bool {
    if name.len() > MAX_NAME {
        return false;
    }
    let mut chars = name.bytes();
    chars.next().is_some_and(|c| c == b'_' || c.is_ascii_alphabetic())
        && chars.all(|c| c == b'_' || c.is_ascii_alphanumeric())
}

pub fn updated(mut snapshot: Snapshot, name: &str, value: Option<&str>) -> Result<Snapshot, i64> {
    if !valid_name(name) { return Err(errno::EINVAL); }
    if let Some(text) = value {
        if text.len() > MAX_VALUE || text.as_bytes().contains(&0) { return Err(errno::EINVAL); }
        let vars = Arc::make_mut(snapshot.get_or_insert_with(|| Arc::new(BTreeMap::new())));
        if vars.len() == MAX_ENTRIES && !vars.contains_key(name) { return Err(errno::ENOSPC); }
        vars.insert(String::from(name), String::from(text));
    } else if let Some(vars) = &mut snapshot {
        Arc::make_mut(vars).remove(name);
        if vars.is_empty() { snapshot = None; }
    }
    Ok(snapshot)
}
