//! Подготовка списка каталога и аргументов запуска. Здесь нет пользовательских
//! указателей: копированием и проверкой диапазонов занимается syscall.rs.

use abi::sys::errno;
use alloc::{format, string::String, vec, vec::Vec};

pub fn listing<'a>(
    entries: impl Iterator<Item = (bool, u32, &'a str)>,
    out: &mut [u8],
    complete: bool,
) -> Result<usize, i64> {
    let mut used = 0;
    for (directory, size, name) in entries {
        // Имя с разделителем сделало бы запись неотличимой от нескольких.
        if complete && name.contains(['\t', '\n', '\r', '\0']) {
            return Err(errno::EINVAL);
        }
        let kind = if directory { 'D' } else { 'F' };
        let row = format!("{kind}\t{size}\t{name}\n");
        if row.len() > out.len() - used {
            if complete {
                return Err(errno::EFBIG);
            }
            break;
        }
        out[used..used + row.len()].copy_from_slice(row.as_bytes());
        used += row.len();
    }
    Ok(used)
}

pub fn arguments(program: String, args: String, single: bool) -> Result<Vec<String>, i64> {
    let mut argv = vec![program];
    if single {
        // Строки argv на стеке завершаются NUL, укороченный путь недопустим.
        if args.contains('\0') {
            return Err(errno::EINVAL);
        }
        argv.push(args);
    } else {
        argv.extend(args.split_whitespace().map(String::from));
    }
    Ok(argv)
}
