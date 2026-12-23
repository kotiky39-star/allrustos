//! WP16.1: copy both complete inputs into kernel memory before creating a name.
use super::{SysResult, check_user, cpu, scheduler};
use abi::sys::{create_new_file as abi_create, errno};
use alloc::sync::Arc;
use crate::vfs::create_new::{KernelCreateNewError, create_new_kernel_file};

const _: () = {
    assert!(abi_create::MAX_PATH_BYTES == fat::CREATE_NEW_FILE_MAX_PATH_BYTES);
    assert!(abi_create::MAX_DATA_BYTES == fat::CREATE_NEW_FILE_MAX_BYTES);
};

fn lengths(path: u64, data: u64) -> Result<(usize, usize), i64> {
    if path == 0 { return Err(errno::EINVAL); }
    if path > abi_create::MAX_PATH_BYTES as u64 { return Err(errno::ENAMETOOLONG); }
    if data > abi_create::MAX_DATA_BYTES as u64 { return Err(errno::EFBIG); }
    Ok((path as usize, data as usize))
}

fn syscall_error(e: KernelCreateNewError) -> i64 {
    match e {
        KernelCreateNewError::Rejected(code) | KernelCreateNewError::VolumeUnavailable(code) => code,
        KernelCreateNewError::Storage { cause, errno: code } => match cause {
            fat::CreateNewFileError::PublicationUncertain(_) | fat::CreateNewFileError::AfterPublish(_) =>
                code | abi_create::MAY_EXIST_MASK,
            _ => code,
        },
    }
}

fn submit(path: &[u8], data: &[u8]) -> SysResult {
    let path = core::str::from_utf8(path).map_err(|_| errno::EINVAL)?;
    let n = create_new_kernel_file(path, data).map_err(syscall_error)?;
    if n != data.len() { return Err(errno::EIO | abi_create::MAY_EXIST_MASK); }
    Ok(n as u64)
}

pub(super) fn create(path_ptr: u64, path_len: u64, data_ptr: u64, data_len: u64) -> SysResult {
    let (pn, dn) = lengths(path_len, data_len)?;
    let mut path = [0; abi_create::MAX_PATH_BYTES];
    let mut data = [0; abi_create::MAX_DATA_BYTES];
    // This bounded call intentionally requires a sole task in the caller's
    // address space. SCHED keeps the VM layout/no-preemption check and both
    // copies together; it is released before UTF-8/FAT validation and VFS I/O.
    scheduler::with_current(|t| {
        let address_space = t.space.as_mut().ok_or(errno::EFAULT)?;
        if Arc::get_mut(address_space).is_none() {
            return Err(errno::EBUSY);
        }
        check_user(path_ptr, pn as u64, false)?;
        check_user(data_ptr, dn as u64, false)?;
        cpu::with_user_access(|| {
            // SAFETY: both full ranges are present with effective USER rights,
            // current CR3 cannot change while SCHED is held and the task
            // exclusively owns its address space. Stack dst and ring 3 src
            // do not alias; in the empty case we do not access the data ptr.
            unsafe {
                core::ptr::copy_nonoverlapping(path_ptr as *const u8, path.as_mut_ptr(), pn);
                if dn != 0 {
                    core::ptr::copy_nonoverlapping(data_ptr as *const u8, data.as_mut_ptr(), dn);
                }
            }
        });
        Ok::<(), i64>(())
    })?;
    submit(&path[..pn], &data[..dn])
}
