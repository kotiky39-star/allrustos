//! WP16.1: copy both complete inputs into kernel memory before creating a name.
use super::{SysResult, check_user_present, cpu, scheduler};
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
        check_user_present(path_ptr, pn as u64, false)?;
        check_user_present(data_ptr, dn as u64, false)?;
        // 15.5 строка 18: та же fixup-копия, что у copy_from_user, но
        // fault-in запрещён маркером per-CPU: SCHED уже взят, обработчики
        // demand/COW взяли бы его повторно. Страницы резидентны и
        // пространство эксклюзивно, #PF здесь не ожидается; если случится
        // — остаток > 0 и -EFAULT вместо остановки ядра.
        let pc = crate::arch::percpu::current();
        pc.copy_no_faultin.store(true, core::sync::atomic::Ordering::Relaxed);
        // SAFETY: both full ranges are present with effective USER rights,
        // current CR3 cannot change while SCHED is held and the task
        // exclusively owns its address space. Stack dst and ring 3 src
        // do not alias; in the empty case we do not access the data ptr.
        let remaining = cpu::with_user_access(|| unsafe {
            let a = cpu::copy_user_bytes(path.as_mut_ptr(), path_ptr as *const u8, pn);
            let b = if dn != 0 {
                cpu::copy_user_bytes(data.as_mut_ptr(), data_ptr as *const u8, dn)
            } else {
                0
            };
            a + b
        });
        pc.copy_no_faultin.store(false, core::sync::atomic::Ordering::Relaxed);
        if remaining != 0 {
            return Err(errno::EFAULT);
        }
        Ok::<(), i64>(())
    })?;
    submit(&path[..pn], &data[..dn])
}
