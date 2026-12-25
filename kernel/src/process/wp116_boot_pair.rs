//! Pinned boot init and opt-in real ring-3 status formatter supervisor.
use alloc::{string::String, sync::Arc};

use abi::{elf::ElfFile, sys::errno};

use super::{load_image, map_err, setup_stack, shell_pid, user_frame};
use crate::{
    memory::paging::AddressSpace,
    scheduler::{self, Pid, UserTaskSpec},
    vfs::FileTable,
};

// SAFETY: this unique ELF-inspection symbol and linker section are reserved
// for the immutable init payload in the kernel's read-only data segment.
#[unsafe(no_mangle)]
// SAFETY: the linker keeps this section inside read-only, non-executable .rodata.
#[unsafe(link_section = ".rodata.wp116_boot_init_elf")]
#[used]
static WP116_BOOT_INIT_ELF: [u8; 25816] = *include_bytes!(concat!(env!("OUT_DIR"), "/init.elf"));

// SAFETY: this unique ELF-inspection symbol names only the pending statusd data.
#[unsafe(no_mangle)]
// SAFETY: no entry points or mutable data are placed in this read-only section.
#[unsafe(link_section = ".rodata.wp116_boot_statusd_elf")]
#[used]
static WP116_BOOT_STATUSD_ELF: [u8; 33864] =
    *include_bytes!(concat!(env!("OUT_DIR"), "/statusd.elf"));

pub(crate) fn start_gui_init() -> Result<Pid, i64> {
    // Sanity-check the other half of the build-time pair via the existing ABI.
    // The dedicated-pair feature may use these exact bytes after init registration.
    ElfFile::parse(&WP116_BOOT_STATUSD_ELF).map_err(|_| errno::ENOEXEC)?;

    let disk_init = crate::vfs::read_all("/", "/bin/init.elf")?;
    if disk_init.as_slice() != WP116_BOOT_INIT_ELF.as_slice() {
        return Err(errno::ENOEXEC);
    }
    let args = [String::from("init"), String::from("--desktop-reaper")];
    let mut space = AddressSpace::new_user().map_err(map_err)?;
    // No embedded substitute: load the exact bytes that the mounted FAT
    // actually returned, after comparing them with the read-only pin.
    let mut image = load_image(&disk_init, "/bin/init.elf", Arc::get_mut(&mut space).expect("fresh space is unique"))?;
    crate::serial::write_str("\nwp116-init-source: mounted FAT /bin/init.elf matches boot pin\n");
    let (rsp, argc, argv, stack_vma, guard_vma) = setup_stack(Arc::get_mut(&mut space).expect("fresh space is unique"), &args)?;
    image.vmas.insert(stack_vma);
    image.vmas.insert(guard_vma);
    scheduler::spawn_gui_init(UserTaskSpec {
        name: String::from("init"),
        parent: shell_pid(),
        uid: 0,
        gid: 0,
        pgid: None,
        space,
        frame: user_frame(image.entry, rsp, argc, argv),
        files: FileTable::new_std(),
        cwd: String::from("/"),
        env: scheduler::with_current(|t| t.env.clone()),
        fs_base: image.tls_block.map(|block| block.tp).unwrap_or(0),
        tls_state: image.tls_state,
        tls_block: image.tls_block,
        clone_stack: None,
        mem_limit: scheduler::DEFAULT_MEM_LIMIT_PAGES,
        affinity: scheduler::online_mask(),
        vmas: image.vmas,
        libs: image.libs,
    })
}

#[cfg(feature = "wp116-statusd-restart")]
pub(crate) fn start_statusd_supervisor() -> Result<Pid, i64> {
    scheduler::spawn_kernel("status-supervisor", statusd_supervisor, 0)
}

#[cfg(feature = "wp116-statusd-restart")]
extern "C" fn statusd_supervisor(_arg: u64) {
    // ELF allocation/loading is kept off the legacy status render path.
    // The Gate runs under SCHED and limits retries independently of polling.
    loop {
        if scheduler::current_killed() {
            return;
        }
        let started = scheduler::start_bound_statusd(|owner, files| {
            let args = [String::from("statusd")];
            let mut space = AddressSpace::new_user().map_err(map_err)?;
            let mut image = load_image(&WP116_BOOT_STATUSD_ELF, "/bin/statusd.elf", Arc::get_mut(&mut space).expect("fresh space is unique"))?;
            let (rsp, argc, argv, stack_vma, guard_vma) = setup_stack(Arc::get_mut(&mut space).expect("fresh space is unique"), &args)?;
            image.vmas.insert(stack_vma);
            image.vmas.insert(guard_vma);
            Ok(UserTaskSpec {
                name: String::from("statusd-user"),
                parent: owner,
                uid: 0,
                gid: 0,
        pgid: None,
                space,
                frame: user_frame(image.entry, rsp, argc, argv),
                files,
                cwd: String::from("/"),
                env: None,
                fs_base: image.tls_block.map(|block| block.tp).unwrap_or(0),
                tls_state: image.tls_state,
                tls_block: image.tls_block,
                clone_stack: None,
                mem_limit: scheduler::DEFAULT_MEM_LIMIT_PAGES,
                affinity: scheduler::online_mask(),
                vmas: image.vmas,
                libs: image.libs,
            })
        });
        if let Err(code) = started {
            crate::serial::write_str(&alloc::format!(
                "\nwp116-status-pair: launch deferred errno={code}\n",
            ));
        }
        crate::time::sleep_ms(250);
    }
}
