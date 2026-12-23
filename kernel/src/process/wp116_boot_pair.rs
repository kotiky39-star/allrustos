//! Explicit test feature: boot init consumes only the pinned immutable bytes.
//! Statusd remains just data unless the separate dedicated-pair feature is enabled.
use alloc::{string::String, sync::Arc, vec::Vec};

use abi::{elf::ElfFile, sys::errno};

use super::{load_image, map_err, setup_stack, shell_pid, user_frame};
use crate::{
    memory::paging::AddressSpace,
    scheduler::{self, Pid, UserTaskSpec},
    vfs::FileTable,
    vma::VmaList,
};

// SAFETY: this unique ELF-inspection symbol and linker section are reserved
// for the immutable init payload in the kernel's read-only data segment.
#[unsafe(no_mangle)]
// SAFETY: the linker keeps this section inside read-only, non-executable .rodata.
#[unsafe(link_section = ".rodata.wp116_boot_init_elf")]
#[used]
static WP116_BOOT_INIT_ELF: [u8; 17800] = *include_bytes!(concat!(env!("OUT_DIR"), "/init.elf"));

// SAFETY: this unique ELF-inspection symbol names only the pending statusd data.
#[unsafe(no_mangle)]
// SAFETY: no entry points or mutable data are placed in this read-only section.
#[unsafe(link_section = ".rodata.wp116_boot_statusd_elf")]
#[used]
static WP116_BOOT_STATUSD_ELF: [u8; 30728] =
    *include_bytes!(concat!(env!("OUT_DIR"), "/statusd.elf"));

pub(crate) fn start_gui_init() -> Result<Pid, i64> {
    // Sanity-check the other half of the build-time pair via the existing ABI.
    // The dedicated-pair feature may use these exact bytes after init registration.
    ElfFile::parse(&WP116_BOOT_STATUSD_ELF).map_err(|_| errno::ENOEXEC)?;

    let args = [String::from("init"), String::from("--desktop-reaper")];
    let mut space = AddressSpace::new_user().map_err(map_err)?;
    let entry = load_image(&WP116_BOOT_INIT_ELF, &mut space)?;
    let (rsp, argc, argv) = setup_stack(&mut space, &args)?;
    let owner = scheduler::spawn_gui_init(UserTaskSpec {
        name: String::from("init"),
        parent: shell_pid(),
        space: Arc::new(space),
        frame: user_frame(entry, rsp, argc, argv),
        files: FileTable::new_std(),
        cwd: String::from("/"),
        env: scheduler::with_current(|t| t.env.clone()),
        fs_base: 0,
        vmas: VmaList::new(),
        libs: Vec::new(),
    })?;
    #[cfg(feature = "wp116-statusd-live-pair")]
    if let Err(code) = scheduler::start_bound_statusd(owner, |files| {
        let args = [String::from("statusd")];
        let mut space = AddressSpace::new_user().map_err(map_err)?;
        let entry = load_image(&WP116_BOOT_STATUSD_ELF, &mut space)?;
        let (rsp, argc, argv) = setup_stack(&mut space, &args)?;
        Ok(UserTaskSpec {
            name: String::from("statusd-user"),
            parent: owner,
            space: Arc::new(space),
            frame: user_frame(entry, rsp, argc, argv),
            files,
            cwd: String::from("/"),
            env: None,
            fs_base: 0,
            vmas: VmaList::new(),
            libs: Vec::new(),
        })
    }) {
        crate::serial::write_str(&alloc::format!(
            "wp116-status-pair: worker not started ({code})
"
        ));
    }
    Ok(owner)
}
