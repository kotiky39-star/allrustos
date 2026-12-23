//! Host-only LKM integration: compile the actual loader lifecycle and heap
//! owner with native callbacks, a private toy mapper/VFS, and real allocations
//! observed at System::dealloc. This does not execute a .ko or a guest kernel.
#![allow(dead_code)]
extern crate alloc;

#[cfg(feature = "wp94-module-heap")]
use abi::module_alloc::{ModuleAllocation, Scope};
use abi::sys::errno;
use core::alloc::Layout;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering::*};
use std::alloc::{GlobalAlloc, System};
use std::sync::Mutex;

#[path = "../kernel/src/lkm.rs"]
mod lkm;

#[macro_export]
macro_rules! println {
    ($($arg:tt)*) => { let _ = format_args!($($arg)*); }
}

mod sync {
    use std::sync::{Mutex, MutexGuard};
    pub struct SpinLock<T>(Mutex<T>);
    impl<T> SpinLock<T> {
        pub const fn new(_: &str, value: T) -> Self {
            Self(Mutex::new(value))
        }
        pub fn lock(&self) -> MutexGuard<'_, T> {
            self.0.lock().unwrap()
        }
    }
}

mod arch {
    pub mod cpu {
        use std::cell::Cell;
        thread_local! { static IF: Cell<bool> = const { Cell::new(true) }; }
        pub fn irq_save() -> bool {
            IF.with(|f| f.replace(false))
        }
        pub fn irq_restore(enabled: bool) {
            if enabled {
                IF.with(|f| f.set(true));
            }
        }
        pub fn interrupts_enabled() -> bool {
            IF.with(Cell::get)
        }
    }
    pub mod percpu {
        use super::super::*;
        pub struct PerCpu {
            pub cpu_id: u32,
            pub current_pid: AtomicU32,
            pub idle_pid: AtomicU32,
            pub context_switches: AtomicU64,
        }
        static CPU: PerCpu = PerCpu {
            cpu_id: 0,
            current_pid: AtomicU32::new(4),
            idle_pid: AtomicU32::new(1),
            context_switches: AtomicU64::new(1),
        };
        pub fn ready() -> bool {
            true
        }
        pub fn current() -> &'static PerCpu {
            &CPU
        }
    }
}

mod time {
    pub fn uptime_ms() -> u64 {
        29
    }
}

mod vfs {
    use super::*;
    pub fn resolve(_: &str, path: &str) -> String {
        path.to_owned()
    }
    pub fn read_all(_: &str, path: &str) -> Result<Vec<u8>, i64> {
        path.rsplit('/')
            .next()
            .filter(|n| n.ends_with(".ko"))
            .map(|n| n.as_bytes().to_vec())
            .ok_or(errno::ENOENT)
    }
}

struct AllocationRow {
    ptr: AtomicUsize,
    size: AtomicUsize,
    align: AtomicUsize,
}
static ALLOC_ROWS: [AllocationRow; 80] = [const {
    AllocationRow {
        ptr: AtomicUsize::new(0),
        size: AtomicUsize::new(0),
        align: AtomicUsize::new(0),
    }
}; 80];
static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static FREE_BYTES: AtomicUsize = AtomicUsize::new(0);
static BAD_LAYOUT: AtomicBool = AtomicBool::new(false);
static FAIL_AFTER: AtomicUsize = AtomicUsize::new(usize::MAX);
static BEFORE_UNMAP: AtomicUsize = AtomicUsize::new(0);
static WATCH_CLEANUP: AtomicBool = AtomicBool::new(false);
static RUN: Mutex<()> = Mutex::new(());

struct Observe;
#[global_allocator]
static HOST_ALLOCATOR: Observe = Observe;

// SAFETY: all allocations and deallocations are forwarded to System with the
// actual Layout. Observation updates only atomics and does not allocate.
unsafe impl GlobalAlloc for Observe {
    // SAFETY: mirrors the System allocation contract and adds no allocations.
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: GlobalAlloc's caller supplies a valid Layout.
        unsafe { System.alloc(layout) }
    }
    // SAFETY: the observer forwards the original pointer and same Layout.
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        for row in &ALLOC_ROWS {
            if row
                .ptr
                .compare_exchange(pointer as usize, 0, SeqCst, Relaxed)
                .is_ok()
            {
                let size = row.size.load(Relaxed);
                if size != layout.size() || row.align.load(Relaxed) != layout.align() {
                    BAD_LAYOUT.store(true, SeqCst);
                }
                LIVE_BYTES.fetch_sub(size, SeqCst);
                FREE_BYTES.fetch_add(size, SeqCst);
                break;
            }
        }
        // SAFETY: original allocation and layout supplied by caller.
        unsafe { System.dealloc(pointer, layout) }
    }
}

mod memory {
    use super::*;
    pub const PAGE_SIZE: u64 = 4096;
    pub mod frame {
        use super::*;
        static ID: AtomicU64 = AtomicU64::new(20);
        pub fn alloc_zeroed() -> Option<u64> {
            Some(ID.fetch_add(1, SeqCst))
        }
        pub fn free(_: u64) {}
    }
    pub mod heap {
        use super::*;
        pub fn module_alloc_existing(layout: Layout) -> Option<core::ptr::NonNull<u8>> {
            let remain = FAIL_AFTER.load(SeqCst);
            if remain == 0 {
                return None;
            }
            if remain != usize::MAX {
                FAIL_AFTER.fetch_sub(1, SeqCst);
            }
            // SAFETY: valid nonzero Layout checked by the production ledger.
            let p = core::ptr::NonNull::new(unsafe { std::alloc::alloc_zeroed(layout) })?;
            let row = ALLOC_ROWS
                .iter()
                .find(|row| row.ptr.load(SeqCst) == 0)
                .unwrap();
            row.size.store(layout.size(), Relaxed);
            row.align.store(layout.align(), Relaxed);
            row.ptr.store(p.as_ptr() as usize, SeqCst);
            LIVE_BYTES.fetch_add(layout.size(), SeqCst);
            Some(p)
        }
    }
    pub mod paging {
        use super::*;
        pub mod flags {
            pub const PRESENT: u64 = 1;
            pub const WRITABLE: u64 = 2;
            pub const USER: u64 = 4;
            pub const GLOBAL: u64 = 256;
            pub const NO_EXECUTE: u64 = 1 << 63;
        }
        struct Mapping {
            base: u64,
            lo: u64,
            hi: u64,
            frame: Option<u64>,
            rights: u64,
        }
        static MAPPED: Mutex<Vec<Mapping>> = Mutex::new(Vec::new());
        fn covers(m: &Mapping, v: u64) -> bool {
            m.base == v || (m.lo <= v && v < m.hi)
        }
        pub fn nx() -> u64 {
            flags::NO_EXECUTE
        }
        pub fn kernel_pml4() -> u64 {
            0
        }
        pub fn kernel_prepare_pd(_: u64) -> Result<(), ()> {
            Ok(())
        }
        pub fn translate_in(_: u64, virt: u64) -> Option<(u64, u64)> {
            let a = MAPPED.lock().unwrap();
            a.iter()
                .find(|m| covers(m, virt))
                .and_then(|m| Some((m.frame?, m.rights)))
        }
        pub fn kernel_pt_present(base: u64) -> bool {
            MAPPED.lock().unwrap().iter().any(|m| m.base == base)
        }
        pub fn kernel_map(base: u64, phys: u64, rights: u64) -> Result<(), ()> {
            MAPPED.lock().unwrap().push(Mapping {
                base,
                lo: 0,
                hi: 0,
                rights,
                frame: Some(phys),
            });
            Ok(())
        }
        pub fn alias(base: u64, lo: u64, hi: u64) {
            let mut a = MAPPED.lock().unwrap();
            let m = a.iter_mut().find(|e| e.base == base).unwrap();
            (m.lo, m.hi) = (lo, hi);
        }
        pub fn kernel_update_flags(base: u64, set: u64, clear: u64) -> bool {
            let mut a = MAPPED.lock().unwrap();
            let Some(m) = a.iter_mut().find(|e| e.base == base) else {
                return false;
            };
            m.rights = (m.rights | set) & !clear;
            true
        }
        pub fn kernel_unmap(virt: u64) -> Option<u64> {
            if WATCH_CLEANUP.load(SeqCst) {
                BEFORE_UNMAP.store(LIVE_BYTES.load(SeqCst), SeqCst);
            }
            MAPPED
                .lock()
                .unwrap()
                .iter_mut()
                .find(|m| covers(m, virt))?
                .frame
                .take()
        }
        pub fn kernel_release_pt(base: u64) -> Option<u64> {
            let mut a = MAPPED.lock().unwrap();
            let p = a.iter().position(|m| m.base == base && m.frame.is_none())?;
            a.swap_remove(p);
            Some(19)
        }
    }
}

mod ld {
    use super::*;
    use abi::elf::Elf64Sym;
    use memory::{PAGE_SIZE, paging};
    pub trait LinkTarget {
        fn page_flags(&self, writable: bool, executable: bool) -> u64;
        fn phys(&self, virt: u64) -> Option<u64>;
        fn map_new(&mut self, virt: u64, flags: u64) -> Result<(), i64>;
        fn update_flags(&mut self, virt: u64, set: u64, clear: u64) -> bool;
        fn unmap_free(&mut self, virt: u64);
    }
    pub struct LoadedSo {
        pub base: u64,
        pub start: u64,
        pub end: u64,
        pub pages: u64,
        pub relocs: u64,
        pub relro_pages: u64,
        rows: Vec<(&'static [u8], u64)>,
    }
    fn exports() -> Vec<(&'static [u8], u64)> {
        vec![
            (b"cos_module_init", legacy_init as *const () as u64),
            (b"cos_module_exit", legacy_exit as *const () as u64),
            (b"hello_answer", legacy_call as *const () as u64),
        ]
    }
    pub fn link_image<T: LinkTarget>(
        data: &[u8],
        target: &mut T,
        place: impl FnOnce(u64) -> Result<u64, i64>,
        resolve: &dyn Fn(&[u8]) -> Option<u64>,
        _: &str,
    ) -> Result<LoadedSo, i64> {
        let rows = exports();
        #[cfg(feature = "wp94-module-heap")]
        let mut rows = rows;
        if data == b"legacy.ko" {
            resolve(b"cos_log").ok_or(errno::ENOEXEC)?;
        } else {
            let alloc = resolve(b"cos_alloc").ok_or(errno::ENOEXEC)?;
            #[cfg(feature = "wp94-module-heap")]
            {
                ALLOC_ENTRY.store(alloc, SeqCst);
                FREE_ENTRY.store(resolve(b"cos_free").ok_or(errno::ENOEXEC)?, SeqCst);
                if data != b"legacy_heap.ko" {
                    rows.clear();
                }
                rows.extend_from_slice(&[
                    (b"cos_module_init_heap_v1", owned_init as *const () as u64),
                    (b"cos_module_call_heap_v1", owned_call as *const () as u64),
                    (b"cos_module_exit_heap_v1", owned_exit as *const () as u64),
                ]);
                if data == b"partial.ko" {
                    rows.pop();
                }
                if data == b"mixed_import.ko" {
                    resolve(b"cos_log").ok_or(errno::ENOEXEC)?;
                }
            }
            #[cfg(not(feature = "wp94-module-heap"))]
            {
                let _ = alloc;
                return Err(errno::ENOEXEC);
            }
        }
        let lo = rows.iter().map(|(_, v)| *v).min().unwrap() & !(PAGE_SIZE - 1);
        let hi = (rows.iter().map(|(_, v)| *v).max().unwrap() | (PAGE_SIZE - 1)) + 1;
        let base = place(PAGE_SIZE)?;
        target.map_new(base, target.page_flags(data == b"non_rx.ko", true))?;
        paging::alias(base, lo, hi);
        Ok(LoadedSo {
            base: 0,
            start: lo,
            end: hi,
            pages: 1,
            relocs: 2,
            relro_pages: 1,
            rows,
        })
    }
    pub fn find_symbol<T: LinkTarget>(_: &T, so: &LoadedSo, name: &[u8]) -> Option<u64> {
        so.rows
            .iter()
            .find(|(row, _)| *row == name)
            .map(|(_, addr)| *addr)
    }
    pub fn declared_symbols<T: LinkTarget, const N: usize>(
        space: &T,
        so: &LoadedSo,
        policy: [&[u8]; N],
    ) -> Result<[Option<Elf64Sym>; N], i64> {
        Ok(policy.map(|name| {
            find_symbol(space, so, name).map(|addr| Elf64Sym {
                st_name: 0,
                st_info: 0x12,
                st_other: 0,
                st_shndx: 1,
                st_value: addr,
                st_size: 1,
            })
        }))
    }
}

static LEGACY_EXITS: AtomicUsize = AtomicUsize::new(0);
extern "C" fn legacy_init() -> i32 {
    0
}
extern "C" fn legacy_call() -> u64 {
    42
}
extern "C" fn legacy_exit() {
    LEGACY_EXITS.fetch_add(1, SeqCst);
}

fn assert_empty() {
    assert_eq!(lkm::frames_in_use(), 0);
    assert!(lkm::list().is_empty());
    assert_eq!(LIVE_BYTES.load(SeqCst), 0);
    assert!(!BAD_LAYOUT.load(SeqCst));
}

#[test]
fn legacy_hello_stage_retains_exports_pin_call_and_exit() {
    let _guard = RUN.lock().unwrap();
    assert_eq!(lkm::init().unwrap().2, 3);
    let load = lkm::load("/", "legacy.ko").unwrap_or_else(|e| panic!("{}", e.detail));
    assert_eq!(load.imports, 1);
    assert_eq!(lkm::call("legacy", "hello_answer").ok(), Some(42));
    assert!(lkm::pin("legacy", "hello_answer").is_ok());
    assert_eq!(lkm::unload("legacy").err().unwrap().code, errno::EBUSY);
    lkm::unpin("legacy");
    let end = lkm::unload("legacy").ok().unwrap();
    assert!(end.slot_clear && end.leaked == 0 && end.pages == 1 && end.tables == 1);
    assert_eq!(LEGACY_EXITS.load(SeqCst), 1);
    assert_empty();
}

#[cfg(not(feature = "wp94-module-heap"))]
#[test]
fn ordinary_build_does_not_resolve_heap_symbols() {
    let _guard = RUN.lock().unwrap();
    let err = lkm::load("/", "owned.ko").err().unwrap();
    assert!(err.detail.contains("unresolved symbol 'cos_alloc'"));
    assert_empty();
}

#[cfg(feature = "wp94-module-heap")]
static ALLOC_ENTRY: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "wp94-module-heap")]
static FREE_ENTRY: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "wp94-module-heap")]
static EXIT_TOKEN: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "wp94-module-heap")]
static LAST_SCOPE: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "wp94-module-heap")]
static OWNED_EXITS: AtomicUsize = AtomicUsize::new(0);
#[cfg(feature = "wp94-module-heap")]
static RUN_MODE: AtomicUsize = AtomicUsize::new(0);

#[cfg(feature = "wp94-module-heap")]
fn allocate(scope: Scope, size: usize, align: usize) -> ModuleAllocation {
    // SAFETY: the production resolver supplies this exact C allocator entry.
    let f = unsafe {
        core::mem::transmute::<usize, extern "C" fn(Scope, usize, usize) -> ModuleAllocation>(
            ALLOC_ENTRY.load(SeqCst) as usize,
        )
    };
    f(scope, size, align)
}
#[cfg(feature = "wp94-module-heap")]
fn release(scope: Scope, token: u64) -> i32 {
    // SAFETY: the production resolver supplies this exact C release entry.
    let f = unsafe {
        core::mem::transmute::<usize, extern "C" fn(Scope, u64) -> i32>(
            FREE_ENTRY.load(SeqCst) as usize
        )
    };
    f(scope, token)
}

#[cfg(feature = "wp94-module-heap")]
extern "C" fn owned_init(scope: Scope) -> i32 {
    if RUN_MODE.load(SeqCst) == 1 {
        return if allocate(scope, 87, 32).token != 0 {
            9
        } else {
            8
        };
    }
    if RUN_MODE.load(SeqCst) == 2 {
        assert_eq!(
            lkm::load("/", "owned.ko").err().unwrap().code,
            errno::EEXIST
        );
    }
    let a = allocate(scope, 63, 64);
    if a.pointer.is_null() || a.token == 0 {
        return 1;
    }
    // SAFETY: test reads only the first byte of this real live block.
    assert_eq!(unsafe { a.pointer.read_volatile() }, 0);
    assert_eq!(a.pointer as usize % 64, 0);
    let scratch = allocate(scope, 29, 8);
    if scratch.token == 0 || release(scope, scratch.token) != 0 {
        return 2;
    }
    let e = allocate(scope, 11, 16);
    if e.token == 0 {
        return 3;
    }
    EXIT_TOKEN.store(e.token, SeqCst);
    LAST_SCOPE.store(scope, SeqCst);
    0
}

#[cfg(feature = "wp94-module-heap")]
extern "C" fn owned_call(scope: Scope) -> u64 {
    assert_eq!(lkm::unload("owned").err().unwrap().code, errno::EBUSY);
    assert_eq!(
        lkm::call("owned", "cos_module_call_heap_v1")
            .err()
            .unwrap()
            .code,
        errno::EBUSY
    );
    lkm::unpin("owned"); // never releases the explicit live call
    assert_eq!(lkm::unload("owned").err().unwrap().code, errno::EBUSY);
    assert_ne!(scope, LAST_SCOPE.load(SeqCst));
    assert_eq!(allocate(LAST_SCOPE.load(SeqCst), 4, 8).token, 0);
    assert_eq!(allocate(scope, 65 * 1024, 8).token, 0);
    assert_eq!(allocate(scope, 0, 8).token, 0);
    let scratch = allocate(scope, 17, 16);
    assert_ne!(scratch.token, 0);
    assert_eq!(release(scope, scratch.token), 0);
    if RUN_MODE.load(SeqCst) == 3 {
        arch::percpu::current()
            .context_switches
            .fetch_add(1, SeqCst);
    }
    63
}

#[cfg(feature = "wp94-module-heap")]
extern "C" fn owned_exit(scope: Scope) {
    OWNED_EXITS.fetch_add(1, SeqCst);
    assert_eq!(allocate(scope, 1, 8).token, 0);
    assert_eq!(release(scope, EXIT_TOKEN.swap(0, SeqCst)), 0);
}

#[cfg(feature = "wp94-module-heap")]
mod wp94 {
    use super::*;
    fn loaded() -> lkm::ModInfo {
        lkm::load("/", "owned.ko").unwrap_or_else(|e| panic!("{}", e.detail))
    }
    fn released() -> lkm::UnloadInfo {
        lkm::unload("owned").unwrap_or_else(|e| panic!("{}", e.detail))
    }
    fn watch_unmap() {
        BEFORE_UNMAP.store(usize::MAX, SeqCst);
        WATCH_CLEANUP.store(true, SeqCst);
    }
    fn check_unmap() {
        WATCH_CLEANUP.store(false, SeqCst);
        assert_eq!(
            BEFORE_UNMAP.load(SeqCst),
            0,
            "backing must already be returned before image teardown"
        );
    }
    #[test]
    fn exact_report_matches_actual_allocations_and_exit_releases() {
        let _guard = RUN.lock().unwrap();
        let initial = FREE_BYTES.load(SeqCst);
        assert_eq!(loaded().heap_bytes, Some(74));
        assert_eq!(lkm::list()[0].heap_bytes, Some(74));
        assert_eq!(LIVE_BYTES.load(SeqCst), 74);
        assert_eq!(lkm::call("owned", "cos_module_call_heap_v1").ok(), Some(63));
        assert_eq!(lkm::list()[0].heap_bytes, Some(74));
        watch_unmap();
        let end = released();
        check_unmap();
        assert_eq!(end.reclaimed_heap_bytes, Some(63));
        assert!(end.slot_clear && end.leaked == 0);
        assert_eq!(FREE_BYTES.load(SeqCst) - initial, 63 + 29 + 11 + 17);
        assert_empty();
    }
    #[test]
    fn failed_init_returns_exact_87_bytes_and_skips_exit() {
        let _guard = RUN.lock().unwrap();
        RUN_MODE.store(1, SeqCst);
        let before = FREE_BYTES.load(SeqCst);
        let exits = OWNED_EXITS.load(SeqCst);
        watch_unmap();
        let err = lkm::load("/", "owned.ko").err().unwrap();
        check_unmap();
        assert_eq!(err.code, errno::EIO);
        assert!(
            err.detail
                .contains("returned 9; reclaimed 87 requested bytes"),
            "{}",
            err.detail
        );
        assert_eq!(FREE_BYTES.load(SeqCst) - before, 87);
        assert_eq!(OWNED_EXITS.load(SeqCst), exits);
        assert_empty();
        RUN_MODE.store(0, SeqCst);
        assert_eq!(loaded().heap_bytes, Some(74));
        assert_eq!(released().reclaimed_heap_bytes, Some(63));
        assert_empty();
    }
    #[test]
    fn exhausted_backing_cancels_and_retires_partial_init() {
        let _guard = RUN.lock().unwrap();
        FAIL_AFTER.store(1, SeqCst);
        watch_unmap();
        let err = lkm::load("/", "owned.ko").err().unwrap();
        check_unmap();
        FAIL_AFTER.store(usize::MAX, SeqCst);
        assert!(
            err.detail
                .contains("returned 2; reclaimed 63 requested bytes")
        );
        assert_empty();
        assert_eq!(loaded().heap_bytes, Some(74));
        released();
        assert_empty();
    }
    #[test]
    fn incomplete_mixed_or_non_executable_declarations_fail_before_callbacks() {
        let _guard = RUN.lock().unwrap();
        for path in [
            "partial.ko",
            "legacy_heap.ko",
            "mixed_import.ko",
            "non_rx.ko",
        ] {
            let err = lkm::load("/", path).err().unwrap();
            assert_eq!(err.code, errno::ENOEXEC, "{path}");
            assert_empty();
        }
    }
    #[test]
    fn callback_context_is_required_and_refusal_restores_publication() {
        let _guard = RUN.lock().unwrap();
        let irq = arch::cpu::irq_save();
        assert_eq!(lkm::load("/", "owned.ko").err().unwrap().code, errno::EBUSY);
        assert_empty();
        assert!(!arch::cpu::interrupts_enabled());
        arch::cpu::irq_restore(irq);
        loaded();
        let irq = arch::cpu::irq_save();
        assert_eq!(
            lkm::call("owned", "cos_module_call_heap_v1")
                .err()
                .unwrap()
                .code,
            errno::EBUSY
        );
        assert_eq!(lkm::unload("owned").err().unwrap().code, errno::EBUSY);
        assert_eq!(lkm::list()[0].heap_bytes, Some(74));
        assert_eq!(allocate(LAST_SCOPE.load(SeqCst), 4, 8).token, 0);
        assert!(!arch::cpu::interrupts_enabled());
        arch::cpu::irq_restore(irq);
        assert_eq!(released().reclaimed_heap_bytes, Some(63));
        assert_empty();
    }
    #[test]
    fn exact_hook_no_legacy_pin_and_name_reserved_until_published() {
        let _guard = RUN.lock().unwrap();
        RUN_MODE.store(2, SeqCst);
        loaded();
        RUN_MODE.store(0, SeqCst);
        assert_eq!(
            lkm::pin("owned", "cos_module_call_heap_v1")
                .err()
                .unwrap()
                .code,
            errno::EPERM
        );
        assert_eq!(
            lkm::call("owned", "cos_module_exit_heap_v1")
                .err()
                .unwrap()
                .code,
            errno::ESRCH
        );
        released();
        assert_empty();
    }
    // The test runner executes every case in a fresh process, so deliberate
    // conservative retention here cannot contaminate the ordinary cases.
    #[test]
    fn lost_callback_context_keeps_pin_and_module_image() {
        let _guard = RUN.lock().unwrap();
        loaded();
        RUN_MODE.store(3, SeqCst);
        let err = lkm::call("owned", "cos_module_call_heap_v1").err().unwrap();
        assert!(err.slot_retained);
        assert!(arch::cpu::interrupts_enabled());
        assert_eq!(lkm::unload("owned").err().unwrap().code, errno::EBUSY);
        assert_eq!(
            lkm::call("owned", "cos_module_call_heap_v1")
                .err()
                .unwrap()
                .code,
            errno::EBUSY
        );
        assert_eq!(lkm::list()[0].heap_bytes, Some(74));
        assert_eq!(lkm::frames_in_use(), 2);
    }
}
