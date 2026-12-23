//! Compile the real kernel heap against a private host arena. The Python
//! driver removes only the declaration that installs it as this process's
//! global allocator; std and the test harness still use their normal heap.
#![allow(dead_code)]

mod sync {
    use core::cell::UnsafeCell;
    use std::sync::{Mutex, MutexGuard};

    pub struct SpinLock<T>(Mutex<T>);
    impl<T> SpinLock<T> {
        pub const fn new(_: &str, data: T) -> Self {
            Self(Mutex::new(data))
        }
        pub fn lock(&self) -> MutexGuard<'_, T> {
            self.0.lock().unwrap()
        }
    }

    pub struct StaticCell<T>(UnsafeCell<T>);
    // SAFETY: the heap accesses its fixed bump arena only under HEAP's lock.
    unsafe impl<T> Sync for StaticCell<T> {}
    impl<T> StaticCell<T> {
        pub const fn new(value: T) -> Self {
            Self(UnsafeCell::new(value))
        }
        pub fn get(&self) -> *mut T {
            self.0.get()
        }
    }
}

mod memory {
    pub const PAGE_SIZE: u64 = 4096;
    pub fn align_up(value: u64, align: u64) -> u64 {
        (value + align - 1) & !(align - 1)
    }
    pub mod frame {
        pub fn alloc() -> Option<u64> {
            panic!("no backing page growth is allowed in this test")
        }
        pub fn free(_: u64) {
            panic!("no backing page was obtained")
        }
    }
    pub mod paging {
        pub mod flags {
            pub const WRITABLE: u64 = 2;
            pub const GLOBAL: u64 = 256;
        }
        pub fn nx() -> u64 {
            1 << 63
        }
        pub fn kernel_map(_: u64, _: u64, _: u64) -> Result<(), ()> {
            panic!("no mapping in host arena")
        }
    }

    // One exact regular source file, copied and with the global registration
    // attribute disabled by the Python driver. Production methods are intact.
    #[path = "production_heap.rs"]
    mod heap;
}
