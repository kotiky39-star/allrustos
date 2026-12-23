#![allow(dead_code)]
extern crate alloc;
mod sync {
    pub struct SpinLock<T>(std::sync::Mutex<T>);
    impl<T> SpinLock<T> {
        pub const fn new(_: &str, value: T) -> Self { Self(std::sync::Mutex::new(value)) }
        pub fn lock(&self) -> std::sync::MutexGuard<'_, T> { self.0.lock().unwrap() }
    }
    pub struct StaticCell<T>(core::cell::UnsafeCell<T>);
    impl<T> StaticCell<T> {
        pub const fn new(value:T) -> Self { Self(core::cell::UnsafeCell::new(value)) }
        pub fn get(&self) -> *mut T { self.0.get() }
    }
    // SAFETY: this fixture only needs the address of the static bump arena,
    // never dereferences or mutates it.
    unsafe impl<T: Send> Sync for StaticCell<T> {}
}
mod memory {
    pub const PAGE_SIZE: u64 = 4096;
    pub fn align_up(value: u64, align: u64) -> u64 { (value + align - 1) & !(align - 1) }
    pub mod frame {
        pub fn alloc() -> Option<u64> { panic!("host fixture cannot map kernel pages") }
        pub fn free(_: u64) { panic!("host fixture cannot map kernel pages") }
    }
    pub mod paging {
        pub mod flags { pub const WRITABLE: u64 = 2; pub const GLOBAL: u64 = 256; }
        pub fn nx() -> u64 { 0 }
        pub fn kernel_map(_: u64, _: u64, _: u64) -> Result<(), ()> { panic!("host fixture cannot map kernel pages") }
    }
    pub mod heap {
        #![allow(dead_code)]
        include!("heap-host-body.rs");
    }
}
