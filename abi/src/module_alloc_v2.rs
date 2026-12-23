//! Internal qualification ABI. The exact fixture receives the function
//! pointers only during its synchronous callback, not as module imports.

#[repr(C)]
pub struct Allocation {
    pub pointer: *mut u8,
    pub token: u64,
}

impl Allocation {
    pub const NONE: Self = Self {
        pointer: core::ptr::null_mut(),
        token: 0,
    };
}

pub type Alloc = extern "C" fn(scope: u64, size: usize, align: usize) -> Allocation;
pub type Free = extern "C" fn(scope: u64, token: u64) -> i32;
pub type Init = extern "C" fn(owner: u64, scope: u64, alloc: Alloc, free: Free) -> i32;
pub type Call = extern "C" fn(owner: u64, scope: u64, alloc: Alloc, free: Free) -> u64;
pub type Exit = extern "C" fn(owner: u64, scope: u64, alloc: Alloc, free: Free);
