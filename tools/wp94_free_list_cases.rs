// Appended as a module to the exact heap body by the host-only driver.
#[cfg(test)]
mod wp94_cases {
    use super::*;
    use std::sync::Mutex;

    const SIZE: usize = 8192;
    static RUN: Mutex<()> = Mutex::new(());

    struct Arena {
        pointer: *mut u8,
        layout: Layout,
    }

    impl Arena {
        fn attach(ready: bool) -> Self {
            let layout = Layout::from_size_align(SIZE, 4096).unwrap();
            // SAFETY: SIZE valid aligned bytes owned here until Arena::drop.
            let p = unsafe { std::alloc::alloc(layout) };
            assert!(!p.is_null());
            // SAFETY: the fresh allocation has exactly SIZE usable bytes.
            unsafe { p.write_bytes(0xb2, SIZE) };
            let mut heap = HEAP.lock();
            assert!(heap.head.is_null());
            heap.free_list_ready = ready;
            heap.used = SIZE;
            heap.list_free(p as usize, SIZE);
            Self { pointer: p, layout }
        }
    }

    impl Drop for Arena {
        fn drop(&mut self) {
            let mut heap = HEAP.lock();
            heap.head = null_mut();
            heap.free_list_ready = false;
            heap.used = 0;
            // SAFETY: no future allocator access to the detached test arena,
            // which this scope frees using the original host allocation Layout.
            unsafe { std::alloc::dealloc(self.pointer, self.layout) };
        }
    }

    #[test]
    fn zeroes_and_aligns_then_coalesces_unrounded_byte_requests() {
        let _guard = RUN.lock().unwrap();
        let _arena = Arena::attach(true);
        let before = stats();
        let layouts =
            [(63, 64), (29, 4096), (11, 16)].map(|(n, a)| Layout::from_size_align(n, a).unwrap());
        let blocks = layouts.map(|l| module_alloc_existing(l).unwrap());
        for (index, (pointer, layout)) in blocks.iter().zip(layouts).enumerate() {
            assert_eq!(pointer.as_ptr() as usize % layout.align(), 0);
            // SAFETY: live unique allocation contains layout.size() initialized bytes.
            let data = unsafe { core::slice::from_raw_parts_mut(pointer.as_ptr(), layout.size()) };
            assert!(data.iter().all(|&b| b == 0));
            data.fill(index as u8 + 5);
        }
        assert_eq!(stats().used - before.used, 64 + 32 + 16);
        for i in [1, 0, 2] {
            // SAFETY: blocks are returned exactly once to their original kernel
            // free-list allocator, with the original canonical Layout.
            unsafe { ALLOCATOR.dealloc(blocks[i].as_ptr(), layouts[i]) };
        }
        let after = stats();
        assert_eq!(after.used, before.used);
        assert_eq!(after.largest_free, SIZE);
        assert_eq!(after.free_blocks, 1);
        assert_eq!(after.mapped, 0);
    }

    #[test]
    fn unready_free_list_never_uses_bump_arena() {
        let _guard = RUN.lock().unwrap();
        let _arena = Arena::attach(false);
        let before = stats();
        assert!(module_alloc_existing(Layout::from_size_align(63, 64).unwrap()).is_none());
        let after = stats();
        assert_eq!(after.bump_used, before.bump_used);
        assert_eq!(after.allocs, before.allocs);
    }

    #[test]
    fn exhausted_arena_does_not_map_or_grow_and_reopens_after_free() {
        let _guard = RUN.lock().unwrap();
        let arena = Arena::attach(true);
        let layout = Layout::from_size_align(SIZE, 4096).unwrap();
        let p = module_alloc_existing(layout).unwrap();
        assert!(module_alloc_existing(Layout::from_size_align(16, 16).unwrap()).is_none());
        // SAFETY: original block and Layout, no users after allocation test.
        unsafe { ALLOCATOR.dealloc(p.as_ptr(), layout) };
        assert_eq!(stats().used, 0);
        let p = module_alloc_existing(layout).unwrap();
        assert_eq!(p.as_ptr(), arena.pointer);
        // SAFETY: a new live allocation with this original Layout.
        unsafe { ALLOCATOR.dealloc(p.as_ptr(), layout) };
    }
}
