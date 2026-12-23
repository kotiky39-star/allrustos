#[cfg(test)]
mod host_cases {
    use super::*;
    use std::sync::Mutex;

    #[repr(align(4096))]
    struct Arena([u8; 16384]);

    fn with_heap(size: usize, run: impl FnOnce(Heap)) {
        let mut arena = Box::new(Arena([0; 16384]));
        let mut heap = Heap {
            free_list_ready: true,
            bump_next: 0,
            bump_allocs: 0,
            head: null_mut(),
            end: HEAP_START + HEAP_MAX,
            used: size,
            allocs: 0,
            frees: 0,
            reallocs_in_place: 0,
        };
        heap.list_free(arena.0.as_mut_ptr() as usize, size);
        run(heap);
        std::hint::black_box(&mut arena);
    }

    #[test]
    fn exact_business_self_test_restores_heap_and_coalesces() {
        with_heap(16384, |mut heap| {
            let head = heap.head;
            let uses = heap.used;
            assert_eq!(self_test_heap(&mut heap), Ok(()));
            assert_eq!(heap.used, uses);
            assert_eq!(heap.head, head);
            // SAFETY: head points into our still-live arena.
            assert_eq!(unsafe { (*heap.head).size }, 16384);
            assert!(heap.reallocs_in_place > 0);
            assert_eq!(self_test_heap(&mut heap), Ok(()));
        });
    }

    #[test]
    fn partial_setup_and_moving_realloc_failure_release_every_block() {
        for (capacity, expected) in [(1024, "aligned allocation failed"), (6144, "realloc allocation failed")] {
            with_heap(capacity, |mut heap| {
                assert_eq!(self_test_heap(&mut heap), Err(expected));
                assert!(heap.allocs > 0);
                assert_eq!(heap.used, 0);
                assert_eq!(heap.frees, heap.allocs + 1);
            });
        }
    }

    #[test]
    fn another_cpu_can_fool_old_snapshots_but_not_guarded_self_test() {
        with_heap(16384, |heap| {
            let shared = Mutex::new(heap);
            let before = shared.lock().unwrap().used;
            let layout = Layout::from_size_align(112, 16).unwrap();
            let other = std::thread::scope(|scope| {
                scope.spawn(|| shared.lock().unwrap().allocate_list(layout) as usize).join().unwrap()
            });
            assert_ne!(other, 0);
            let mut guard = shared.lock().unwrap();
            let before_test = guard.used;
            // Another thread cannot change the measured global state while the real test runs.
            std::thread::scope(|scope| {
                assert!(scope.spawn(|| shared.try_lock().is_err()).join().unwrap());
                assert_eq!(self_test_heap(&mut guard), Ok(()));
            });
            assert_eq!(guard.used, before_test);
            assert_ne!(guard.used, before);  // Old guard reports "leak" on balanced test.
            let own_leak = guard.allocate_list(layout);
            assert!(!own_leak.is_null());
            guard.list_free(other, layout.size());
            assert_eq!(guard.used, before_test); // An equal external free hides a real leak in old snapshots.
            guard.list_free(own_leak as usize, layout.size());
            assert_eq!(guard.used, before);
        });
    }
}
