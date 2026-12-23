extern crate alloc;
#[path = "../../kernel/src/arch/idt_store.rs"]
mod idt_store;
use idt_store::ApIdts;

#[test]
fn bsp_does_not_consume_an_ap_page() {
    let t = [0u128; 256];
    let set = ApIdts::from_template(0, &t).unwrap();
    assert!(set.table(0).is_none());
    assert!(set.table(1).is_none());
    assert!(ApIdts::from_template(usize::MAX, &t).is_err());
}

#[test]
fn all_255_ap_slots_preserve_all_gates_and_own_independent_aligned_pages() {
    let t: [u128; 256] = core::array::from_fn(|i| (i as u128 + 1) << 72 | (255 - i) as u128);
    let set = ApIdts::from_template(255, &t).unwrap();
    let mut previous = None;
    for id in 1..=255 {
        let seen = set.table(id).unwrap();
        let address = seen.as_ptr() as usize;
        assert_eq!(address % 4096, 0);
        assert_ne!(seen.as_ptr(), t.as_ptr());
        if let Some(prev) = previous { assert_eq!(address - prev, 4096); }
        previous = Some(address);
        assert_eq!(seen, &t);
    }
    assert!(set.table(256).is_none());
    assert!(set.table(u32::MAX).is_none());
}
