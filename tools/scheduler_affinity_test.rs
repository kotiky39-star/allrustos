//! Тот же тип, что и в ядре. Высокие биты проверяются без запуска гостя.
#[path = "../abi/src/cpuset.rs"] pub mod cpuset;
use cpuset::CpuSet;

#[test]
fn every_slot_is_unique_and_roundtrips_as_shell_hex() {
    for slot in 0..256 {
        let v = CpuSet::only(slot).unwrap();
        assert_eq!(v.iter().collect::<Vec<_>>(), vec![slot]);
        assert_eq!(CpuSet::parse_hex(&format!("{v:#x}")), Some(v));
        for other in 0..256 { assert_eq!(v.contains(other), slot == other); }
    }
    assert!(CpuSet::only(256).is_none());
    assert!(CpuSet::only(u32::MAX).is_none());
    assert!(!CpuSet::BSP.contains(u32::MAX));
}

#[test]
fn sparse_admission_preserves_holes_and_word_boundaries() {
    let ids = [0,31,32,63,64,127,128,191,192,254,255];
    let sparse = ids.into_iter().fold(CpuSet::EMPTY, |a, b| a.union(CpuSet::only(b).unwrap()));
    let high = CpuSet::parse_hex(&format!("0X{}", "F".repeat(64))).unwrap();
    assert_eq!(sparse.intersection(high).iter().collect::<Vec<_>>(),ids);
    assert_eq!(sparse.intersection(CpuSet::only(33).unwrap()), CpuSet::EMPTY);
    assert_eq!(sparse.union(sparse), sparse);
    assert_eq!(CpuSet::EMPTY.iter().next(), None);
    assert_eq!(format!("{:#x}",CpuSet::BSP),"0x1");
}

#[test]
fn invalid_masks_never_truncate_or_alias_bsp() {
    for bad in ["", "0x", "0X", "0x0x1", "f_g", "-1", " 1", "1 ", "ф"] {
        assert!(CpuSet::parse_hex(bad).is_none(), "{bad:?}");
    }
    assert!(CpuSet::parse_hex(&format!("1{}", "0".repeat(64))).is_none());
    assert_eq!(CpuSet::parse_hex("0000"), Some(CpuSet::EMPTY));
    assert_eq!(format!("{:#x}",CpuSet::EMPTY),"0x0");
}

#[test]
fn mixed_masks_match_independent_256_bool_oracle() {
    let mut x=0x5eeda17c8192_204fu64;
    let mut sample = || { x^=x<<13; x^=x>>7; x^=x<<17; x };
    for _ in 0..64 {
        let mut a=CpuSet::EMPTY; let mut b=CpuSet::EMPTY;
        let mut aa=[false;256]; let mut bb=[false;256];
        for i in 0..256 {
            aa[i]=sample()&1==1; bb[i]=sample()&1==1;
            let one=CpuSet::only(i as u32).unwrap();
            if aa[i] {a=a.union(one);}
            if bb[i] {b=b.union(one);}
        }
        let and:Vec<_>=(0..256).filter(|&i|aa[i]&&bb[i]).map(|i|i as u32).collect();
        let or:Vec<_>=(0..256).filter(|&i|aa[i]||bb[i]).map(|i|i as u32).collect();
        assert_eq!(a.intersection(b).iter().collect::<Vec<_>>(),and);
        assert_eq!(a.union(b).iter().collect::<Vec<_>>(),or);
    }
}
