//! Host controls for the exact observer source plus a fake read-only transport.
//! The kernel NVMe controller path, instruction timing and boot are not run.
#![deny(warnings)]
#[path = "../kernel/src/nvme/gpt_profile.rs"]
mod gpt_profile;
#[path = "../kernel/src/vfs/gpt_metadata.rs"]
mod gpt_metadata;

use fat::FatError;
use std::cell::RefCell;

const GOOD: &[u8] = include_bytes!("fixtures/slotimg/layout.img");
const BLOCKS: u64 = (GOOD.len()/512) as u64;
const BAR: u64 = 0xfe128000;
const LBAF_512_DATA_ONLY: u32=9<<16;

mod sync {
    pub(super) struct Mutex<T>(std::sync::Mutex<T>);
    impl<T> Mutex<T> {
        pub const fn new(_: &'static str,data:T)->Self{Self(std::sync::Mutex::new(data))}
        pub fn lock(&self)->std::sync::MutexGuard<'_,T>{self.0.lock().unwrap()}
    }
}
mod vfs {
    use crate::nvme::NvmeDisk;
    #[derive(Copy,Clone)]
    pub(crate) enum Disk { Nvme(NvmeDisk), Other }
}
mod nvme {
    use crate::{LOG,State, BAR};
    use fat::FatError;
    #[derive(Clone,Copy,PartialEq,Eq)]
    pub(crate) struct GptMetadataRoute{
        pub bar:u64,
        pub namespace:u32,
        pub blocks:u64,
    }
    #[derive(Clone,Copy)]
    pub(crate) struct NvmeDisk(pub u8);
    impl NvmeDisk {
        pub(crate) fn gpt_metadata_route(self)->Option<GptMetadataRoute>{
            LOG.with_borrow_mut(|s| {
                s.routes.push(self.0);
                if self.0 != s.selected || !s.claim || s.flip && !s.reads.is_empty(){return None}
                Some(GptMetadataRoute{bar:BAR,namespace:1,blocks:(s.bytes.len()/512) as u64})
            })
        }
        pub(crate) fn read_gpt_metadata(self, r:GptMetadataRoute, lba:u64, dst:&mut [u8;512])->Result<(),FatError>{
            LOG.with_borrow_mut(|s: &mut State| {
                s.reads.push((self.0,lba));
                if r.bar!=BAR || r.namespace!=1 || self.0!=s.selected
                    || !crate::gpt_profile::allowed_metadata_lba(r.blocks,lba)
                    || s.fail==Some(lba) {
                    return Err(FatError::Io)
                }
                let p=lba as usize*512;dst.copy_from_slice(&s.bytes[p..p+512]);Ok(())
            })
        }
    }
}
#[derive(Default)]
struct State{
    bytes:Vec<u8>,
    selected:u8,
    claim:bool,
    flip:bool,
    fail:Option<u64>,
    routes:Vec<u8>,
    reads:Vec<(u8,u64)>,
    out:Vec<String>,
}
thread_local! { static LOG: RefCell<State> = RefCell::new(State::default()); }
macro_rules! serial_println {
    ($($arg:tt)*) => { crate::LOG.with_borrow_mut(|s|s.out.push(format!($($arg)*))) };
}
pub(crate) use serial_println;

fn reset(){
    LOG.with_borrow_mut(|s|*s=State{selected:7,claim:true,bytes:GOOD.to_vec(),..State::default()});
}
fn run(error:FatError)->FatError {
    gpt_metadata::preserve_mount_error(vfs::Disk::Nvme(nvme::NvmeDisk(7)),error)
}

#[test]
fn explicit_format_zero_known_512_no_metadata_and_no_protection(){
    assert_eq!((gpt_profile::FLBAS_OFFSET,gpt_profile::DPS_OFFSET),(26,29));
    assert_eq!(gpt_profile::admit(BLOCKS,0,0,LBAF_512_DATA_ONLY),Some(BLOCKS));
    for (flbas,dps,lbaf0) in [
        (1,0,LBAF_512_DATA_ONLY),(0x10,0,LBAF_512_DATA_ONLY),(0x20,0,LBAF_512_DATA_ONLY),
        (0x80,0,LBAF_512_DATA_ONLY),(0,1,LBAF_512_DATA_ONLY),(0,8,LBAF_512_DATA_ONLY),
        (0,0,12<<16),(0,0,LBAF_512_DATA_ONLY|8),(0,0,0)
    ]{
        assert_eq!(gpt_profile::admit(BLOCKS,flbas,dps,lbaf0),None);
    }
}
#[test]
fn complete_metadata_command_boundaries(){
    for count in [0,69,8388608,u64::MAX]{
        assert_eq!(gpt_profile::admit(count,0,0,LBAF_512_DATA_ONLY),None);
        assert!(!gpt_profile::allowed_metadata_lba(count,0));
    }
    assert!(gpt_profile::admit(70,0,0,LBAF_512_DATA_ONLY).is_some());
    assert!(gpt_profile::admit(8388607,0,0,LBAF_512_DATA_ONLY).is_some());
    assert_eq!((0..BLOCKS).filter(|&x|gpt_profile::allowed_metadata_lba(BLOCKS,x)).count(),67);
    for lba in [34,BLOCKS-34,BLOCKS,u64::MAX]{
        assert!(!gpt_profile::allowed_metadata_lba(BLOCKS,lba));
    }
    for lba in [0,1,33,BLOCKS-33,BLOCKS-1]{
        assert!(gpt_profile::allowed_metadata_lba(BLOCKS,lba));
    }
}
#[test]
fn not_fat_for_already_selected_exact_nvme_is_observed_but_original_error_preserved(){
    reset(); assert_eq!(run(FatError::NotFat),FatError::NotFat);
    LOG.with_borrow(|s|{
        assert_eq!(s.routes,[7,7,7]);
        let last=BLOCKS-1;
        let mut exact=vec![0,1,last];
        for i in 0..32{exact.push(2+i);exact.push(last-32+i);}
        assert_eq!(s.reads,exact.into_iter().map(|x|(7,x)).collect::<Vec<_>>());
        assert_eq!(s.out.len(),1);
        assert!(s.out[0].starts_with("QAHGPTMETA/1 result=observed transport=nvme bar=fe128000 nsid=1 logical-bytes=512 "));
        assert!(s.out[0].ends_with(" root=not-mounted efi=unbound active-slot=unknown data=not-mounted"));
    })
}
#[test]
fn other_errors_and_other_transports_do_not_even_inspect_a_route(){
    for e in [FatError::Io,FatError::Unsupported,FatError::Corrupted,FatError::NotFound,FatError::InvalidPath]{
        reset();assert_eq!(run(e),e);
        LOG.with_borrow(|s|assert!(s.routes.is_empty()&&s.reads.is_empty()&&s.out.is_empty()));
    }
    reset();
    assert_eq!(gpt_metadata::preserve_mount_error(vfs::Disk::Other,FatError::NotFat),FatError::NotFat);
    LOG.with_borrow(|s|assert!(s.routes.is_empty()&&s.reads.is_empty()&&s.out.is_empty()));
}
#[test]
fn unproven_namespace_or_different_already_selected_disk_is_not_read(){
    for different in [false,true]{
        reset();LOG.with_borrow_mut(|s|{if different{s.selected=42}else{s.claim=false}});
        assert_eq!(run(FatError::NotFat),FatError::NotFat);
        LOG.with_borrow(|s|{
            assert_eq!(s.routes,[7]);
            assert!(s.reads.is_empty());
            assert_eq!(s.out.len(),1);
            assert!(s.out[0].starts_with("QAHGPTMETA/1 result=refused reason=unknown-nvme-format-or-capacity"));
        });
    }
}
#[test]
fn mutable_route_recheck_and_mid_scan_io_fail_closed(){
    for flip in [false,true]{
        reset();
        LOG.with_borrow_mut(|s|{s.flip=flip;if !flip{s.fail=Some(3)}});
        assert_eq!(run(FatError::NotFat),FatError::NotFat);
        LOG.with_borrow(|s|{
            let final_lba=if flip{BLOCKS-2}else{3};
            assert_eq!(s.reads.last(),Some(&(7,final_lba)));
            assert_eq!(s.out.len(),1);
            assert!(s.out[0].starts_with("QAHGPTMETA/1 result=refused reason=read-error"));
            assert!(s.out[0].contains("root=not-mounted"));
        });
    }
}
#[test]
fn hybrid_refused_after_lba_0_without_trying_a_partition(){
    reset();LOG.with_borrow_mut(|s|s.bytes[466]=0x0c);
    assert_eq!(run(FatError::NotFat),FatError::NotFat);
    LOG.with_borrow(|s|{
        assert_eq!(s.reads,[(7,0)]);
        assert_eq!(s.out.len(),1);
        assert!(s.out[0].contains("result=refused reason=protective-mbr"));
    })
}
