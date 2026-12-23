#![deny(warnings)]
use abi::gpt_geometry::{self as gpt, ReadSectors512, Reject, Scratch, SECTOR};
use fat::{BlockDevice, FatError, FatFs};
use std::cell::RefCell;
use std::fs::{File,symlink_metadata};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::rc::Rc;

const D: [&[u8];4]=[
    include_bytes!("fixtures/slotimg/layout.img"),
    include_bytes!("fixtures/slotimg/missing.img"),
    include_bytes!("fixtures/slotimg/overlap.img"),
    include_bytes!("fixtures/slotimg/copybad.img"),
];
#[derive(Default)]
struct Log {
    reads: Vec<u64>,
    cap_reads: usize,
    writes: usize,
}
type Audit=Rc<RefCell<Log>>;
struct SharedFile {
    original: File,
    log: Audit,
}
impl SharedFile {
    fn new(p:&Path, log:Audit)->Self {
        assert!(symlink_metadata(p).unwrap().file_type().is_file());
        Self{original:File::open(p).unwrap(),log}
    }
}
impl ReadSectors512 for SharedFile {
    fn capacity_blocks(&mut self)->Result<u64,Reject>{
        self.log.borrow_mut().cap_reads+=1;
        let n=self.original.metadata().map_err(|_|Reject::Io)?.len();
        if !n.is_multiple_of(SECTOR as u64) {return Err(Reject::ImageSize)}
        Ok(n/SECTOR as u64)
    }
    fn read_sector(&mut self,lba:u64,b:&mut [u8;SECTOR])->Result<(),Reject>{
        self.log.borrow_mut().reads.push(lba);
        self.original.read_exact_at(b,lba.checked_mul(SECTOR as u64).ok_or(Reject::ImageSize)?).map_err(|_|Reject::Io)
    }
}
impl BlockDevice for SharedFile {
    fn read_sector(&mut self,lba:u64,b:&mut [u8;SECTOR])->fat::Result<()>{
        ReadSectors512::read_sector(self,lba,b).map_err(|_|FatError::Io)
    }
    fn write_sector(&mut self,_lba:u64,_b:&[u8;SECTOR])->fat::Result<()>{
        self.log.borrow_mut().writes+=1;
        Err(FatError::Io)
    }
}
struct RAM<'a>{
    source: &'a [u8],
    reads:Vec<u64>,
    cap:Vec<Result<u64,Reject>>,
    error_lba:Option<u64>,
}
impl<'a> RAM<'a>{
    fn new(b:&'a [u8])->Self{
        Self{source:b,reads:Vec::new(),cap:vec![Ok((b.len()/SECTOR) as u64);2],error_lba:None}
    }
}
impl ReadSectors512 for RAM<'_>{
    fn capacity_blocks(&mut self)->Result<u64,Reject>{self.cap.remove(0)}
    fn read_sector(&mut self,lba:u64,b:&mut [u8;SECTOR])->Result<(),Reject>{
        self.reads.push(lba);
        if Some(lba)==self.error_lba{return Err(Reject::Io)}
        let i=lba as usize*SECTOR;
        b.copy_from_slice(self.source.get(i..i+SECTOR).ok_or(Reject::Io)?);
        Ok(())
    }
}
fn schedule(last:u64)->Vec<u64>{
    let mut out=vec![0,1,last];
    for i in 0..32{out.push(2+i);out.push(last-32+i);}
    out
}
#[test]
fn actual_esp_geometry_without_roles_and_without_mount(){
    let provided=std::env::var("QAH_GPT_FROM_MOUNT_BOUNDARY").unwrap();
    let real=Path::new(&provided);
    let log=Audit::default();
    let t=SharedFile::new(real,log.clone());
    assert!(matches!(FatFs::mount(t),Err(FatError::NotFat)));
    assert_eq!(log.borrow().reads,[0]);
    assert_eq!(log.borrow().writes,0);
    let mut t=SharedFile::new(real,log.clone());
    let p=gpt::verify(&mut t,&mut Scratch::new()).unwrap();
    assert_eq!(p.device_blocks,135168);
    assert_eq!(p.occupied_entries,1);
    let l=log.borrow();
    assert_eq!(&l.reads[1..],schedule(135167));
    assert_eq!((l.cap_reads,l.writes), (2,0));
    // No implicit mount was called during observation or after layout verification.
}
#[test]
fn strict_known_fixed_mirror_schedule(){
    let mut t=RAM::new(D[0]);
    let p=gpt::verify(&mut t,&mut Scratch::new()).unwrap();
    assert_eq!(t.reads,schedule(p.device_blocks-1));
    assert!(t.cap.is_empty());
    assert!(p.occupied_entries>=3);
}
#[test]
fn missing_role_does_not_make_gpt_structure_invalid(){
    let mut t=RAM::new(D[1]);
    let p=gpt::verify(&mut t,&mut Scratch::new()).unwrap();
    assert_eq!(t.reads,schedule(p.device_blocks-1));
    assert!(p.occupied_entries>=1);
}
#[test]
fn bounded_geometry_errors(){
    for capacity in [Ok(0),Ok(69),Ok(u64::from(u32::MAX)/SECTOR as u64+1),Ok(u64::MAX),Err(Reject::Io)]{
        let mut t=RAM::new(D[0]);t.cap[0]=capacity;
        let why=capacity.map_or_else(|e|e, |_|Reject::ImageSize);
        assert_eq!(gpt::verify(&mut t,&mut Scratch::new()),Err(why));
        assert!(t.reads.is_empty());
    }
    let mut t=RAM::new(D[0]);t.cap[1]=Ok(4096);
    assert_eq!(gpt::verify(&mut t,&mut Scratch::new()),Err(Reject::ImageSize));
    assert_eq!(t.reads.len(),67);
}
#[test]
fn exact_metadata_audits_refuse_divergence_or_overlap(){
    for (bytes,err) in [(D[2],Reject::Overlap),(D[3],Reject::TablesDiffer)]{
        let mut t=RAM::new(bytes);
        assert_eq!(gpt::verify(&mut t,&mut Scratch::new()),Err(err));
        assert!(t.reads.len()<=67);
    }
}
#[test]
fn hybrid_pmbr_rejected_without_further_reads(){
    let mut b=D[0].to_vec();b[462+4]=0x0c;
    let mut d=RAM::new(&b);
    assert_eq!(gpt::verify(&mut d,&mut Scratch::new()),Err(Reject::ProtectiveMbr));
    assert_eq!(d.reads,[0]);
}
#[test]
fn valid_header_length_but_checksum_bad_or_unreadable_is_not_layout(){
    let last=D[0].len()/SECTOR-1;
    let back=last-32;
    for lba in [1,last] {
        let mut b=D[0].to_vec();b[lba*SECTOR+56]^=1;
        let mut t=RAM::new(&b);
        assert_eq!(gpt::verify(&mut t,&mut Scratch::new()),Err(Reject::HeaderCrc));
    }
    let mut b=D[0].to_vec();
    for lba in [2,back]{b[lba*SECTOR+127*128+48]^=1;}
    let mut t=RAM::new(&b);
    assert_eq!(gpt::verify(&mut t,&mut Scratch::new()),Err(Reject::TableCrc));
    assert_eq!(t.reads.len(),67);
    let mut t=RAM::new(D[0]);t.error_lba=Some((back+18) as u64);
    assert_eq!(gpt::verify(&mut t,&mut Scratch::new()),Err(Reject::Io));
    assert_eq!(t.reads.last(),Some(&((back+18) as u64)));
}
#[test]
fn scratch_can_be_reused_after_failure_without_stale_report(){
    let mut scratch=Scratch::new();
    let mut a=RAM::new(D[2]);
    assert_eq!(gpt::verify(&mut a,&mut scratch),Err(Reject::Overlap));
    let mut b=RAM::new(D[1]);
    let old=gpt::verify(&mut b,&mut scratch).unwrap();
    let mut c=RAM::new(D[1]);
    assert_eq!(Ok(old),gpt::verify(&mut c,&mut Scratch::new()));
}
