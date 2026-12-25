//! Host integration of production Gate, kernel Pipe and user service protocol.
//! Only scheduler waits/wakes and fd dispatch are substituted. Never boots a VM.
extern crate alloc;

mod sync {
    use std::sync::{Mutex,MutexGuard};
    pub struct SpinLock<T>(Mutex<T>);
    impl<T> SpinLock<T> {
        pub const fn new(_: &str, data: T) -> Self { Self(Mutex::new(data)) }
        pub fn lock(&self) -> MutexGuard<'_, T> { self.0.lock().unwrap() }
    }
}
mod scheduler {
    pub fn wake_on(_:u64) {}
    pub fn wait_on(_:u64,_:impl FnOnce()->bool) { panic!("host fixture must not block"); }
    pub fn current_interrupted()->bool { false }
}

#[path="../kernel/src/pipe.rs"]
mod pipe;
#[path="../kernel/src/scheduler/status_role.rs"]
mod status_role;
#[path="../kernel/src/status_service_wire.rs"]
mod status_service_wire;
#[path="../userland/services/status_protocol.rs"]
mod status_protocol;

use std::sync::Arc;
use pipe::{FrameTry,Pipe,PipeEnd};
use status_role::{Gate,Owner,Ticket};
use status_service_wire::{Flow,Packet,Sample,SNAPSHOT_FD,RESPONSE_FD,RESPONSE_LEN};
use status_protocol::{Pair,Transfer};

struct KernelPeers { feed: Option<PipeEnd>, feedback: PipeEnd, flow: Flow }
struct UserPeers { snapshot: PipeEnd, response: PipeEnd }
fn pairs()->(KernelPeers,UserPeers) {
    let (snapshot,feed)=pipe::create();
    let (feedback,response)=pipe::create();
    (KernelPeers{feed:Some(feed),feedback,flow:Flow::new()},UserPeers{snapshot,response})
}
fn transfer(result:Result<usize,i64>)->Transfer {
    match result {
        Ok(n)=>Transfer::Count(n),
        Err(n) if n==abi::sys::errno::EINTR => Transfer::Interrupted,
        Err(n)=>Transfer::Error(n),
    }
}
impl Pair for UserPeers {
    fn has_pair(&mut self, snapshot:u64, response:u64)->bool {
        let (_,read_is_write)=self.snapshot.channel();
        let (_,write_is_write)=self.response.channel();
        (snapshot,response)==(SNAPSHOT_FD,RESPONSE_FD) && !read_is_write && write_is_write
    }
    fn read(&mut self,fd:u64,dst:&mut [u8])->Transfer {
        assert_eq!(fd,SNAPSHOT_FD);
        transfer(pipe::read(&self.snapshot.channel().0,dst))
    }
    fn write(&mut self,fd:u64,src:&[u8])->Transfer {
        assert_eq!(fd,RESPONSE_FD);
        transfer(pipe::write(&self.response.channel().0,src))
    }
}
fn pkt(sec:u8)->Packet {
    status_service_wire::packet(Sample{
        layout_ru:false,scrolled:false,year:2026,clock:[12,20,20,36,sec],
        tasks:8,foreground:4,uptime_ms:u64::from(sec)*1000,usable:12500,free:9000,
    }).unwrap()
}
fn deliver(gate:&mut Gate<KernelPeers>,stamp:(Ticket,u32),mut user:UserPeers,packet:Packet)->Arc<Pipe> {
    let peers=gate.peers(stamp).unwrap();
    let (channel,_)=user.snapshot.channel();
    assert!(channel.writable() && channel.has_readers() && channel.has_writers() && !channel.readable());
    let FrameTry::Moved(wake,false)=peers.feed.as_ref().unwrap().service_try_write(&packet.snapshot)
        else { panic!("record not accepted by real kernel pipe"); };
    pipe::wake_service_frame(wake);
    assert!(channel.readable());
    assert!(peers.flow.submit(packet.expected));
    let feedback=user.response.channel().0;
    drop(peers.feed.take()); // EOF after this real snapshot so host runner cannot wait
    assert_eq!(status_protocol::serve(&mut user),Ok(()));
    assert!(peers.feedback.service_has_bytes());
    let mut reply=[0;RESPONSE_LEN];
    let FrameTry::Moved(wake,more)=peers.feedback.service_try_read(&mut reply)
        else { panic!("real response was not delivered"); };
    pipe::wake_service_frame(wake);
    assert_eq!(reply,packet.expected);
    assert!(peers.flow.reply(&reply,more));
    assert!(gate.ready(stamp));
    feedback
}
fn owner(gate:&mut Gate<KernelPeers>)->Owner {
    gate.register(7,0);
    let owner=gate.owner().unwrap();
    gate.owner_wait(7);
    owner
}
#[test]
fn actual_reply_before_and_after_reap_and_distinct_pipes() {
    let mut g=Gate::new(100);
    let o=owner(&mut g);
    let t=g.reserve(o,0).unwrap();
    let (k0,u0)=pairs();
    assert!(g.publish(t,8,k0).is_ok());
    let old=deliver(&mut g,(t,8),u0,pkt(1));
    let detached=g.retire(8);
    assert!(detached.detach);
    drop(detached.peers);
    assert_eq!(pipe::write(&old,b"late old reply"),Err(abi::sys::errno::EPIPE));
    assert!(g.reserve(o,100).is_none());
    g.reaped(7,8,105);
    assert!(g.reserve(o,500).is_none());
    g.owner_wait(7);
    assert!(g.reserve(o,154).is_none());
    let next=g.reserve(o,155).unwrap();
    assert_eq!(next.owner,o);
    assert!(next.epoch>t.epoch);
    let (k1,u1)=pairs();
    assert!(g.publish(next,9,k1).is_ok());
    let new=deliver(&mut g,(next,9),u1,pkt(16));
    assert!(!Arc::ptr_eq(&old,&new));
    assert!(!g.ready((t,8)));
    assert!(g.reserve(o,400).is_none());
}
#[test]
fn partial_or_silent_reply_never_releases_the_singleton() {
    let mut g=Gate::new(100);
    let o=owner(&mut g);
    let t=g.reserve(o,1).unwrap();
    let (k,u)=pairs();
    assert!(g.publish(t,8,k).is_ok());
    let peers=g.peers((t,8)).unwrap();
    let packet=pkt(10);
    assert!(peers.flow.submit(packet.expected));
    let mut buf=[0;RESPONSE_LEN];
    let response=u.response.channel().0;
    // The test runner probes rather than satisfying kernel waits.
    assert_eq!(pipe::write(&response,&packet.expected[..67]),Ok(67));
    assert!(matches!(peers.feedback.service_try_read(&mut buf),FrameTry::Wait));
    assert!(!peers.flow.reply(&buf,false));
    assert!(peers.flow.pending());
    for i in 1..=4 { assert_eq!(peers.flow.missing_reply_limit(),i==4); }
    drop(g.stop((t,8)));
    assert!(g.is_worker(8));
    assert!(g.reserve(o,10000).is_none());
    assert_eq!(pipe::write(&response,b"after close"),Err(abi::sys::errno::EPIPE));
}

#[test]
fn truncated_real_pipe_is_not_a_ready_worker() {
    let packet=pkt(10);
    let (mut k,mut u)=pairs();
    assert!(matches!(k.feed.as_ref().unwrap().service_try_write(&packet.snapshot[..20]),FrameTry::Moved(_,false)));
    drop(k.feed.take());
    let err=status_protocol::serve(&mut u).unwrap_err();
    assert_eq!(err.exit_code(),65);
    assert!(!k.feedback.service_has_bytes());
}
