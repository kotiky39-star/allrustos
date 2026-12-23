//! Паркуем эту задачу до замеров AP. Между последней меткой и wake_on_count
//! не выделяем память, не отображаем стек и не рассылаем сброс TLB.
use super::*;
static PARKED: AtomicU64 = AtomicU64::new(0);
static OPEN: AtomicBool = AtomicBool::new(false);
static RAN: AtomicU32 = AtomicU32::new(0);
static CPU: AtomicU32 = AtomicU32::new(u32::MAX);
static GENERATION: AtomicU64 = AtomicU64::new(0);
static ACK: AtomicU64 = AtomicU64::new(0);
static NORMAL: AtomicU64 = AtomicU64::new(0);
fn key() -> u64 {
    &raw const PARKED as u64
}
extern "C" fn worker(_: u64) {
    let slot = percpu::current().cpu_id;
    let m = &S[slot as usize];
    scheduler::wait_on(key(), || {
        PARKED.store(m.entered.load(Acquire), Release);
        !OPEN.load(Acquire)
    });
    CPU.store(percpu::current().cpu_id, Relaxed);
    GENERATION.store(m.ipi.load(Acquire), Relaxed);
    ACK.store(interrupts::resched_seen(slot), Relaxed);
    NORMAL.store(precise::normal_irqs(slot), Relaxed);
    RAN.store(scheduler::current_pid(), Release);
}
pub(super) struct Parked {
    pid: u32,
}
impl Parked {
    pub(super) fn start(c: Context) -> Checked<Self> {
        let m = &S[c.slot as usize];
        RAN.store(0, Release);
        PARKED.store(u64::MAX, Release);
        OPEN.store(false, Release);
        let pid = scheduler::spawn_kernel_pinned(c.slot, "idle-wake", worker, c.id)
            .map_err(|_| "worker spawn")?;
        let task = Self { pid };
        let mut b = c.budget(110);
        loop {
            b.observe(c.now()).ok_or("worker did not park")?;
            let parked = PARKED.load(Acquire);
            let entered = m.entered.load(Acquire);
            if entered > parked && m.exited.load(Acquire) < entered && RAN.load(Acquire) == 0 {
                return Ok(task);
            }
            core::hint::spin_loop();
        }
    }
    pub(super) fn publish(&self) -> Checked<()> {
        if RAN.load(Acquire) != 0 {
            return Err("premature worker");
        }
        OPEN.store(true, Release);
        if scheduler::wake_on_count(key()) != 1 {
            return Err("no unique scheduler wake");
        }
        Ok(())
    }
    pub(super) fn confirm(&self, c: Context, z: Stamp, ack: u64) -> Checked<()> {
        super::super::sleep::supervise(c, self.pid, c.now(), 100)?;
        let ran = RAN.load(Acquire);
        let slot = CPU.load(Relaxed);
        let generation = GENERATION.load(Relaxed);
        let wakes = ACK.load(Relaxed);
        let n = NORMAL.load(Relaxed);
        if self.pid != ran
            || slot != c.slot
            || generation != z.entered
            || wakes != ack
            || n != z.normal
        {
            return Err("unattributed pinned wake");
        }
        crate::serial_println!(
            "wp87work: id={} pid={} ran={} cpu={} queued=1 ack={} generation={} normal={}",
            c.id,
            self.pid,
            ran,
            slot,
            wakes,
            generation,
            n
        );
        Ok(())
    }
}
impl Drop for Parked {
    fn drop(&mut self) {
        if !OPEN.swap(true, AcqRel) {
            scheduler::wake_on(key());
        }
    }
}
