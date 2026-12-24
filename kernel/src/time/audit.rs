//! Опциональный сбор данных: не выдаёт заключение о приёмке и не меняет режим таймера.
//! Замер проходит через штатные пути клавиатуры, создания задачи и системного вызова.
mod idle;
mod sleep;
use super::{
    precise,
    reference::{Budget, HZ, Reference},
};
use crate::arch::{cpu, percpu};
use crate::scheduler;
use core::sync::atomic::{
    AtomicBool, AtomicU32, AtomicU64,
    Ordering::{AcqRel, Acquire, Relaxed, Release},
};
pub(crate) use idle::{idle_wait, note_irq};
pub(crate) use sleep::{bind, expired, switched, trap_in, trap_out, waiting};
type Checked<T> = Result<T, &'static str>;
static BUSY: AtomicBool = AtomicBool::new(false);
static NEXT: AtomicU64 = AtomicU64::new(0);
static SESSION: AtomicU32 = AtomicU32::new(0);
#[derive(Clone, Copy)]
struct Context {
    id: u64,
    ticket: u32,
    epoch: u64,
    slot: u32,
    apic: u32,
    online: scheduler::CpuSet,
    d: Reference,
    exact: bool,
}
impl Context {
    fn stable(self) -> bool {
        self.epoch == precise::epoch()
            && self.exact == precise::active()
            && self.ticket == SESSION.load(Acquire)
            && !precise::fenced()
            && Some(self.d) == Reference::open()
            && self.online == scheduler::online_mask()
            && percpu::apic_for_slot(self.slot) == Some(self.apic)
    }
    fn mode(self) -> &'static str {
        if self.exact { "exact" } else { "periodic" }
    }
    fn now(self) -> u32 {
        self.d.read()
    }
    fn budget(self, ms: u32) -> Budget {
        Budget::new(self.d, self.now(), ms, 2_000_000)
    }
    fn pause(self, ms: u32) -> Checked<()> {
        let mut b = self.budget(ms + 70);
        loop {
            let n = b.observe(self.now()).ok_or("PM timeout")?;
            if n * 1000 >= HZ * u64::from(ms) {
                return Ok(());
            }
            core::hint::spin_loop();
        }
    }
}
pub(crate) fn run(slot: u32, ticket: u32, idle: bool) -> Checked<()> {
    if ticket == 0
        || percpu::current().cpu_id != 0
        || !cpu::interrupts_enabled()
        || precise::fenced()
    {
        return Err("BSP observer required");
    }
    let mask = scheduler::online_mask();
    if !mask.contains(slot) || (idle && slot == 0) {
        return Err("target not admitted");
    }
    let apic = percpu::apic_for_slot(slot).ok_or("missing APIC")?;
    let d = Reference::open().ok_or("no PM timer")?;
    if BUSY.compare_exchange(false, true, AcqRel, Acquire).is_err() {
        return Err("busy or quarantined");
    }
    let old = SESSION
        .compare_exchange(0, ticket, AcqRel, Acquire)
        .unwrap_or_else(|x| x);
    if old != 0 && old != ticket {
        return Err("foreign session");
    }
    let id = NEXT
        .try_update(AcqRel, Acquire, |v| v.checked_add(1))
        .map_err(|_| "session overflow")?
        + 1;
    let ctx = Context {
        id,
        ticket,
        epoch: precise::epoch(),
        slot,
        apic,
        online: mask,
        d,
        exact: precise::active(),
    };
    ctx.pause(2)?;
    if !ctx.stable() {
        return Err("unstable owner");
    }
    crate::serial_println!("");
    crate::serial_println!(
        "wp87begin: id={} ticket={} kind={} mode={} epoch={} slot={} apic={} online={:#x} feature={} source={} bits={}",
        ctx.id,
        ticket,
        if idle { "idle" } else { "sleep" },
        ctx.mode(),
        ctx.epoch,
        slot,
        apic,
        mask,
        cpu::cpuid(1, 0).ecx & (1 << 24) != 0,
        d.source(),
        d.bits
    );
    if idle {
        idle::run(ctx)?;
    } else {
        sleep::run(ctx)?;
    }
    if !ctx.stable() {
        return Err("timer ownership changed");
    }
    crate::serial_println!(
        "wp87end: id={} ticket={} epoch={} slot={} online={:#x} mode={} raw=true",
        ctx.id,
        ticket,
        ctx.epoch,
        slot,
        mask,
        ctx.mode()
    );
    // Не используем неудавшийся сеанс повторно, пока дочерняя задача может быть активна.
    BUSY.store(false, Release);
    Ok(())
}
