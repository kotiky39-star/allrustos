//! Замеры ведутся с BSP; на проверяемом CPU нет замеров или сторожевого IRQ.
//! Сохранённый RIP подтверждает реальный выход из HLT в штатном пути простоя.
mod queue;
use super::*;
use crate::interrupts::{self, apic};
struct Idle {
    entered: AtomicU64,
    exited: AtomicU64,
    ipi: AtomicU64,
    disarmed: AtomicBool,
    vectors: AtomicU64,
    other: AtomicU64,
}
static S: [Idle; percpu::CPU_SLOTS] = [const {
    Idle {
        entered: AtomicU64::new(0),
        exited: AtomicU64::new(0),
        ipi: AtomicU64::new(0),
        disarmed: AtomicBool::new(false),
        vectors: AtomicU64::new(0),
        other: AtomicU64::new(0),
    }
}; percpu::CPU_SLOTS];
core::arch::global_asm!(
    ".pushsection .text.wp87_idle, \"ax\"",
    ".global wp87_idle_wait",
    "wp87_idle_wait:",
    "sti",
    "hlt",
    ".global wp87_after_hlt",
    "wp87_after_hlt:",
    "ret",
    ".popsection",
);
unsafe extern "C" {
    fn wp87_idle_wait();
    static wp87_after_hlt: u8;
}
pub(crate) fn idle_wait() -> bool {
    let pc = percpu::current();
    if pc.cpu_id == 0
        || !crate::smp::is_ap_irq_ready(pc.cpu_id)
        || pc.current_pid.load(Relaxed) != pc.idle_pid.load(Relaxed)
    {
        return false;
    }
    cpu::disable_interrupts();
    let m = &S[pc.cpu_id as usize];
    m.disarmed
        .store(precise::active() && apic::oneshot::disarmed(), Relaxed);
    let seq = m.entered.fetch_add(1, Release).wrapping_add(1);
    // SAFETY: локальный простой начинается при IF=0. STI и HLT стоят подряд.
    // Метка сразу за HLT совпадает с сохранённым RIP до обычного выхода из ловушки.
    unsafe { wp87_idle_wait() };
    m.exited.store(seq, Release);
    true
}
pub(crate) fn note_irq(slot: u32, vector: u8, rip: u64) {
    if slot == 0 || !crate::smp::is_ap_irq_ready(slot) {
        return;
    }
    let pc = percpu::current();
    let m = &S[slot as usize];
    let halted = rip == (&raw const wp87_after_hlt as u64)
        && pc.current_pid.load(Relaxed) == pc.idle_pid.load(Relaxed);
    if halted {
        let seq = m.entered.load(Acquire);
        m.exited.store(seq, Release);
        if vector == interrupts::VECTOR_RESCHED {
            m.ipi.store(seq, Release);
        }
    }
    if vector == interrupts::VECTOR_TIMER_AP {
        // Единственная запись из локального обработчика прерывания. Насыщение отклоняем.
        let v = m.vectors.load(Relaxed);
        let next = if v >> 32 >= u64::from(u32::MAX) {
            u64::MAX
        } else {
            v + (1 << 32) + u64::from(halted)
        };
        m.vectors.store(next, Release);
    } else if matches!(
        vector,
        interrupts::VECTOR_TIMER | interrupts::VECTOR_DEADLINE_TRIAL | interrupts::IRQ_BASE
    ) {
        m.other.fetch_add(1, Release);
    }
}
#[derive(Clone, Copy)]
struct Stamp {
    a: u32,
    b: u32,
    t0: u64,
    t1: u64,
    idle: u32,
    pid: u32,
    switch: u64,
    entered: u64,
    exited: u64,
    disarmed: bool,
    vectors: u64,
    other: u64,
    normal: u64,
}
fn endpoint(c: Context, pc: &percpu::PerCpu, index: u8) -> Checked<Stamp> {
    if !c.stable() || pc.apic_id() != c.apic || percpu::current().cpu_id != 0 {
        return Err("endpoint ownership");
    }
    let m = &S[c.slot as usize];
    let mut rejected = None;
    let mut measure = |side| {
        c.d.checked_triplet(|| c.now()).map_err(|raw| {
            rejected = Some((side, raw));
            side
        })
    };
    let irq = cpu::irq_save();
    let result = (|| {
        let t0 = precise::bsp_irqs();
        let [a, _, _] = measure("bad PM left")?;
        let switch = pc.context_switches.load(Acquire);
        let idle = pc.idle_pid.load(Relaxed);
        let pid = pc.current_pid.load(Relaxed);
        let entered = m.entered.load(Acquire);
        let exited = m.exited.load(Acquire);
        let disarmed = m.disarmed.load(Acquire);
        let vectors = m.vectors.load(Acquire);
        let normal = precise::normal_irqs(c.slot);
        let other = m.other.load(Acquire);
        if idle == 0
            || pid != idle
            || pc.context_switches.load(Acquire) != switch
            || switch == u64::MAX
            || vectors >> 32 == u64::from(u32::MAX)
        {
            return Err("AP not idle");
        }
        if c.exact
            && (entered == 0
                || exited >= entered
                || !disarmed
                || m.entered.load(Acquire) != entered)
        {
            return Err("not one disarmed idle interval");
        }
        let [_, _, b] = measure("bad PM right")?;
        let t1 = precise::bsp_irqs();
        if c.d.delta(a, b) > HZ / 2000 {
            return Err("wide endpoint");
        }
        Ok(Stamp {
            a,
            b,
            t0,
            t1,
            idle,
            pid,
            switch,
            entered,
            exited,
            disarmed,
            vectors,
            other,
            normal,
        })
    })();
    cpu::irq_restore(irq);
    if let Some((side, [a, mid, b])) = rejected {
        crate::serial_println!(
            "wp87pmfail: id={} slot={} endpoint={} side={} bits={} raw={},{},{} span={} limit={} ordered={}",
            c.id, c.slot, index, side, c.d.bits, a, mid, b, c.d.delta(a, b), HZ / 4000,
            c.d.delta(a, mid) + c.d.delta(mid, b) == c.d.delta(a, b)
        );
    }
    result
}
fn wake(c: Context, expected: u64, task: Option<&queue::Parked>) -> Checked<(u64, u64)> {
    let m = &S[c.slot as usize];
    let old = interrupts::resched_seen(c.slot);
    if expected == 0 || m.entered.load(Acquire) != expected || m.exited.load(Acquire) >= expected {
        return Err("lost HLT before scheduler wake");
    }
    let mut b = c.budget(95);
    match task {
        Some(t) => t.publish()?,
        None => crate::smp::reschedule_cpu(c.slot),
    }
    loop {
        b.observe(c.now()).ok_or("no HLT reschedule receipt")?;
        let ack = interrupts::resched_seen(c.slot);
        if ack > old && m.ipi.load(Acquire) == expected && m.entered.load(Acquire) > expected {
            return Ok((old, ack));
        }
        core::hint::spin_loop();
    }
}
pub(super) fn run(c: Context) -> Checked<()> {
    let mut target = None;
    percpu::for_each_cpu(|pc| {
        if pc.cpu_id == c.slot {
            target = Some(pc);
        }
    });
    let pc = target.ok_or("no AP")?;
    c.pause(65)?; // отпускание клавиши PS/2 не входит ни в один интервал замера
    let m = &S[c.slot as usize];
    let task = if c.exact {
        Some(queue::Parked::start(c)?)
    } else {
        None
    };
    let prior = m.entered.load(Acquire);
    let pre = if c.exact {
        wake(c, prior, None)?
    } else {
        (0, 0)
    };
    c.pause(10)?;
    crate::serial_println!("wp87window: id={} start", c.id);
    let a = endpoint(c, pc, 0)?;
    c.pause(248)?;
    let b = endpoint(c, pc, 1)?;
    c.pause(248)?;
    let z = endpoint(c, pc, 2)?;
    crate::serial_println!("wp87window: id={} stop", c.id);
    let post = if c.exact {
        wake(c, z.entered, task.as_ref())?
    } else {
        (0, 0)
    };
    for (i, p) in [a, b, z].into_iter().enumerate() {
        if p.switch != a.switch
            || p.idle != a.idle
            || p.other != a.other
            || (c.exact
                && (p.entered != a.entered
                    || p.exited != a.exited
                    || p.vectors != a.vectors
                    || p.normal != a.normal))
        {
            return Err("idle interval contaminated");
        }
        crate::serial_println!(
            "wp87idle: id={} i={} epoch={} slot={} apic={} source={} bits={} a={} b={} t0={} t1={} pid={} idle={} switches={} entered={} exited={} disarmed={} normal={} packed={} other={}",
            c.id,
            i,
            c.epoch,
            c.slot,
            c.apic,
            c.d.source(),
            c.d.bits,
            p.a,
            p.b,
            p.t0,
            p.t1,
            p.pid,
            p.idle,
            p.switch,
            p.entered,
            p.exited,
            u8::from(p.disarmed),
            p.normal,
            p.vectors,
            p.other
        );
    }
    crate::serial_println!(
        "wp87wake: id={} prior={} pre0={} pre1={} post0={} post1={} rip_hlt={} resumed={}",
        c.id,
        prior,
        pre.0,
        pre.1,
        post.0,
        post.1,
        m.ipi.load(Acquire),
        m.entered.load(Acquire)
    );
    if let Some(t) = task {
        t.confirm(c, z, post.1)?;
    }
    Ok(())
}
