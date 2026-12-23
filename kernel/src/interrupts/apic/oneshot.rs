//! Операции с регистрами локального таймера на CPU-владельце для xAPIC и x2APIC.
//! Проба дедлайна разрешена только после успешного сохранения состояния.
use super::{
    LVT_MASKED, Lapic, REG_LVT_TIMER, REG_TIMER_DIVIDE, REG_TIMER_INITIAL, TIMER_PERIODIC, lapic,
};
use crate::arch::cpu;
use crate::interrupts::{VECTOR_DEADLINE_TRIAL, VECTOR_TIMER, VECTOR_TIMER_AP};

const DEADLINE: u32 = 2 << 17;
const FIELDS: u32 = (3 << 17) | LVT_MASKED | 255;
const MSR: u32 = 0x6e0;
#[derive(Clone, Copy)]
pub(crate) struct Saved {
    owner: u32,
    lvt: u32,
    divider: u32,
    initial: u32,
}
pub(crate) fn supported() -> bool {
    let f = cpu::cpuid(1, 0);
    const REQUIRED: u32 = (1 << 4) | (1 << 5) | (1 << 9);
    f.edx & REQUIRED == REQUIRED
        && f.ecx & (1 << 24) != 0
        && cpu::cpuid(0x80000000, 0).eax >= 0x80000007
        && cpu::cpuid(0x80000007, 0).edx & (1 << 8) != 0
}
fn read() -> u64 {
    // SAFETY: перед обращением к MSR проверены локальный CPUID и владелец таймера.
    unsafe { cpu::rdmsr(MSR) }
}
fn write(value: u64) {
    // SAFETY: сначала проверены CPUID, CPU-владелец и локальный LVT дедлайна.
    // Записи в некэшируемые регистры xAPIC должны предшествовать записи в MSR дедлайна.
    unsafe {
        core::arch::asm!("mfence", options(nostack, preserves_flags));
        cpu::wrmsr(MSR, value);
    }
}
fn quiet(a: Lapic, vector: u8) -> bool {
    let bank = (u64::from(vector) / 32) * 16;
    let mask = 1u32 << (vector % 32);
    (a.read32(0x100 + bank) | a.read32(0x200 + bank)) & mask == 0
}
pub(crate) fn snapshot(slot: u32) -> Option<Saved> {
    if cpu::interrupts_enabled() || !supported() {
        return None;
    }
    let a = lapic()?;
    let vector = if slot == 0 {
        VECTOR_TIMER
    } else {
        VECTOR_TIMER_AP
    };
    let lvt = a.read32(REG_LVT_TIMER) & FIELDS;
    let divider = a.read32(REG_TIMER_DIVIDE) & 0xb;
    let initial = a.read32(REG_TIMER_INITIAL);
    if lvt != TIMER_PERIODIC | u32::from(vector) || divider != 3 || initial == 0 || read() != 0 {
        return None;
    }
    Some(Saved {
        owner: super::id(),
        lvt,
        divider,
        initial,
    })
}
fn program(a: Lapic, vector: u8, target: u64) -> bool {
    let lvt = DEADLINE | u32::from(vector) | if target == 0 { LVT_MASKED } else { 0 };
    a.write32(REG_LVT_TIMER, lvt);
    if a.read32(REG_LVT_TIMER) & FIELDS != lvt {
        return false;
    }
    write(target);
    true
}
impl Saved {
    fn local(self) -> Option<Lapic> {
        if cpu::interrupts_enabled() || super::id() != self.owner {
            return None;
        }
        lapic()
    }
    pub(crate) fn probe(self, trial: bool, target: u64) -> bool {
        let Some(a) = self.local() else { return false };
        if target == 0 {
            return false;
        }
        if trial {
            a.write32(REG_LVT_TIMER, self.lvt | LVT_MASKED);
            a.write32(REG_TIMER_INITIAL, 0);
            if a.read32(REG_TIMER_INITIAL) != 0 {
                return false;
            }
        }
        let v = if trial {
            VECTOR_DEADLINE_TRIAL
        } else {
            VECTOR_TIMER_AP
        };
        quiet(a, v) && program(a, v, target) && read() == target
    }
    pub(crate) fn disarm(self) -> bool {
        let Some(a) = self.local() else { return false };
        program(a, VECTOR_TIMER_AP, 0)
            && read() == 0
            && quiet(a, VECTOR_TIMER_AP)
            && quiet(a, VECTOR_DEADLINE_TRIAL)
            && quiet(a, VECTOR_TIMER)
    }
    pub(crate) fn restore(self) -> bool {
        let Some(a) = self.local() else { return false };
        if a.read32(REG_LVT_TIMER) & (3 << 17) == DEADLINE {
            write(0);
            if read() != 0 {
                return false;
            }
        }
        a.write32(REG_LVT_TIMER, self.lvt | LVT_MASKED);
        a.write32(REG_TIMER_INITIAL, 0);
        a.write32(REG_TIMER_DIVIDE, self.divider);
        a.write32(REG_LVT_TIMER, self.lvt);
        a.write32(REG_TIMER_INITIAL, self.initial);
        a.read32(REG_LVT_TIMER) & FIELDS == self.lvt
            && a.read32(REG_TIMER_DIVIDE) & 0xb == self.divider
            && a.read32(REG_TIMER_INITIAL) == self.initial
            && read() == 0
    }
    pub(crate) fn periodic(self) -> bool {
        let Some(a) = self.local() else { return false };
        let vector = self.lvt as u8;
        a.read32(REG_LVT_TIMER) & FIELDS == self.lvt
            && a.read32(REG_TIMER_DIVIDE) & 0xb == self.divider
            && a.read32(REG_TIMER_INITIAL) == self.initial
            && read() == 0
            && quiet(a, vector)
            && quiet(a, VECTOR_DEADLINE_TRIAL)
            && quiet(a, VECTOR_TIMER_AP)
    }
}
pub(crate) fn delivered(v: u8) -> bool {
    lapic()
        .is_some_and(|a| a.read32(REG_LVT_TIMER) & FIELDS == DEADLINE | u32::from(v) && read() == 0)
}
pub(crate) fn rearm(target: Option<u64>) -> bool {
    if cpu::interrupts_enabled() {
        return false;
    }
    let Some(a) = lapic() else { return false };
    let due = target.unwrap_or(0);
    if !program(a, VECTOR_TIMER_AP, due) {
        return false;
    }
    let actual = read();
    // Если дедлайн сработал сразу, MSR уже обнулён.
    actual == due || (actual == 0 && due != 0 && crate::time::precise::tsc() >= due)
}
#[cfg(feature = "wp87-witness")]
pub(crate) fn disarmed() -> bool {
    lapic().is_some_and(|a| {
        a.read32(REG_LVT_TIMER) & FIELDS == DEADLINE | LVT_MASKED | u32::from(VECTOR_TIMER_AP)
            && read() == 0
    })
}
