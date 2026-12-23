//! Exercise the real kernel APIC transport with only the privileged bus replaced.
#![allow(dead_code)]
extern crate self as abi;
pub mod boot {
    pub const HHDM_BASE: u64 = 0xffff_8000_0000_0000;
}
pub struct BootInfo {
    pub hhdm_size: u64,
}
pub fn boot_info() -> BootInfo {
    BootInfo { hhdm_size: 1 << 32 }
}
use std::{cell::RefCell, collections::BTreeMap, sync::Mutex};
static SERIAL: Mutex<()> = Mutex::new(());
#[derive(Debug, PartialEq, Eq)]
enum Bus {
    Base(u64),
    W(u32, u64),
    Io(u64, u32),
    Cli(bool),
    Restore(bool),
}
#[derive(Default)]
struct Hw {
    base: u64,
    x2: bool,
    msr: bool,
    apic: bool,
    ignore_enable: bool,
    iff: bool,
    regs: BTreeMap<u32, u64>,
    io: BTreeMap<u64, u32>,
    events: Vec<Bus>,
    logs: Vec<String>,
    busy_after: bool,
}
thread_local! {static HW:RefCell<Hw>=RefCell::new(Hw::default());}
fn with<R>(f: impl FnOnce(&mut Hw) -> R) -> R {
    HW.with(|h| f(&mut h.borrow_mut()))
}
fn setup(x2: bool, mode: u64, id: u32) {
    with(|h| {
        *h = Hw {
            base: 0xfee00000 | mode,
            x2,
            msr: true,
            apic: true,
            iff: true,
            ..Hw::default()
        };
        h.regs.insert(0x802, u64::from(id));
        h.io.insert(0x20, id << 24);
        h.regs.insert(0x803, 0x14);
        h.io.insert(0x30, 0x14);
    });
}
fn clear() {
    with(|h| h.events.clear());
}
fn events() -> Vec<Bus> {
    with(|h| std::mem::take(&mut h.events))
}
pub mod arch {
    pub mod cpu {
        use crate::{Bus, with};
        pub const MSR_APIC_BASE: u32 = 0x1b;
        pub struct C {
            pub ecx: u32,
            pub edx: u32,
        }
        pub fn cpuid(l: u32, s: u32) -> C {
            assert_eq!((l, s), (1, 0));
            with(|h| C {
                ecx: u32::from(h.x2) << 21,
                edx: u32::from(h.apic) << 9 | u32::from(h.msr) << 5,
            })
        }
        /// # Safety
        /// Matches the privileged kernel interface; this test bus uses no hardware or pointers.
        pub unsafe fn rdmsr(n: u32) -> u64 {
            with(|h| {
                assert!(h.msr && h.apic);
                if n == 0x1b {
                    return h.base;
                }
                assert_eq!(h.base & 0xc00, 0xc00);
                assert!([0x802, 0x803, 0x828, 0x839].contains(&n));
                *h.regs.get(&n).unwrap_or(&0)
            })
        }
        /// # Safety
        /// Matches the privileged kernel interface; this test bus uses no hardware or pointers.
        pub unsafe fn wrmsr(n: u32, v: u64) {
            with(|h| {
                assert!(h.msr && h.apic);
                if n == 0x1b {
                    assert_ne!(
                        (h.base & 0xc00, v & 0xc00),
                        (0, 0xc00),
                        "illegal disabled to x2 transition"
                    );
                    assert_eq!(h.base & !0xc00, v & !0xc00);
                    h.events.push(Bus::Base(v));
                    if !h.ignore_enable {
                        h.base = v;
                    }
                    return;
                }
                assert_eq!(h.base & 0xc00, 0xc00);
                assert!(
                    [
                        0x808, 0x80b, 0x80f, 0x828, 0x830, 0x832, 0x835, 0x836, 0x837, 0x838, 0x83e
                    ]
                    .contains(&n)
                );
                if n != 0x830 {
                    assert_eq!(v >> 32, 0);
                }
                h.regs.insert(n, v);
                h.events.push(Bus::W(n, v));
            });
        }
        pub fn irq_save() -> bool {
            with(|h| {
                let old = h.iff;
                h.iff = false;
                h.events.push(Bus::Cli(old));
                old
            })
        }
        pub fn irq_restore(old: bool) {
            with(|h| {
                h.iff = old;
                h.events.push(Bus::Restore(old));
            })
        }
    }
}
pub mod volatile {
    use crate::{Bus, with};
    #[derive(Clone, Copy)]
    pub struct Mmio(u64);
    impl Mmio {
        /// # Safety
        /// Matches the privileged kernel interface; this test bus uses no hardware or pointers.
        pub unsafe fn new(base: u64) -> Self {
            Self(base)
        }
        pub fn read32(self, r: u64) -> u32 {
            with(|h| {
                assert_eq!(h.base & 0xc00, 0x800);
                assert_eq!(self.0, crate::boot::HHDM_BASE + (h.base & 0xffff_f000));
                *h.io.get(&r).unwrap_or(&0)
            })
        }
        pub fn write32(self, r: u64, v: u32) {
            with(|h| {
                assert_eq!(h.base & 0xc00, 0x800);
                assert_eq!(self.0, crate::boot::HHDM_BASE + (h.base & 0xffff_f000));
                if r == 0x300 || r == 0x310 {
                    assert!(!h.iff);
                }
                h.events.push(Bus::Io(r, v));
                h.io.insert(
                    r,
                    if r == 0x300 && h.busy_after {
                        v | 0x1000
                    } else {
                        v
                    },
                );
            })
        }
    }
}
pub mod acpi {
    pub struct IrqOverride {
        pub source: u8,
        pub gsi: u8,
        pub active_low: bool,
        pub level: bool,
    }
    pub struct AcpiInfo {
        pub ioapic_addr: u64,
        pub ioapic_gsi_base: u32,
        pub irq_overrides: u32,
        pub overrides: [IrqOverride; 16],
    }
    pub fn info() -> Option<&'static AcpiInfo> {
        None
    }
}
pub mod pit {
    pub fn start_oneshot(_: u32) {}
    pub fn wait_oneshot() -> bool {
        true
    }
}
pub const VECTOR_APIC_ERROR: u8 = 0x31;
pub const VECTOR_SPURIOUS: u8 = 0xff;
pub const VECTOR_TIMER: u8 = 0x30;
pub const VECTOR_TIMER_AP: u8 = 0x44;
pub const IRQ_PIT: u8 = 0;
pub const IRQ_BASE: u8 = 0x20;
#[macro_export]
macro_rules! serial_println{($($a:tt)*)=>{{let line=format!($($a)*);$crate::with(|h|h.logs.push(line))}}}
#[path = "../kernel/src/interrupts/apic.rs"]
mod apic;

#[test]
fn x2_disabled_transition_registers_and_identity() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    setup(true, 0, 0xdead_babe);
    assert!(apic::init());
    with(|h| {
        assert_eq!(
            &h.events[..2],
            &[Bus::Base(0xfee00800), Bus::Base(0xfee00c00)]
        );
        assert_eq!(h.regs[&0x80f], 0x1ff);
        assert_eq!(h.regs[&0x80b], 0);
        assert_eq!(
            h.logs.last().unwrap(),
            "WP86 MODE slot=0 apic_id=3735927486 mode=x2apic apic_base=0xfee00c00"
        );
    });
    assert_eq!(apic::id(), 0xdead_babe);
    assert_eq!(apic::version(), 0x14);
    clear();
    apic::eoi();
    assert_eq!(events(), [Bus::W(0x80b, 0)]);
}
#[test]
fn distinct_wide_destinations_all_four_commands() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    setup(true, 0x800, 0);
    assert!(apic::init());
    clear();
    assert!(apic::send_ipi(0x0102_0304, 0x40));
    assert!(apic::send_init(256));
    assert!(apic::send_sipi(0xff, 0x8000));
    assert!(apic::send_crash_nmi(0xffff_fffe));
    assert_eq!(
        events(),
        [
            Bus::W(0x830, 0x0102_0304_0000_4040),
            Bus::W(0x830, 0x0000_0100_0000_4500),
            Bus::W(0x830, 0x0000_00ff_0000_0608),
            Bus::W(0x830, 0xffff_fffe_0000_4400)
        ]
    );
    assert!(!apic::send_ipi(u32::MAX, 0x40));
    assert!(!apic::send_ipi(7, 15));
    assert!(!apic::send_sipi(7, 0x1_00000));
    assert!(!apic::send_sipi(7, 0x8123));
    assert!(events().is_empty());
}
#[test]
fn existing_x2_is_not_disabled_and_each_ap_readback_is_local() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    setup(true, 0xc00, 0);
    assert!(apic::init());
    assert!(!events().iter().any(|e| matches!(e, Bus::Base(_))));
    setup(true, 0x800, 0x102);
    assert!(apic::enable_ap(3));
    with(|h| {
        assert_eq!(h.events[0], Bus::Base(0xfee00c00));
        assert_eq!(h.regs[&0x835], 1 << 16);
        assert_eq!(h.regs[&0x836], 1 << 16);
        assert_eq!(h.regs[&0x80f], 0x1ff);
        assert_eq!(
            h.logs.last().unwrap(),
            "WP86 MODE slot=3 apic_id=258 mode=x2apic apic_base=0xfee00c00"
        );
    });
    setup(false, 0x800, 1);
    assert!(!apic::enable_ap(4));
    assert!(events().is_empty());
    setup(true, 0x800, 2);
    assert!(apic::enable_ap(5));
}
#[test]
fn mmio_encodes_id_and_protects_hi_low_with_prior_if() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    setup(false, 0x800, 7);
    assert!(apic::init());
    assert_eq!(apic::id(), 7);
    with(|h| assert_eq!(h.io[&0xf0], 0x1ff));
    clear();
    assert!(apic::send_ipi(0xfe, 0x40));
    assert_eq!(
        events(),
        [
            Bus::Cli(true),
            Bus::Io(0x310, 0xfe000000),
            Bus::Io(0x300, 0x4040),
            Bus::Restore(true)
        ]
    );
    for dest in [255, 256, u32::MAX] {
        assert!(!apic::send_init(dest));
    }
    assert!(events().is_empty());
    with(|h| {
        h.iff = false;
        h.io.insert(0x300, 0x1000);
    });
    assert!(!apic::send_init(5));
    assert_eq!(events(), [Bus::Cli(false), Bus::Restore(false)]);
    with(|h| {
        h.io.insert(0x300, 0);
        h.busy_after = true;
    });
    assert!(!apic::send_init(5));
    assert_eq!(
        events(),
        [
            Bus::Cli(false),
            Bus::Io(0x310, 5 << 24),
            Bus::Io(0x300, 0x4500),
            Bus::Restore(false)
        ]
    );
    setup(true, 0xc00, 5);
    assert!(!apic::enable_ap(1));
    assert!(events().is_empty());
}
#[test]
fn reject_missing_capability_reserved_state_unmapped_mmio_and_lost_enable() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    setup(true, 0x400, 0);
    assert!(!apic::init());
    assert!(events().is_empty());
    setup(false, 0, 0);
    with(|h| h.base = 0x1_0000_0000);
    assert!(!apic::init());
    assert!(events().is_empty());
    setup(true, 0x800, 0);
    with(|h| h.msr = false);
    assert!(!apic::init());
    assert!(events().is_empty());
    with(|h| {
        h.msr = true;
        h.apic = false;
    });
    assert!(!apic::init());
    assert!(events().is_empty());
    setup(true, 0x800, 0);
    with(|h| h.ignore_enable = true);
    assert!(!apic::init());
    assert_eq!(events(), [Bus::Base(0xfee00c00)]);
}
#[test]
fn periodic_timer_and_pic_lint_mask_use_selected_transport() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    for x2 in [false, true] {
        setup(x2, 0x800, 0);
        assert!(apic::init());
        with(|h| {
            h.regs.insert(0x839, u64::from(u32::MAX - 1000));
            h.io.insert(0x390, u32::MAX - 1000);
        });
        assert_eq!(apic::start_timer(100), Some(1000));
        assert!(apic::start_timer_ap());
        apic::mask_lint0();
        with(|h| {
            if x2 {
                assert_eq!(h.regs[&0x832], 0x20044);
                assert_eq!(h.regs[&0x838], 1000);
                assert_eq!(h.regs[&0x835], 0x10000)
            } else {
                assert_eq!(h.io[&0x320], 0x20044);
                assert_eq!(h.io[&0x380], 1000);
                assert_eq!(h.io[&0x350], 0x10000)
            }
        });
    }
}

#[test]
fn nmi_uses_local_readback_never_implicit_zero() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    setup(true, 0x800, 0);
    assert!(apic::init());
    assert_eq!(apic::nmi_hardware_id(), Some(0));
    // Early AP has not switched into the published x2 mode yet.
    setup(true, 0x800, 0);
    assert_eq!(apic::nmi_hardware_id(), None);
    setup(true, 0xc00, 0x12007800);
    assert_eq!(apic::nmi_hardware_id(), Some(0x12007800));
    setup(true, 0xc00, u32::MAX);
    assert_eq!(apic::nmi_hardware_id(), None);
    setup(false, 0x800, 0);
    assert!(apic::init());
    clear();
    assert_eq!(apic::nmi_hardware_id(), Some(0));
    with(|h| h.base = 0xfed0_0800);
    assert_eq!(apic::nmi_hardware_id(), None);
    setup(false, 0x800, 0xff);
    assert_eq!(apic::nmi_hardware_id(), None);
    with(|h| h.apic = false);
    assert_eq!(apic::nmi_hardware_id(), None);
    assert!(events().is_empty());
}
