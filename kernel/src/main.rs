//! Ядро COS.
#![no_std]
#![no_main]
// WP3.2: 5-байтовый NOP на входе патчабельных функций (live patching).
#![feature(patchable_function_entry)]
extern crate alloc;

mod acpi;
mod aslr;
mod kaslr;
mod arch;
mod ata;
mod ahci;
mod boot_control;
mod clipboard;
mod compositor;
mod console;
mod crashdump;
mod desktop;
mod window;
mod font;
mod framebuffer;
mod gfx;
mod icons;
mod deskicons;
mod input;
mod theme;
mod interrupts;
mod kallsyms;
mod kexec;
mod ktest;
mod keyboard;
mod ld;
mod livepatch;
mod lkm;
mod memory;
mod mouse;
mod net;
mod nvme;
mod panic;
mod pins;
mod pipe;
mod process;
mod environment;
mod random;
mod rtc;
mod scheduler;
mod serial;
mod shell;
mod stack_protector;
mod shell_jobs;
mod shell_syntax;
mod alarm;
mod signal;
mod smp;
mod sysinfo;
mod status;
#[cfg(feature = "wp116-statusd-restart")]
mod status_service_wire;
mod sync;
mod syscall;
mod time;
mod tlb;
mod tty;
// WP12.2: тот же декодер UTF-8, что у консоли, для серийного ввода клавиатуры.
#[path = "console/utf8.rs"]
mod utf8;
mod vfs;
mod vma;
mod virtio;
mod volatile;
mod xhci;

use abi::boot::{BOOT_INFO_MAGIC, BOOT_SLOT_INFO_OFFSET, BootInfo, BootSlotInfo, HHDM_BASE};
use arch::cpu::{self, Feature};
use arch::pci;
use sync::{Once, StaticCell};

/// Размер стека загрузки (становится стеком задачи idle).
const BOOT_STACK_SIZE: usize = 128 * 1024;

#[repr(C, align(16))]
struct BootStack([u8; BOOT_STACK_SIZE]);

static BOOT_STACK: StaticCell<BootStack> = StaticCell::new(BootStack([0; BOOT_STACK_SIZE]));
static BOOT_INFO: Once<BootInfo> = Once::new();
static BOOT_SLOT: Once<Option<BootSlotInfo>> = Once::new();
#[cfg(feature = "wp163-boot-origin")]
static BOOT_SOURCE: Once<abi::boot_source::BootSourceObservation> = Once::new();

/// WP9.3.2: границы `[lo, hi)` стека загрузки — он же стек idle-задачи
/// BSP (kstack_top у неё 0, сканеру стеков границы нужны явно).
pub fn boot_stack_range() -> (u64, u64) {
    let lo = BOOT_STACK.get() as u64;
    (lo, lo + BOOT_STACK_SIZE as u64)
}

/// Копия BootInfo, переданной загрузчиком.
pub fn boot_info() -> &'static BootInfo {
    BOOT_INFO.get().expect("boot info is not initialised")
}

/// Решение UEFI-загрузчика о слоте A/B и геометрия разделов, если
/// загрузка шла с GPT-диска. `None` — один FAT-том, legacy BIOS или
/// kexec без расширения: слот не выбирался, корень прежний.
pub fn boot_slot_info() -> Option<BootSlotInfo> {
    BOOT_SLOT.get().copied().flatten()
}

/// Точка входа: загрузчик прыгает сюда с `rdi` = физический адрес BootInfo.
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.boot")]
pub unsafe extern "C" fn _start() -> ! {
    core::arch::naked_asm!(
        "cli",
        "cld",
        "lea rsp, [rip + {stack} + {size}]",
        "xor ebp, ebp",
        // WP10.5: случайная канарейка стека до первого защищённого кадра;
        // rdi (BootInfo) сохраняется в callee-saved r12 через вызов.
        "mov r12, rdi",
        "call {guard_init}",
        "mov rdi, r12",
        "call {main}",
        "2:",
        "hlt",
        "jmp 2b",
        stack = sym BOOT_STACK,
        size = const BOOT_STACK_SIZE,
        guard_init = sym stack_protector::init,
        main = sym kernel_main,
    )
}

fn cpu_brand() -> ([u8; 48], usize) {
    let brand = cpu::brand().unwrap_or([b' '; 48]);
    let len = brand.iter().rposition(|&b| b != 0 && b != b' ').map(|p| p + 1).unwrap_or(0);
    (brand, len)
}

extern "C" fn kernel_main(boot_info_phys: u64) -> ! {
    serial::init();
    serial_println!("\n[cos] kernel entry, BootInfo at phys {:#x}", boot_info_phys);

    // SAFETY: загрузчик передаёт физический адрес BootInfo в EfiLoaderData;
    // его таблицы страниц отображают всю физическую память в HHDM.
    let raw = unsafe { core::ptr::read((HHDM_BASE + boot_info_phys) as *const BootInfo) };
    let extended = cfg!(feature = "wp163-boot-origin")
        && raw.magic == abi::boot_source::BOOT_INFO_WITH_SOURCE_MAGIC;
    if raw.magic != BOOT_INFO_MAGIC && !extended {
        serial_println!("[cos] invalid BootInfo magic {:#x}, halting", raw.magic);
        cpu::halt_forever();
    }

    #[cfg(feature = "wp163-boot-origin")]
    {
        use abi::boot_source::{BOOT_SOURCE_OFFSET, BootSourceObservation, BootSourceWire};
        let source = BOOT_SOURCE.call_once(|| {
            if extended && !boot_info_phys.is_multiple_of(4096) {
                return BootSourceObservation::Malformed;
            }
            abi::boot_source::decode_handoff(raw.magic, || {
                let base = (HHDM_BASE + boot_info_phys) as *const u8;
                // SAFETY: замыкание вызывается только для расширенной magic после
                // проверки выравнивания выделенной страницы. ABI гарантирует
                // размещение байтового хвоста внутри этой страницы.
                unsafe { core::ptr::read(base.add(BOOT_SOURCE_OFFSET).cast::<BootSourceWire>()) }
            })
        });
        match source {
            BootSourceObservation::FirmwareGpt(volume) => {
                let gpt = volume.identity();
                serial_println!(
                    "[cos] boot-source: efi-kernel-gpt-read partition={} lba={}..{} path-bytes={} physical-device=unknown active-slot=unknown",
                    gpt.partition_number, gpt.first_lba, gpt.last_lba, volume.device_path().len(),
                );
            }
            BootSourceObservation::Legacy => serial_println!(
                "[cos] boot-source: legacy-no-observation physical-device=unknown active-slot=unknown"
            ),
            BootSourceObservation::Unknown(why) => serial_println!(
                "[cos] boot-source: unobserved {:?} physical-device=unknown active-slot=unknown", why
            ),
            BootSourceObservation::Malformed => serial_println!(
                "[cos] boot-source: invalid-observation physical-device=unknown active-slot=unknown"
            ),
        }
    }

    let info = BOOT_INFO.call_once(|| raw);
    // A/B: расширение слота в той же странице BootInfo. Читается только
    // целиком и только при валидной магии/геометрии (BootSlotInfo::valid);
    // страница обязана быть выровнена, как у boot_source.
    let slot_info = BOOT_SLOT.call_once(|| {
        if !boot_info_phys.is_multiple_of(4096) {
            return None;
        }
        // SAFETY: страница BootInfo выделена загрузчиком и отображена в
        // HHDM; расширение лежит внутри неё по смещению ABI.
        let ext = unsafe {
            core::ptr::read(
                (HHDM_BASE + boot_info_phys + BOOT_SLOT_INFO_OFFSET as u64)
                    as *const BootSlotInfo,
            )
        };
        ext.valid().then_some(ext)
    });
    if let Some(slot) = slot_info {
        let decision = match slot.decision {
            abi::boot::boot_decision::KNOWN_GOOD => "known-good",
            abi::boot::boot_decision::TRIAL => "trial",
            abi::boot::boot_decision::ROLLED_BACK => "rolled-back",
            abi::boot::boot_decision::FALLBACK => "fallback",
            abi::boot::boot_decision::UNINITIALIZED => "uninitialized",
            _ => "unknown",
        };
        serial_println!(
            "[cos] boot-slot: slot={} decision={} generation={} tries-left={} root lba {}..{} data {}..{} bootctrl {}..{}",
            if slot.slot == 1 { "A" } else { "B" },
            decision,
            slot.generation,
            slot.tries_left,
            slot.root_first_lba,
            slot.root_last_lba,
            slot.data_first_lba,
            slot.data_last_lba,
            slot.bootctrl_first_lba,
            slot.bootctrl_last_lba
        );
    }
    // Маркер сборки слота для A/B-прогонов: задаётся при сборке ядра
    // кандидата (QAH_SLOT_MARKER), в обычной сборке отсутствует.
    if let Some(marker) = option_env!("QAH_SLOT_MARKER") {
        serial_println!("[cos] kernel-marker: {marker}");
    }
    // 15.5 строка 1: источник загрузки честно назван в журнале; контракт
    // BootInfo общий, Legacy отличается картой E820->EFI и VBE вместо GOP.
    if info.flags & abi::boot::BOOT_FLAG_LEGACY_BIOS != 0 {
        serial_println!("[cos] boot: legacy BIOS (MBR+stage2, E820 map, VBE framebuffer)");
    } else {
        serial_println!("[cos] boot: UEFI (GOP framebuffer, EFI memory map)");
    }
    let fb_present = framebuffer::init(&info.framebuffer);
    // WP1.1e: самотест замков ДО первого потребителя (frame::init берёт FRAMES).
    // Вывод только в serial: консоль ещё не инициализирована.
    match sync::self_test() {
        Ok(msg) => crate::serial_println!("[ OK ] sync: {}", msg),
        Err(e) => crate::serial_println!("[WARN] sync self-test failed: {}", e),
    }
    // Куча должна быть готова до аллокации offscreen-поверхности консоли.
    memory::init(info);
    // WP5.1: инициализация счётчиков ссылок на фреймы (COW fork, MAP_SHARED).
    memory::frame::init_refcounts();
    // При загрузке окно консоли ещё не создано, результат выводим в serial.
    match window::self_test() {
        Ok(msg) => crate::serial_println!("[ OK ] window: {}", msg),
        Err(e) => crate::serial_println!("[WARN] window self-test failed: {}", e),
    }
    match input::self_test() {
        Ok(msg) => crate::serial_println!("[ OK ] input: {}", msg),
        Err(e) => crate::serial_println!("[WARN] input self-test failed: {}", e),
    }

    let graphics = fb_present && console::init();

    println!("\x1b[1;36mQAH\x1b[0m - a from-scratch x86_64 operating system in Rust (no external crates)");
    println!();

    if graphics {
        log_ok!(
            "Framebuffer {}x{} stride {} {} at {:#x}, console {}x{} (8x16 font)",
            info.framebuffer.width,
            info.framebuffer.height,
            info.framebuffer.stride,
            if info.framebuffer.pixel_format == abi::boot::PIXEL_FORMAT_BGR { "BGR" } else { "RGB" },
            info.framebuffer.base,
            console::size().0,
            console::size().1
        );
    } else {
        log_warn!("No usable framebuffer, serial console only");
    }

    log_ok!("Serial COM1 115200 8N1 (mirror of the console)");
    arch::gdt::init();
    log_ok!("GDT: kernel/user code+data, TSS with IST stacks (#DF, NMI, #MC)");
    arch::percpu::init();
    log_ok!("Per-CPU storage through GS base (swapgs on ring transitions)");
    arch::idt::init();
    log_ok!("IDT: 256 vectors, 32 CPU exception handlers, int 0x80 gate DPL3");

    cpu::init_features();
    let (brand, brand_len) = cpu_brand();
    log_ok!(
        "CPU: {} {} | NX {} SMEP {} SMAP {} PGE {} APIC {}",
        core::str::from_utf8(&cpu::vendor()).unwrap_or("?"),
        core::str::from_utf8(&brand[..brand_len]).unwrap_or("?").trim(),
        cpu::has(Feature::Nx),
        cpu::has(Feature::Smep),
        cpu::has(Feature::Smap),
        cpu::has(Feature::Pge),
        cpu::has(Feature::Apic)
    );

    // WP10.5: канарейка поставлена в _start до kernel_main; источник честно
    // назван, само значение в журнал не печатается.
    log_ok!(
        "stack protector: strong (canary: {}, kernel+modules+userland)",
        stack_protector::source_name()
    );

    // WP10.2: базы PIE/.so/mmap/стека случайны в своих окнах (abi::aslr);
    // источник честно назван, сами базы в журнал не печатаются.
    log_ok!(
        "aslr: userland PIE/.so/mmap/stack bases randomized (source: {})",
        aslr::source_name()
    );

    // WP10.3.2/10.3.4: перемещаемый образ ядра; релокации применил
    // загрузчик при случайном slide, здесь каждый слот сверяется с
    // addend + slide. Точный slide в журнал не печатается — только
    // включённость, источник и число слотов; без энтропии строка
    // громкая (log_warn), а не молчаливая деградация.
    match kaslr::verify_relocations() {
        Ok(n) => {
            let r = kaslr::report();
            if r.forced {
                // WP10.3.5: тестовая сборка stub с принудительным
                // slide краёв плана; точный slide и здесь не печатаем.
                log_warn!(
                    "kaslr: FORCED slide (test build), relocations {} applied, slots {} entropy {} bits",
                    n,
                    r.slots,
                    r.bits
                );
            } else if r.enabled() {
                log_ok!(
                    "kaslr: enabled ({}), relocations {} applied, slots {} entropy {} bits",
                    r.source.name(),
                    n,
                    r.slots,
                    r.bits
                );
            } else {
                log_warn!(
                    "kaslr: DISABLED (no rdrand/rdseed entropy), relocations {} applied, fixed base",
                    n
                );
            }
        }
        Err(e) => panic!("kaslr: {}", e),
    }

    // WP10.1: SMAP проверяется до планировщика (проба меняет CR3 на время теста).
    match memory::paging::smap_self_test() {
        Ok(msg) => log_ok!("{}", msg),
        Err(e) => log_warn!("{}", e),
    }

    let frames = memory::frame::stats();
    log_ok!(
        "Physical memory: {} MiB usable, {} MiB free (bitmap frame allocator)",
        frames.usable * 4 / 1024,
        frames.free * 4 / 1024
    );
    log_ok!(
        "Paging: own PML4 at {:#x}, HHDM {:#x} ({} GiB), kernel W^X, guard-paged stacks",
        memory::paging::kernel_pml4(),
        HHDM_BASE,
        info.hhdm_size >> 30
    );

    // WP4.8: таблица символов для бэктрейсов (встроена tools/kallsyms.py).
    // WP10.3.3: записи — offset от link-base (KSYMTAB3), фактическая
    // база берётся из kaslr info (BootInfo.kernel_virt_base).
    match kallsyms::init(crate::kaslr::report().base) {
        Ok((count, bytes)) => log_ok!("kallsyms: {} symbols, {} KiB, KSYMTAB3 offsets (names in backtraces)", count, bytes / 1024),
        Err(e) => log_warn!("kallsyms: {}", e),
    }
    match memory::heap::self_test() {
        Ok(()) => {
            let heap = memory::heap::stats();
            log_ok!(
                "Heap: bump arena {} KiB used -> free-list at {:#x}, {} KiB mapped (aligned alloc + realloc self-test passed)",
                heap.bump_used / 1024,
                memory::heap::HEAP_START,
                heap.mapped / 1024
            );
        }
        Err(e) => panic!("heap self-test failed: {}", e),
    }

    // Самотест графического слоя: куча инициализирована (heap::self_test выше),
    // Surface аллоцируется через Vec.
    match gfx::self_test() {
        Ok(msg) => log_ok!("gfx: {}", msg),
        Err(e) => log_warn!("gfx self-test failed: {}", e),
    }
    match gfx::rounded_self_test() {
        Ok(msg) => log_ok!("gfx rounded: {}", msg),
        Err(e) => log_warn!("gfx rounded self-test failed: {}", e),
    }
    match theme::self_test() {
        Ok(msg) => log_ok!("theme: {}", msg),
        Err(e) => log_warn!("theme self-test failed: {}", e),
    }

    match acpi::init(info.rsdp_addr) {
        Some(a) => log_ok!(
            "ACPI rev {}: OEM '{}', {} tables, {} CPU(s), S5 {}, AML {} objects/{} methods, _PTS {}, parse errors {}",
            a.revision,
            core::str::from_utf8(&a.oem).unwrap_or("?").trim(),
            a.table_count,
            a.cpus.as_slice().len(),
            if a.s5_found { "found" } else { "missing" },
            a.aml_objects,
            a.aml_methods,
            if a.pts_found { "method" } else { "missing" },
            a.aml_errors
        ),
        None => log_warn!("ACPI tables not found"),
    }

    interrupts::init(time::HZ as u32);
    // WP13.3.3: SCI (кнопка питания, GPE) после маршрутизации IOAPIC.
    log_ok!("{}", acpi::enable_sci());
    match interrupts::msi::self_test() {
        Ok(msg) => log_ok!("{}", msg),
        Err(e) => log_warn!("msi self-test failed: {}", e),
    }
    match keyboard::init() {
        Ok(state) => log_ok!("PS/2 keyboard on IRQ1: {}", state),
        Err(e) => log_warn!("PS/2 keyboard: {}", e),
    }
    serial::enable_rx_interrupts();
    interrupts::unmask_irq(interrupts::IRQ_COM1);

    let now = rtc::now();
    log_ok!(
        "RTC: {:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        now.year,
        now.month,
        now.day,
        now.hour,
        now.minute,
        now.second
    );

    pci::init();
    match pci::self_test() {
        Ok(msg) => log_ok!("{}", msg),
        Err(e) => log_warn!("{}", e),
    }

    // WP13.2.1: xHCI (PCI 0c:03:30) — подъём контроллера и No-Op;
    // отсутствие контроллера штатно (без -device qemu-xhci).
    match xhci::init() {
        Ok(Some(st)) => {
            log_ok!(
                "xhci: {:04x}:{:04x} BAR {:#x} version {}.{:02x} slots {}/{} ports {} intrs {} ctx {}B, running, NoOp OK, irq={}",
                st.vendor, st.device, st.bar, st.version >> 8, st.version & 0xFF,
                st.slots_enabled, st.max_slots, st.max_ports, st.max_intrs,
                if st.context_64 { 64 } else { 32 },
                if st.msix { "msi-x" } else if st.msi { "msi" } else { "polling" }
            );
            let mut any = false;
            for (i, port) in st.ports.iter().enumerate().take(st.max_ports as usize) {
                if port.connected() {
                    any = true;
                    log_ok!(
                        "xhci: port {} connected speed={} enabled={} pls={}",
                        i + 1, xhci::speed_name(port.speed()), port.enabled(), port.link_state()
                    );
                }
            }
            if !any {
                log_info!("xhci: ports: none connected");
            }
            // WP13.2.5: все перечисленные устройства (HID и mass
            // storage одновременно на разных портах).
            for entry in st.devices.iter().flatten() {
                let dev = entry.status;
                log_ok!(
                    "xhci: device slot {} port {} speed={} vid:pid={:04x}:{:04x} usb={}.{:02x} class={:02x}/{:02x}/{:02x} ep0={} config={} interfaces={} route={:#x} parent-slot={} hub-port={}",
                    dev.slot, dev.port + 1, xhci::speed_name(dev.speed),
                    dev.vendor, dev.product, dev.bcd_usb >> 8, dev.bcd_usb & 0xFF,
                    dev.class, dev.subclass, dev.protocol, dev.ep0_max_packet,
                    dev.config_value, dev.num_interfaces,
                    dev.route, dev.parent_slot, dev.hub_port
                );
                if dev.class == 9 {
                    log_ok!(
                        "xhci: hub interface {} ports={} ep {:#04x} {} downstream={}",
                        dev.hub.map_or(0, |h| h.interface),
                        entry.hub_ports,
                        dev.hub.map_or(0, |h| h.ep_addr),
                        if entry.hub_active { "active" } else { "inactive" },
                        st.devices.iter().flatten()
                            .filter(|d| d.status.parent_slot == dev.slot).count()
                    );
                }
                if let Some(e) = entry.hub_error {
                    log_warn!("xhci: hub setup failed: {}", e);
                }
                if let Some(hid) = dev.hid {
                    log_ok!(
                        "xhci: hid boot keyboard interface {} ep {:#04x} maxpacket={} interval={}{}",
                        hid.interface, hid.ep_addr, hid.max_packet, hid.interval,
                        if entry.hid_active { " active" } else { "" }
                    );
                }
                if let Some(e) = entry.hid_error {
                    log_warn!("xhci: HID setup failed: {}", e);
                }
                // WP13.2.4: mass storage BOT — интерфейс, INQUIRY, ёмкость.
                if let Some(msc) = dev.msc {
                    let vendor = core::str::from_utf8(&entry.msc_vendor).unwrap_or("?").trim();
                    let product = core::str::from_utf8(&entry.msc_product).unwrap_or("?").trim();
                    log_ok!(
                        "xhci: mass storage BOT interface {} ep-in {:#04x} ep-out {:#04x} maxpacket={}/{} {}{}",
                        msc.interface, msc.ep_in, msc.ep_out,
                        msc.max_packet_in, msc.max_packet_out,
                        if entry.msc_active { "active " } else { "" },
                        if entry.msc_active {
                            alloc::format!("{} {} blocks={} block-size={} read-only", vendor, product, entry.msc_blocks, entry.msc_block_size)
                        } else {
                            alloc::string::String::new()
                        }
                    );
                }
                if let Some(e) = entry.msc_error {
                    log_warn!("xhci: mass storage setup failed: {}", e);
                }
            }
            if let Some(e) = st.enum_error {
                log_warn!("xhci: enumeration failed: {}", e);
            }
        }
        Ok(None) => log_info!("xhci: no controller (PCI 0c:03:30)"),
        Err(e) => log_warn!("{}", e),
    }

    // WP1.4: E1000 (PCI 0x02/0x00) — сеть QEMU user-mode (10.0.2.15/24).
    if net::init() {
        log_ok!(
            "e1000: MAC {} link {}, RX {}",
            net::mac_str(&net::mac()),
            if net::link_up() { "up" } else { "down" },
            if net::irq_enabled() { "on IRQ" } else { "polled" }
        );
    } else {
        log_warn!("network: E1000 not found");
    }

    match vfs::init() {
        Ok((disk, volume)) => {
            log_info!("Storage: {}", disk);
            log_ok!("Mounted {}", volume);
        }
        Err(e) => log_warn!("File system unavailable: {}", e),
    }
    // WP16.4: решение пробной загрузки/автоотката до старта shell;
    // потребление попытки фиксируется на томе до запуска кандидата.
    boot_control::on_boot();
    // WP3.3: резерв файла дампа и LBA его секторов (до любой возможной паники задач).
    // WP13.1: в Live/RAM резерв не создаётся и дамп не пишется.
    if vfs::live_ram() {
        log_warn!("crashdump: disabled in live-ram (no disk writes)");
    } else {
        match crashdump::init(now) {
            Ok(msg) => log_ok!("{}", msg),
            Err(e) => log_warn!("{}", e),
        }
    }

    scheduler::init();
    log_ok!("Scheduler: preemptive round-robin (30 ms slices at {} Hz)", time::HZ);

    // Запускаем композитор (он перехватит фреймбуфер и нарисует обои + панель задач + курсор)
    compositor::start();
    input::start();
deskicons::start();
    // WP15.5: закрепления нижней панели читаются из /etc/pins.txt.
    pins::start();

    // Запускаем оболочку и статусную строку
    let shell = scheduler::spawn_kernel("shell", shell::shell_main, 0).expect("cannot start the shell");
    // WP0.4-fix: сироты усыновляются реальной оболочкой, а не задачей с PID 1.
    process::set_shell_pid(shell);
    let status = scheduler::spawn_kernel("statusd", status::statusd, 0).expect("cannot start statusd");
    log_ok!("Shell started (pid {}), statusd started (pid {})", shell, status);
    // WP13.3.3: задача кнопки питания/GPE (чистое выключение не из IRQ).
    if acpi::sci_enabled() {
        match scheduler::spawn_kernel("acpid", acpi::power_task, 0) {
            Ok(pid) => log_ok!("acpid started (pid {})", pid),
            Err(e) => log_warn!("acpid spawn failed: {}", e),
        }
    }
    if net::is_ready() {
        let netd = scheduler::spawn_kernel("netd", net::netd, 0).expect("cannot start netd");
        log_ok!("netd started (pid {})", netd);
    }
    // WP13.2.3/13.2.5: опросная задача USB HID и hotplug; живёт при
    // контроллере, даже если клавиатуры при загрузке нет.
    if xhci::is_ready() {
        let usbkbd = scheduler::spawn_kernel("usbkbd", xhci::hid_task, 0)
            .expect("cannot start usbkbd");
        log_ok!("usbkbd started (pid {})", usbkbd);
    }

    match process::start_gui_init() {
        Ok(pid) => {
            log_ok!("WP11.6 GUI init registered pid {}", pid);
            #[cfg(feature = "wp116-statusd-restart")]
            if let Err(e) = process::start_statusd_supervisor() {
                log_warn!("WP11.6 status worker supervisor unavailable: {}", abi::sys::errno::describe(e));
            }
        }
        Err(e) => log_warn!("WP11.6 GUI init unavailable: {}; desktop app launches disabled", abi::sys::errno::describe(e)),
    }

    log_ok!("System calls: int 0x80 ({} calls), user programs run in ring 3", abi::sys::SYSCALL_COUNT);
    // WP3.1: область модулей ядра (PD создаётся здесь и общая для всех слотов).
    match lkm::init() {
        Ok((region, slots, exports)) => {
            log_ok!("LKM: module region {:#x}, {} slots x 2 MiB, {} kernel exports", region, slots, exports)
        }
        Err(e) => log_warn!("LKM: {}", e),
    }

    cpu::enable_interrupts();
match interrupts::self_test_ipi() {
        true => log_ok!("IPI self-test: OK (fixed IPI via ICR 0x300/0x310 to BSP, vector {:#x})", interrupts::VECTOR_IPI),
        false => log_warn!("IPI self-test failed or LAPIC unavailable"),
    }

    smp::init();
    // 15.5 строка 18: биты защиты подтверждены чтением CR0/CR4 на BSP и
    // каждом AP (раньше самотест SMAP был только на BSP).
    {
        let verified = smp::protect_verified_cpus();
        let online = smp::online_cpus();
        if verified == online {
            log_ok!("protect: WP/SMEP/SMAP bits verified on {} CPUs (BSP+AP)", online);
        } else {
            log_warn!("protect: WP/SMEP/SMAP bits verified on {}/{} CPUs", verified, online);
        }
    }
    // WP8.4: после старта AP раздаём ISA IRQ по CPU (IRQ0 остаётся на BSP).
    let mut apic_ids = [0u32; arch::percpu::CPU_SLOTS];
    let cpu_n = smp::apic_ids(&mut apic_ids);
    let moved = interrupts::apic::ioapic_distribute(&apic_ids[..cpu_n]);
    if moved > 0 {
        log_ok!("IOAPIC: {} ISA IRQs distributed across {} CPUs", moved, cpu_n);
    }
    interrupts::msi::distribute(&apic_ids[1..cpu_n]);
    // WP1.1f-b: когерентность TLB проверяется ПОСЛЕ запуска AP.
    match tlb::self_test() {
        Ok(msg) => log_ok!("{}", msg),
        Err(e) => log_warn!("tlb self-test failed: {}", e),
    }
    // WP1.1f-c: доставка reschedule-IPI на прикладной CPU.
    if smp::self_test_resched() {
        log_ok!("reschedule IPI: AP ack OK (vector {:#x})", interrupts::VECTOR_RESCHED);
    } else {
        log_warn!("reschedule IPI: no AP ack");
    }
    match tlb::self_test_sync() {
        Ok(msg) => log_ok!("{}", msg),
        Err(e) => log_warn!("tlb sync self-test failed: {}", e),
    }
    // Задача idle: отдаёт процессор готовым задачам, иначе спим до прерывания.
    loop {
        scheduler::schedule();
        cpu::enable_and_hlt();
    }
}
