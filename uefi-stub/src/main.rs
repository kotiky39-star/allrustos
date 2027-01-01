//! UEFI-загрузчик ОС COS (`\EFI\BOOT\BOOTX64.EFI`).
//!
//! Последовательность:
//! 1. отключить watchdog, выбрать видеорежим GOP (предпочтительно 1024x768);
//! 2. напечатать сведения о прошивке, образе, загрузочном диске (Block I/O);
//! 3. прочитать `\kernel.elf` через EFI_SIMPLE_FILE_SYSTEM и загрузить его
//!    PT_LOAD-сегменты в непрерывный блок физической памяти;
//! 4. найти ACPI RSDP, построить временные таблицы страниц
//!    (identity + HHDM + ядро в верхних 2 ГиБ);
//! 5. GetMemoryMap -> ExitBootServices (с повтором при смене map key);
//! 6. заполнить BootInfo, загрузить CR3 и прыгнуть в `_start` ядра (`rdi` = &BootInfo).
#![no_std]
#![no_main]

mod con;
mod efi;
mod paging;
mod slots;
#[cfg(feature = "wp163-boot-origin")]
mod source_probe;

use core::convert::Infallible;
use core::ffi::c_void;
use core::mem::size_of;
use core::ptr::null_mut;

use abi::boot::{
    BOOT_INFO_MAGIC, BootInfo, FramebufferInfo, HHDM_BASE, KERNEL_VIRT_BASE, MemoryMapInfo,
    PIXEL_FORMAT_BGR, PIXEL_FORMAT_RGB, efi_memory_type,
};
use abi::elf::ElfFile;
use efi::*;

/// Путь к ядру на загрузочном разделе (решение: ядро — отдельный файл на ESP,
/// а не вкомпилированный blob, чтобы его можно было пересобирать без перелинковки загрузчика).
const KERNEL_PATH: &str = "\\kernel.elf";
/// WP13.1: маркер live-образа на загрузочном томе (содержимое не важно).
const LIVE_MARKER_PATH: &str = "\\QAH-LIVE";
/// 15.5 строки 19-22: маркер запрошенного видеорежима; содержимое —
/// `1280x720` (см. abi::boot::parse_fb_mode_bytes). LoadOptions
/// `qah.fb=1280x720` имеет приоритет над маркером.
const FB_MARKER_PATH: &str = "\\QAH-FB";
/// Предпочтительный видеорежим.
const PREFERRED_WIDTH: u32 = 1024;
const PREFERRED_HEIGHT: u32 = 768;
const PAGE_SIZE: u64 = 4096;
const GIB: u64 = 1 << 30;

/// Ошибка загрузки с контекстом.
pub(crate) struct BootError {
    what: &'static str,
    status: EfiStatus,
}

pub(crate) fn fail(what: &'static str, status: EfiStatus) -> BootError {
    BootError { what, status }
}

fn check(status: EfiStatus, what: &'static str) -> Result<(), BootError> {
    if status == EFI_SUCCESS { Ok(()) } else { Err(fail(what, status)) }
}

const fn align_up(value: u64, align: u64) -> u64 {
    (value + align - 1) & !(align - 1)
}

/// Точка входа UEFI-приложения.
#[unsafe(no_mangle)]
pub extern "efiapi" fn efi_main(image: EfiHandle, st: *mut EfiSystemTable) -> EfiStatus {
    con::init(st);
    match boot(image, st) {
        Ok(never) => match never {},
        Err(error) => {
            con::set_color(EFI_LIGHTRED);
            println!();
            println!("FATAL: {} ({}, {:#x})", error.what, status_name(error.status), error.status);
            con::set_color(EFI_LIGHTGRAY);
            println!("Returning to firmware in 10 seconds...");
            // SAFETY: на пути ошибки ExitBootServices ещё не вызывался, boot services активны.
            unsafe {
                ((*(*st).boot_services).stall)(10_000_000);
            }
            if error.status == EFI_SUCCESS { EFI_LOAD_ERROR } else { error.status }
        }
    }
}

fn boot(image: EfiHandle, st: *mut EfiSystemTable) -> Result<Infallible, BootError> {
    // SAFETY: прошивка передаёт действующую системную таблицу.
    let bs = unsafe { (*st).boot_services };

    // Watchdog по умолчанию перезагружает машину через 5 минут — отключаем.
    // SAFETY: boot services активны.
    unsafe {
        ((*bs).set_watchdog_timer)(0, 0, 0, null_mut());
    }


    // Образ загрузчика и устройство, с которого он загружен: нужны до
    // выбора видеорежима (LoadOptions и маркеры на загрузочном томе).
    let loaded_image: *mut EfiLoadedImageProtocol =
        open_protocol(bs, image, image, &EFI_LOADED_IMAGE_PROTOCOL_GUID, "OpenProtocol(LoadedImage)")?;
    // SAFETY: протокол только что получен от прошивки.
    let (image_base, image_size, device) = unsafe {
        ((*loaded_image).image_base as u64, (*loaded_image).image_size, (*loaded_image).device_handle)
    };

    // WP13.1 Live/RAM: токен LoadOptions `qah.live=1` (запись загрузки
    // прошивки) или файл-маркер `\QAH-LIVE` на загрузочном томе (live-
    // образ). Ядро в этом режиме не пишет ни на одно блочное устройство.
    // SAFETY: протокол LoadedImage получен выше; LoadOptions принадлежат
    // прошивке и живут до ExitBootServices, размер — в байтах.
    let (load_options_live, load_options_fb) = unsafe {
        let (ptr, size) = ((*loaded_image).load_options, (*loaded_image).load_options_size as usize);
        if ptr.is_null() || size < 2 {
            (false, None)
        } else {
            // SAFETY: прошивка гарантирует size байт UTF-16 по ptr.
            let units = core::slice::from_raw_parts(ptr as *const u16, size / 2);
            (abi::boot::live_ram_requested(units), abi::boot::fb_mode_requested(units))
        }
    };
    let marker_live = match read_file(bs, image, device, LIVE_MARKER_PATH) {
        Ok((ptr, _size)) => {
            // SAFETY: буфер маркера выделен AllocatePool внутри read_file.
            unsafe {
                ((*bs).free_pool)(ptr as *mut c_void);
            }
            true
        }
        Err(_) => false,
    };
    let marker_fb = match read_file(bs, image, device, FB_MARKER_PATH) {
        Ok((ptr, size)) => {
            // SAFETY: буфер маркера выделен AllocatePool внутри read_file,
            // size байт принадлежат ему до free_pool ниже.
            let mode = abi::boot::parse_fb_mode_bytes(unsafe {
                core::slice::from_raw_parts(ptr, size)
            });
            // SAFETY: тот же буфер, освобождаем один раз.
            unsafe {
                ((*bs).free_pool)(ptr as *mut c_void);
            }
            mode
        }
        Err(_) => None,
    };
    let live_ram = load_options_live || marker_live;
    let requested_fb = load_options_fb.or(marker_fb);

    // Видеорежим выбираем до печати: SetMode очищает экран.
    let framebuffer = setup_graphics(bs, requested_fb)?;

    con::clear();
    con::set_color(EFI_LIGHTCYAN);
    println!("QAH UEFI loader v{}", env!("CARGO_PKG_VERSION"));
    con::set_color(EFI_LIGHTGRAY);
    print_firmware_info(st);
    println!("  loader image   : {:#x}, {} KiB", image_base, image_size / 1024);
    print_block_device(bs, image, device);

    // SAFETY: проверяем, что прошивка не включила 5-уровневую трансляцию:
    // таблицы ниже строятся для 4 уровней.
    let cr4: u64 = unsafe {
        let value: u64;
        core::arch::asm!("mov {}, cr4", out(reg) value, options(nomem, nostack, preserves_flags));
        value
    };
    if cr4 & (1 << 12) != 0 {
        return Err(fail("5-level paging (CR4.LA57) is active; only 4-level is supported", EFI_UNSUPPORTED));
    }

    if live_ram {
        println!(
            "  live/ram       : ON ({}) — kernel will not write to any disk",
            if load_options_live { "LoadOptions qah.live=1" } else { "\\QAH-LIVE marker" }
        );
    }

    println!(
        "  framebuffer    : {}x{} stride {} {} at {:#x} ({} KiB)",
        framebuffer.width,
        framebuffer.height,
        framebuffer.stride,
        if framebuffer.pixel_format == PIXEL_FORMAT_BGR { "BGR" } else { "RGB" },
        framebuffer.base,
        framebuffer.size / 1024
    );
    if let Some((req_w, req_h)) = requested_fb {
        println!(
            "  fb requested   : {}x{} ({})",
            req_w,
            req_h,
            if (framebuffer.width, framebuffer.height) == (req_w, req_h) {
                "honored"
            } else {
                "not offered by firmware, fell back"
            }
        );
    }

    // Чтение и загрузка ядра.
    #[cfg(feature = "wp163-boot-origin")]
    // SAFETY: этот opt-in рассчитан только на квалифицированное доверенное EFI
    // с резидентными протоколами/живым DevicePath (см. capture_trusted);
    // фича выключена штатно и сама не удостоверяет предпосылки.
    let source_before = unsafe { source_probe::capture_trusted(bs, image, device) };
    // A/B: на GPT-диске слот выбирает BOOTCTRL (slots::select потребляет
    // попытку до старта кандидата); без GPT-раскладки — прежний путь,
    // kernel.elf с загрузочного тома и никакого решения о слоте.
    let slot_boot = slots::select(bs, image, device, live_ram)?;
    let mut slot_info = abi::boot::BootSlotInfo::default();
    let attempt = |volume: EfiHandle| -> Result<(LoadedKernel, usize), BootError> {
        let (file_ptr, file_size) = read_file(bs, image, volume, KERNEL_PATH)?;
        // SAFETY: буфер выделен AllocatePool и заполнен ровно `file_size` байтами.
        let file = unsafe { core::slice::from_raw_parts(file_ptr, file_size) };
        let loaded = load_kernel(bs, file);
        // SAFETY: буфер файла больше не нужен — сегменты скопированы
        // (или загрузка отказала и буфер просто освобождается).
        unsafe {
            ((*bs).free_pool)(file_ptr as *mut c_void);
        }
        loaded.map(|kernel| (kernel, file_size))
    };
    let (kernel, file_size) = match slot_boot {
        None => attempt(device)?,
        Some(sb) => {
            slot_info = sb.info;
            let primary = match sb.kernel_device {
                Some(volume) => attempt(volume),
                None => Err(fail("no firmware volume for selected system partition", EFI_NOT_FOUND)),
            };
            match primary {
                Ok(done) => done,
                Err(error) => match sb.fallback {
                    // Кандидат не загрузился: попытка уже потреблена,
                    // пробная запись не подтверждена и не сброшена —
                    // поднимаем подтверждённый слот в эту загрузку.
                    Some((volume, slot, region)) => {
                        println!(
                            "  boot-slot      : selected kernel failed ({}); falling back to confirmed slot {}",
                            error.what,
                            slot.label()
                        );
                        slot_info.slot = u64::from(slot.code());
                        slot_info.decision = abi::boot::boot_decision::FALLBACK;
                        slot_info.root_first_lba = region.first_lba;
                        slot_info.root_last_lba = region.last_lba;
                        attempt(volume)?
                    }
                    None => return Err(error),
                },
            }
        }
    };
    #[cfg(feature = "wp163-boot-origin")]
    let boot_source = {
        // SAFETY: тот же доверенный Boot Services контекст, до выхода;
        // заново получаем DevicePath, не сохраняем прежний protocol ptr.
        let source_after = unsafe { source_probe::capture_trusted(bs, image, device) };
        abi::boot_source::BootSourceWire::observed_read(source_before, source_after)
    };
    // WP10.3.3: точный virt-диапазон и entry в журнал не печатаются —
    // при включённом KASLR (10.3.4) это готовая база для читателя лога.
    // Остаются размер файла, phys и размер образа.
    println!(
        "  kernel.elf     : {} bytes -> phys {:#x}, image {} bytes",
        file_size, kernel.phys_base, kernel.size
    );
    // WP10.3.2/10.3.4: та же строка продублирована ядром в serial после
    // проверки слотов (вывод stub виден только на GOP). Точный slide
    // не печатается — только включённость и источник энтропии; без
    // энтропии деградация громкая, а не молчаливая.
    if kernel.kaslr_source == abi::kaslr::EntropySource::None {
        println!(
            "  kaslr: DISABLED (no rdrand/rdseed entropy), relocations {} applied, fixed base",
            kernel.relocations
        );
    } else {
        println!(
            "  kaslr: enabled ({}), relocations {} applied, slots {}",
            kernel.kaslr_source.name(),
            kernel.relocations,
            abi::kaslr::slot_count(kernel.size)
        );
    }

    let rsdp = find_rsdp(st);
    println!("  ACPI RSDP      : {:#x}", rsdp);

    // Первая карта памяти — чтобы узнать, сколько физической памяти покрыть HHDM.
    let mut map = MemoryMapBuffer::allocate(bs)?;
    check(map.fetch(bs), "GetMemoryMap")?;
    let (max_phys, usable) = map.summary();
    let hhdm_size = align_up(max_phys.max(4 * GIB).max(framebuffer.base + framebuffer.size), GIB);
    println!(
        "  memory map     : {} descriptors, {} MiB usable, top {:#x}",
        map.size / map.descriptor_size,
        usable / (1024 * 1024),
        max_phys
    );

    // Временные таблицы страниц.
    let mut tables = paging::PageTableBuilder::new(bs).map_err(|s| fail("AllocatePages(PML4)", s))?;
    tables.map_range_2m(0, 0, hhdm_size).map_err(|s| fail("identity map", s))?;
    tables.map_range_2m(HHDM_BASE, 0, hhdm_size).map_err(|s| fail("HHDM map", s))?;
    let mut offset = 0;
    while offset < kernel.size {
        tables
            .map_4k(kernel.virt_base + offset, kernel.phys_base + offset)
            .map_err(|s| fail("kernel map", s))?;
        offset += PAGE_SIZE;
    }
    println!(
        "  page tables    : PML4 {:#x}, {} tables, identity+HHDM {} GiB",
        tables.pml4(),
        tables.table_count(),
        hhdm_size / GIB
    );

    // Страница под BootInfo.
    let mut boot_info_phys: u64 = 0;
    check(
        // SAFETY: boot services активны; результат проверяется.
        unsafe { ((*bs).allocate_pages)(ALLOCATE_ANY_PAGES, EFI_LOADER_DATA, 1, &mut boot_info_phys) },
        "AllocatePages(BootInfo)",
    )?;

    println!("  exiting boot services and jumping to the kernel...");

    // Финальная карта памяти и ExitBootServices. Между ними нельзя ничего печатать
    // и выделять: любой вызов boot services может изменить map key.
    let mut attempts = 0;
    loop {
        let status = map.fetch(bs);
        if status == EFI_BUFFER_TOO_SMALL {
            map = MemoryMapBuffer::allocate(bs)?;
            continue;
        }
        check(status, "GetMemoryMap(final)")?;
        // SAFETY: map key получен последним GetMemoryMap.
        let status = unsafe { ((*bs).exit_boot_services)(image, map.key) };
        if status == EFI_SUCCESS {
            break;
        }
        attempts += 1;
        if attempts >= 4 {
            return Err(fail("ExitBootServices", status));
        }
    }
    // Boot services больше недоступны: вывод через ConOut запрещён.
    con::disable();

    let boot_info = BootInfo {
        magic: BOOT_INFO_MAGIC,
        framebuffer,
        memory_map: MemoryMapInfo {
            buffer: map.buffer as u64,
            size: map.size as u64,
            descriptor_size: map.descriptor_size as u64,
            descriptor_version: map.descriptor_version,
            reserved: 0,
        },
        kernel_phys_base: kernel.phys_base,
        kernel_virt_base: kernel.virt_base,
        kernel_size: kernel.size,
        hhdm_base: HHDM_BASE,
        hhdm_size,
        rsdp_addr: rsdp,
        efi_system_table: st as u64,
        loader_pml4: tables.pml4(),
        flags: (if live_ram { abi::boot::BOOT_FLAG_LIVE_RAM } else { 0 })
            | kernel.kaslr_source.flags_bits()
            | if kernel.kaslr_forced { abi::boot::BOOT_FLAG_KASLR_FORCED } else { 0 },
    };
    #[cfg(not(feature = "wp163-boot-origin"))]
    // SAFETY: страница BootInfo выделена выше (4 КиБ >= size_of::<BootInfo>()),
    // тождественно отображена и принадлежит нам (EfiLoaderData).
    // Выключенный вариант сохраняет прежнюю magic BootInfo.
    unsafe {
        core::ptr::write(boot_info_phys as *mut BootInfo, boot_info);
    }
    #[cfg(feature = "wp163-boot-origin")]
    // SAFETY: та же выделенная и тождественно отображённая страница вмещает
    // BootInfoWithSource (проверено ABI); указателей UEFI в расширении нет.
    unsafe {
        let packet = abi::boot_source::BootInfoWithSource::new(boot_info, boot_source);
        core::ptr::write(boot_info_phys as *mut abi::boot_source::BootInfoWithSource, packet);
    }
    // SAFETY: та же страница; расширение слота лежит по фиксированному
    // смещению ABI внутри неё и пишется всегда (нулевая магия без GPT),
    // чтобы ядро не прочитало чужую память как решение о слоте.
    unsafe {
        core::ptr::write(
            (boot_info_phys + abi::boot::BOOT_SLOT_INFO_OFFSET as u64) as *mut abi::boot::BootSlotInfo,
            slot_info,
        );
    }
    // SAFETY: таблицы отображают текущий код (identity), ядро и HHDM; точка входа
    // проверена в `load_kernel`; BootInfo заполнена.
    unsafe { enter_kernel(tables.pml4(), kernel.entry, boot_info_phys) }
}

/// Переключает CR3 на таблицы загрузчика и передаёт управление ядру.
///
/// # Safety
/// `pml4` должен тождественно отображать текущий код, `entry` — быть отображённым
/// входом ядра, вызов допустим только после ExitBootServices.
unsafe fn enter_kernel(pml4: u64, entry: u64, boot_info: u64) -> ! {
    // SAFETY: инварианты переданы вызывающей стороной; ядро первым делом ставит свой стек.
    unsafe {
        core::arch::asm!(
            "cli",
            "mov cr3, {pml4}",
            "jmp {entry}",
            pml4 = in(reg) pml4,
            entry = in(reg) entry,
            in("rdi") boot_info,
            options(noreturn, nostack)
        )
    }
}

/// OpenProtocol(GET_PROTOCOL) с приведением типа.
pub(crate) fn open_protocol<T>(
    bs: *mut EfiBootServices,
    handle: EfiHandle,
    agent: EfiHandle,
    guid: &EfiGuid,
    what: &'static str,
) -> Result<*mut T, BootError> {
    let mut interface: *mut c_void = null_mut();
    // SAFETY: boot services активны, все указатели валидны на время вызова.
    let status = unsafe {
        ((*bs).open_protocol)(handle, guid, &mut interface, agent, null_mut(), EFI_OPEN_PROTOCOL_GET_PROTOCOL)
    };
    check(status, what)?;
    if interface.is_null() {
        return Err(fail(what, EFI_NOT_FOUND));
    }
    Ok(interface as *mut T)
}

/// Печатает производителя прошивки, версию UEFI и время из Runtime Services.
fn print_firmware_info(st: *mut EfiSystemTable) {
    // SAFETY: системная таблица валидна до ExitBootServices.
    let (vendor, revision, fw_revision, rt) = unsafe {
        ((*st).firmware_vendor, (*st).hdr.revision, (*st).firmware_revision, (*st).runtime_services)
    };
    let major = revision >> 16;
    let minor = revision & 0xFFFF;
    print!("  firmware       : ");
    con::print_ucs2(vendor);
    if minor % 10 == 0 {
        println!(" rev {:#x}, UEFI {}.{}", fw_revision, major, minor / 10);
    } else {
        println!(" rev {:#x}, UEFI {}.{}.{}", fw_revision, major, minor / 10, minor % 10);
    }
    let mut time = EfiTime::default();
    // SAFETY: Runtime Services доступны и до, и после ExitBootServices; capabilities может быть null.
    let status = unsafe { ((*rt).get_time)(&mut time, null_mut()) };
    if status == EFI_SUCCESS {
        println!(
            "  firmware time  : {:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            time.year, time.month, time.day, time.hour, time.minute, time.second
        );
    }
}

/// Печатает параметры загрузочного блочного устройства через EFI_BLOCK_IO_PROTOCOL.
fn print_block_device(bs: *mut EfiBootServices, image: EfiHandle, device: EfiHandle) {
    let Ok(block_io) = open_protocol::<EfiBlockIoProtocol>(bs, device, image, &EFI_BLOCK_IO_PROTOCOL_GUID, "BlockIo")
    else {
        println!("  boot device    : (no Block I/O protocol)");
        return;
    };
    // SAFETY: протокол получен от прошивки, media — часть протокола.
    let media = unsafe { *(*block_io).media };
    let bytes = (media.last_block + 1) * u64::from(media.block_size);
    println!(
        "  boot device    : Block I/O rev {:#x}, {} blocks x {} B = {} MiB{}{}",
        // SAFETY: см. выше.
        unsafe { (*block_io).revision },
        media.last_block + 1,
        media.block_size,
        bytes / (1024 * 1024),
        if media.logical_partition != 0 { ", partition" } else { ", whole disk" },
        if media.read_only != 0 { ", read-only" } else { "" }
    );
}

/// Читает файл целиком с того же раздела, откуда загружен загрузчик.
fn read_file(
    bs: *mut EfiBootServices,
    image: EfiHandle,
    device: EfiHandle,
    path: &str,
) -> Result<(*mut u8, usize), BootError> {
    let fs: *mut EfiSimpleFileSystemProtocol = open_protocol(
        bs,
        device,
        image,
        &EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID,
        "OpenProtocol(SimpleFileSystem)",
    )?;
    let mut root: *mut EfiFileProtocol = null_mut();
    // SAFETY: протокол файловой системы получен от прошивки.
    check(unsafe { ((*fs).open_volume)(fs, &mut root) }, "OpenVolume")?;

    let mut name = [0u16; 64];
    for (slot, byte) in name.iter_mut().zip(path.bytes()) {
        *slot = u16::from(byte);
    }
    let mut file: *mut EfiFileProtocol = null_mut();
    check(
        // SAFETY: имя завершено нулём (массив больше пути), `root` — открытый каталог.
        unsafe { ((*root).open)(root, &mut file, name.as_ptr(), EFI_FILE_MODE_READ, 0) },
        "open \\kernel.elf (is it on the boot partition?)",
    )?;

    // EFI_FILE_INFO с именем; буфер из u64 для выравнивания.
    let mut info_buf = [0u64; 128];
    let mut info_size = size_of::<[u64; 128]>();
    check(
        // SAFETY: буфер достаточного размера и выровнен на 8.
        unsafe {
            ((*file).get_info)(file, &EFI_FILE_INFO_ID, &mut info_size, info_buf.as_mut_ptr() as *mut c_void)
        },
        "GetInfo(kernel.elf)",
    )?;
    // SAFETY: прошивка заполнила структуру EFI_FILE_INFO в начале буфера.
    let info = unsafe { *(info_buf.as_ptr() as *const EfiFileInfo) };
    let size = info.file_size as usize;
    if size == 0 {
        return Err(fail("kernel.elf is empty", EFI_LOAD_ERROR));
    }

    let mut buffer: *mut c_void = null_mut();
    // SAFETY: boot services активны.
    check(unsafe { ((*bs).allocate_pool)(EFI_LOADER_DATA, size, &mut buffer) }, "AllocatePool(kernel.elf)")?;
    let mut done = 0usize;
    while done < size {
        let mut chunk = size - done;
        check(
            // SAFETY: запись в пределах выделенного буфера [done, size).
            unsafe { ((*file).read)(file, &mut chunk, (buffer as *mut u8).add(done) as *mut c_void) },
            "Read(kernel.elf)",
        )?;
        if chunk == 0 {
            return Err(fail("unexpected end of kernel.elf", EFI_END_OF_FILE));
        }
        done += chunk;
    }
    // SAFETY: закрываем открытые нами дескрипторы.
    unsafe {
        ((*file).close)(file);
        ((*root).close)(root);
    }
    Ok((buffer as *mut u8, size))
}

/// Результат загрузки ядра.
struct LoadedKernel {
    phys_base: u64,
    virt_base: u64,
    size: u64,
    entry: u64,
    /// WP10.3.4: источник энтропии slide (`None` — slide 0, KASLR выключен).
    kaslr_source: abi::kaslr::EntropySource,
    /// WP10.3.5: slide принудительный (build-time тестовая сборка).
    kaslr_forced: bool,
    /// WP10.3.2: применённых RELATIVE-релокаций (0 у прежнего ET_EXEC).
    relocations: usize,
}

/// Копирует PT_LOAD-сегменты в один непрерывный физический блок.
///
/// WP10.3.2: образ ядра — перемещаемый ET_DYN (PIC + `-pie`): после
/// копирования сегментов применяются RELATIVE-релокации при плановом
/// slide (слоты в файле нулевые, поэтому применение обязательно и при
/// нулевом slide). Прежний ET_EXEC принимается тем же путём без
/// релокаций. WP10.3.3/10.3.4: база и вход — из общего с kexec
/// слот-плана `abi::kaslr::plan_load_base`, slide случайный из
/// аппаратной энтропии CPU; без энтропии или у неперемещаемого
/// ET_EXEC slide 0 и источник `None` (журнал скажет об этом громко).
fn load_kernel(bs: *mut EfiBootServices, data: &[u8]) -> Result<LoadedKernel, BootError> {
    let elf = ElfFile::parse_kernel(data).map_err(|e| {
        println!("  ELF error: {}", e.as_str());
        fail("kernel.elf is not a valid x86_64 ELF executable", EFI_LOAD_ERROR)
    })?;
    let (vmin, vmax) = elf.load_span().ok_or(fail("kernel.elf has no loadable segments", EFI_LOAD_ERROR))?;
    if vmin < KERNEL_VIRT_BASE || vmin % PAGE_SIZE != 0 {
        return Err(fail("kernel.elf is not linked at KERNEL_VIRT_BASE", EFI_LOAD_ERROR));
    }
    let entry = elf.entry();
    if entry < vmin || entry >= vmax {
        return Err(fail("kernel entry point outside of loaded image", EFI_LOAD_ERROR));
    }
    // WP10.3.5: принудительный slide краёв плана — только build-time
    // переменная сборки stub, не файл/переменная на ESP. Битая
    // спецификация — громкий отказ загрузки, не fallback к случайному.
    let forced_spec = option_env!("QAH_KASLR_FORCED_SLIDE");
    let (slide, kaslr_source, kaslr_forced) = if let Some(spec) = forced_spec {
        if elf.header().e_type != abi::elf::ET_DYN {
            return Err(fail(
                "QAH_KASLR_FORCED_SLIDE set but kernel.elf is not relocatable ET_DYN",
                EFI_LOAD_ERROR,
            ));
        }
        let slide = abi::kaslr::forced_slide(spec, vmax - vmin).ok_or(fail(
            "QAH_KASLR_FORCED_SLIDE is not 0/max/tlb/slot index in plan",
            EFI_LOAD_ERROR,
        ))?;
        (slide, abi::kaslr::EntropySource::None, true)
    } else {
        // WP10.3.4: случайный slide из энтропии CPU, только для
        // перемещаемого ET_DYN; ET_EXEC сдвигать нельзя (нет релокаций).
        let entropy = if elf.header().e_type == abi::elf::ET_DYN {
            abi::kaslr::hardware_entropy()
        } else {
            None
        };
        let (slide, source) = abi::kaslr::slide_from_entropy(entropy, vmax - vmin);
        (slide, source, false)
    };
    let plan = abi::kaslr::plan_load_base(vmin, vmax, entry, slide)
        .ok_or(fail("kernel.elf is outside the KASLR load plan", EFI_LOAD_ERROR))?;
    let size = align_up(vmax - vmin, PAGE_SIZE);
    let mut phys: u64 = 0;
    check(
        // SAFETY: boot services активны.
        unsafe { ((*bs).allocate_pages)(ALLOCATE_ANY_PAGES, EFI_LOADER_DATA, (size / PAGE_SIZE) as usize, &mut phys) },
        "AllocatePages(kernel)",
    )?;
    // SAFETY: блок [phys, phys + size) только что выделен и тождественно отображён.
    unsafe { core::ptr::write_bytes(phys as *mut u8, 0, size as usize) };
    for ph in elf.load_segments() {
        let bytes = elf.segment_data(&ph).map_err(|_| fail("bad kernel segment", EFI_LOAD_ERROR))?;
        let offset = ph.p_vaddr - vmin;
        // SAFETY: parse() проверил границы сегмента в файле; offset + len <= size,
        // так как [p_vaddr, p_vaddr + p_memsz) входит в [vmin, vmax).
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), (phys + offset) as *mut u8, bytes.len());
        }
    }
    // WP10.3.2: релокации по физическому блоку до построения таблиц и
    // W^X ядра; валидация целиком предшествует первой записи (abi::kaslr).
    // SAFETY: блок [phys, phys + size) выделен выше, тождественно
    // отображён и принадлежит нам; сегменты уже скопированы.
    let image = unsafe { core::slice::from_raw_parts_mut(phys as *mut u8, size as usize) };
    let relocations = abi::kaslr::apply_kernel_relocations(data, &elf, image, plan.slide).map_err(|e| {
        println!("  relocation error: {}", e.as_str());
        fail("kernel.elf relocations are not a valid RELATIVE table", EFI_LOAD_ERROR)
    })?;
    Ok(LoadedKernel { phys_base: phys, virt_base: plan.base, size, entry: plan.entry, kaslr_source, kaslr_forced, relocations })
}

/// Выбирает видеорежим GOP и возвращает параметры фреймбуфера.
fn setup_graphics(
    bs: *mut EfiBootServices,
    requested: Option<(u32, u32)>,
) -> Result<FramebufferInfo, BootError> {
    let mut interface: *mut c_void = null_mut();
    check(
        // SAFETY: boot services активны.
        unsafe { ((*bs).locate_protocol)(&EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID, null_mut(), &mut interface) },
        "LocateProtocol(GraphicsOutput)",
    )?;
    let gop = interface as *mut EfiGraphicsOutputProtocol;
    // SAFETY: протокол GOP получен от прошивки; mode/info принадлежат ему.
    unsafe {
        let mode = (*gop).mode;
        let current = (*mode).mode;
        let mut chosen: Option<u32> = None;
        let mut fallback: Option<(u32, u64)> = None;
        for number in 0..(*mode).max_mode {
            let mut info_size = 0usize;
            let mut info: *mut EfiGraphicsOutputModeInformation = null_mut();
            if ((*gop).query_mode)(gop, number, &mut info_size, &mut info) != EFI_SUCCESS || info.is_null() {
                continue;
            }
            let details = *info;
            ((*bs).free_pool)(info as *mut c_void);
            let linear = details.pixel_format == PIXEL_RED_GREEN_BLUE_RESERVED_8BIT_PER_COLOR
                || details.pixel_format == PIXEL_BLUE_GREEN_RED_RESERVED_8BIT_PER_COLOR;
            if !linear {
                continue;
            }
            let (w, h) = (details.horizontal_resolution, details.vertical_resolution);
            // Запрошенный режим (qah.fb / маркер) важнее предпочтительного;
            // без запроса поведение прежнее — 1024x768, если прошивка даёт.
            // Запрошен, но не предложен: 1024x768 остаётся запасным.
            let (want_w, want_h) = requested.unwrap_or((PREFERRED_WIDTH, PREFERRED_HEIGHT));
            if w == want_w && h == want_h {
                chosen = Some(number);
                break;
            }
            if requested.is_some() && w == PREFERRED_WIDTH && h == PREFERRED_HEIGHT {
                fallback = Some((number, u64::from(w) * u64::from(h)));
                continue;
            }
            let pixels = u64::from(w) * u64::from(h);
            // При запросе запасной 1024x768 выше не перекрываем большим режимом.
            if w <= 1280 && h <= 1024
                && (requested.is_none() || fallback.is_none())
                && fallback.is_none_or(|(_, best)| pixels > best)
            {
                fallback = Some((number, pixels));
            }
        }
        let target = chosen.or(fallback.map(|(number, _)| number)).unwrap_or(current);
        if target != current {
            // Ошибка SetMode не фатальна: остаёмся в текущем режиме.
            let _ = ((*gop).set_mode)(gop, target);
        }
        let mode = (*gop).mode;
        let info = *(*mode).info;
        let pixel_format = match info.pixel_format {
            PIXEL_RED_GREEN_BLUE_RESERVED_8BIT_PER_COLOR => PIXEL_FORMAT_RGB,
            PIXEL_BLUE_GREEN_RED_RESERVED_8BIT_PER_COLOR => PIXEL_FORMAT_BGR,
            _ => return Err(fail("GOP mode has no linear 32-bit framebuffer", EFI_UNSUPPORTED)),
        };
        Ok(FramebufferInfo {
            base: (*mode).frame_buffer_base,
            size: (*mode).frame_buffer_size as u64,
            width: info.horizontal_resolution,
            height: info.vertical_resolution,
            stride: info.pixels_per_scan_line,
            pixel_format,
        })
    }
}

/// Ищет ACPI RSDP в конфигурационных таблицах (ACPI 2.0 приоритетнее 1.0).
fn find_rsdp(st: *mut EfiSystemTable) -> u64 {
    let mut acpi1 = 0u64;
    // SAFETY: таблица конфигурации — массив из number_of_table_entries элементов.
    unsafe {
        let tables = (*st).configuration_table;
        for i in 0..(*st).number_of_table_entries {
            let table = &*tables.add(i);
            if table.vendor_guid == EFI_ACPI_20_TABLE_GUID {
                return table.vendor_table as u64;
            }
            if table.vendor_guid == EFI_ACPI_10_TABLE_GUID {
                acpi1 = table.vendor_table as u64;
            }
        }
    }
    acpi1
}

/// Буфер карты памяти в страницах EfiLoaderData (переживает ExitBootServices).
struct MemoryMapBuffer {
    buffer: *mut EfiMemoryDescriptor,
    capacity: usize,
    size: usize,
    key: usize,
    descriptor_size: usize,
    descriptor_version: u32,
}

impl MemoryMapBuffer {
    /// Выделяет буфер с запасом на рост карты.
    fn allocate(bs: *mut EfiBootServices) -> Result<Self, BootError> {
        let mut size = 0usize;
        let mut key = 0usize;
        let mut descriptor_size = 0usize;
        let mut version = 0u32;
        let status =
            // SAFETY: запрос размера с нулевым буфером разрешён спецификацией.
            unsafe { ((*bs).get_memory_map)(&mut size, null_mut(), &mut key, &mut descriptor_size, &mut version) };
        if status != EFI_BUFFER_TOO_SMALL && status != EFI_SUCCESS {
            return Err(fail("GetMemoryMap(size)", status));
        }
        let descriptor_size = descriptor_size.max(size_of::<EfiMemoryDescriptor>());
        let capacity = align_up((size + 64 * descriptor_size) as u64, PAGE_SIZE);
        let mut buffer: u64 = 0;
        check(
            // SAFETY: boot services активны.
            unsafe {
                ((*bs).allocate_pages)(
                    ALLOCATE_ANY_PAGES,
                    EFI_LOADER_DATA,
                    (capacity / PAGE_SIZE) as usize,
                    &mut buffer,
                )
            },
            "AllocatePages(memory map)",
        )?;
        Ok(MemoryMapBuffer {
            buffer: buffer as *mut EfiMemoryDescriptor,
            capacity: capacity as usize,
            size: 0,
            key: 0,
            descriptor_size,
            descriptor_version: version,
        })
    }

    /// Получает актуальную карту в буфер.
    fn fetch(&mut self, bs: *mut EfiBootServices) -> EfiStatus {
        self.size = self.capacity;
        // SAFETY: буфер вмещает `capacity` байт; boot services активны.
        unsafe {
            ((*bs).get_memory_map)(
                &mut self.size,
                self.buffer,
                &mut self.key,
                &mut self.descriptor_size,
                &mut self.descriptor_version,
            )
        }
    }

    /// (конец RAM с наибольшим адресом, байт пригодной после выхода памяти).
    fn summary(&self) -> (u64, u64) {
        let mut max = 0u64;
        let mut usable = 0u64;
        let count = self.size / self.descriptor_size;
        for i in 0..count {
            // SAFETY: i < count, шаг — descriptor_size, всё внутри заполненной части буфера.
            let desc = unsafe {
                core::ptr::read_unaligned(
                    (self.buffer as *const u8).add(i * self.descriptor_size) as *const EfiMemoryDescriptor
                )
            };
            let end = desc.physical_start + desc.number_of_pages * PAGE_SIZE;
            // Только RAM: зарезервированные дыры (например, HyperTransport у 1 ТиБ
            // на AMD в QEMU) не должны раздувать HHDM.
            if efi_memory_type::is_ram(desc.ty) {
                max = max.max(end);
            }
            if efi_memory_type::is_usable_after_exit(desc.ty) {
                usable += desc.number_of_pages * PAGE_SIZE;
            }
        }
        (max, usable)
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    println!("loader panic: {}", info);
    loop {
        // SAFETY: остановка процессора до следующего прерывания; бесконечный цикл.
        unsafe { core::arch::asm!("hlt", options(nomem, nostack)) };
    }
}
