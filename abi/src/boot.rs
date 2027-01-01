//! Контракт «UEFI-загрузчик -> ядро».
//!
//! Загрузчик заполняет [`BootInfo`] в памяти типа `EfiLoaderData` и передаёт
//! её *физический* адрес в `rdi` при прыжке в `_start` ядра. Ядро обращается к
//! ней через HHDM (`HHDM_BASE + phys`), которую загрузчик уже отобразил.

/// Магическое число в начале [`BootInfo`] (ASCII "COSBOOT1").
pub const BOOT_INFO_MAGIC: u64 = u64::from_le_bytes(*b"COSBOOT1");

/// База прямого отображения всей физической памяти (higher-half direct map).
pub const HHDM_BASE: u64 = 0xFFFF_8000_0000_0000;

/// Виртуальный адрес, по которому слинковано ядро (верхние 2 ГиБ, code-model=kernel).
pub const KERNEL_VIRT_BASE: u64 = 0xFFFF_FFFF_8000_0000;

/// Порядок байтов пикселя: R, G, B, X.
pub const PIXEL_FORMAT_RGB: u32 = 0;
/// Порядок байтов пикселя: B, G, R, X (типично для OVMF).
pub const PIXEL_FORMAT_BGR: u32 = 1;

/// Описание линейного фреймбуфера, полученного через GOP.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FramebufferInfo {
    /// Физический адрес начала фреймбуфера.
    pub base: u64,
    /// Размер фреймбуфера в байтах.
    pub size: u64,
    /// Видимая ширина в пикселях.
    pub width: u32,
    /// Видимая высота в пикселях.
    pub height: u32,
    /// Пикселей в строке развёртки (pixels per scanline), >= width.
    pub stride: u32,
    /// [`PIXEL_FORMAT_RGB`] или [`PIXEL_FORMAT_BGR`].
    pub pixel_format: u32,
}

/// Где лежит сохранённая карта памяти UEFI.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct MemoryMapInfo {
    /// Физический адрес массива дескрипторов.
    pub buffer: u64,
    /// Заполненный размер массива в байтах.
    pub size: u64,
    /// Шаг между дескрипторами (может превышать `size_of::<EfiMemoryDescriptor>()`).
    pub descriptor_size: u64,
    /// Версия формата дескриптора (EFI_MEMORY_DESCRIPTOR_VERSION).
    pub descriptor_version: u32,
    /// Выравнивание, всегда 0.
    pub reserved: u32,
}

/// EFI_MEMORY_DESCRIPTOR (UEFI 2.10, раздел 7.2).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct EfiMemoryDescriptor {
    /// Тип памяти (см. [`efi_memory_type`]).
    pub ty: u32,
    /// Выравнивание по спецификации.
    pub pad: u32,
    /// Физический адрес начала (выровнен на 4 КиБ).
    pub physical_start: u64,
    /// Виртуальный адрес (используется только SetVirtualAddressMap).
    pub virtual_start: u64,
    /// Количество 4-КиБ страниц.
    pub number_of_pages: u64,
    /// Атрибуты (EFI_MEMORY_WB, EFI_MEMORY_RUNTIME, ...).
    pub attribute: u64,
}

/// Значения EFI_MEMORY_TYPE.
pub mod efi_memory_type {
    pub const RESERVED: u32 = 0;
    pub const LOADER_CODE: u32 = 1;
    pub const LOADER_DATA: u32 = 2;
    pub const BOOT_SERVICES_CODE: u32 = 3;
    pub const BOOT_SERVICES_DATA: u32 = 4;
    pub const RUNTIME_SERVICES_CODE: u32 = 5;
    pub const RUNTIME_SERVICES_DATA: u32 = 6;
    pub const CONVENTIONAL: u32 = 7;
    pub const UNUSABLE: u32 = 8;
    pub const ACPI_RECLAIM: u32 = 9;
    pub const ACPI_NVS: u32 = 10;
    pub const MMIO: u32 = 11;
    pub const MMIO_PORT_SPACE: u32 = 12;
    pub const PAL_CODE: u32 = 13;
    pub const PERSISTENT: u32 = 14;
    pub const UNACCEPTED: u32 = 15;

    /// Человекочитаемое имя типа.
    pub fn name(ty: u32) -> &'static str {
        match ty {
            RESERVED => "Reserved",
            LOADER_CODE => "LoaderCode",
            LOADER_DATA => "LoaderData",
            BOOT_SERVICES_CODE => "BootServicesCode",
            BOOT_SERVICES_DATA => "BootServicesData",
            RUNTIME_SERVICES_CODE => "RuntimeCode",
            RUNTIME_SERVICES_DATA => "RuntimeData",
            CONVENTIONAL => "Conventional",
            UNUSABLE => "Unusable",
            ACPI_RECLAIM => "ACPIReclaim",
            ACPI_NVS => "ACPINVS",
            MMIO => "MMIO",
            MMIO_PORT_SPACE => "MMIOPort",
            PAL_CODE => "PalCode",
            PERSISTENT => "Persistent",
            UNACCEPTED => "Unaccepted",
            _ => "OEM/OS",
        }
    }

    /// Является ли тип оперативной памятью (а не MMIO/дырой).
    pub fn is_ram(ty: u32) -> bool {
        matches!(
            ty,
            LOADER_CODE
                | LOADER_DATA
                | BOOT_SERVICES_CODE
                | BOOT_SERVICES_DATA
                | RUNTIME_SERVICES_CODE
                | RUNTIME_SERVICES_DATA
                | CONVENTIONAL
                | ACPI_RECLAIM
                | ACPI_NVS
                | PERSISTENT
        )
    }

    /// Может ли ядро забрать эту память себе после ExitBootServices.
    /// LoaderData не входит: там лежат ядро, BootInfo и карта памяти.
    pub fn is_usable_after_exit(ty: u32) -> bool {
        matches!(ty, CONVENTIONAL | BOOT_SERVICES_CODE | BOOT_SERVICES_DATA | LOADER_CODE)
    }
}

/// Всё, что ядро получает от загрузчика.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct BootInfo {
    /// Должно быть равно [`BOOT_INFO_MAGIC`].
    pub magic: u64,
    /// Линейный фреймбуфер GOP.
    pub framebuffer: FramebufferInfo,
    /// Карта памяти, полученная последним GetMemoryMap перед ExitBootServices.
    pub memory_map: MemoryMapInfo,
    /// Физический адрес, куда загружен образ ядра (непрерывный блок).
    pub kernel_phys_base: u64,
    /// Виртуальный адрес начала образа ядра.
    pub kernel_virt_base: u64,
    /// Размер образа ядра в памяти (с .bss), кратен 4 КиБ.
    pub kernel_size: u64,
    /// База HHDM, которую построил загрузчик (равна [`HHDM_BASE`]).
    pub hhdm_base: u64,
    /// Сколько физической памяти покрыто HHDM загрузчика (байт).
    pub hhdm_size: u64,
    /// Физический адрес ACPI RSDP или 0.
    pub rsdp_addr: u64,
    /// Физический адрес EFI_SYSTEM_TABLE (для справки, boot services уже недоступны).
    pub efi_system_table: u64,
    /// Физический адрес PML4 загрузчика.
    pub loader_pml4: u64,
    /// Флаги загрузки (`BOOT_FLAG_*`); WP13.1 Live/RAM — бит 0.
    /// Stub и ядро поставляются одним образом; kexec сохраняет флаги.
    pub flags: u64,
}

/// Расширение BootInfo для A/B-загрузки с GPT: загрузчик кладёт его в ту
/// же страницу BootInfo по фиксированному смещению
/// [`BOOT_SLOT_INFO_OFFSET`] (после BootInfo и хвоста boot_source, внутри
/// одной страницы). Отдельная магия, а не поля BootInfo: размер и раскладка
/// BootInfo (144 байта) — зафиксированный контракт legacy-stub и kexec, а
/// отсутствие расширения честно означает «слот не выбирался» (один FAT-том,
/// legacy BIOS, kexec без переноса расширения).
pub const BOOT_SLOT_INFO_MAGIC: u64 = u64::from_le_bytes(*b"QAHSLOT1");
pub const BOOT_SLOT_INFO_OFFSET: usize = 1024;

/// Решение загрузчика о слоте (`BootSlotInfo::decision`).
pub mod boot_decision {
    /// Слот не выбирался: обычная загрузка с одного тома.
    pub const NONE: u64 = 0;
    /// Загружен подтверждённый (known-good) слот.
    pub const KNOWN_GOOD: u64 = 1;
    /// Загружен пробный кандидат; попытка уже потреблена загрузчиком.
    pub const TRIAL: u64 = 2;
    /// Попытки исчерпаны: загрузчик откатил на подтверждённый слот.
    pub const ROLLED_BACK: u64 = 3;
    /// Кандидат не загрузился (нет/битый kernel.elf, запись BOOTCTRL не
    /// удалась): в эту загрузку поднят подтверждённый слот, пробная
    /// запись не подтверждена и не сброшена.
    pub const FALLBACK: u64 = 4;
    /// BOOTCTRL пуст: загружен слот A как начальный, запись создаст ядро.
    pub const UNINITIALIZED: u64 = 5;
}

/// Что загрузчик выбрал на GPT-диске и где лежат разделы выбранного слота.
/// Все LBA — абсолютные на загрузочном диске, границы включительные;
/// нулевая пара first/last означает «раздела нет». Ядро монтирует корень
/// строго внутри `[root_first_lba, root_last_lba]`, `/data` — внутри DATA,
/// а BOOTCTRL переписывает только в его первом/последнем секторе.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct BootSlotInfo {
    pub magic: u64,
    /// Фактически загруженный слот: 1 = A, 2 = B (коды stage_control).
    pub slot: u64,
    /// Одно из `boot_decision::*`.
    pub decision: u64,
    /// Поколение записи BOOTCTRL после решения загрузчика (0 — записи нет).
    pub generation: u64,
    /// Остаток пробных попыток после потребления этой загрузки.
    pub tries_left: u64,
    /// Причина последнего отката (`boot_control::Reason` как u8).
    pub reason: u64,
    pub root_first_lba: u64,
    pub root_last_lba: u64,
    pub data_first_lba: u64,
    pub data_last_lba: u64,
    pub bootctrl_first_lba: u64,
    pub bootctrl_last_lba: u64,
}

impl BootSlotInfo {
    /// Расширение действительно только целиком: магия, слот, решение и
    /// непустой корневой раздел внутри BOOTCTRL-геометрии диска. Частично
    /// доверять расширению нельзя — корень монтируется по этим границам.
    pub fn valid(&self) -> bool {
        self.magic == BOOT_SLOT_INFO_MAGIC
            && matches!(self.slot, 1 | 2)
            && (boot_decision::KNOWN_GOOD..=boot_decision::UNINITIALIZED).contains(&self.decision)
            && self.root_first_lba != 0
            && self.root_first_lba <= self.root_last_lba
            && self.bootctrl_first_lba != 0
            && self.bootctrl_last_lba > self.bootctrl_first_lba
            && (self.data_first_lba == 0
                || (self.data_first_lba <= self.data_last_lba
                    && (self.data_last_lba < self.root_first_lba
                        || self.data_first_lba > self.root_last_lba)))
            && (self.bootctrl_last_lba < self.root_first_lba
                || self.bootctrl_first_lba > self.root_last_lba)
    }
}

const _: () = {
    assert!(BOOT_SLOT_INFO_OFFSET + core::mem::size_of::<BootSlotInfo>() <= 4096);
};

/// WP13.1: Live/RAM — ядро не пишет ни на одно блочное устройство:
/// корень монтируется read-only, записи получают EROFS, dump-резерв
/// и clean/dirty-метки не трогаются. Ставится stub-ом по LoadOptions
/// `qah.live=1` или файлу-маркеру `\QAH-LIVE` на загрузочном томе.
pub const BOOT_FLAG_LIVE_RAM: u64 = 1 << 0;

/// 15.5 строка 1: ядро загружено Legacy BIOS-загрузчиком (`legacy-stub`),
/// а не UEFI stub-ом. Контракт BootInfo тот же; отличия: карта памяти
/// синтезирована из E820 в те же EFI-дескрипторы, фреймбуфер — VBE LFB
/// (или нулевой, если LFB нет), `efi_system_table` равен 0.
pub const BOOT_FLAG_LEGACY_BIOS: u64 = 1 << 1;

/// WP10.3.4: источник энтропии KASLR-slide, биты 2–3 `flags`.
/// 0 — энтропии не было, slide=0 (KASLR честно выключен, загрузчик
/// печатает это в журнал); ненулевое значение — slide выбран случайно
/// (сам slide может случайно оказаться 0, поэтому «включён» нельзя
/// выводить из адреса базы). Раскладка BootInfo не меняется.
pub const BOOT_FLAG_KASLR_SOURCE_SHIFT: u64 = 2;
pub const BOOT_FLAG_KASLR_SOURCE_MASK: u64 = 0b11 << BOOT_FLAG_KASLR_SOURCE_SHIFT;
/// Slide выбран из `rdrand` (DRBG CPU).
pub const KASLR_SOURCE_RDRAND: u64 = 1;
/// Slide выбран из `rdseed` (сырая энтропия CPU).
pub const KASLR_SOURCE_RDSEED: u64 = 2;
/// Slide выбран ядром при kexec staging из его источника случайности
/// (`rdrand`, без него — слабый tsc-mix, как ASLR WP10.2).
pub const KASLR_SOURCE_KERNEL: u64 = 3;

/// WP10.3.5: slide задан принудительно build-time переменной
/// `QAH_KASLR_FORCED_SLIDE` при сборке stub (тестовая сборка краёв
/// слот-плана: 0 / max / tlb / индекс слота). В штатном образе бит
/// никогда не ставится: файла/переменной на ESP для выбора базы нет,
/// атакующий с доступом к ESP базу не выбирает. Ядро печатает об этом
/// громкую строку журнала и показывает `forced: yes` в shell/`/proc`,
/// чтобы тестовая сборка не выдавала себя за случайную.
pub const BOOT_FLAG_KASLR_FORCED: u64 = 1 << 4;

/// Ищет токен `qah.live=1` в UEFI LoadOptions (UTF-16LE, может быть
/// без завершающего нуля; размер задаёт вызывающий). Токен должен быть
/// отдельным словом: границы — начало/конец или пробел/таб/CR/LF/';'.
pub fn live_ram_requested(load_options: &[u16]) -> bool {
    const TOKEN: &[u8] = b"qah.live=1";
    if load_options.len() < TOKEN.len() {
        return false;
    }
    let boundary = |unit: Option<u16>| match unit {
        None => true,
        Some(u) => matches!(u, 0x20 | 0x09 | 0x0d | 0x0a | 0x3b | 0x00),
    };
    (0..=load_options.len() - TOKEN.len()).any(|at| {
        TOKEN.iter().enumerate().all(|(i, &b)| load_options[at + i] == u16::from(b))
            && boundary(at.checked_sub(1).map(|i| load_options[i]))
            && boundary(load_options.get(at + TOKEN.len()).copied())
    })
}

/// 15.5 строки 19-22: запрошенный видеорежим GOP `qah.fb=ШxВ`
/// (LoadOptions) или содержимое файла-маркера `\QAH-FB` на загрузочном
/// томе (`1280x720`, допустимы пробелы/перевод строки по краям).
/// Без запроса stub предпочитает 1024x768, как раньше; запрос вне
/// диапазона или отсутствующий у прошивки режим не фатален — stub
/// честно остаётся на прежнем выборе и печатает фактический режим.
pub const FB_MIN_WIDTH: u32 = 640;
pub const FB_MAX_WIDTH: u32 = 3840;
pub const FB_MIN_HEIGHT: u32 = 480;
pub const FB_MAX_HEIGHT: u32 = 2160;

fn fb_mode_valid(w: u32, h: u32) -> Option<(u32, u32)> {
    if (FB_MIN_WIDTH..=FB_MAX_WIDTH).contains(&w)
        && (FB_MIN_HEIGHT..=FB_MAX_HEIGHT).contains(&h)
    {
        Some((w, h))
    } else {
        None
    }
}

/// Разбирает `ШxВ` из байтов (содержимое `\QAH-FB`); края — пробелы,
/// таб, CR, LF. Мусор, переполнение и выход за диапазон — `None`.
pub fn parse_fb_mode_bytes(bytes: &[u8]) -> Option<(u32, u32)> {
    let mut pos = 0usize;
    let skip = |pos: &mut usize| {
        while matches!(bytes.get(*pos), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            *pos += 1;
        }
    };
    let number = |pos: &mut usize| -> Option<u32> {
        let start = *pos;
        let mut value: u32 = 0;
        while let Some(&b) = bytes.get(*pos) {
            if !b.is_ascii_digit() {
                break;
            }
            value = value.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
            *pos += 1;
        }
        if *pos == start { None } else { Some(value) }
    };
    skip(&mut pos);
    let w = number(&mut pos)?;
    if bytes.get(pos) != Some(&b'x') {
        return None;
    }
    pos += 1;
    let h = number(&mut pos)?;
    skip(&mut pos);
    if pos != bytes.len() {
        return None;
    }
    fb_mode_valid(w, h)
}

/// Ищет токен `qah.fb=ШxВ` отдельным словом в UEFI LoadOptions
/// (границы — как у `qah.live=1`). Первый валидный токен побеждает;
/// невалидный размер токеном не считается.
pub fn fb_mode_requested(load_options: &[u16]) -> Option<(u32, u32)> {
    const PREFIX: &[u8] = b"qah.fb=";
    if load_options.len() < PREFIX.len() {
        return None;
    }
    let boundary = |unit: Option<u16>| match unit {
        None => true,
        Some(u) => matches!(u, 0x20 | 0x09 | 0x0d | 0x0a | 0x3b | 0x00),
    };
    for at in 0..=load_options.len() - PREFIX.len() {
        if !PREFIX
            .iter()
            .enumerate()
            .all(|(i, &b)| load_options[at + i] == u16::from(b))
            || !boundary(at.checked_sub(1).map(|i| load_options[i]))
        {
            continue;
        }
        // Размер — до границы слова; разбираем тем же парсером байтов.
        let start = at + PREFIX.len();
        let mut end = start;
        while end < load_options.len() && !boundary(Some(load_options[end])) {
            end += 1;
        }
        let mut buf = [0u8; 16];
        if end - start > buf.len() {
            continue;
        }
        let mut ascii = true;
        for (i, &unit) in load_options[start..end].iter().enumerate() {
            if unit > 0x7f {
                ascii = false;
                break;
            }
            buf[i] = unit as u8;
        }
        if ascii {
            if let Some(mode) = parse_fb_mode_bytes(&buf[..end - start]) {
                return Some(mode);
            }
        }
    }
    None
}
