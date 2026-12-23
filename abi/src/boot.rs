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

/// Separate boot magic, without extending BootInfo or normal-mode ABI.
pub const WP131_DISKLESS_BOOT_MAGIC: u64 = u64::from_le_bytes(*b"COS13R01");

pub const fn handoff_magic(diskless: bool) -> u64 {
    if diskless { WP131_DISKLESS_BOOT_MAGIC } else { BOOT_INFO_MAGIC }
}

/// Accept only a presented, firmware-reported removable Block I/O handle.
pub const fn diskless_boot_media(removable: u8, present: u8, block_bytes: u32) -> bool {
    removable == 1 && present == 1 && block_bytes >= 512 && block_bytes <= 4096
        && block_bytes.is_power_of_two()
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
}
