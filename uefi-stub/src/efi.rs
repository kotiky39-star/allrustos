//! Сырые определения UEFI 2.10, написанные вручную (`repr(C)`, без сторонних крейтов).
//!
//! Все таблицы и протоколы повторяют раскладку спецификации поле в поле.
//! Функции вызываются через указатели с ABI `efiapi` (Microsoft x64).
#![allow(dead_code)]

use core::ffi::c_void;

pub use abi::boot::EfiMemoryDescriptor;

pub type EfiHandle = *mut c_void;
pub type EfiEvent = *mut c_void;
pub type EfiStatus = usize;
pub type EfiTpl = usize;
pub type EfiPhysicalAddress = u64;
pub type EfiVirtualAddress = u64;
pub type Char16 = u16;
/// BOOLEAN в UEFI — один байт; храним как u8, чтобы не получить UB на значениях кроме 0/1.
pub type Boolean = u8;

// ---------------------------------------------------------------------------
// Коды состояния (Appendix D).
// ---------------------------------------------------------------------------

pub const ERROR_BIT: usize = 1 << 63;
pub const EFI_SUCCESS: EfiStatus = 0;
pub const EFI_LOAD_ERROR: EfiStatus = ERROR_BIT | 1;
pub const EFI_INVALID_PARAMETER: EfiStatus = ERROR_BIT | 2;
pub const EFI_UNSUPPORTED: EfiStatus = ERROR_BIT | 3;
pub const EFI_BAD_BUFFER_SIZE: EfiStatus = ERROR_BIT | 4;
pub const EFI_BUFFER_TOO_SMALL: EfiStatus = ERROR_BIT | 5;
pub const EFI_NOT_READY: EfiStatus = ERROR_BIT | 6;
pub const EFI_DEVICE_ERROR: EfiStatus = ERROR_BIT | 7;
pub const EFI_WRITE_PROTECTED: EfiStatus = ERROR_BIT | 8;
pub const EFI_OUT_OF_RESOURCES: EfiStatus = ERROR_BIT | 9;
pub const EFI_VOLUME_CORRUPTED: EfiStatus = ERROR_BIT | 10;
pub const EFI_VOLUME_FULL: EfiStatus = ERROR_BIT | 11;
pub const EFI_NO_MEDIA: EfiStatus = ERROR_BIT | 12;
pub const EFI_MEDIA_CHANGED: EfiStatus = ERROR_BIT | 13;
pub const EFI_NOT_FOUND: EfiStatus = ERROR_BIT | 14;
pub const EFI_ACCESS_DENIED: EfiStatus = ERROR_BIT | 15;
pub const EFI_NO_RESPONSE: EfiStatus = ERROR_BIT | 16;
pub const EFI_NO_MAPPING: EfiStatus = ERROR_BIT | 17;
pub const EFI_TIMEOUT: EfiStatus = ERROR_BIT | 18;
pub const EFI_NOT_STARTED: EfiStatus = ERROR_BIT | 19;
pub const EFI_ALREADY_STARTED: EfiStatus = ERROR_BIT | 20;
pub const EFI_ABORTED: EfiStatus = ERROR_BIT | 21;
pub const EFI_ICMP_ERROR: EfiStatus = ERROR_BIT | 22;
pub const EFI_TFTP_ERROR: EfiStatus = ERROR_BIT | 23;
pub const EFI_PROTOCOL_ERROR: EfiStatus = ERROR_BIT | 24;
pub const EFI_INCOMPATIBLE_VERSION: EfiStatus = ERROR_BIT | 25;
pub const EFI_SECURITY_VIOLATION: EfiStatus = ERROR_BIT | 26;
pub const EFI_CRC_ERROR: EfiStatus = ERROR_BIT | 27;
pub const EFI_END_OF_MEDIA: EfiStatus = ERROR_BIT | 28;
pub const EFI_END_OF_FILE: EfiStatus = ERROR_BIT | 31;
pub const EFI_INVALID_LANGUAGE: EfiStatus = ERROR_BIT | 32;
pub const EFI_COMPROMISED_DATA: EfiStatus = ERROR_BIT | 33;

/// Имя кода состояния для диагностики.
pub fn status_name(status: EfiStatus) -> &'static str {
    match status {
        EFI_SUCCESS => "EFI_SUCCESS",
        EFI_LOAD_ERROR => "EFI_LOAD_ERROR",
        EFI_INVALID_PARAMETER => "EFI_INVALID_PARAMETER",
        EFI_UNSUPPORTED => "EFI_UNSUPPORTED",
        EFI_BAD_BUFFER_SIZE => "EFI_BAD_BUFFER_SIZE",
        EFI_BUFFER_TOO_SMALL => "EFI_BUFFER_TOO_SMALL",
        EFI_NOT_READY => "EFI_NOT_READY",
        EFI_DEVICE_ERROR => "EFI_DEVICE_ERROR",
        EFI_WRITE_PROTECTED => "EFI_WRITE_PROTECTED",
        EFI_OUT_OF_RESOURCES => "EFI_OUT_OF_RESOURCES",
        EFI_VOLUME_CORRUPTED => "EFI_VOLUME_CORRUPTED",
        EFI_VOLUME_FULL => "EFI_VOLUME_FULL",
        EFI_NO_MEDIA => "EFI_NO_MEDIA",
        EFI_MEDIA_CHANGED => "EFI_MEDIA_CHANGED",
        EFI_NOT_FOUND => "EFI_NOT_FOUND",
        EFI_ACCESS_DENIED => "EFI_ACCESS_DENIED",
        EFI_NO_RESPONSE => "EFI_NO_RESPONSE",
        EFI_NO_MAPPING => "EFI_NO_MAPPING",
        EFI_TIMEOUT => "EFI_TIMEOUT",
        EFI_NOT_STARTED => "EFI_NOT_STARTED",
        EFI_ALREADY_STARTED => "EFI_ALREADY_STARTED",
        EFI_ABORTED => "EFI_ABORTED",
        EFI_ICMP_ERROR => "EFI_ICMP_ERROR",
        EFI_TFTP_ERROR => "EFI_TFTP_ERROR",
        EFI_PROTOCOL_ERROR => "EFI_PROTOCOL_ERROR",
        EFI_INCOMPATIBLE_VERSION => "EFI_INCOMPATIBLE_VERSION",
        EFI_SECURITY_VIOLATION => "EFI_SECURITY_VIOLATION",
        EFI_CRC_ERROR => "EFI_CRC_ERROR",
        EFI_END_OF_MEDIA => "EFI_END_OF_MEDIA",
        EFI_END_OF_FILE => "EFI_END_OF_FILE",
        EFI_INVALID_LANGUAGE => "EFI_INVALID_LANGUAGE",
        EFI_COMPROMISED_DATA => "EFI_COMPROMISED_DATA",
        _ => "EFI_STATUS(?)",
    }
}

// ---------------------------------------------------------------------------
// GUID.
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct EfiGuid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

impl EfiGuid {
    pub const fn new(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> Self {
        EfiGuid { data1, data2, data3, data4 }
    }
}

pub const EFI_LOADED_IMAGE_PROTOCOL_GUID: EfiGuid =
    EfiGuid::new(0x5B1B_31A1, 0x9562, 0x11D2, [0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B]);
pub const EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID: EfiGuid =
    EfiGuid::new(0x964E_5B22, 0x6459, 0x11D2, [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B]);
pub const EFI_FILE_INFO_ID: EfiGuid =
    EfiGuid::new(0x0957_6E92, 0x6D3F, 0x11D2, [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B]);
pub const EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID: EfiGuid =
    EfiGuid::new(0x9042_A9DE, 0x23DC, 0x4A38, [0x96, 0xFB, 0x7A, 0xDE, 0xD0, 0x80, 0x51, 0x6A]);
pub const EFI_BLOCK_IO_PROTOCOL_GUID: EfiGuid =
    EfiGuid::new(0x964E_5B21, 0x6459, 0x11D2, [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B]);
pub const EFI_DEVICE_PATH_PROTOCOL_GUID: EfiGuid =
    EfiGuid::new(0x0957_6E91, 0x6D3F, 0x11D2, [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B]);
pub const EFI_SIMPLE_TEXT_INPUT_PROTOCOL_GUID: EfiGuid =
    EfiGuid::new(0x3874_77C1, 0x69C7, 0x11D2, [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B]);
pub const EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL_GUID: EfiGuid =
    EfiGuid::new(0x3874_77C2, 0x69C7, 0x11D2, [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B]);
pub const EFI_ACPI_20_TABLE_GUID: EfiGuid =
    EfiGuid::new(0x8868_E871, 0xE4F1, 0x11D3, [0xBC, 0x22, 0x00, 0x80, 0xC7, 0x3C, 0x88, 0x81]);
pub const EFI_ACPI_10_TABLE_GUID: EfiGuid =
    EfiGuid::new(0xEB9D_2D30, 0x2D88, 0x11D3, [0x9A, 0x16, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D]);

// ---------------------------------------------------------------------------
// Общие структуры.
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct EfiTableHeader {
    pub signature: u64,
    pub revision: u32,
    pub header_size: u32,
    pub crc32: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct EfiConfigurationTable {
    pub vendor_guid: EfiGuid,
    pub vendor_table: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct EfiTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub pad1: u8,
    pub nanosecond: u32,
    pub time_zone: i16,
    pub daylight: u8,
    pub pad2: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct EfiTimeCapabilities {
    pub resolution: u32,
    pub accuracy: u32,
    pub sets_to_zero: Boolean,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct EfiDevicePathProtocol {
    pub ty: u8,
    pub sub_type: u8,
    pub length: [u8; 2],
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct EfiOpenProtocolInformationEntry {
    pub agent_handle: EfiHandle,
    pub controller_handle: EfiHandle,
    pub attributes: u32,
    pub open_count: u32,
}

// EFI_ALLOCATE_TYPE
pub const ALLOCATE_ANY_PAGES: u32 = 0;
pub const ALLOCATE_MAX_ADDRESS: u32 = 1;
pub const ALLOCATE_ADDRESS: u32 = 2;

// EFI_MEMORY_TYPE (дублирует abi::boot::efi_memory_type для удобства загрузчика).
pub const EFI_LOADER_CODE: u32 = 1;
pub const EFI_LOADER_DATA: u32 = 2;
pub const EFI_CONVENTIONAL_MEMORY: u32 = 7;

// EFI_LOCATE_SEARCH_TYPE
pub const ALL_HANDLES: u32 = 0;
pub const BY_REGISTER_NOTIFY: u32 = 1;
pub const BY_PROTOCOL: u32 = 2;

// OpenProtocol attributes
pub const EFI_OPEN_PROTOCOL_BY_HANDLE_PROTOCOL: u32 = 0x01;
pub const EFI_OPEN_PROTOCOL_GET_PROTOCOL: u32 = 0x02;
pub const EFI_OPEN_PROTOCOL_TEST_PROTOCOL: u32 = 0x04;
pub const EFI_OPEN_PROTOCOL_BY_CHILD_CONTROLLER: u32 = 0x08;
pub const EFI_OPEN_PROTOCOL_BY_DRIVER: u32 = 0x10;
pub const EFI_OPEN_PROTOCOL_EXCLUSIVE: u32 = 0x20;

// EFI_RESET_TYPE
pub const EFI_RESET_COLD: u32 = 0;
pub const EFI_RESET_WARM: u32 = 1;
pub const EFI_RESET_SHUTDOWN: u32 = 2;

// ---------------------------------------------------------------------------
// EFI_BOOT_SERVICES (раздел 4.4).
// ---------------------------------------------------------------------------

pub type EfiEventNotify = unsafe extern "efiapi" fn(event: EfiEvent, context: *mut c_void);

#[repr(C)]
pub struct EfiBootServices {
    pub hdr: EfiTableHeader,
    // Task Priority Services
    pub raise_tpl: unsafe extern "efiapi" fn(new_tpl: EfiTpl) -> EfiTpl,
    pub restore_tpl: unsafe extern "efiapi" fn(old_tpl: EfiTpl),
    // Memory Services
    pub allocate_pages: unsafe extern "efiapi" fn(
        alloc_type: u32,
        memory_type: u32,
        pages: usize,
        memory: *mut EfiPhysicalAddress,
    ) -> EfiStatus,
    pub free_pages: unsafe extern "efiapi" fn(memory: EfiPhysicalAddress, pages: usize) -> EfiStatus,
    pub get_memory_map: unsafe extern "efiapi" fn(
        memory_map_size: *mut usize,
        memory_map: *mut EfiMemoryDescriptor,
        map_key: *mut usize,
        descriptor_size: *mut usize,
        descriptor_version: *mut u32,
    ) -> EfiStatus,
    pub allocate_pool:
        unsafe extern "efiapi" fn(pool_type: u32, size: usize, buffer: *mut *mut c_void) -> EfiStatus,
    pub free_pool: unsafe extern "efiapi" fn(buffer: *mut c_void) -> EfiStatus,
    // Event & Timer Services
    pub create_event: unsafe extern "efiapi" fn(
        event_type: u32,
        notify_tpl: EfiTpl,
        notify_function: Option<EfiEventNotify>,
        notify_context: *mut c_void,
        event: *mut EfiEvent,
    ) -> EfiStatus,
    pub set_timer:
        unsafe extern "efiapi" fn(event: EfiEvent, timer_type: u32, trigger_time: u64) -> EfiStatus,
    pub wait_for_event: unsafe extern "efiapi" fn(
        number_of_events: usize,
        event: *mut EfiEvent,
        index: *mut usize,
    ) -> EfiStatus,
    pub signal_event: unsafe extern "efiapi" fn(event: EfiEvent) -> EfiStatus,
    pub close_event: unsafe extern "efiapi" fn(event: EfiEvent) -> EfiStatus,
    pub check_event: unsafe extern "efiapi" fn(event: EfiEvent) -> EfiStatus,
    // Protocol Handler Services
    pub install_protocol_interface: unsafe extern "efiapi" fn(
        handle: *mut EfiHandle,
        protocol: *const EfiGuid,
        interface_type: u32,
        interface: *mut c_void,
    ) -> EfiStatus,
    pub reinstall_protocol_interface: unsafe extern "efiapi" fn(
        handle: EfiHandle,
        protocol: *const EfiGuid,
        old_interface: *mut c_void,
        new_interface: *mut c_void,
    ) -> EfiStatus,
    pub uninstall_protocol_interface: unsafe extern "efiapi" fn(
        handle: EfiHandle,
        protocol: *const EfiGuid,
        interface: *mut c_void,
    ) -> EfiStatus,
    pub handle_protocol: unsafe extern "efiapi" fn(
        handle: EfiHandle,
        protocol: *const EfiGuid,
        interface: *mut *mut c_void,
    ) -> EfiStatus,
    pub reserved: *mut c_void,
    pub register_protocol_notify: unsafe extern "efiapi" fn(
        protocol: *const EfiGuid,
        event: EfiEvent,
        registration: *mut *mut c_void,
    ) -> EfiStatus,
    pub locate_handle: unsafe extern "efiapi" fn(
        search_type: u32,
        protocol: *const EfiGuid,
        search_key: *mut c_void,
        buffer_size: *mut usize,
        buffer: *mut EfiHandle,
    ) -> EfiStatus,
    pub locate_device_path: unsafe extern "efiapi" fn(
        protocol: *const EfiGuid,
        device_path: *mut *mut EfiDevicePathProtocol,
        device: *mut EfiHandle,
    ) -> EfiStatus,
    pub install_configuration_table:
        unsafe extern "efiapi" fn(guid: *const EfiGuid, table: *mut c_void) -> EfiStatus,
    // Image Services
    pub load_image: unsafe extern "efiapi" fn(
        boot_policy: Boolean,
        parent_image_handle: EfiHandle,
        device_path: *mut EfiDevicePathProtocol,
        source_buffer: *mut c_void,
        source_size: usize,
        image_handle: *mut EfiHandle,
    ) -> EfiStatus,
    pub start_image: unsafe extern "efiapi" fn(
        image_handle: EfiHandle,
        exit_data_size: *mut usize,
        exit_data: *mut *mut Char16,
    ) -> EfiStatus,
    pub exit: unsafe extern "efiapi" fn(
        image_handle: EfiHandle,
        exit_status: EfiStatus,
        exit_data_size: usize,
        exit_data: *mut Char16,
    ) -> EfiStatus,
    pub unload_image: unsafe extern "efiapi" fn(image_handle: EfiHandle) -> EfiStatus,
    pub exit_boot_services:
        unsafe extern "efiapi" fn(image_handle: EfiHandle, map_key: usize) -> EfiStatus,
    // Miscellaneous Services
    pub get_next_monotonic_count: unsafe extern "efiapi" fn(count: *mut u64) -> EfiStatus,
    pub stall: unsafe extern "efiapi" fn(microseconds: usize) -> EfiStatus,
    pub set_watchdog_timer: unsafe extern "efiapi" fn(
        timeout: usize,
        watchdog_code: u64,
        data_size: usize,
        watchdog_data: *mut Char16,
    ) -> EfiStatus,
    // DriverSupport Services
    pub connect_controller: unsafe extern "efiapi" fn(
        controller_handle: EfiHandle,
        driver_image_handle: *mut EfiHandle,
        remaining_device_path: *mut EfiDevicePathProtocol,
        recursive: Boolean,
    ) -> EfiStatus,
    pub disconnect_controller: unsafe extern "efiapi" fn(
        controller_handle: EfiHandle,
        driver_image_handle: EfiHandle,
        child_handle: EfiHandle,
    ) -> EfiStatus,
    // Open and Close Protocol Services
    pub open_protocol: unsafe extern "efiapi" fn(
        handle: EfiHandle,
        protocol: *const EfiGuid,
        interface: *mut *mut c_void,
        agent_handle: EfiHandle,
        controller_handle: EfiHandle,
        attributes: u32,
    ) -> EfiStatus,
    pub close_protocol: unsafe extern "efiapi" fn(
        handle: EfiHandle,
        protocol: *const EfiGuid,
        agent_handle: EfiHandle,
        controller_handle: EfiHandle,
    ) -> EfiStatus,
    pub open_protocol_information: unsafe extern "efiapi" fn(
        handle: EfiHandle,
        protocol: *const EfiGuid,
        entry_buffer: *mut *mut EfiOpenProtocolInformationEntry,
        entry_count: *mut usize,
    ) -> EfiStatus,
    // Library Services
    pub protocols_per_handle: unsafe extern "efiapi" fn(
        handle: EfiHandle,
        protocol_buffer: *mut *mut *mut EfiGuid,
        protocol_buffer_count: *mut usize,
    ) -> EfiStatus,
    pub locate_handle_buffer: unsafe extern "efiapi" fn(
        search_type: u32,
        protocol: *const EfiGuid,
        search_key: *mut c_void,
        no_handles: *mut usize,
        buffer: *mut *mut EfiHandle,
    ) -> EfiStatus,
    pub locate_protocol: unsafe extern "efiapi" fn(
        protocol: *const EfiGuid,
        registration: *mut c_void,
        interface: *mut *mut c_void,
    ) -> EfiStatus,
    /// Variadic-функция; загрузчиком не вызывается, хранится как сырой указатель.
    pub install_multiple_protocol_interfaces: *const c_void,
    /// Variadic-функция; загрузчиком не вызывается, хранится как сырой указатель.
    pub uninstall_multiple_protocol_interfaces: *const c_void,
    // 32-bit CRC Services
    pub calculate_crc32:
        unsafe extern "efiapi" fn(data: *const c_void, data_size: usize, crc32: *mut u32) -> EfiStatus,
    // Miscellaneous Services
    pub copy_mem: unsafe extern "efiapi" fn(destination: *mut c_void, source: *const c_void, length: usize),
    pub set_mem: unsafe extern "efiapi" fn(buffer: *mut c_void, size: usize, value: u8),
    pub create_event_ex: unsafe extern "efiapi" fn(
        event_type: u32,
        notify_tpl: EfiTpl,
        notify_function: Option<EfiEventNotify>,
        notify_context: *const c_void,
        event_group: *const EfiGuid,
        event: *mut EfiEvent,
    ) -> EfiStatus,
}

// ---------------------------------------------------------------------------
// EFI_RUNTIME_SERVICES (раздел 4.5).
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct EfiRuntimeServices {
    pub hdr: EfiTableHeader,
    // Time Services
    pub get_time:
        unsafe extern "efiapi" fn(time: *mut EfiTime, capabilities: *mut EfiTimeCapabilities) -> EfiStatus,
    pub set_time: unsafe extern "efiapi" fn(time: *const EfiTime) -> EfiStatus,
    pub get_wakeup_time: unsafe extern "efiapi" fn(
        enabled: *mut Boolean,
        pending: *mut Boolean,
        time: *mut EfiTime,
    ) -> EfiStatus,
    pub set_wakeup_time: unsafe extern "efiapi" fn(enable: Boolean, time: *const EfiTime) -> EfiStatus,
    // Virtual Memory Services
    pub set_virtual_address_map: unsafe extern "efiapi" fn(
        memory_map_size: usize,
        descriptor_size: usize,
        descriptor_version: u32,
        virtual_map: *mut EfiMemoryDescriptor,
    ) -> EfiStatus,
    pub convert_pointer:
        unsafe extern "efiapi" fn(debug_disposition: usize, address: *mut *mut c_void) -> EfiStatus,
    // Variable Services
    pub get_variable: unsafe extern "efiapi" fn(
        variable_name: *const Char16,
        vendor_guid: *const EfiGuid,
        attributes: *mut u32,
        data_size: *mut usize,
        data: *mut c_void,
    ) -> EfiStatus,
    pub get_next_variable_name: unsafe extern "efiapi" fn(
        variable_name_size: *mut usize,
        variable_name: *mut Char16,
        vendor_guid: *mut EfiGuid,
    ) -> EfiStatus,
    pub set_variable: unsafe extern "efiapi" fn(
        variable_name: *const Char16,
        vendor_guid: *const EfiGuid,
        attributes: u32,
        data_size: usize,
        data: *const c_void,
    ) -> EfiStatus,
    // Miscellaneous Services
    pub get_next_high_monotonic_count: unsafe extern "efiapi" fn(high_count: *mut u32) -> EfiStatus,
    pub reset_system: unsafe extern "efiapi" fn(
        reset_type: u32,
        reset_status: EfiStatus,
        data_size: usize,
        reset_data: *const c_void,
    ),
    // UEFI 2.0 Capsule Services
    pub update_capsule: unsafe extern "efiapi" fn(
        capsule_header_array: *mut *mut c_void,
        capsule_count: usize,
        scatter_gather_list: EfiPhysicalAddress,
    ) -> EfiStatus,
    pub query_capsule_capabilities: unsafe extern "efiapi" fn(
        capsule_header_array: *mut *mut c_void,
        capsule_count: usize,
        maximum_capsule_size: *mut u64,
        reset_type: *mut u32,
    ) -> EfiStatus,
    // Miscellaneous UEFI 2.0 Service
    pub query_variable_info: unsafe extern "efiapi" fn(
        attributes: u32,
        maximum_variable_storage_size: *mut u64,
        remaining_variable_storage_size: *mut u64,
        maximum_variable_size: *mut u64,
    ) -> EfiStatus,
}

// ---------------------------------------------------------------------------
// EFI_SYSTEM_TABLE (раздел 4.3).
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct EfiSystemTable {
    pub hdr: EfiTableHeader,
    pub firmware_vendor: *const Char16,
    pub firmware_revision: u32,
    pub console_in_handle: EfiHandle,
    pub con_in: *mut EfiSimpleTextInputProtocol,
    pub console_out_handle: EfiHandle,
    pub con_out: *mut EfiSimpleTextOutputProtocol,
    pub standard_error_handle: EfiHandle,
    pub std_err: *mut EfiSimpleTextOutputProtocol,
    pub runtime_services: *mut EfiRuntimeServices,
    pub boot_services: *mut EfiBootServices,
    pub number_of_table_entries: usize,
    pub configuration_table: *mut EfiConfigurationTable,
}

// ---------------------------------------------------------------------------
// EFI_SIMPLE_TEXT_INPUT_PROTOCOL / EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL (раздел 12).
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct EfiInputKey {
    pub scan_code: u16,
    pub unicode_char: Char16,
}

#[repr(C)]
pub struct EfiSimpleTextInputProtocol {
    pub reset: unsafe extern "efiapi" fn(
        this: *mut EfiSimpleTextInputProtocol,
        extended_verification: Boolean,
    ) -> EfiStatus,
    pub read_key_stroke:
        unsafe extern "efiapi" fn(this: *mut EfiSimpleTextInputProtocol, key: *mut EfiInputKey) -> EfiStatus,
    pub wait_for_key: EfiEvent,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SimpleTextOutputMode {
    pub max_mode: i32,
    pub mode: i32,
    pub attribute: i32,
    pub cursor_column: i32,
    pub cursor_row: i32,
    pub cursor_visible: Boolean,
}

#[repr(C)]
pub struct EfiSimpleTextOutputProtocol {
    pub reset: unsafe extern "efiapi" fn(
        this: *mut EfiSimpleTextOutputProtocol,
        extended_verification: Boolean,
    ) -> EfiStatus,
    pub output_string:
        unsafe extern "efiapi" fn(this: *mut EfiSimpleTextOutputProtocol, string: *const Char16) -> EfiStatus,
    pub test_string:
        unsafe extern "efiapi" fn(this: *mut EfiSimpleTextOutputProtocol, string: *const Char16) -> EfiStatus,
    pub query_mode: unsafe extern "efiapi" fn(
        this: *mut EfiSimpleTextOutputProtocol,
        mode_number: usize,
        columns: *mut usize,
        rows: *mut usize,
    ) -> EfiStatus,
    pub set_mode:
        unsafe extern "efiapi" fn(this: *mut EfiSimpleTextOutputProtocol, mode_number: usize) -> EfiStatus,
    pub set_attribute:
        unsafe extern "efiapi" fn(this: *mut EfiSimpleTextOutputProtocol, attribute: usize) -> EfiStatus,
    pub clear_screen: unsafe extern "efiapi" fn(this: *mut EfiSimpleTextOutputProtocol) -> EfiStatus,
    pub set_cursor_position: unsafe extern "efiapi" fn(
        this: *mut EfiSimpleTextOutputProtocol,
        column: usize,
        row: usize,
    ) -> EfiStatus,
    pub enable_cursor:
        unsafe extern "efiapi" fn(this: *mut EfiSimpleTextOutputProtocol, visible: Boolean) -> EfiStatus,
    pub mode: *mut SimpleTextOutputMode,
}

// Атрибуты текста (EFI_TEXT_ATTR).
pub const EFI_BLACK: usize = 0x00;
pub const EFI_BLUE: usize = 0x01;
pub const EFI_GREEN: usize = 0x02;
pub const EFI_CYAN: usize = 0x03;
pub const EFI_RED: usize = 0x04;
pub const EFI_MAGENTA: usize = 0x05;
pub const EFI_BROWN: usize = 0x06;
pub const EFI_LIGHTGRAY: usize = 0x07;
pub const EFI_DARKGRAY: usize = 0x08;
pub const EFI_LIGHTBLUE: usize = 0x09;
pub const EFI_LIGHTGREEN: usize = 0x0A;
pub const EFI_LIGHTCYAN: usize = 0x0B;
pub const EFI_LIGHTRED: usize = 0x0C;
pub const EFI_LIGHTMAGENTA: usize = 0x0D;
pub const EFI_YELLOW: usize = 0x0E;
pub const EFI_WHITE: usize = 0x0F;

// ---------------------------------------------------------------------------
// EFI_GRAPHICS_OUTPUT_PROTOCOL (раздел 12.9).
// ---------------------------------------------------------------------------

pub const PIXEL_RED_GREEN_BLUE_RESERVED_8BIT_PER_COLOR: u32 = 0;
pub const PIXEL_BLUE_GREEN_RED_RESERVED_8BIT_PER_COLOR: u32 = 1;
pub const PIXEL_BIT_MASK: u32 = 2;
pub const PIXEL_BLT_ONLY: u32 = 3;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct EfiPixelBitmask {
    pub red_mask: u32,
    pub green_mask: u32,
    pub blue_mask: u32,
    pub reserved_mask: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct EfiGraphicsOutputModeInformation {
    pub version: u32,
    pub horizontal_resolution: u32,
    pub vertical_resolution: u32,
    pub pixel_format: u32,
    pub pixel_information: EfiPixelBitmask,
    pub pixels_per_scan_line: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct EfiGraphicsOutputProtocolMode {
    pub max_mode: u32,
    pub mode: u32,
    pub info: *mut EfiGraphicsOutputModeInformation,
    pub size_of_info: usize,
    pub frame_buffer_base: EfiPhysicalAddress,
    pub frame_buffer_size: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct EfiGraphicsOutputBltPixel {
    pub blue: u8,
    pub green: u8,
    pub red: u8,
    pub reserved: u8,
}

pub const EFI_BLT_VIDEO_FILL: u32 = 0;
pub const EFI_BLT_VIDEO_TO_BLT_BUFFER: u32 = 1;
pub const EFI_BLT_BUFFER_TO_VIDEO: u32 = 2;
pub const EFI_BLT_VIDEO_TO_VIDEO: u32 = 3;

#[repr(C)]
pub struct EfiGraphicsOutputProtocol {
    pub query_mode: unsafe extern "efiapi" fn(
        this: *mut EfiGraphicsOutputProtocol,
        mode_number: u32,
        size_of_info: *mut usize,
        info: *mut *mut EfiGraphicsOutputModeInformation,
    ) -> EfiStatus,
    pub set_mode:
        unsafe extern "efiapi" fn(this: *mut EfiGraphicsOutputProtocol, mode_number: u32) -> EfiStatus,
    pub blt: unsafe extern "efiapi" fn(
        this: *mut EfiGraphicsOutputProtocol,
        blt_buffer: *mut EfiGraphicsOutputBltPixel,
        blt_operation: u32,
        source_x: usize,
        source_y: usize,
        destination_x: usize,
        destination_y: usize,
        width: usize,
        height: usize,
        delta: usize,
    ) -> EfiStatus,
    pub mode: *mut EfiGraphicsOutputProtocolMode,
}

// ---------------------------------------------------------------------------
// EFI_BLOCK_IO_PROTOCOL (раздел 13.9).
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct EfiBlockIoMedia {
    pub media_id: u32,
    pub removable_media: Boolean,
    pub media_present: Boolean,
    pub logical_partition: Boolean,
    pub read_only: Boolean,
    pub write_caching: Boolean,
    pub block_size: u32,
    pub io_align: u32,
    pub last_block: u64,
    // Revision 2
    pub lowest_aligned_lba: u64,
    pub logical_blocks_per_physical_block: u32,
    // Revision 3
    pub optimal_transfer_length_granularity: u32,
}

#[repr(C)]
pub struct EfiBlockIoProtocol {
    pub revision: u64,
    pub media: *mut EfiBlockIoMedia,
    pub reset:
        unsafe extern "efiapi" fn(this: *mut EfiBlockIoProtocol, extended_verification: Boolean) -> EfiStatus,
    pub read_blocks: unsafe extern "efiapi" fn(
        this: *mut EfiBlockIoProtocol,
        media_id: u32,
        lba: u64,
        buffer_size: usize,
        buffer: *mut c_void,
    ) -> EfiStatus,
    pub write_blocks: unsafe extern "efiapi" fn(
        this: *mut EfiBlockIoProtocol,
        media_id: u32,
        lba: u64,
        buffer_size: usize,
        buffer: *const c_void,
    ) -> EfiStatus,
    pub flush_blocks: unsafe extern "efiapi" fn(this: *mut EfiBlockIoProtocol) -> EfiStatus,
}

// ---------------------------------------------------------------------------
// EFI_LOADED_IMAGE_PROTOCOL (раздел 9.1).
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct EfiLoadedImageProtocol {
    pub revision: u32,
    pub parent_handle: EfiHandle,
    pub system_table: *mut EfiSystemTable,
    // Source location of the image
    pub device_handle: EfiHandle,
    pub file_path: *mut EfiDevicePathProtocol,
    pub reserved: *mut c_void,
    // Image's load options
    pub load_options_size: u32,
    pub load_options: *mut c_void,
    // Location where image was loaded
    pub image_base: *mut c_void,
    pub image_size: u64,
    pub image_code_type: u32,
    pub image_data_type: u32,
    pub unload: Option<unsafe extern "efiapi" fn(image_handle: EfiHandle) -> EfiStatus>,
}

// ---------------------------------------------------------------------------
// EFI_SIMPLE_FILE_SYSTEM_PROTOCOL / EFI_FILE_PROTOCOL (раздел 13.4-13.5).
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct EfiSimpleFileSystemProtocol {
    pub revision: u64,
    pub open_volume: unsafe extern "efiapi" fn(
        this: *mut EfiSimpleFileSystemProtocol,
        root: *mut *mut EfiFileProtocol,
    ) -> EfiStatus,
}

pub const EFI_FILE_MODE_READ: u64 = 0x0000_0000_0000_0001;
pub const EFI_FILE_MODE_WRITE: u64 = 0x0000_0000_0000_0002;
pub const EFI_FILE_MODE_CREATE: u64 = 0x8000_0000_0000_0000;

pub const EFI_FILE_READ_ONLY: u64 = 0x01;
pub const EFI_FILE_HIDDEN: u64 = 0x02;
pub const EFI_FILE_SYSTEM: u64 = 0x04;
pub const EFI_FILE_RESERVED: u64 = 0x08;
pub const EFI_FILE_DIRECTORY: u64 = 0x10;
pub const EFI_FILE_ARCHIVE: u64 = 0x20;

#[repr(C)]
pub struct EfiFileProtocol {
    pub revision: u64,
    pub open: unsafe extern "efiapi" fn(
        this: *mut EfiFileProtocol,
        new_handle: *mut *mut EfiFileProtocol,
        file_name: *const Char16,
        open_mode: u64,
        attributes: u64,
    ) -> EfiStatus,
    pub close: unsafe extern "efiapi" fn(this: *mut EfiFileProtocol) -> EfiStatus,
    pub delete: unsafe extern "efiapi" fn(this: *mut EfiFileProtocol) -> EfiStatus,
    pub read: unsafe extern "efiapi" fn(
        this: *mut EfiFileProtocol,
        buffer_size: *mut usize,
        buffer: *mut c_void,
    ) -> EfiStatus,
    pub write: unsafe extern "efiapi" fn(
        this: *mut EfiFileProtocol,
        buffer_size: *mut usize,
        buffer: *const c_void,
    ) -> EfiStatus,
    pub get_position: unsafe extern "efiapi" fn(this: *mut EfiFileProtocol, position: *mut u64) -> EfiStatus,
    pub set_position: unsafe extern "efiapi" fn(this: *mut EfiFileProtocol, position: u64) -> EfiStatus,
    pub get_info: unsafe extern "efiapi" fn(
        this: *mut EfiFileProtocol,
        information_type: *const EfiGuid,
        buffer_size: *mut usize,
        buffer: *mut c_void,
    ) -> EfiStatus,
    pub set_info: unsafe extern "efiapi" fn(
        this: *mut EfiFileProtocol,
        information_type: *const EfiGuid,
        buffer_size: usize,
        buffer: *const c_void,
    ) -> EfiStatus,
    pub flush: unsafe extern "efiapi" fn(this: *mut EfiFileProtocol) -> EfiStatus,
    // Revision 2 (EFI_FILE_PROTOCOL_REVISION2): асинхронные варианты, не используются.
    pub open_ex: *const c_void,
    pub read_ex: *const c_void,
    pub write_ex: *const c_void,
    pub flush_ex: *const c_void,
}

/// Заголовок EFI_FILE_INFO; за ним следует имя файла переменной длины (UCS-2, с нулём).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct EfiFileInfo {
    pub size: u64,
    pub file_size: u64,
    pub physical_size: u64,
    pub create_time: EfiTime,
    pub last_access_time: EfiTime,
    pub modification_time: EfiTime,
    pub attribute: u64,
}
