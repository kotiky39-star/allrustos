//! Снимок только от EFI DevicePath реального дескриптора читающего тома.
//! Протокол недоступен/неподдержан => происхождение остаётся неизвестным.
use core::ffi::c_void;
use core::ptr::null_mut;

use abi::boot_source::{ROUTE_MAX, RouteSample, UnknownSource};

use crate::efi::{
    EFI_DEVICE_PATH_PROTOCOL_GUID, EFI_SUCCESS, EfiBootServices, EfiDevicePathProtocol, EfiGuid,
    EfiHandle,
};
use crate::open_protocol;

const DEVICE_PATH_UTILITIES_GUID: EfiGuid = EfiGuid::new(
    0x0379_be4e,
    0xd706,
    0x437d,
    [0xb0, 0x37, 0xed, 0xb8, 0x2f, 0xb7, 0x72, 0xa4],
);

/// Только первый метод протокола, GetDevicePathSize (UEFI 2.10 §10.5.2).
#[repr(C)]
struct PathUtilitiesPrefix {
    get_device_path_size: Option<unsafe extern "efiapi" fn(*const EfiDevicePathProtocol) -> usize>,
}

pub fn capture(
    bs: *mut EfiBootServices,
    image: EfiHandle,
    device: EfiHandle,
) -> Result<RouteSample, UnknownSource> {
    if device.is_null() || bs.is_null() {
        return Err(UnknownSource::ProtocolUnavailable);
    }
    let path = open_protocol::<EfiDevicePathProtocol>(
        bs,
        device,
        image,
        &EFI_DEVICE_PATH_PROTOCOL_GUID,
        "OpenProtocol(KernelSourceDevicePath)",
    )
    .map_err(|_| UnknownSource::ProtocolUnavailable)?;
    if path.is_null() {
        return Err(UnknownSource::ProtocolUnavailable);
    }
    let mut protocol: *mut c_void = null_mut();
    let guid = &DEVICE_PATH_UTILITIES_GUID;
    // SAFETY: загрузчик вызывает этот необязательный поиск только до
    // ExitBootServices; протокол читается без установления владения устройством.
    let status = unsafe { ((*bs).locate_protocol)(guid, null_mut(), &mut protocol) };
    let utilities = protocol.cast::<PathUtilitiesPrefix>();
    if status != EFI_SUCCESS || utilities.is_null() || !utilities.is_aligned() {
        return Err(UnknownSource::ProtocolUnavailable);
    }
    // SAFETY: прошивка успешно вернула префикс PathUtilities и установленный
    // DevicePath того же дескриптора. Длину (включая End) сообщает сам EFI.
    let Some(get_size) = (unsafe { (*utilities).get_device_path_size }) else {
        return Err(UnknownSource::ProtocolUnavailable);
    };
    // SAFETY: до ExitBootServices метод получает собственный DevicePath EFI.
    let size = unsafe { get_size(path) };
    if !(4..=ROUTE_MAX).contains(&size) {
        return Err(UnknownSource::PathRejected);
    }
    // SAFETY: границы выделенного прошивкой DevicePath описаны только что
    // полученной длиной. Читаем максимум ROUTE_MAX байт и копируем результат
    // до нового вызова прошивки, не возвращая ни одного указателя протокола.
    let bytes = unsafe { core::slice::from_raw_parts(path.cast::<u8>(), size) };
    RouteSample::from_bytes(bytes)
}
