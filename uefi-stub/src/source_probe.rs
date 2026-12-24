//! Снимки DevicePath/PartitionInfo того же EFI handle, на котором
//! прочитан файл ядра. Это не защита от повреждённой/недоверенной прошивки.
use core::ffi::c_void;
use core::ptr::null_mut;

use abi::boot_source::{
    KernelVolumeSample, PARTITION_INFO_PREFIX, PARTITION_INFO_REVISION, ROUTE_MAX, UnknownSource,
};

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

// UEFI 2.11 §13.18 Partition Information Protocol.
const PARTITION_INFO_GUID: EfiGuid = EfiGuid::new(
    0x8cf2_f62c,
    0xbc9b,
    0x4821,
    [0x80, 0x8d, 0xec, 0x9e, 0xc4, 0x21, 0xa1, 0xa0],
);

type GetPathSize = unsafe extern "efiapi" fn(*const EfiDevicePathProtocol) -> usize;

/// Только первый метод протокола, GetDevicePathSize (UEFI 2.10 §10.5.2).
#[repr(C)]
struct PathUtilitiesPrefix {
    get_device_path_size: Option<GetPathSize>,
}

/// Не удерживает указатель интерфейса после чтения callable.
///
/// # Safety
/// Вызывающий соблюдает общий доверенный контракт capture_trusted; найденный
/// EFI-интерфейс жив и доступен для чтения до копирования поля.
unsafe fn resident_get_size(bs: *mut EfiBootServices) -> Result<GetPathSize, UnknownSource> {
    let mut protocol: *mut c_void = null_mut();
    let guid = &DEVICE_PATH_UTILITIES_GUID;
    // SAFETY: Boot Services ещё доступны; все аргументы действуют на время LocateProtocol.
    let status = unsafe { ((*bs).locate_protocol)(guid, null_mut(), &mut protocol) };
    let utilities = protocol.cast::<PathUtilitiesPrefix>();
    if status != EFI_SUCCESS || utilities.is_null() || !utilities.is_aligned() {
        return Err(UnknownSource::ProtocolUnavailable);
    }
    // SAFETY: доверенный UEFI предоставил живой префикс PathUtilities.
    // Копируем только callable, сам borrowed protocol ptr не возвращаем.
    (unsafe { (*utilities).get_device_path_size }).ok_or(UnknownSource::ProtocolUnavailable)
}

/// Одна немедленная копия с доверенного EFI. Нулевые/отсутствующие протоколы
/// и неподдержанные ограниченные байты дают неизвестный результат.
///
/// # Safety
/// Доверенная прошивка выполняет UEFI ABI: Boot Services и image/device handle
/// действуют до ExitBootServices. Копируемый GetDevicePathSize должен быть
/// резидентным и исполнимым через следующий OpenProtocol и до своего возврата.
/// Успешный GET_PROTOCOL должен дать живой DevicePath *того же* handle с
/// полным читаемым объектом одного выделения, без переустановки, освобождения
/// или мутации до завершения копии. EFI корректно определяет полный размер
/// этого объекта; сам GET_PROTOCOL lifetime не закрепляет.
/// PartitionInfo от этого же handle должен содержать как минимум Revision,
/// а для поддержанной версии — весь доступный неизменный префикс через
/// EndingLBA. Копируем его сразу, до других Boot Services вызовов.
/// Заранее повреждённый ptr, ошибочная ёмкость/функция и недоверенная
/// прошивка вне контракта. Лимит ниже ограничивает только Rust-копию и
/// разбор, не то, сколько читает firmware GetDevicePathSize.
pub unsafe fn capture_trusted(
    bs: *mut EfiBootServices,
    image: EfiHandle,
    device: EfiHandle,
) -> Result<KernelVolumeSample, UnknownSource> {
    if device.is_null() || bs.is_null() {
        return Err(UnknownSource::ProtocolUnavailable);
    }
    let part = open_protocol::<u8>(
        bs,
        device,
        image,
        &PARTITION_INFO_GUID,
        "OpenProtocol(KernelSourcePartitionInfo)",
    )
    .map_err(|_| UnknownSource::ProtocolUnavailable)?;
    if part.is_null() {
        return Err(UnknownSource::ProtocolUnavailable);
    }
    // SAFETY: заявленный UEFI PartitionInfo содержит читаемое LE поле Revision.
    let revision = u32::from_le(unsafe { core::ptr::read_unaligned(part.cast::<u32>()) });
    if revision != PARTITION_INFO_REVISION {
        return Err(UnknownSource::PartitionInfoRejected);
    }
    let part_copy = {
        // SAFETY: доверенный объект проверенной версии имеет читаемый
        // 64-байтовый префикс. Не переносим указатель, имя или атрибуты.
        unsafe { core::ptr::read_unaligned(part.cast::<[u8; PARTITION_INFO_PREFIX]>()) }
    };
    // SAFETY: до получения DevicePath определяем резидентный callable;
    // время его жизни оговорено у capture_trusted.
    let get_size = unsafe { resident_get_size(bs) }?;
    // Последний Boot Services вызов в снимке. Не держим borrowed DevicePath
    // через LocateProtocol или иные Boot Services.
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
    // SAFETY: по договору доверенного EFI callable ещё жив, а указатель
    // обозначает действительный полный DevicePath. Firmware может читать
    // весь путь: наш предел не является длиной входа для этой функции.
    let size = unsafe { get_size(path) };
    if !(4..=ROUTE_MAX).contains(&size) {
        return Err(UnknownSource::PathRejected);
    }
    // SAFETY: читаемый неизменный объект одного выделения на size байт —
    // предпосылка доверенного захвата, не следствие одного числового cap.
    // Копируем сразу, не возвращая ни одного указателя прошивки.
    let bytes = unsafe { core::slice::from_raw_parts(path.cast::<u8>(), size) };
    KernelVolumeSample::from_reports(bytes, part_copy)
}
