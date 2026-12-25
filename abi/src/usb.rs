//! Разбор USB-дескрипторов (устройство, конфигурация, интерфейсы, endpoints).
//!
//! Чистые функции над байтами от устройства: недоверенный вход, все длины
//! проверяются, битая цепочка — `None`, не паника. Используется драйвером
//! xHCI ядра и хост-тестами/фаззером (`make unit` / `make fuzz`, реестр
//! 15.5 строка 9); транспорт (control transfers, кольца) остаётся в ядре.

/// HID boot-клавиатура из дескриптора конфигурации.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HidKeyboard {
    pub interface: u8,
    pub ep_addr: u8,
    pub max_packet: u16,
    pub interval: u8,
}

/// Mass storage BOT-интерфейс из дескриптора конфигурации.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MassStorage {
    pub interface: u8,
    pub ep_in: u8,
    pub ep_out: u8,
    pub max_packet_in: u16,
    pub max_packet_out: u16,
}

/// Поля device descriptor (18 байт), нужные перечислению.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceDescriptor {
    pub bcd_usb: u16,
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
    pub ep0_max_packet_raw: u8,
    pub vendor: u16,
    pub product: u16,
}

/// Разбирает device descriptor: bLength=18, bDescriptorType=1.
pub fn parse_device_descriptor(dev: &[u8]) -> Option<DeviceDescriptor> {
    if dev.len() < 18 || dev[0] != 18 || dev[1] != 1 {
        return None;
    }
    Some(DeviceDescriptor {
        bcd_usb: u16::from_le_bytes([dev[2], dev[3]]),
        class: dev[4],
        subclass: dev[5],
        protocol: dev[6],
        ep0_max_packet_raw: dev[7],
        vendor: u16::from_le_bytes([dev[8], dev[9]]),
        product: u16::from_le_bytes([dev[10], dev[11]]),
    })
}

/// Заголовок configuration descriptor (9 байт).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfigHeader {
    pub total_len: u16,
    pub num_interfaces: u8,
    pub config_value: u8,
}

/// Разбирает заголовок конфигурации: bLength=9, тип 2, wTotalLength в
/// границах буфера перечисления ядра (9..=1024).
pub fn parse_config_header(head: &[u8]) -> Option<ConfigHeader> {
    if head.len() < 9 || head[0] != 9 || head[1] != 2 {
        return None;
    }
    let total = u16::from_le_bytes([head[2], head[3]]);
    if !(9..=1024).contains(&total) {
        return None;
    }
    Some(ConfigHeader {
        total_len: total,
        num_interfaces: head[4],
        config_value: head[5],
    })
}

/// HID boot-клавиатура (interface class 3, subclass 1, protocol 1, alt 0)
/// и её interrupt IN endpoint в цепочке дескрипторов конфигурации.
pub fn parse_hid_keyboard(cfg: &[u8]) -> Option<HidKeyboard> {
    let mut off = 0usize;
    let mut current_iface: Option<u8> = None;
    let mut hid_iface: Option<u8> = None;
    while off + 2 <= cfg.len() {
        let len = cfg[off] as usize;
        let ty = cfg[off + 1];
        if len < 2 || off + len > cfg.len() {
            return None;
        }
        let d = &cfg[off..off + len];
        match ty {
            4 if len >= 9 => {
                current_iface = Some(d[2]);
                if d[3] == 0 && d[5] == 3 && d[6] == 1 && d[7] == 1 {
                    hid_iface = Some(d[2]);
                } else if hid_iface == Some(d[2]) && d[3] != 0 {
                    // Другой alt того же интерфейса — не наш endpoint дальше.
                    current_iface = None;
                }
            }
            5 if len >= 7 => {
                if current_iface.is_some()
                    && current_iface == hid_iface
                    && d[2] & 0x80 != 0
                    && d[3] & 0x3 == 3
                {
                    return Some(HidKeyboard {
                        interface: hid_iface.unwrap_or(0),
                        ep_addr: d[2],
                        max_packet: u16::from_le_bytes([d[4], d[5]]) & 0x7FF,
                        interval: d[6],
                    });
                }
            }
            _ => {}
        }
        off += len;
    }
    None
}

/// Mass storage BOT (interface class 8, subclass 6 SCSI, protocol 0x50,
/// alt 0) и его bulk IN/OUT endpoints в цепочке конфигурации.
pub fn parse_mass_storage(cfg: &[u8]) -> Option<MassStorage> {
    let mut off = 0usize;
    let mut msc_iface: Option<u8> = None;
    let mut ep_in: Option<(u8, u16)> = None;
    let mut ep_out: Option<(u8, u16)> = None;
    while off + 2 <= cfg.len() {
        let len = cfg[off] as usize;
        let ty = cfg[off + 1];
        if len < 2 || off + len > cfg.len() {
            return None;
        }
        let d = &cfg[off..off + len];
        match ty {
            4 if len >= 9 => {
                if d[3] == 0 && d[5] == 8 && d[6] == 6 && d[7] == 0x50 {
                    msc_iface = Some(d[2]);
                    ep_in = None;
                    ep_out = None;
                } else if msc_iface.is_some() && (ep_in.is_none() || ep_out.is_none()) {
                    msc_iface = None;
                    ep_in = None;
                    ep_out = None;
                }
            }
            5 if len >= 7 => {
                if msc_iface.is_some() && d[3] & 0x3 == 2 {
                    let max_packet = u16::from_le_bytes([d[4], d[5]]) & 0x7FF;
                    if max_packet == 0 {
                        return None;
                    }
                    if d[2] & 0x80 != 0 {
                        ep_in = Some((d[2], max_packet));
                    } else {
                        ep_out = Some((d[2], max_packet));
                    }
                    if let (Some((ia, ip)), Some((oa, op))) = (ep_in, ep_out) {
                        return Some(MassStorage {
                            interface: msc_iface.unwrap_or(0),
                            ep_in: ia,
                            ep_out: oa,
                            max_packet_in: ip,
                            max_packet_out: op,
                        });
                    }
                }
            }
            _ => {}
        }
        off += len;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    // Конфигурация составного устройства: HID-клавиатура (iface 0) +
    // mass storage (iface 1), как QEMU usb-kbd + usb-storage в одном.
    fn composite_cfg() -> [u8; 9 + 9 + 9 + 7 + 9 + 7 + 7] {
        let mut c = [0u8; 57];
        // config header: total 57, 2 интерфейса, value 1
        c[0..9].copy_from_slice(&[9, 2, 57, 0, 2, 1, 0, 0x80, 50]);
        // interface 0: HID boot keyboard
        c[9..18].copy_from_slice(&[9, 4, 0, 0, 1, 3, 1, 1, 0]);
        // HID descriptor (пропускается парсерами)
        c[18..27].copy_from_slice(&[9, 0x21, 0x11, 0x01, 0, 1, 0x22, 0x3F, 0]);
        // endpoint 0x81 interrupt, 8 байт, interval 10
        c[27..34].copy_from_slice(&[7, 5, 0x81, 3, 8, 0, 10]);
        // interface 1: mass storage BOT
        c[34..43].copy_from_slice(&[9, 4, 1, 0, 2, 8, 6, 0x50, 0]);
        // endpoint 0x82 bulk IN 512, endpoint 0x02 bulk OUT 512
        c[43..50].copy_from_slice(&[7, 5, 0x82, 2, 0, 2, 0]);
        c[50..57].copy_from_slice(&[7, 5, 0x02, 2, 0, 2, 0]);
        c
    }

    #[test]
    fn composite_hid_and_msc() {
        let cfg = composite_cfg();
        let head = parse_config_header(&cfg).expect("config header");
        assert_eq!((head.total_len, head.num_interfaces, head.config_value), (57, 2, 1));
        let hid = parse_hid_keyboard(&cfg).expect("hid");
        assert_eq!((hid.interface, hid.ep_addr, hid.max_packet, hid.interval), (0, 0x81, 8, 10));
        let msc = parse_mass_storage(&cfg).expect("msc");
        assert_eq!((msc.interface, msc.ep_in, msc.ep_out), (1, 0x82, 0x02));
        assert_eq!((msc.max_packet_in, msc.max_packet_out), (512, 512));
    }

    #[test]
    fn device_descriptor_fields_and_rejects() {
        let mut dev = [0u8; 18];
        dev[0] = 18;
        dev[1] = 1;
        dev[2..4].copy_from_slice(&0x0200u16.to_le_bytes());
        dev[7] = 64;
        dev[8..10].copy_from_slice(&0x0627u16.to_le_bytes());
        dev[10..12].copy_from_slice(&0x0001u16.to_le_bytes());
        let d = parse_device_descriptor(&dev).expect("device");
        assert_eq!((d.bcd_usb, d.ep0_max_packet_raw, d.vendor), (0x0200, 64, 0x0627));
        assert!(parse_device_descriptor(&dev[..17]).is_none());
        dev[1] = 2;
        assert!(parse_device_descriptor(&dev).is_none());
        let mut head = [9u8, 2, 8, 0, 1, 1, 0, 0x80, 50];
        assert!(parse_config_header(&head).is_none()); // total < 9
        head[2..4].copy_from_slice(&1025u16.to_le_bytes());
        assert!(parse_config_header(&head).is_none()); // total > 1024
    }

    #[test]
    fn broken_chains_rejected_not_panicked() {
        let cfg = composite_cfg();
        // Нулевая длина дескриптора (зацикливание у наивного парсера).
        let mut bad = cfg;
        bad[9] = 0;
        assert!(parse_hid_keyboard(&bad).is_none());
        assert!(parse_mass_storage(&bad).is_none());
        // Длина за концом буфера.
        bad = cfg;
        bad[27] = 200;
        assert!(parse_hid_keyboard(&bad).is_none());
        // Усечения на каждой границе.
        for n in 0..cfg.len() {
            let _ = parse_hid_keyboard(&cfg[..n]);
            let _ = parse_mass_storage(&cfg[..n]);
        }
        // Bulk endpoint с max_packet=0 — отказ MSC.
        bad = cfg;
        bad[47] = 0;
        bad[48] = 0;
        assert!(parse_mass_storage(&bad).is_none());
    }
}
