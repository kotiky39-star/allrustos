/// Календарные дата и время.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DateTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

impl DateTime {
    pub fn pack(self) -> u64 {
        (u64::from(self.year) << 40) | (u64::from(self.month) << 32)
            | (u64::from(self.day) << 24) | (u64::from(self.hour) << 16)
            | (u64::from(self.minute) << 8) | u64::from(self.second)
    }

    pub fn unpack(value: u64) -> Option<Self> {
        let date = Self {
            year: (value >> 40) as u16, month: (value >> 32) as u8,
            day: (value >> 24) as u8, hour: (value >> 16) as u8,
            minute: (value >> 8) as u8, second: value as u8,
        };
        let year = date.year;
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let days = match date.month {
            2 => 28 + u8::from(leap),
            4 | 6 | 9 | 11 => 30,
            1..=12 => 31,
            _ => return None,
        };
        (value >> 56 == 0 && (1..=9999).contains(&year) && (1..=days).contains(&date.day)
            && date.hour < 24 && date.minute < 60 && date.second < 60).then_some(date)
    }
}

pub fn sample(century: u8, mut read: impl FnMut(u8) -> u8) -> Option<DateTime> {
    let mut previous = None;
    for _ in 0..8 {
        if !(0..4096).any(|_| read(0x0a) & 0x80 == 0) || read(0x0d) & 0x80 == 0 {
            return None;
        }
        let mode = read(0x0b);
        if mode & 0x80 != 0 { return None; }
        let raw = [read(0), read(2), read(4), read(7), read(8), read(9),
            if century == 0 { 0 } else { read(century) }];
        if read(0x0a) & 0x80 != 0 || read(0x0b) != mode {
            previous = None;
            continue;
        }
        if previous == Some((mode, raw)) {
            return decode(mode, raw);
        }
        previous = Some((mode, raw));
    }
    None
}

fn decode(status_b: u8, mut raw: [u8; 7]) -> Option<DateTime> {
    let pm = raw[2] & 0x80 != 0;
    raw[2] &= 0x7f;
    for value in &mut raw {
        if status_b & 4 == 0 {
            if *value & 15 > 9 || *value >> 4 > 9 { return None; }
            *value = (*value & 15) + (*value >> 4) * 10;
        }
        if *value > 99 { return None; }
    }
    let [second, minute, mut hour, day, month, short_year, century] = raw;
    if status_b & 2 == 0 {
        if !(1..=12).contains(&hour) { return None; }
        hour = hour % 12 + 12 * u8::from(pm);
    } else if pm { return None; }
    let century = if century != 0 { century } else if short_year < 70 { 20 } else { 19 };
    let year = u16::from(century) * 100 + u16::from(short_year);
    DateTime::unpack(DateTime { year, month, day, hour, minute, second }.pack())
}
