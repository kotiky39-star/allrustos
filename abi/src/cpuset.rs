//! Маска **логических слотов** планировщика. Номер бита не является APIC ID.
//! Вместимость маски не означает наличия процессора: online-маска строится
//! по готовым слотам загрузчика. Операции не выделяют память и не берут замков.
use core::fmt;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CpuSet([u64; 4]);

pub const CAPACITY: usize = CpuSet::CAPACITY;
pub const fn slot_index(slot: u32, limit: usize) -> Option<usize> {
    let i = slot as usize;
    if i < limit { Some(i) } else { None }
}

impl CpuSet {
    pub const CAPACITY: usize = 256;
    pub const EMPTY: Self = Self([0; 4]);
    pub const BSP: Self = Self([1, 0, 0, 0]);

    pub fn only(slot: u32) -> Option<Self> {
        let mut result = Self::EMPTY;
        let word = result.0.get_mut((slot / 64) as usize)?;
        *word = 1u64 << (slot % 64);
        Some(result)
    }

    /// Слова маски для ABI (`SYS_CPU_AFFINITY`): бит `i` слова `i/64`.
    pub const fn words(self) -> [u64; 4] { self.0 }

    /// Маска из слов ABI; биты вне онлайн-CPU ядро пересекает само.
    pub const fn from_words(words: [u64; 4]) -> Self { Self(words) }

    pub fn insert(&mut self, slot: u32) -> Option<()> {
        let v = Self::only(slot)?;
        *self = self.union(v);
        Some(())
    }

    pub fn contains(self, slot: u32) -> bool {
        self.0.get((slot / 64) as usize).is_some_and(|v| v & (1u64 << (slot % 64)) != 0)
    }

    pub fn intersection(mut self, other: Self) -> Self {
        for (a, b) in self.0.iter_mut().zip(other.0) { *a &= b; }
        self
    }

    pub fn union(mut self, other: Self) -> Self {
        for (a, b) in self.0.iter_mut().zip(other.0) { *a |= b; }
        self
    }

    /// Обходит только установленные биты, не вызывает IPI для пустых слов.
    pub fn iter(self) -> impl Iterator<Item = u32> {
        self.0.into_iter().enumerate().flat_map(|(i, mut word)| {
            core::iter::from_fn(move || {
                if word == 0 { return None; }
                let bit = word.trailing_zeros();
                word &= word - 1;
                Some((i as u32) * 64 + bit)
            })
        })
    }

    /// До 64 шестнадцатеричных цифр; ничего не усекаем молча при переполнении.
    pub fn parse_hex(s: &str) -> Option<Self> {
        let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
        let b = s.as_bytes();
        if b.is_empty() || b.len() > Self::CAPACITY / 4 { return None; }
        let mut out = Self::EMPTY;
        for (i, &v) in b.iter().rev().enumerate() {
            let digit = match v {
                b'0'..=b'9' => v - b'0',
                b'a'..=b'f' => v - b'a' + 10,
                b'A'..=b'F' => v - b'A' + 10,
                _ => return None,
            };
            out.0[i / 16] |= u64::from(digit) << ((i % 16) * 4);
        }
        Some(out)
    }
}

impl fmt::LowerHex for CpuSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if f.alternate() { f.write_str("0x")?; }
        let mut first = true;
        for word in self.0.iter().rev() {
            if first {
                if *word == 0 { continue; }
                write!(f, "{word:x}")?;
                first = false;
            } else {
                write!(f, "{word:016x}")?;
            }
        }
        if first { f.write_str("0") } else { Ok(()) }
    }
}
