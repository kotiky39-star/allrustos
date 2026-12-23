//! Allocation-free UTF-8 input to the console's normal state. Escape parsing
//! stays byte-oriented; an invalid continuation is reprocessed as a new byte.

pub(super) enum Decode {
    Pending,
    Scalar(char),
    Invalid,
    Reprocess,
}

pub(super) struct Decoder {
    block: [u8; 4],
    used: u8,
}

impl Decoder {
    pub(super) const fn new() -> Self {
        Self { block: [0; 4], used: 0 }
    }

    pub(super) fn push(&mut self, byte: u8) -> Decode {
        let used = self.used as usize;
        if used == 0 && byte.is_ascii() {
            return Decode::Scalar(char::from(byte));
        }
        // Only a valid incomplete prefix reaches the next call (at most
        // three bytes). core validates UTF-8, including scalar bounds,
        // overlong forms and surrogate exclusion.
        self.block[used] = byte;
        let end = used + 1;
        match core::str::from_utf8(&self.block[..end]) {
            Ok(valid) => {
                self.used = 0;
                match valid.chars().next() {
                    Some(c) => Decode::Scalar(c),
                    None => Decode::Invalid,
                }
            }
            Err(err) if err.error_len().is_none() => {
                self.used = end as u8;
                Decode::Pending
            }
            Err(_) => {
                self.used = 0;
                if used == 0 { Decode::Invalid } else { Decode::Reprocess }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Decode, Decoder};

    fn decode(input:&[u8]) -> String {
        let mut d=Decoder::new();
        let mut out=String::new();
        // A printable sentinel forces any truncated prefix through the same
        // reprocess path an actual subsequent console write exercises.
        for b in input.iter().copied().chain([b'X']) {
            let mut retried=false;
            loop {
                match d.push(b) {
                    Decode::Pending => break,
                    Decode::Scalar(c) => {out.push(c); break}
                    Decode::Invalid => {out.push('\u{FFFD}'); break}
                    Decode::Reprocess => {assert!(!retried);retried=true;out.push('\u{FFFD}')}
                }
            }
        }
        assert_eq!(out.pop(),Some('X'));
        out
    }

    #[test]
    fn russian_and_scalar_boundaries() {
        let all: String=(0x410..=0x44f).chain([0x401,0x451,0x80,0x7ff,0x800,0xd7ff,0xe000,0xffff,0x10000,0x10ffff])
            .filter_map(char::from_u32).collect();
        assert_eq!(decode(all.as_bytes()),all);
        assert_eq!(decode("Привет Ёж ёлка".as_bytes()),"Привет Ёж ёлка");
    }

    #[test]
    fn all_single_and_double_bytes_match_core_lossy() {
        for a in 0..=255u8 {
            assert_eq!(decode(&[a]),String::from_utf8_lossy(&[a]));
            for b in 0..=255u8 {
                assert_eq!(decode(&[a,b]),String::from_utf8_lossy(&[a,b]),"at {a:02x} {b:02x}");
            }
        }
    }

    #[test]
    fn malformed_and_resynchronization_match_core_lossy() {
        for x in [
            &b"\xE0\x80\x80\x1b"[..], b"\xED\xA0\x80\n", b"\xF4\x90\x80\x80Z",
            b"\xC0\xAFQ", b"\xF0\x80\x80\x80Q", b"\xF5\x80A", b"\xFE!\xFF\x80",
            b"\xF0\x9F\x99", b"\xE2\x82Z", b"\xD0\xD1\x91", b"\xF0\x90\x80\xCF!"
        ] {assert_eq!(decode(x),String::from_utf8_lossy(x));}
    }

    #[test]
    fn deterministic_long_mixed_inputs_match_core_lossy() {
        let mut x=0x6837d3e1u32;
        for i in 0..3072 {
            let mut a=[0u8;32];
            for v in &mut a {
                x^=x<<13; x^=x>>17; x^=x<<5; *v=x as u8;
            }
            let a=&a[..i%33];
            assert_eq!(decode(a),String::from_utf8_lossy(a));
        }
    }
}
