//! Ed25519 signature *verification* only (WP16.5.2), from scratch, core only.
//! Brought into `abi::crypto` from the parallel WP16.2 branch so TLS
//! chain verification and release packages share one implementation;
//! `abi::release::ed25519` re-exports this module (no second copy).
//! No signing, no secret material: every input is public, so the scalar
//! multiplication is a plain double-and-add and is NOT constant-time. That
//! is acceptable for verification of public data and must never be reused
//! for signing or key agreement.
//!
//! Curve: -x^2 + y^2 = 1 + d x^2 y^2 over GF(2^255 - 19), RFC 8032 §5.1.
//! Field elements use radix-2^51 limbs (5 x u64, u128 products); points use
//! extended coordinates with the complete a = -1 addition formulas of
//! Hisil et al. Verification is cofactorless ([S]B = R + [H(R||A||M)]A)
//! with strict encoding checks beyond RFC 8032's minimum:
//! - S must be canonical (S < L), so signatures are not malleable by +L;
//! - public key A and R must be canonical encodings (y < p), must decode
//!   to a curve point, and must not be small-order (no [8]P = identity),
//!   which blocks the classic small-order forgery/confusion cases.
//! Checked against the independent RFC 8032 §7.1 vectors in
//! `abi/tests/crypto_sig.rs`. Not audited.

use super::sha512::sha512;

const MASK: u64 = (1 << 51) - 1;

// d = -121665/121666 mod p, 2d, sqrt(-1) = 2^((p-1)/4), base point B.
// Limb values generated mechanically from the defining formulas.
const D: Fe = Fe([0x34dca135978a3, 0x1a8283b156ebd, 0x5e7a26001c029, 0x739c663a03cbb, 0x52036cee2b6ff]);
const D2: Fe = Fe([0x69b9426b2f159, 0x35050762add7a, 0x3cf44c0038052, 0x6738cc7407977, 0x2406d9dc56dff]);
const SQRT_M1: Fe = Fe([0x61b274a0ea0b0, 0xd5a5fc8f189d, 0x7ef5e9cbd0c60, 0x78595a6804c9e, 0x2b8324804fc1d]);
const BX: Fe = Fe([0x62d608f25d51a, 0x412a4b4f6592a, 0x75b7171a4b31d, 0x1ff60527118fe, 0x216936d3cd6e5]);
const BY: Fe = Fe([0x6666666666658, 0x4cccccccccccc, 0x1999999999999, 0x3333333333333, 0x6666666666666]);

/// Group order L = 2^252 + 27742317777372353535851937790883648493, LE bytes.
const L_BYTES: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

#[derive(Clone, Copy)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Fe = Fe([0; 5]);
    const ONE: Fe = Fe([1, 0, 0, 0, 0]);

    fn carry(mut self) -> Fe {
        for _ in 0..2 {
            let mut c = 0u64;
            for i in 0..5 {
                let v = self.0[i] + c;
                self.0[i] = v & MASK;
                c = v >> 51;
            }
            self.0[0] += c * 19;
        }
        self
    }

    fn add(self, other: Fe) -> Fe {
        let mut out = [0; 5];
        for i in 0..5 {
            out[i] = self.0[i] + other.0[i];
        }
        Fe(out)
    }

    /// self - other, biased by 2p so limbs stay non-negative.
    fn sub(self, other: Fe) -> Fe {
        // 2p in radix 2^51: limb0 = 2*(2^51-19), others 2*(2^51-1).
        const TWO_P: [u64; 5] = [
            2 * ((1 << 51) - 19),
            2 * ((1 << 51) - 1),
            2 * ((1 << 51) - 1),
            2 * ((1 << 51) - 1),
            2 * ((1 << 51) - 1),
        ];
        let mut out = [0; 5];
        for i in 0..5 {
            out[i] = self.0[i] + TWO_P[i] - other.0[i];
        }
        Fe(out).carry()
    }

    fn neg(self) -> Fe {
        Fe::ZERO.sub(self)
    }

    fn mul(self, other: Fe) -> Fe {
        let a = self.0;
        let b = other.0;
        let mut s = [0u128; 5];
        for i in 0..5 {
            for j in 0..5 {
                let v = a[i] as u128 * b[j] as u128;
                if i + j < 5 {
                    s[i + j] += v;
                } else {
                    s[i + j - 5] += v * 19;
                }
            }
        }
        let mut out = [0u64; 5];
        let mut c = 0u128;
        for i in 0..5 {
            let v = s[i] + c;
            out[i] = (v as u64) & MASK;
            c = v >> 51;
        }
        out[0] += (c as u64) * 19;
        Fe(out).carry()
    }

    fn sq(self) -> Fe {
        self.mul(self)
    }

    fn pow(self, exp: &[u8; 32]) -> Fe {
        let mut result = Fe::ONE;
        for i in (0..256).rev() {
            result = result.sq();
            if (exp[i / 8] >> (i % 8)) & 1 == 1 {
                result = result.mul(self);
            }
        }
        result
    }

    /// Canonical 32-byte little-endian encoding (value fully reduced mod p).
    fn to_bytes(self) -> [u8; 32] {
        let mut h = self.carry();
        // Conditional subtract p: compute h - p, select it iff no borrow.
        // p limbs: [2^51-19, 2^51-1, 2^51-1, 2^51-1, 2^51-1].
        let p = [MASK - 18, MASK, MASK, MASK, MASK];
        let mut diff = [0i128; 5];
        let mut borrow = 0i128;
        for i in 0..5 {
            diff[i] = h.0[i] as i128 - p[i] as i128 - borrow;
            borrow = if diff[i] < 0 { 1 } else { 0 };
            if diff[i] < 0 {
                diff[i] += 1 << 51;
            }
        }
        if borrow == 0 {
            for i in 0..5 {
                h.0[i] = diff[i] as u64;
            }
        }
        let mut out = [0u8; 32];
        let mut acc = 0u128;
        let mut bits = 0u32;
        let mut at = 0;
        for limb in h.0 {
            acc |= (limb as u128) << bits;
            bits += 51;
            while bits >= 8 {
                out[at] = acc as u8;
                acc >>= 8;
                bits -= 8;
                at += 1;
            }
        }
        if at < 32 {
            out[at] = acc as u8;
        }
        out
    }

    fn is_zero(self) -> bool {
        self.to_bytes() == [0; 32]
    }

    fn eq(self, other: Fe) -> bool {
        self.to_bytes() == other.to_bytes()
    }

    fn is_negative(self) -> bool {
        self.to_bytes()[0] & 1 == 1
    }
}

/// Decode a 255-bit little-endian field element; rejects y >= p.
/// Returns the element and the sign bit of x.
fn fe_from_bytes(bytes: &[u8; 32]) -> Option<(Fe, bool)> {
    let sign = bytes[31] >> 7 == 1;
    let mut raw = *bytes;
    raw[31] &= 0x7f;
    // Canonical check: raw < p = 2^255 - 19, i.e. raw + 19 < 2^255.
    let mut carry = 19u16;
    for b in raw.iter_mut() {
        let v = *b as u16 + carry;
        *b = v as u8;
        carry = v >> 8;
    }
    if carry != 0 || raw[31] >= 0x80 {
        return None;
    }
    let mut limbs = [0u64; 5];
    let mut acc = 0u128;
    let mut bits = 0u32;
    let mut at = 0;
    for limb in limbs.iter_mut() {
        while bits < 51 && at < 32 {
            acc |= (bytes[at] as u128) << bits;
            bits += 8;
            at += 1;
        }
        *limb = (acc as u64) & MASK;
        acc >>= 51;
        bits -= 51;
    }
    Some((Fe(limbs), sign))
}

#[derive(Clone, Copy)]
struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl Point {
    const IDENTITY: Point = Point { x: Fe::ZERO, y: Fe::ONE, z: Fe::ONE, t: Fe::ZERO };

    fn base() -> Point {
        Point { x: BX, y: BY, z: Fe::ONE, t: BX.mul(BY) }
    }

    fn add(self, other: Point) -> Point {
        let a = self.y.sub(self.x).mul(other.y.sub(other.x));
        let b = self.y.add(self.x).mul(other.y.add(other.x));
        let c = self.t.mul(other.t).mul(D2);
        let d = self.z.mul(other.z).add(self.z.mul(other.z));
        let e = b.sub(a);
        let f = d.sub(c);
        let g = d.add(c);
        let h = b.add(a);
        Point { x: e.mul(f), y: g.mul(h), z: f.mul(g), t: e.mul(h) }
    }

    fn double(self) -> Point {
        let a = self.x.sq();
        let b = self.y.sq();
        let c = self.z.sq().add(self.z.sq());
        let d = a.neg();
        let e = self.x.add(self.y).sq().sub(a).sub(b);
        let g = d.add(b);
        let f = g.sub(c);
        let h = d.sub(b);
        Point { x: e.mul(f), y: g.mul(h), z: f.mul(g), t: e.mul(h) }
    }

    fn mul(self, scalar: &[u8; 32]) -> Point {
        let mut result = Point::IDENTITY;
        for i in (0..256).rev() {
            result = result.double();
            if (scalar[i / 8] >> (i % 8)) & 1 == 1 {
                result = result.add(self);
            }
        }
        result
    }

    fn is_identity(self) -> bool {
        self.x.is_zero() && self.y.eq(self.z)
    }

    fn is_small_order(self) -> bool {
        self.double().double().double().is_identity()
    }

    fn eq(self, other: Point) -> bool {
        self.x.mul(other.z).eq(other.x.mul(self.z))
            && self.y.mul(other.z).eq(other.y.mul(self.z))
    }
}

/// Decompress a point encoding; strict canonical form required.
fn decompress(bytes: &[u8; 32]) -> Option<Point> {
    let (y, sign) = fe_from_bytes(bytes)?;
    let y2 = y.sq();
    let u = y2.sub(Fe::ONE);
    let v = D.mul(y2).add(Fe::ONE);
    // x = sqrt(u/v) = (u v^3) (u v^7)^((p-5)/8) for p = 5 mod 8.
    let v2 = v.sq();
    let v3 = v2.mul(v);
    let v7 = v3.sq().mul(v);
    let mut exp = [0xff; 32];
    exp[0] = 0xfd;
    exp[31] = 0x0f;
    let mut x = u.mul(v3).mul(u.mul(v7).pow(&exp));
    let check = v.mul(x.sq());
    if check.eq(u.neg()) {
        x = x.mul(SQRT_M1);
    } else if !check.eq(u) {
        return None;
    }
    if x.is_zero() && sign {
        return None;
    }
    if x.is_negative() != sign {
        x = x.neg();
    }
    Some(Point { x, y, z: Fe::ONE, t: x.mul(y) })
}

/// Reduce a 64-byte little-endian integer modulo L (bitwise; public data).
fn reduce_mod_l(hash: &[u8; 64]) -> [u8; 32] {
    let mut rem = [0u8; 33];
    for i in (0..512).rev() {
        // rem <<= 1; rem |= bit i
        let mut carry = (hash[i / 8] >> (i % 8)) & 1;
        for byte in rem.iter_mut() {
            let next = *byte >> 7;
            *byte = (*byte << 1) | carry;
            carry = next;
        }
        // if rem >= L { rem -= L }
        let mut ge = true;
        for j in (0..33).rev() {
            let l = if j < 32 { L_BYTES[j] } else { 0 };
            if rem[j] != l {
                ge = rem[j] > l;
                break;
            }
        }
        if ge {
            let mut borrow = 0i16;
            for j in 0..33 {
                let l = if j < 32 { L_BYTES[j] } else { 0 } as i16;
                let v = rem[j] as i16 - l - borrow;
                rem[j] = v as u8;
                borrow = if v < 0 { 1 } else { 0 };
            }
        }
    }
    rem[..32].try_into().unwrap()
}

fn scalar_lt_l(s: &[u8; 32]) -> bool {
    for j in (0..32).rev() {
        if s[j] != L_BYTES[j] {
            return s[j] < L_BYTES[j];
        }
    }
    false
}

/// Verify an Ed25519 signature. `message` is hashed as given; callers add
/// their own domain separation prefix. Returns false on any malformed or
/// non-canonical input; there is no partial-credit path.
pub fn verify(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let r_enc: [u8; 32] = signature[..32].try_into().unwrap();
    let s: [u8; 32] = signature[32..].try_into().unwrap();
    if !scalar_lt_l(&s) {
        return false;
    }
    let Some(a) = decompress(public_key) else { return false };
    let Some(r) = decompress(&r_enc) else { return false };
    if a.is_small_order() || r.is_small_order() {
        return false;
    }
    let k = reduce_mod_l(&sha512(&[&r_enc, public_key, message]));
    Point::base().mul(&s).eq(r.add(a.mul(&k)))
}
