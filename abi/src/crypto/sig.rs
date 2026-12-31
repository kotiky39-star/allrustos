//! WP16.5.2: проверка подписей для будущей цепочки сертификатов TLS.
//!
//! Только verify, только публичные данные, без внешних крейтов (`core`):
//! - ECDSA P-256 с SHA-256 и P-384 с SHA-384 (FIPS 186-5, SEC 1):
//!   подпись `r || s` и строгий DER `SEQUENCE { INTEGER r, INTEGER s }`
//!   (формат X.509 и TLS 1.3 CertificateVerify). Для цепочек X.509
//!   внутри крейта доступны и кросс-пары P-256/SHA-384 (дайджест
//!   усекается до левых 256 бит) и P-384/SHA-256: алгоритм подписи
//!   сертификата задаёт хэш, а не кривую ключа издателя;
//! - RSA PKCS#1 v1.5 с SHA-256 (RFC 8017 §8.2);
//! - RSA-PSS с SHA-256 / MGF1-SHA-256 (RFC 8017 §8.1), длина соли
//!   задаётся вызывающим явно и проверяется точно.
//! Ed25519 — соседний модуль [`super::ed25519`] (принесён из WP16.2).
//!
//! Честные ограничения: генерации ключей и подписи здесь нет и не будет
//! в этом модуле; арифметика не constant-time (все операнды публичны:
//! ключ, подпись, дайджест сообщения — секретов нет, но переиспользовать
//! для подписи/ключевого обмена нельзя); код не аудировался. RSA:
//! модуль 2048..=4096 бит, экспонента нечётная, `3 <= e < 2^64`.
//! Другие кривые и хэши (P-521, SHA-1, ECDSA с SHA-512) не
//! реализованы: расширять осознанно под целевой сервер, а не тихим
//! fallback-ом.

use super::{ct_eq, sha256, sha384};

// ---------------------------------------------------------------------
// Модульная арифметика ECDSA (P-256: 4 лимба, P-384: 6 лимбов; поле p
// и порядок n). Умножение — double-and-add по битам публичного
// множителя: медленно, но просто и проверяемо; для verify этого
// достаточно. Секретных операндов нет, constant-time не обещается.
// ---------------------------------------------------------------------

type Uint<const N: usize> = [u64; N]; // little-endian limbs

struct Curve<const N: usize> {
    p: Uint<N>,
    n: Uint<N>,
    b: Uint<N>,
    gx: Uint<N>,
    gy: Uint<N>,
}

// Параметры FIPS 186-5 / SEC 2; у обеих кривых a = -3.
const P256: Curve<4> = Curve {
    p: [
        0xffffffffffffffff,
        0x00000000ffffffff,
        0x0000000000000000,
        0xffffffff00000001,
    ],
    n: [
        0xf3b9cac2fc632551,
        0xbce6faada7179e84,
        0xffffffffffffffff,
        0xffffffff00000000,
    ],
    b: [
        0x3bce3c3e27d2604b,
        0x651d06b0cc53b0f6,
        0xb3ebbd55769886bc,
        0x5ac635d8aa3a93e7,
    ],
    gx: [
        0xf4a13945d898c296,
        0x77037d812deb33a0,
        0xf8bce6e563a440f2,
        0x6b17d1f2e12c4247,
    ],
    gy: [
        0xcbb6406837bf51f5,
        0x2bce33576b315ece,
        0x8ee7eb4a7c0f9e16,
        0x4fe342e2fe1a7f9b,
    ],
};

const P384: Curve<6> = Curve {
    // p = 2^384 - 2^128 - 2^96 + 2^32 - 1
    p: [
        0x00000000ffffffff,
        0xffffffff00000000,
        0xfffffffffffffffe,
        0xffffffffffffffff,
        0xffffffffffffffff,
        0xffffffffffffffff,
    ],
    n: [
        0xecec196accc52973,
        0x581a0db248b0a77a,
        0xc7634d81f4372ddf,
        0xffffffffffffffff,
        0xffffffffffffffff,
        0xffffffffffffffff,
    ],
    b: [
        0x2a85c8edd3ec2aef,
        0xc656398d8a2ed19d,
        0x0314088f5013875a,
        0x181d9c6efe814112,
        0x988e056be3f82d19,
        0xb3312fa7e23ee7e4,
    ],
    gx: [
        0x3a545e3872760ab7,
        0x5502f25dbf55296c,
        0x59f741e082542a38,
        0x6e1d3b628ba79b98,
        0x8eb1c71ef320ad74,
        0xaa87ca22be8b0537,
    ],
    gy: [
        0x7a431d7c90ea0e5f,
        0x0a60b1ce1d7e819d,
        0xe9da3113b5f0b8c0,
        0xf8f41dbd289a147c,
        0x5d9e98bf9292dc29,
        0x3617de4a96262c6f,
    ],
};

fn cmp<const N: usize>(a: &Uint<N>, b: &Uint<N>) -> core::cmp::Ordering {
    for i in (0..N).rev() {
        match a[i].cmp(&b[i]) {
            core::cmp::Ordering::Equal => {}
            other => return other,
        }
    }
    core::cmp::Ordering::Equal
}

fn is_zero<const N: usize>(a: &Uint<N>) -> bool {
    a.iter().all(|&x| x == 0)
}

/// a - b, требует a >= b.
fn sub<const N: usize>(a: &Uint<N>, b: &Uint<N>) -> Uint<N> {
    let mut out = [0u64; N];
    let mut borrow = false;
    for i in 0..N {
        let (v, b1) = a[i].overflowing_sub(b[i]);
        let (v, b2) = v.overflowing_sub(borrow as u64);
        out[i] = v;
        borrow = b1 || b2;
    }
    out
}

/// (a + b) mod m, требует a, b < m.
fn addmod<const N: usize>(a: &Uint<N>, b: &Uint<N>, m: &Uint<N>) -> Uint<N> {
    let mut out = [0u64; N];
    let mut carry = false;
    for i in 0..N {
        let (v, c1) = a[i].overflowing_add(b[i]);
        let (v, c2) = v.overflowing_add(carry as u64);
        out[i] = v;
        carry = c1 || c2;
    }
    if carry || cmp(&out, m) != core::cmp::Ordering::Less {
        out = sub(&out, m);
    }
    out
}

/// (a - b) mod m, требует a, b < m.
fn submod<const N: usize>(a: &Uint<N>, b: &Uint<N>, m: &Uint<N>) -> Uint<N> {
    if cmp(a, b) == core::cmp::Ordering::Less {
        // a + (m - b); оба слагаемых < m, сумма < 2m.
        addmod(a, &sub(m, b), m)
    } else {
        sub(a, b)
    }
}

fn mulmod<const N: usize>(a: &Uint<N>, b: &Uint<N>, m: &Uint<N>) -> Uint<N> {
    let mut result = [0u64; N];
    let mut cur = *a;
    if cmp(&cur, m) != core::cmp::Ordering::Less {
        cur = sub(&cur, m);
    }
    for i in 0..N {
        for bit in 0..64 {
            if (b[i] >> bit) & 1 == 1 {
                result = addmod(&result, &cur, m);
            }
            cur = addmod(&cur, &cur, m);
        }
    }
    result
}

fn powmod<const N: usize>(base: &Uint<N>, exp: &Uint<N>, m: &Uint<N>) -> Uint<N> {
    let mut result = [0u64; N];
    result[0] = 1;
    let mut cur = *base;
    for i in 0..N {
        for bit in 0..64 {
            if (exp[i] >> bit) & 1 == 1 {
                result = mulmod(&result, &cur, m);
            }
            cur = mulmod(&cur, &cur, m);
        }
    }
    result
}

/// Обратный элемент по простому модулю m (Ферма: a^(m-2)); None при a = 0.
fn invmod<const N: usize>(a: &Uint<N>, m: &Uint<N>) -> Option<Uint<N>> {
    if is_zero(a) {
        return None;
    }
    let mut two = [0u64; N];
    two[0] = 2;
    Some(powmod(a, &sub(m, &two), m))
}

/// Big-endian байты (не длиннее 8*N) в Uint; короткие входы дополняются
/// нулями слева, как целое число.
fn from_be<const N: usize>(bytes: &[u8]) -> Uint<N> {
    debug_assert!(bytes.len() <= 8 * N);
    let mut out = [0u64; N];
    for (i, &byte) in bytes.iter().rev().enumerate() {
        out[i / 8] |= (byte as u64) << (8 * (i % 8));
    }
    out
}

// ---------------------------------------------------------------------
// Точки в якобиановых координатах (a = -3 у обеих кривых).
// ---------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Point<const N: usize> {
    x: Uint<N>,
    y: Uint<N>,
    z: Uint<N>, // z = 0 — точка на бесконечности
}

fn infinity<const N: usize>() -> Point<N> {
    let mut y = [0u64; N];
    y[0] = 1;
    Point { x: [0; N], y, z: [0; N] }
}

fn fe_add<const N: usize>(c: &Curve<N>, a: &Uint<N>, b: &Uint<N>) -> Uint<N> {
    addmod(a, b, &c.p)
}
fn fe_sub<const N: usize>(c: &Curve<N>, a: &Uint<N>, b: &Uint<N>) -> Uint<N> {
    submod(a, b, &c.p)
}
fn fe_mul<const N: usize>(c: &Curve<N>, a: &Uint<N>, b: &Uint<N>) -> Uint<N> {
    mulmod(a, b, &c.p)
}
fn fe_sqr<const N: usize>(c: &Curve<N>, a: &Uint<N>) -> Uint<N> {
    mulmod(a, a, &c.p)
}

fn point_double<const N: usize>(c: &Curve<N>, p: &Point<N>) -> Point<N> {
    if is_zero(&p.z) || is_zero(&p.y) {
        return infinity();
    }
    // delta = Z^2, gamma = Y^2, beta = X*gamma,
    // alpha = 3*(X-delta)*(X+delta)  (a = -3)
    let delta = fe_sqr(c, &p.z);
    let gamma = fe_sqr(c, &p.y);
    let beta = fe_mul(c, &p.x, &gamma);
    let alpha = {
        let t = fe_mul(c, &fe_sub(c, &p.x, &delta), &fe_add(c, &p.x, &delta));
        fe_add(c, &fe_add(c, &t, &t), &t)
    };
    // X' = alpha^2 - 8*beta
    let beta2 = fe_add(c, &beta, &beta);
    let beta4 = fe_add(c, &beta2, &beta2);
    let beta8 = fe_add(c, &beta4, &beta4);
    let x3 = fe_sub(c, &fe_sqr(c, &alpha), &beta8);
    // Z' = (Y+Z)^2 - gamma - delta
    let z3 = fe_sub(c, &fe_sub(c, &fe_sqr(c, &fe_add(c, &p.y, &p.z)), &gamma), &delta);
    // Y' = alpha*(4*beta - X') - 8*gamma^2
    let gamma2 = fe_sqr(c, &gamma);
    let gamma2x2 = fe_add(c, &gamma2, &gamma2);
    let gamma2x4 = fe_add(c, &gamma2x2, &gamma2x2);
    let gamma8 = fe_add(c, &gamma2x4, &gamma2x4); // 8*gamma^2
    let y3 = fe_sub(c, &fe_mul(c, &alpha, &fe_sub(c, &beta4, &x3)), &gamma8);
    Point { x: x3, y: y3, z: z3 }
}

fn point_add<const N: usize>(c: &Curve<N>, p: &Point<N>, q: &Point<N>) -> Point<N> {
    if is_zero(&p.z) {
        return *q;
    }
    if is_zero(&q.z) {
        return *p;
    }
    let z1z1 = fe_sqr(c, &p.z);
    let z2z2 = fe_sqr(c, &q.z);
    let u1 = fe_mul(c, &p.x, &z2z2);
    let u2 = fe_mul(c, &q.x, &z1z1);
    let s1 = fe_mul(c, &fe_mul(c, &p.y, &q.z), &z2z2);
    let s2 = fe_mul(c, &fe_mul(c, &q.y, &p.z), &z1z1);
    if u1 == u2 {
        if s1 != s2 {
            return infinity(); // P + (-P)
        }
        return point_double(c, p);
    }
    let h = fe_sub(c, &u2, &u1);
    let h2 = fe_add(c, &h, &h);
    let i = fe_sqr(c, &h2);
    let j = fe_mul(c, &h, &i);
    let r = {
        let t = fe_sub(c, &s2, &s1);
        fe_add(c, &t, &t)
    };
    let v = fe_mul(c, &u1, &i);
    let x3 = fe_sub(c, &fe_sub(c, &fe_sqr(c, &r), &j), &fe_add(c, &v, &v));
    let y3 = {
        let t = fe_mul(c, &s1, &j);
        fe_sub(c, &fe_mul(c, &r, &fe_sub(c, &v, &x3)), &fe_add(c, &t, &t))
    };
    let z3 = {
        let t = fe_sub(c, &fe_sub(c, &fe_sqr(c, &fe_add(c, &p.z, &q.z)), &z1z1), &z2z2);
        fe_mul(c, &t, &h)
    };
    Point { x: x3, y: y3, z: z3 }
}

fn scalar_mul<const N: usize>(c: &Curve<N>, k: &Uint<N>, p: &Point<N>) -> Point<N> {
    let mut result = infinity();
    for i in (0..N).rev() {
        for bit in (0..64).rev() {
            result = point_double(c, &result);
            if (k[i] >> bit) & 1 == 1 {
                result = point_add(c, &result, p);
            }
        }
    }
    result
}

fn on_curve<const N: usize>(c: &Curve<N>, x: &Uint<N>, y: &Uint<N>) -> bool {
    // y^2 == x^3 - 3x + b (mod p)
    let lhs = fe_sqr(c, y);
    let x3 = fe_mul(c, &fe_sqr(c, x), x);
    let three_x = fe_add(c, &fe_add(c, x, x), x);
    let rhs = fe_add(c, &fe_sub(c, &x3, &three_x), &c.b);
    lhs == rhs
}

/// ECDSA verify по готовому дайджесту (FIPS 186-5 §6.4): `public_key`
/// — несжатая точка SEC 1 (`0x04 || X || Y`), `e` — левые
/// `bitlen(n)` бит дайджеста (у P-256/P-384 bitlen n ровно 256/384,
/// поэтому это первые 32/48 байт либо весь короткий дайджест).
/// Любой malformed вход — `false`, частичного зачёта нет.
fn ecdsa_verify<const N: usize>(
    c: &Curve<N>,
    public_key: &[u8],
    digest: &[u8],
    r: &Uint<N>,
    s: &Uint<N>,
) -> bool {
    let coord = 8 * N;
    if public_key.len() != 1 + 2 * coord || public_key[0] != 0x04 {
        return false;
    }
    let qx = from_be::<N>(&public_key[1..1 + coord]);
    let qy = from_be::<N>(&public_key[1 + coord..]);
    if cmp(&qx, &c.p) != core::cmp::Ordering::Less
        || cmp(&qy, &c.p) != core::cmp::Ordering::Less
        || !on_curve(c, &qx, &qy)
    {
        return false;
    }
    let mut one = [0u64; N];
    one[0] = 1;
    if cmp(r, &one) == core::cmp::Ordering::Less
        || cmp(r, &c.n) != core::cmp::Ordering::Less
        || cmp(s, &one) == core::cmp::Ordering::Less
        || cmp(s, &c.n) != core::cmp::Ordering::Less
    {
        return false;
    }
    let e = from_be::<N>(&digest[..digest.len().min(coord)]);
    let Some(w) = invmod(s, &c.n) else { return false };
    let u1 = mulmod(&e, &w, &c.n);
    let u2 = mulmod(r, &w, &c.n);
    let g = Point { x: c.gx, y: c.gy, z: one };
    let q = Point { x: qx, y: qy, z: one };
    let point = point_add(c, &scalar_mul(c, &u1, &g), &scalar_mul(c, &u2, &q));
    if is_zero(&point.z) {
        return false;
    }
    let Some(z_inv) = invmod(&point.z, &c.p) else { return false };
    let x_affine = fe_mul(c, &point.x, &fe_sqr(c, &z_inv));
    // x mod n: у обеих кривых x < p < 2n, достаточно одного вычитания.
    let v = if cmp(&x_affine, &c.n) != core::cmp::Ordering::Less {
        sub(&x_affine, &c.n)
    } else {
        x_affine
    };
    v == *r
}

/// ECDSA P-256 / SHA-256 verify. `public_key` — несжатая точка SEC 1
/// (`0x04 || X || Y`, 65 байт), `signature` — `r || s` (64 байта).
pub fn ecdsa_p256_sha256_verify(
    public_key: &[u8; 65],
    message: &[u8],
    signature: &[u8; 64],
) -> bool {
    let Some(digest) = sha256(message) else { return false };
    ecdsa_verify(
        &P256,
        public_key,
        &digest,
        &from_be::<4>(&signature[..32]),
        &from_be::<4>(&signature[32..]),
    )
}

/// ECDSA P-384 / SHA-384 verify. `public_key` — несжатая точка SEC 1
/// (`0x04 || X || Y`, 97 байт), `signature` — `r || s` (96 байт).
pub fn ecdsa_p384_sha384_verify(
    public_key: &[u8; 97],
    message: &[u8],
    signature: &[u8; 96],
) -> bool {
    ecdsa_verify(
        &P384,
        public_key,
        &sha384(message),
        &from_be::<6>(&signature[..48]),
        &from_be::<6>(&signature[48..]),
    )
}

/// Строгий DER-разбор `SEQUENCE { INTEGER r, INTEGER s }` (X.509):
/// минимальные длины, INTEGER неотрицателен и минимален, лишних
/// байтов нет, значение влезает в координату кривой.
fn ecdsa_der_parse<const N: usize>(der: &[u8]) -> Option<(Uint<N>, Uint<N>)> {
    fn read_len(input: &[u8], pos: &mut usize) -> Option<usize> {
        let first = *input.get(*pos)?;
        *pos += 1;
        if first < 0x80 {
            return Some(first as usize);
        }
        // Длинная форма только если короткая не влезает (DER minimal).
        if first != 0x81 {
            return None;
        }
        let len = *input.get(*pos)? as usize;
        *pos += 1;
        if len < 0x80 {
            return None;
        }
        Some(len)
    }
    fn read_int<const N: usize>(input: &[u8], pos: &mut usize) -> Option<Uint<N>> {
        if *input.get(*pos)? != 0x02 {
            return None;
        }
        *pos += 1;
        let len = read_len(input, pos)?;
        if len == 0 || len > 8 * N + 1 || *pos + len > input.len() {
            return None;
        }
        let bytes = &input[*pos..*pos + len];
        *pos += len;
        // Неотрицательный, минимальный: ведущий 0x00 только при старшем бите.
        if bytes[0] & 0x80 != 0 {
            return None;
        }
        let value = if bytes[0] == 0 {
            if len == 1 || bytes[1] & 0x80 == 0 {
                return None;
            }
            &bytes[1..]
        } else {
            bytes
        };
        if value.len() > 8 * N {
            return None;
        }
        Some(from_be::<N>(value))
    }
    if der.first() != Some(&0x30) {
        return None;
    }
    let mut pos = 1usize;
    let total = read_len(der, &mut pos)?;
    if pos + total != der.len() {
        return None;
    }
    let r = read_int::<N>(der, &mut pos)?;
    let s = read_int::<N>(der, &mut pos)?;
    if pos != der.len() {
        return None;
    }
    Some((r, s))
}

/// ECDSA P-256 / SHA-256 verify с DER-подписью (формат X.509 и
/// TLS 1.3 CertificateVerify).
pub fn ecdsa_p256_sha256_verify_der(
    public_key: &[u8; 65],
    message: &[u8],
    der_signature: &[u8],
) -> bool {
    let (Some((r, s)), Some(digest)) = (ecdsa_der_parse::<4>(der_signature), sha256(message))
    else {
        return false;
    };
    ecdsa_verify(&P256, public_key, &digest, &r, &s)
}

/// ECDSA P-384 / SHA-384 verify с DER-подписью (формат X.509 и
/// TLS 1.3 CertificateVerify `ecdsa_secp384r1_sha384`, 0x0503).
pub fn ecdsa_p384_sha384_verify_der(
    public_key: &[u8; 97],
    message: &[u8],
    der_signature: &[u8],
) -> bool {
    match ecdsa_der_parse::<6>(der_signature) {
        Some((r, s)) => ecdsa_verify(&P384, public_key, &sha384(message), &r, &s),
        None => false,
    }
}

/// Кросс-пара для цепочек X.509: ключ P-256, подпись ecdsa-with-SHA384
/// (дайджест усекается до левых 256 бит, FIPS 186-5 §6.4).
pub(crate) fn ecdsa_p256_sha384_verify_der(
    public_key: &[u8; 65],
    message: &[u8],
    der_signature: &[u8],
) -> bool {
    match ecdsa_der_parse::<4>(der_signature) {
        Some((r, s)) => ecdsa_verify(&P256, public_key, &sha384(message), &r, &s),
        None => false,
    }
}

/// Кросс-пара для цепочек X.509: ключ P-384, подпись ecdsa-with-SHA256.
pub(crate) fn ecdsa_p384_sha256_verify_der(
    public_key: &[u8; 97],
    message: &[u8],
    der_signature: &[u8],
) -> bool {
    let (Some((r, s)), Some(digest)) = (ecdsa_der_parse::<6>(der_signature), sha256(message))
    else {
        return false;
    };
    ecdsa_verify(&P384, public_key, &digest, &r, &s)
}

// ---------------------------------------------------------------------
// RSA (RFC 8017): bignum до 4096 бит, modexp по публичной экспоненте.
// ---------------------------------------------------------------------

const RSA_MAX_LIMBS: usize = 64; // 4096 бит
type Big = [u64; RSA_MAX_LIMBS];

fn big_from_be(bytes: &[u8]) -> Big {
    let mut out = [0u64; RSA_MAX_LIMBS];
    for (i, &byte) in bytes.iter().rev().enumerate() {
        out[i / 8] |= (byte as u64) << (8 * (i % 8));
    }
    out
}

fn big_to_be(value: &Big, out: &mut [u8]) {
    for (i, byte) in out.iter_mut().rev().enumerate() {
        *byte = (value[i / 8] >> (8 * (i % 8))) as u8;
    }
}

fn big_cmp(a: &Big, b: &Big) -> core::cmp::Ordering {
    for i in (0..RSA_MAX_LIMBS).rev() {
        match a[i].cmp(&b[i]) {
            core::cmp::Ordering::Equal => {}
            other => return other,
        }
    }
    core::cmp::Ordering::Equal
}

/// a -= b, требует a >= b.
fn big_sub_assign(a: &mut Big, b: &Big) {
    let mut borrow = false;
    for i in 0..RSA_MAX_LIMBS {
        let (v, b1) = a[i].overflowing_sub(b[i]);
        let (v, b2) = v.overflowing_sub(borrow as u64);
        a[i] = v;
        borrow = b1 || b2;
    }
}

/// (a * b) mod m школьным умножением в 8192 бита и побитным делением.
/// Операнды публичны; скорость для verify (e мала) достаточна.
fn big_mulmod(a: &Big, b: &Big, m: &Big) -> Big {
    let mut product = [0u64; 2 * RSA_MAX_LIMBS];
    for i in 0..RSA_MAX_LIMBS {
        if a[i] == 0 {
            continue;
        }
        let mut carry: u128 = 0;
        for j in 0..RSA_MAX_LIMBS {
            let cur = product[i + j] as u128 + a[i] as u128 * b[j] as u128 + carry;
            product[i + j] = cur as u64;
            carry = cur >> 64;
        }
        product[i + RSA_MAX_LIMBS] = carry as u64;
    }
    // remainder = product mod m, побитно сверху вниз.
    let mut rem = [0u64; RSA_MAX_LIMBS];
    for bit in (0..2 * RSA_MAX_LIMBS * 64).rev() {
        // rem <<= 1; rem |= bit
        let mut carry = ((product[bit / 64] >> (bit % 64)) & 1) as u64;
        for limb in rem.iter_mut() {
            let next = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = next;
        }
        if big_cmp(&rem, m) != core::cmp::Ordering::Less {
            big_sub_assign(&mut rem, m);
        }
    }
    rem
}

fn big_powmod(base: &Big, exp: u64, m: &Big) -> Big {
    let mut result = [0u64; RSA_MAX_LIMBS];
    result[0] = 1;
    let mut cur = *base;
    let mut e = exp;
    while e != 0 {
        if e & 1 == 1 {
            result = big_mulmod(&result, &cur, m);
        }
        e >>= 1;
        if e != 0 {
            cur = big_mulmod(&cur, &cur, m);
        }
    }
    result
}

/// Общая проверка ключа/подписи и RSAEP: возвращает EM (k байт) и
/// битовую длину модуля. Модуль каноничен (первый байт != 0),
/// 2048..=4096 бит, нечётный; экспонента нечётная, 3 <= e < 2^64;
/// подпись ровно k байт и меньше модуля.
fn rsa_public_op(
    modulus: &[u8],
    exponent: &[u8],
    signature: &[u8],
) -> Option<([u8; 512], usize, usize)> {
    let k = modulus.len();
    if !(256..=512).contains(&k) || signature.len() != k {
        return None;
    }
    if modulus[0] == 0 || modulus[k - 1] & 1 == 0 {
        return None;
    }
    let mod_bits = (k - 1) * 8 + (8 - modulus[0].leading_zeros() as usize);
    if mod_bits < 2048 {
        return None;
    }
    if exponent.is_empty() || exponent.len() > 8 || exponent[0] == 0 {
        return None;
    }
    let mut e: u64 = 0;
    for &byte in exponent {
        e = (e << 8) | byte as u64;
    }
    if e < 3 || e & 1 == 0 {
        return None;
    }
    let n = big_from_be(modulus);
    let s = big_from_be(signature);
    if big_cmp(&s, &n) != core::cmp::Ordering::Less {
        return None;
    }
    let m = big_powmod(&s, e, &n);
    let mut em = [0u8; 512];
    big_to_be(&m, &mut em[..k]);
    Some((em, k, mod_bits))
}

/// DigestInfo-префикс SHA-256 (RFC 8017 §9.2, примечание 1).
const SHA256_DIGEST_INFO: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
    0x05, 0x00, 0x04, 0x20,
];

/// RSA PKCS#1 v1.5 / SHA-256 verify (RFC 8017 §8.2.2), строго:
/// EM целиком сравнивается с канонически построенным ожидаемым
/// (никакого «найти DigestInfo где-нибудь внутри»).
pub fn rsa_pkcs1v15_sha256_verify(
    modulus: &[u8],
    exponent: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    let Some((em, k, _)) = rsa_public_op(modulus, exponent, signature) else {
        return false;
    };
    let Some(digest) = sha256(message) else { return false };
    // EM = 0x00 || 0x01 || PS (0xFF, >= 8) || 0x00 || DigestInfo || H
    let t_len = SHA256_DIGEST_INFO.len() + 32;
    if k < t_len + 11 {
        return false;
    }
    let mut expected = [0u8; 512];
    expected[1] = 0x01;
    let ps_len = k - t_len - 3;
    expected[2..2 + ps_len].fill(0xff);
    expected[2 + ps_len + 1..2 + ps_len + 1 + SHA256_DIGEST_INFO.len()]
        .copy_from_slice(&SHA256_DIGEST_INFO);
    expected[k - 32..k].copy_from_slice(&digest);
    ct_eq(&em[..k], &expected[..k])
}

fn mgf1_sha256(seed: &[u8], out: &mut [u8]) {
    let mut counter: u32 = 0;
    let mut done = 0usize;
    while done < out.len() {
        let mut hasher = super::Sha256::new();
        if hasher.update(seed).is_none()
            || hasher.update(&counter.to_be_bytes()).is_none()
        {
            return;
        }
        let block = hasher.finish();
        let take = (out.len() - done).min(32);
        out[done..done + take].copy_from_slice(&block[..take]);
        done += take;
        counter += 1;
    }
}

/// RSA-PSS / SHA-256 / MGF1-SHA-256 verify (RFC 8017 §8.1.2).
/// `salt_len` — ожидаемая длина соли в байтах, проверяется точно
/// (TLS 1.3 `rsa_pss_rsae_sha256`: 32; X.509 — из параметров алгоритма).
pub fn rsa_pss_sha256_verify(
    modulus: &[u8],
    exponent: &[u8],
    message: &[u8],
    signature: &[u8],
    salt_len: usize,
) -> bool {
    let Some((em_full, k, mod_bits)) = rsa_public_op(modulus, exponent, signature)
    else {
        return false;
    };
    let Some(m_hash) = sha256(message) else { return false };
    // emBits = modBits - 1, emLen = ceil(emBits / 8); EM — младшие emLen байт.
    let em_bits = mod_bits - 1;
    let em_len = em_bits.div_ceil(8);
    if em_len < 32 + salt_len + 2 || em_len > k {
        return false;
    }
    let em = &em_full[k - em_len..k];
    if em[em_len - 1] != 0xbc {
        return false;
    }
    let masked_db = &em[..em_len - 33];
    let h = &em[em_len - 33..em_len - 1];
    // Старшие (8*emLen - emBits) бит maskedDB обязаны быть нулями.
    let top_bits = 8 * em_len - em_bits;
    if top_bits > 0 && masked_db[0] >> (8 - top_bits) != 0 {
        return false;
    }
    let mut db = [0u8; 512];
    let db_len = em_len - 33;
    mgf1_sha256(h, &mut db[..db_len]);
    for i in 0..db_len {
        db[i] ^= masked_db[i];
    }
    if top_bits > 0 {
        db[0] &= 0xffu8 >> top_bits;
    }
    // DB = PS (нули) || 0x01 || salt, PS ровно db_len - salt_len - 1.
    let ps_len = db_len - salt_len - 1;
    if db[..ps_len].iter().any(|&b| b != 0) || db[ps_len] != 0x01 {
        return false;
    }
    let salt = &db[ps_len + 1..db_len];
    // H' = SHA-256(0x00*8 || mHash || salt), сравнение constant-time.
    let mut hasher = super::Sha256::new();
    if hasher.update(&[0u8; 8]).is_none()
        || hasher.update(&m_hash).is_none()
        || hasher.update(salt).is_none()
    {
        return false;
    }
    ct_eq(&hasher.finish(), h)
}

