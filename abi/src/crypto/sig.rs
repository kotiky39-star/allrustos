//! WP16.5.2: проверка подписей для будущей цепочки сертификатов TLS.
//!
//! Только verify, только публичные данные, без внешних крейтов (`core`):
//! - ECDSA P-256 с SHA-256 (FIPS 186-5, SEC 1): подпись `r || s`
//!   (формат TLS 1.3 CertificateVerify) и строгий DER
//!   `SEQUENCE { INTEGER r, INTEGER s }` (формат X.509);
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
//! P-384/SHA-384 и другие хэши не реализованы: расширять осознанно
//! под целевой сервер, а не тихим fallback-ом.

use super::{ct_eq, sha256};

// ---------------------------------------------------------------------
// 256-битная модульная арифметика (P-256: поле p и порядок n).
// Умножение — double-and-add по битам публичного множителя: медленно,
// но просто и проверяемо; для verify этого достаточно.
// ---------------------------------------------------------------------

type U256 = [u64; 4]; // little-endian limbs

const P256_P: U256 = [
    0xffffffffffffffff,
    0x00000000ffffffff,
    0x0000000000000000,
    0xffffffff00000001,
];
const P256_N: U256 = [
    0xf3b9cac2fc632551,
    0xbce6faada7179e84,
    0xffffffffffffffff,
    0xffffffff00000000,
];
const P256_B: U256 = [
    0x3bce3c3e27d2604b,
    0x651d06b0cc53b0f6,
    0xb3ebbd55769886bc,
    0x5ac635d8aa3a93e7,
];
const P256_GX: U256 = [
    0xf4a13945d898c296,
    0x77037d812deb33a0,
    0xf8bce6e563a440f2,
    0x6b17d1f2e12c4247,
];
const P256_GY: U256 = [
    0xcbb6406837bf51f5,
    0x2bce33576b315ece,
    0x8ee7eb4a7c0f9e16,
    0x4fe342e2fe1a7f9b,
];

fn cmp256(a: &U256, b: &U256) -> core::cmp::Ordering {
    for i in (0..4).rev() {
        match a[i].cmp(&b[i]) {
            core::cmp::Ordering::Equal => {}
            other => return other,
        }
    }
    core::cmp::Ordering::Equal
}

fn is_zero(a: &U256) -> bool {
    a.iter().all(|&x| x == 0)
}

/// a - b, требует a >= b.
fn sub256(a: &U256, b: &U256) -> U256 {
    let mut out = [0u64; 4];
    let mut borrow = false;
    for i in 0..4 {
        let (v, b1) = a[i].overflowing_sub(b[i]);
        let (v, b2) = v.overflowing_sub(borrow as u64);
        out[i] = v;
        borrow = b1 || b2;
    }
    out
}

/// (a + b) mod m, требует a, b < m.
fn addmod(a: &U256, b: &U256, m: &U256) -> U256 {
    let mut out = [0u64; 4];
    let mut carry = false;
    for i in 0..4 {
        let (v, c1) = a[i].overflowing_add(b[i]);
        let (v, c2) = v.overflowing_add(carry as u64);
        out[i] = v;
        carry = c1 || c2;
    }
    if carry || cmp256(&out, m) != core::cmp::Ordering::Less {
        out = sub256(&out, m);
    }
    out
}

/// (a - b) mod m, требует a, b < m.
fn submod(a: &U256, b: &U256, m: &U256) -> U256 {
    if cmp256(a, b) == core::cmp::Ordering::Less {
        // a + (m - b); оба слагаемых < m, сумма < 2m.
        addmod(a, &sub256(m, b), m)
    } else {
        sub256(a, b)
    }
}

fn mulmod(a: &U256, b: &U256, m: &U256) -> U256 {
    let mut result = [0u64; 4];
    let mut cur = *a;
    if cmp256(&cur, m) != core::cmp::Ordering::Less {
        cur = sub256(&cur, m);
    }
    for i in 0..4 {
        for bit in 0..64 {
            if (b[i] >> bit) & 1 == 1 {
                result = addmod(&result, &cur, m);
            }
            cur = addmod(&cur, &cur, m);
        }
    }
    result
}

fn powmod(base: &U256, exp: &U256, m: &U256) -> U256 {
    let mut result = [1u64, 0, 0, 0];
    let mut cur = *base;
    for i in 0..4 {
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
fn invmod(a: &U256, m: &U256) -> Option<U256> {
    if is_zero(a) {
        return None;
    }
    Some(powmod(a, &sub256(m, &[2, 0, 0, 0]), m))
}

fn from_be(bytes: &[u8; 32]) -> U256 {
    let mut out = [0u64; 4];
    for i in 0..4 {
        let mut limb = [0u8; 8];
        limb.copy_from_slice(&bytes[24 - 8 * i..32 - 8 * i]);
        out[i] = u64::from_be_bytes(limb);
    }
    out
}

// ---------------------------------------------------------------------
// P-256 в якобиановых координатах (a = -3).
// ---------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Point {
    x: U256,
    y: U256,
    z: U256, // z = 0 — точка на бесконечности
}

const INFINITY: Point = Point { x: [0; 4], y: [1, 0, 0, 0], z: [0; 4] };

fn fe_add(a: &U256, b: &U256) -> U256 {
    addmod(a, b, &P256_P)
}
fn fe_sub(a: &U256, b: &U256) -> U256 {
    submod(a, b, &P256_P)
}
fn fe_mul(a: &U256, b: &U256) -> U256 {
    mulmod(a, b, &P256_P)
}
fn fe_sqr(a: &U256) -> U256 {
    mulmod(a, a, &P256_P)
}

fn point_double(p: &Point) -> Point {
    if is_zero(&p.z) || is_zero(&p.y) {
        return INFINITY;
    }
    // delta = Z^2, gamma = Y^2, beta = X*gamma,
    // alpha = 3*(X-delta)*(X+delta)  (a = -3)
    let delta = fe_sqr(&p.z);
    let gamma = fe_sqr(&p.y);
    let beta = fe_mul(&p.x, &gamma);
    let alpha = {
        let t = fe_mul(&fe_sub(&p.x, &delta), &fe_add(&p.x, &delta));
        fe_add(&fe_add(&t, &t), &t)
    };
    // X' = alpha^2 - 8*beta
    let beta2 = fe_add(&beta, &beta);
    let beta4 = fe_add(&beta2, &beta2);
    let beta8 = fe_add(&beta4, &beta4);
    let x3 = fe_sub(&fe_sqr(&alpha), &beta8);
    // Z' = (Y+Z)^2 - gamma - delta
    let z3 = fe_sub(&fe_sub(&fe_sqr(&fe_add(&p.y, &p.z)), &gamma), &delta);
    // Y' = alpha*(4*beta - X') - 8*gamma^2
    let gamma2 = fe_sqr(&gamma);
    let gamma2x2 = fe_add(&gamma2, &gamma2);
    let gamma2x4 = fe_add(&gamma2x2, &gamma2x2);
    let gamma8 = fe_add(&gamma2x4, &gamma2x4); // 8*gamma^2
    let y3 = fe_sub(&fe_mul(&alpha, &fe_sub(&beta4, &x3)), &gamma8);
    Point { x: x3, y: y3, z: z3 }
}

fn point_add(p: &Point, q: &Point) -> Point {
    if is_zero(&p.z) {
        return *q;
    }
    if is_zero(&q.z) {
        return *p;
    }
    let z1z1 = fe_sqr(&p.z);
    let z2z2 = fe_sqr(&q.z);
    let u1 = fe_mul(&p.x, &z2z2);
    let u2 = fe_mul(&q.x, &z1z1);
    let s1 = fe_mul(&fe_mul(&p.y, &q.z), &z2z2);
    let s2 = fe_mul(&fe_mul(&q.y, &p.z), &z1z1);
    if u1 == u2 {
        if s1 != s2 {
            return INFINITY; // P + (-P)
        }
        return point_double(p);
    }
    let h = fe_sub(&u2, &u1);
    let h2 = fe_add(&h, &h);
    let i = fe_sqr(&h2);
    let j = fe_mul(&h, &i);
    let r = {
        let t = fe_sub(&s2, &s1);
        fe_add(&t, &t)
    };
    let v = fe_mul(&u1, &i);
    let x3 = fe_sub(&fe_sub(&fe_sqr(&r), &j), &fe_add(&v, &v));
    let y3 = {
        let t = fe_mul(&s1, &j);
        fe_sub(&fe_mul(&r, &fe_sub(&v, &x3)), &fe_add(&t, &t))
    };
    let z3 = {
        let t = fe_sub(&fe_sub(&fe_sqr(&fe_add(&p.z, &q.z)), &z1z1), &z2z2);
        fe_mul(&t, &h)
    };
    Point { x: x3, y: y3, z: z3 }
}

fn scalar_mul(k: &U256, p: &Point) -> Point {
    let mut result = INFINITY;
    for i in (0..4).rev() {
        for bit in (0..64).rev() {
            result = point_double(&result);
            if (k[i] >> bit) & 1 == 1 {
                result = point_add(&result, p);
            }
        }
    }
    result
}

fn on_curve(x: &U256, y: &U256) -> bool {
    // y^2 == x^3 - 3x + b (mod p)
    let lhs = fe_sqr(y);
    let x3 = fe_mul(&fe_sqr(x), x);
    let three_x = fe_add(&fe_add(x, x), x);
    let rhs = fe_add(&fe_sub(&x3, &three_x), &P256_B);
    lhs == rhs
}

/// ECDSA P-256 / SHA-256 verify. `public_key` — несжатая точка SEC 1
/// (`0x04 || X || Y`, 65 байт), `signature` — `r || s` (64 байта,
/// формат TLS 1.3). Любой malformed вход — `false`, частичного
/// зачёта нет.
pub fn ecdsa_p256_sha256_verify(
    public_key: &[u8; 65],
    message: &[u8],
    signature: &[u8; 64],
) -> bool {
    if public_key[0] != 0x04 {
        return false;
    }
    let qx = from_be(public_key[1..33].try_into().unwrap());
    let qy = from_be(public_key[33..65].try_into().unwrap());
    if cmp256(&qx, &P256_P) != core::cmp::Ordering::Less
        || cmp256(&qy, &P256_P) != core::cmp::Ordering::Less
        || !on_curve(&qx, &qy)
    {
        return false;
    }
    let r = from_be(signature[..32].try_into().unwrap());
    let s = from_be(signature[32..].try_into().unwrap());
    let one = [1u64, 0, 0, 0];
    if cmp256(&r, &one) == core::cmp::Ordering::Less
        || cmp256(&r, &P256_N) != core::cmp::Ordering::Less
        || cmp256(&s, &one) == core::cmp::Ordering::Less
        || cmp256(&s, &P256_N) != core::cmp::Ordering::Less
    {
        return false;
    }
    let Some(digest) = sha256(message) else { return false };
    let e = from_be(&digest);
    let Some(w) = invmod(&s, &P256_N) else { return false };
    let u1 = mulmod(&e, &w, &P256_N);
    let u2 = mulmod(&r, &w, &P256_N);
    let g = Point { x: P256_GX, y: P256_GY, z: one };
    let q = Point { x: qx, y: qy, z: one };
    let point = point_add(&scalar_mul(&u1, &g), &scalar_mul(&u2, &q));
    if is_zero(&point.z) {
        return false;
    }
    let Some(z_inv) = invmod(&point.z, &P256_P) else { return false };
    let x_affine = fe_mul(&point.x, &fe_sqr(&z_inv));
    // x mod n: x < p < 2n, достаточно одного вычитания.
    let v = if cmp256(&x_affine, &P256_N) != core::cmp::Ordering::Less {
        sub256(&x_affine, &P256_N)
    } else {
        x_affine
    };
    v == r
}

/// Строгий DER-разбор `SEQUENCE { INTEGER r, INTEGER s }` (X.509):
/// минимальные длины, INTEGER неотрицателен и минимален, лишних
/// байтов нет. Возвращает `r || s`.
fn ecdsa_der_to_raw(der: &[u8]) -> Option<[u8; 64]> {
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
    fn read_int(input: &[u8], pos: &mut usize) -> Option<[u8; 32]> {
        if *input.get(*pos)? != 0x02 {
            return None;
        }
        *pos += 1;
        let len = read_len(input, pos)?;
        if len == 0 || len > 33 || *pos + len > input.len() {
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
        if value.len() > 32 {
            return None;
        }
        let mut out = [0u8; 32];
        out[32 - value.len()..].copy_from_slice(value);
        Some(out)
    }
    if der.first() != Some(&0x30) {
        return None;
    }
    let mut pos = 1usize;
    let total = read_len(der, &mut pos)?;
    if pos + total != der.len() {
        return None;
    }
    let r = read_int(der, &mut pos)?;
    let s = read_int(der, &mut pos)?;
    if pos != der.len() {
        return None;
    }
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&r);
    out[32..].copy_from_slice(&s);
    Some(out)
}

/// ECDSA P-256 / SHA-256 verify с DER-подписью (формат X.509).
pub fn ecdsa_p256_sha256_verify_der(
    public_key: &[u8; 65],
    message: &[u8],
    der_signature: &[u8],
) -> bool {
    match ecdsa_der_to_raw(der_signature) {
        Some(raw) => ecdsa_p256_sha256_verify(public_key, message, &raw),
        None => false,
    }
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

