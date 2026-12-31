//! WP16.5.1: крипто-примитивы для будущего TLS 1.3 из userland.
//!
//! Только примитивы и независимые тестовые векторы — это НЕ TLS, НЕ
//! проверка сертификатов и НЕ готовое защищённое соединение (см.
//! декомпозицию WP16.5: подписи цепочки, X.509, доверие/время/энтропия,
//! handshake, record layer и HTTPS — отдельные подэтапы 16.5.2–16.5.8).
//! Внешних крейтов нет, только `core`.
//!
//! Состав: SHA-256 (FIPS 180-4; перенесён из userland WP16.2 без изменения
//! алгоритма), HMAC-SHA-256 (RFC 2104), HKDF-SHA-256 (RFC 5869),
//! ChaCha20-Poly1305 AEAD (RFC 8439), X25519 (RFC 7748); WP16.5.2 добавил
//! проверку подписей: [`sig`] (ECDSA P-256, RSA PKCS#1 v1.5 и RSA-PSS,
//! все с SHA-256) и [`ed25519`] (принесён из WP16.2 вместе с [`sha512`]).
//! Это всё ещё НЕ TLS и НЕ проверка цепочки сертификатов (16.5.3+).
//! Для живой приёмки TLS (16.5.8) добавлены SHA-384 (FIPS 180-4 §6.5)
//! и ECDSA P-384/SHA-384 verify в [`sig`]: цепочки с P-384 CA и
//! CertificateVerify `ecdsa_secp384r1_sha384` (0x0503).
//!
//! Честные ограничения: код не проходил внешний аудит; constant-time —
//! на уровне исходника (нет ветвлений/индексов по секрету в сравнении
//! тегов, ladder X25519 и Poly1305), но компилятор/CPU могут вносить
//! свои тайминги, защиты от power/EM и спекулятивных атак нет. Секреты
//! не зануляются автоматически: вызывающий обязан не логировать ключи и
//! затирать буферы сам. Источника случайности здесь нет — ключи должен
//! давать CSPRNG (подэтап 16.5.4), а не этот модуль.

pub mod ed25519;
pub mod sha512;
pub mod sig;

pub use ed25519::verify as ed25519_verify;
pub use sig::{
    ecdsa_p256_sha256_verify, ecdsa_p256_sha256_verify_der, ecdsa_p384_sha384_verify,
    ecdsa_p384_sha384_verify_der, rsa_pkcs1v15_sha256_verify, rsa_pss_sha256_verify,
};

pub type Digest = [u8; 32];

const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

// Clone нужен transcript-хешу TLS 1.3 (abi::tls13): снимок состояния
// перед добавлением очередного handshake-сообщения.
#[derive(Clone)]
pub struct Sha256 {
    words: [u32; 8],
    tail: [u8; 64],
    used: usize,
    bytes: u64,
}

impl Sha256 {
    pub fn new() -> Self {
        Self { words: IV, tail: [0; 64], used: 0, bytes: 0 }
    }

    /// Rejects inputs above the 64-bit bit-length bound without mutating state.
    pub fn update(&mut self, mut input: &[u8]) -> Option<()> {
        self.bytes = self.bytes.checked_add(u64::try_from(input.len()).ok()?)
            .filter(|&n| n <= u64::MAX / 8)?;
        if self.used != 0 {
            let count = input.len().min(64 - self.used);
            self.tail[self.used..self.used + count].copy_from_slice(&input[..count]);
            self.used += count;
            input = &input[count..];
            if self.used != 64 {
                return Some(());
            }
            compress(&mut self.words, &self.tail);
            self.used = 0;
        }
        let (blocks, tail) = input.as_chunks::<64>();
        for block in blocks {
            compress(&mut self.words, block);
        }
        self.tail[..tail.len()].copy_from_slice(tail);
        self.used = tail.len();
        Some(())
    }

    pub fn finish(mut self) -> Digest {
        self.tail[self.used..].fill(0);
        self.tail[self.used] = 0x80;
        if self.used >= 56 {
            compress(&mut self.words, &self.tail);
            self.tail.fill(0);
        }
        self.tail[56..].copy_from_slice(&(self.bytes * 8).to_be_bytes());
        compress(&mut self.words, &self.tail);
        let mut digest = [0; 32];
        for (out, word) in digest.chunks_exact_mut(4).zip(self.words) {
            out.copy_from_slice(&word.to_be_bytes());
        }
        digest
    }
}

fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (out, word) in w.iter_mut().zip(block.as_chunks::<4>().0) {
        *out = u32::from_be_bytes(*word);
    }
    for i in 16..64 {
        let a = w[i - 15];
        let b = w[i - 2];
        let s0 = a.rotate_right(7) ^ a.rotate_right(18) ^ (a >> 3);
        let s1 = b.rotate_right(17) ^ b.rotate_right(19) ^ (b >> 10);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let choice = (e & f) ^ (!e & g);
        let t1 = h.wrapping_add(s1).wrapping_add(choice).wrapping_add(K[i]).wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        [a, b, c, d, e, f, g, h] = [t1.wrapping_add(t2), a, b, c, d.wrapping_add(t1), e, f, g];
    }
    for (state_word, x) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *state_word = state_word.wrapping_add(x);
    }
}

/// SHA-256 одним вызовом. `None` только при входе за 64-битной границей
/// битовой длины (практически недостижимо для срезов в памяти).
pub fn sha256(data: &[u8]) -> Option<Digest> {
    let mut h = Sha256::new();
    h.update(data)?;
    Some(h.finish())
}

// --- SHA-384 (FIPS 180-4 §5.3.4, §6.5) ---
//
// SHA-512 с другим IV и усечением выхода до 48 байт; ядро общее с
// [`sha512`]. Длина в padding — 128-битная, поэтому в отличие от
// SHA-256 отказ по длине недостижим для срезов в памяти и API
// безусловный.

pub type Digest384 = [u8; 48];

const IV384: [u64; 8] = [
    0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
    0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4,
];

#[derive(Clone)]
pub struct Sha384 {
    inner: sha512::Sha512,
}

impl Sha384 {
    pub fn new() -> Self {
        Self { inner: sha512::Sha512::with_iv(IV384) }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    pub fn finish(self) -> Digest384 {
        self.inner.finish_truncated::<48>()
    }
}

impl Default for Sha384 {
    fn default() -> Self {
        Self::new()
    }
}

/// SHA-384 одним вызовом.
pub fn sha384(data: &[u8]) -> Digest384 {
    let mut h = Sha384::new();
    h.update(data);
    h.finish()
}

/// Сравнение без раннего выхода по содержимому (для тегов/MAC одинаковой
/// длины). Длина не секретна: при разной длине сразу `false`.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

// --- HMAC-SHA-256 (RFC 2104, векторы RFC 4231) ---

/// Потоковый HMAC-SHA-256: ключ любой длины (длиннее блока — хэшируется).
pub struct HmacSha256 {
    inner: Sha256,
    outer_pad: [u8; 64],
}

impl HmacSha256 {
    pub fn new(key: &[u8]) -> Self {
        let mut block = [0u8; 64];
        if key.len() > 64 {
            // Ключ длиннее блока заменяется его SHA-256 (RFC 2104 §2).
            if let Some(digest) = sha256(key) {
                block[..32].copy_from_slice(&digest);
            }
        } else {
            block[..key.len()].copy_from_slice(key);
        }
        let mut inner_pad = [0u8; 64];
        let mut outer_pad = [0u8; 64];
        for i in 0..64 {
            inner_pad[i] = block[i] ^ 0x36;
            outer_pad[i] = block[i] ^ 0x5c;
        }
        let mut inner = Sha256::new();
        let _ = inner.update(&inner_pad);
        Self { inner, outer_pad }
    }

    pub fn update(&mut self, data: &[u8]) -> Option<()> {
        self.inner.update(data)
    }

    pub fn finish(self) -> Digest {
        let inner_digest = self.inner.finish();
        let mut outer = Sha256::new();
        let _ = outer.update(&self.outer_pad);
        let _ = outer.update(&inner_digest);
        outer.finish()
    }
}

/// HMAC-SHA-256 одним вызовом.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Digest {
    let mut h = HmacSha256::new(key);
    let _ = h.update(data);
    h.finish()
}

// --- HKDF-SHA-256 (RFC 5869) ---

/// HKDF-Extract: `salt` отсутствует → 32 нулевых байта (RFC 5869 §2.2).
pub fn hkdf_extract(salt: Option<&[u8]>, ikm: &[u8]) -> Digest {
    match salt {
        Some(salt) => hmac_sha256(salt, ikm),
        None => hmac_sha256(&[0u8; 32], ikm),
    }
}

/// HKDF-Expand в `out`. `None`, если `out` длиннее 255*32 (RFC 5869 §2.3).
pub fn hkdf_expand(prk: &Digest, info: &[u8], out: &mut [u8]) -> Option<()> {
    if out.len() > 255 * 32 {
        return None;
    }
    let mut t = [0u8; 32];
    let mut filled = 0usize;
    let mut counter = 1u8;
    while filled < out.len() {
        let mut h = HmacSha256::new(prk);
        if counter > 1 {
            h.update(&t)?;
        }
        h.update(info)?;
        h.update(&[counter])?;
        t = h.finish();
        let take = (out.len() - filled).min(32);
        out[filled..filled + take].copy_from_slice(&t[..take]);
        filled += take;
        counter = counter.wrapping_add(1);
    }
    Some(())
}

/// HKDF целиком (extract+expand) в `out`.
pub fn hkdf(salt: Option<&[u8]>, ikm: &[u8], info: &[u8], out: &mut [u8]) -> Option<()> {
    hkdf_expand(&hkdf_extract(salt, ikm), info, out)
}

// --- ChaCha20-Poly1305 AEAD (RFC 8439) ---

fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

/// Один 64-байтовый блок ChaCha20 (RFC 8439 §2.3), счётчик 32 бита.
pub fn chacha20_block(key: &[u8; 32], nonce: &[u8; 12], counter: u32) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0..4].copy_from_slice(&[0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]);
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes([
            key[4 * i],
            key[4 * i + 1],
            key[4 * i + 2],
            key[4 * i + 3],
        ]);
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] = u32::from_le_bytes([
            nonce[4 * i],
            nonce[4 * i + 1],
            nonce[4 * i + 2],
            nonce[4 * i + 3],
        ]);
    }
    let mut w = state;
    for _ in 0..10 {
        quarter_round(&mut w, 0, 4, 8, 12);
        quarter_round(&mut w, 1, 5, 9, 13);
        quarter_round(&mut w, 2, 6, 10, 14);
        quarter_round(&mut w, 3, 7, 11, 15);
        quarter_round(&mut w, 0, 5, 10, 15);
        quarter_round(&mut w, 1, 6, 11, 12);
        quarter_round(&mut w, 2, 7, 8, 13);
        quarter_round(&mut w, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[4 * i..4 * i + 4].copy_from_slice(&w[i].wrapping_add(state[i]).to_le_bytes());
    }
    out
}

/// ChaCha20 XOR на месте со счётчика `initial_counter`. Вызывающий обязан
/// не переиспользовать пару (ключ, nonce) и не переполнять счётчик:
/// предел — 2^32 блоков на nonce, проверка на вызывающем (record layer).
pub fn chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], initial_counter: u32, data: &mut [u8]) {
    let mut counter = initial_counter;
    for chunk in data.chunks_mut(64) {
        let stream = chacha20_block(key, nonce, counter);
        counter = counter.wrapping_add(1);
        for (byte, s) in chunk.iter_mut().zip(stream) {
            *byte ^= s;
        }
    }
}

/// Потоковый Poly1305 (RFC 8439 §2.5) на 26-битных лимбах (radix 2^26):
/// без ветвлений по секрету, редукция по 2^130-5 на каждом блоке.
pub struct Poly1305 {
    r: [u64; 5],
    s: [u64; 4],
    acc: [u64; 5],
    pad: [u8; 16],
    buf: [u8; 16],
    buf_len: usize,
}

fn load26(bytes: &[u8; 16]) -> [u64; 5] {
    let t0 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as u64;
    let t1 = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as u64;
    let t2 = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as u64;
    let t3 = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as u64;
    [
        t0 & 0x3ff_ffff,
        ((t0 >> 26) | (t1 << 6)) & 0x3ff_ffff,
        ((t1 >> 20) | (t2 << 12)) & 0x3ff_ffff,
        ((t2 >> 14) | (t3 << 18)) & 0x3ff_ffff,
        (t3 >> 8) & 0x3ff_ffff,
    ]
}

/// Один проход переносов radix 2^26 (mod 2^130-5).
fn normalize26(mut acc: [u64; 5]) -> [u64; 5] {
    let mut c = acc[1] >> 26;
    acc[1] &= 0x3ff_ffff;
    acc[2] += c;
    c = acc[2] >> 26;
    acc[2] &= 0x3ff_ffff;
    acc[3] += c;
    c = acc[3] >> 26;
    acc[3] &= 0x3ff_ffff;
    acc[4] += c;
    c = acc[4] >> 26;
    acc[4] &= 0x3ff_ffff;
    acc[0] += c * 5;
    c = acc[0] >> 26;
    acc[0] &= 0x3ff_ffff;
    acc[1] += c;
    acc
}

impl Poly1305 {
    pub fn new(key: &[u8; 32]) -> Self {
        let mut r_bytes = [0u8; 16];
        r_bytes.copy_from_slice(&key[..16]);
        let mut r = load26(&r_bytes);
        // clamp r (RFC 8439 §2.5.2): r &= 0x0ffffffc0ffffffc0ffffffc0fffffff
        r[1] &= 0x3ff_ff03;
        r[2] &= 0x3ff_c0ff;
        r[3] &= 0x3f0_3fff;
        r[4] &= 0x00f_ffff;
        let mut pad = [0u8; 16];
        pad.copy_from_slice(&key[16..]);
        Self {
            r,
            s: [r[1] * 5, r[2] * 5, r[3] * 5, r[4] * 5],
            acc: [0; 5],
            pad,
            buf: [0; 16],
            buf_len: 0,
        }
    }

    fn process_block(&mut self, chunk: &[u8]) {
        debug_assert!(!chunk.is_empty() && chunk.len() <= 16);
        let mut block = [0u8; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        let mut n = load26(&block);
        // Прибавить 2^(8*len): бит за концом блока.
        if chunk.len() == 16 {
            n[4] += 1 << 24;
        } else {
            let bit = chunk.len() * 8;
            n[bit / 26] += 1u64 << (bit % 26);
        }
        let (r, s) = (self.r, self.s);
        let mut acc = self.acc;
        for i in 0..5 {
            acc[i] += n[i];
        }
        // acc = acc * r mod (2^130 - 5)
        let mut d = [0u64; 5];
        d[0] = acc[0] * r[0] + acc[1] * s[3] + acc[2] * s[2] + acc[3] * s[1] + acc[4] * s[0];
        d[1] = acc[0] * r[1] + acc[1] * r[0] + acc[2] * s[3] + acc[3] * s[2] + acc[4] * s[1];
        d[2] = acc[0] * r[2] + acc[1] * r[1] + acc[2] * r[0] + acc[3] * s[3] + acc[4] * s[2];
        d[3] = acc[0] * r[3] + acc[1] * r[2] + acc[2] * r[1] + acc[3] * r[0] + acc[4] * s[3];
        d[4] = acc[0] * r[4] + acc[1] * r[3] + acc[2] * r[2] + acc[3] * r[1] + acc[4] * r[0];
        // Частичная редукция переносов, чтобы лимбы не росли между блоками.
        let mut c = d[0] >> 26;
        acc[0] = d[0] & 0x3ff_ffff;
        d[1] += c;
        c = d[1] >> 26;
        acc[1] = d[1] & 0x3ff_ffff;
        d[2] += c;
        c = d[2] >> 26;
        acc[2] = d[2] & 0x3ff_ffff;
        d[3] += c;
        c = d[3] >> 26;
        acc[3] = d[3] & 0x3ff_ffff;
        d[4] += c;
        c = d[4] >> 26;
        acc[4] = d[4] & 0x3ff_ffff;
        acc[0] += c * 5;
        c = acc[0] >> 26;
        acc[0] &= 0x3ff_ffff;
        acc[1] += c;
        self.acc = acc;
    }

    pub fn update(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let take = (16 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 16 {
                let block = self.buf;
                self.process_block(&block);
                self.buf_len = 0;
            }
        }
        let (blocks, tail) = data.as_chunks::<16>();
        for block in blocks {
            self.process_block(block);
        }
        self.buf[..tail.len()].copy_from_slice(tail);
        self.buf_len = tail.len();
    }

    pub fn finish(mut self) -> [u8; 16] {
        if self.buf_len > 0 {
            let (buf, len) = (self.buf, self.buf_len);
            self.process_block(&buf[..len]);
        }
        let mut acc = self.acc;
        // Полная нормализация acc (два прохода: второй убирает избыток,
        // который первый вносит в acc[1] из acc[0]).
        for _ in 0..2 {
            acc = normalize26(acc);
        }
        let mut c;
        // g = acc + 5 - 2^130; выбрать g, если acc >= p, иначе acc
        // (маска из заёма, без ветвления по секрету).
        let mut g = [0u64; 5];
        c = acc[0] + 5;
        g[0] = c & 0x3ff_ffff;
        c >>= 26;
        c += acc[1];
        g[1] = c & 0x3ff_ffff;
        c >>= 26;
        c += acc[2];
        g[2] = c & 0x3ff_ffff;
        c >>= 26;
        c += acc[3];
        g[3] = c & 0x3ff_ffff;
        c >>= 26;
        g[4] = acc[4].wrapping_add(c).wrapping_sub(1 << 26);
        let borrow = g[4] >> 63; // 1, если acc < p
        let mask_g = borrow.wrapping_sub(1); // acc>=p: все биты; иначе 0
        let mask_acc = !mask_g;
        for i in 0..5 {
            acc[i] = (acc[i] & mask_acc) | (g[i] & mask_g);
        }
        // Сериализация acc mod 2^128 + pad, mod 2^128.
        // Каждое слово — ровно 32 бита значения (старшие биты лимбов
        // попадут в следующее слово через его сдвиг, не через перенос).
        let f = [
            (acc[0] | (acc[1] << 26)) as u32 as u64,
            ((acc[1] >> 6) | (acc[2] << 20)) as u32 as u64,
            ((acc[2] >> 12) | (acc[3] << 14)) as u32 as u64,
            ((acc[3] >> 18) | (acc[4] << 8)) as u32 as u64,
        ];
        let mut tag = [0u8; 16];
        let mut carry = 0u64;
        for (i, word) in f.iter().enumerate() {
            let pad = u32::from_le_bytes([
                self.pad[4 * i],
                self.pad[4 * i + 1],
                self.pad[4 * i + 2],
                self.pad[4 * i + 3],
            ]) as u64;
            let sum = word + pad + carry;
            tag[4 * i..4 * i + 4].copy_from_slice(&(sum as u32).to_le_bytes());
            carry = sum >> 32;
        }
        tag
    }
}

/// Poly1305 MAC одним вызовом.
pub fn poly1305_mac(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut mac = Poly1305::new(key);
    mac.update(msg);
    mac.finish()
}

fn aead_tag(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    // Одноразовый ключ Poly1305 — первые 32 байта блока со счётчиком 0.
    let block = chacha20_block(key, nonce, 0);
    let mut poly_key = [0u8; 32];
    poly_key.copy_from_slice(&block[..32]);
    let mut mac = Poly1305::new(&poly_key);
    // aad || pad16(aad) || ciphertext || pad16(ct) || len(aad) || len(ct),
    // длины u64 LE (RFC 8439 §2.8).
    mac.update(aad);
    mac.update(&[0u8; 15][..(16 - aad.len() % 16) % 16]);
    mac.update(ciphertext);
    mac.update(&[0u8; 15][..(16 - ciphertext.len() % 16) % 16]);
    mac.update(&(aad.len() as u64).to_le_bytes());
    mac.update(&(ciphertext.len() as u64).to_le_bytes());
    mac.finish()
}

/// AEAD-шифрование на месте (RFC 8439 §2.8): `buf` — открытый текст,
/// после вызова — шифртекст; возвращает тег. Пара (ключ, nonce) не должна
/// повторяться — это обязанность вызывающего (record layer, 16.5.6).
pub fn chacha20_poly1305_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
) -> [u8; 16] {
    chacha20_xor(key, nonce, 1, buf);
    aead_tag(key, nonce, aad, buf)
}

/// AEAD-расшифрование на месте: тег проверяется constant-time ДО
/// расшифрования; при несовпадении `buf` не трогается и возвращается
/// `false` — непроверенный открытый текст вызывающему не выдаётся.
pub fn chacha20_poly1305_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; 16],
) -> bool {
    if !ct_eq(&aead_tag(key, nonce, aad, buf), tag) {
        return false;
    }
    chacha20_xor(key, nonce, 1, buf);
    true
}

// --- X25519 (RFC 7748) ---
//
// Поле GF(2^255-19), radix 2^51, 5 лимбов u64, произведения на u128.
// Montgomery ladder с constant-time обменами по битам скаляра. Скаляр
// clamp-ится внутри (RFC 7748 §5), старший бит u-координаты маскируется.
// Результат all-zero (малый порядок точки / contributory-провал)
// возвращается как `None` — вызывающий обязан прервать handshake.

type Fe = [u64; 5];
const FE_MASK: u64 = (1 << 51) - 1;

fn fe_carry(mut h: Fe) -> Fe {
    // Два прохода переноса: после первого лимбы < 2^52, после второго
    // почти нормализованы (допустим небольшой избыток — арифметика ниже
    // на него рассчитана, финальная сериализация нормализует полностью).
    for _ in 0..2 {
        let mut c = h[0] >> 51;
        h[0] &= FE_MASK;
        h[1] += c;
        c = h[1] >> 51;
        h[1] &= FE_MASK;
        h[2] += c;
        c = h[2] >> 51;
        h[2] &= FE_MASK;
        h[3] += c;
        c = h[3] >> 51;
        h[3] &= FE_MASK;
        h[4] += c;
        c = h[4] >> 51;
        h[4] &= FE_MASK;
        h[0] += c * 19;
    }
    h
}

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let mut out = [0u64; 5];
    for i in 0..5 {
        out[i] = a[i] + b[i];
    }
    fe_carry(out)
}

/// a - b + 4p (чтобы не уходить в отрицательные при нормализованных
/// входах с лимбами около 2^51): 4p в radix 2^51.
fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    const FOUR_P: Fe = [
        4 * ((1 << 51) - 19),
        4 * FE_MASK,
        4 * FE_MASK,
        4 * FE_MASK,
        4 * FE_MASK,
    ];
    let mut out = [0u64; 5];
    for i in 0..5 {
        out[i] = a[i] + FOUR_P[i] - b[i];
    }
    fe_carry(out)
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let b19 = [b[1] * 19, b[2] * 19, b[3] * 19, b[4] * 19];
    let mut s = [0u128; 5];
    s[0] = a[0] as u128 * b[0] as u128
        + a[1] as u128 * b19[3] as u128
        + a[2] as u128 * b19[2] as u128
        + a[3] as u128 * b19[1] as u128
        + a[4] as u128 * b19[0] as u128;
    s[1] = a[0] as u128 * b[1] as u128
        + a[1] as u128 * b[0] as u128
        + a[2] as u128 * b19[3] as u128
        + a[3] as u128 * b19[2] as u128
        + a[4] as u128 * b19[1] as u128;
    s[2] = a[0] as u128 * b[2] as u128
        + a[1] as u128 * b[1] as u128
        + a[2] as u128 * b[0] as u128
        + a[3] as u128 * b19[3] as u128
        + a[4] as u128 * b19[2] as u128;
    s[3] = a[0] as u128 * b[3] as u128
        + a[1] as u128 * b[2] as u128
        + a[2] as u128 * b[1] as u128
        + a[3] as u128 * b[0] as u128
        + a[4] as u128 * b19[3] as u128;
    s[4] = a[0] as u128 * b[4] as u128
        + a[1] as u128 * b[3] as u128
        + a[2] as u128 * b[2] as u128
        + a[3] as u128 * b[1] as u128
        + a[4] as u128 * b[0] as u128;
    // Перенос из u128 в лимбы.
    let mut h = [0u64; 5];
    let mut c = (s[0] >> 51) as u64;
    h[0] = (s[0] as u64) & FE_MASK;
    s[1] += c as u128;
    c = (s[1] >> 51) as u64;
    h[1] = (s[1] as u64) & FE_MASK;
    s[2] += c as u128;
    c = (s[2] >> 51) as u64;
    h[2] = (s[2] as u64) & FE_MASK;
    s[3] += c as u128;
    c = (s[3] >> 51) as u64;
    h[3] = (s[3] as u64) & FE_MASK;
    s[4] += c as u128;
    c = (s[4] >> 51) as u64;
    h[4] = (s[4] as u64) & FE_MASK;
    h[0] += c * 19;
    fe_carry(h)
}

fn fe_sq(a: &Fe) -> Fe {
    fe_mul(a, a)
}

/// Умножение на малую константу (a24 = 121665 для Curve25519).
fn fe_mul_small(a: &Fe, m: u64) -> Fe {
    let mut h = [0u64; 5];
    let mut carry = 0u128;
    for i in 0..5 {
        let v = a[i] as u128 * m as u128 + carry;
        h[i] = (v as u64) & FE_MASK;
        carry = v >> 51;
    }
    h[0] += (carry as u64) * 19;
    fe_carry(h)
}

/// Constant-time обмен a<->b при swap=1 (swap только 0/1).
fn fe_cswap(a: &mut Fe, b: &mut Fe, swap: u64) {
    let mask = swap.wrapping_neg();
    for i in 0..5 {
        let t = mask & (a[i] ^ b[i]);
        a[i] ^= t;
        b[i] ^= t;
    }
}

/// a^(p-2) — обратный элемент, цепочка квадратов/умножений по битам
/// p-2 = 2^255-21 (все биты 254..=5 и 3,1,0 установлены... точнее:
/// 2^255-21 = биты 254..=5 =1, биты 4..=0 = 01011). Фиксированная
/// последовательность, без ветвлений по значению.
fn fe_invert(a: &Fe) -> Fe {
    let mut result: Fe = [1, 0, 0, 0, 0];
    // Идём от старшего бита 254 к 0: result = result^2; если бит — *a.
    for i in (0..=254i32).rev() {
        result = fe_sq(&result);
        let bit = if i >= 5 {
            1
        } else {
            (0b0_1011u32 >> i) & 1
        };
        if bit == 1 {
            result = fe_mul(&result, a);
        }
    }
    result
}

fn fe_from_bytes(bytes: &[u8; 32]) -> Fe {
    let load = |offset: usize| -> u64 {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&bytes[offset..offset + 8]);
        u64::from_le_bytes(buf)
    };
    let t0 = load(0);
    let t1 = load(8);
    let t2 = load(16);
    let t3 = load(24);
    [
        t0 & FE_MASK,
        ((t0 >> 51) | (t1 << 13)) & FE_MASK,
        ((t1 >> 38) | (t2 << 26)) & FE_MASK,
        ((t2 >> 25) | (t3 << 39)) & FE_MASK,
        (t3 >> 12) & FE_MASK,
    ]
}

/// Полная нормализация и сериализация mod p (выбор между h и h-p маской).
fn fe_to_bytes(h: &Fe) -> [u8; 32] {
    let mut h = fe_carry(*h);
    // Ещё переносы до лимбов < 2^51 (кроме возможного h[0] избытка).
    for _ in 0..3 {
        h = fe_carry(h);
    }
    // g = h - p; если h >= p, берём g.
    // p = [2^51-19, 2^51-1, 2^51-1, 2^51-1, 2^51-1]
    let p: Fe = [(1 << 51) - 19, FE_MASK, FE_MASK, FE_MASK, FE_MASK];
    let mut g = [0u64; 5];
    let mut borrow = 0u64;
    for i in 0..5 {
        let (v, b1) = h[i].overflowing_sub(p[i]);
        let (v, b2) = v.overflowing_sub(borrow);
        g[i] = v;
        borrow = (b1 || b2) as u64;
    }
    let mask_g = borrow.wrapping_sub(1); // h>=p: все биты
    let mask_h = !mask_g;
    for i in 0..5 {
        h[i] = (h[i] & mask_h) | (g[i] & mask_g);
    }
    // Упаковать radix 2^51 в 32 байта LE.
    let mut out = [0u8; 32];
    let words = [
        h[0] | (h[1] << 51),
        (h[1] >> 13) | (h[2] << 38),
        (h[2] >> 26) | (h[3] << 25),
        (h[3] >> 39) | (h[4] << 12),
    ];
    for (i, w) in words.iter().enumerate() {
        out[8 * i..8 * i + 8].copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// X25519(scalar, u): clamp скаляра и маскирование старшего бита u внутри.
/// `None`, если результат all-zero (точка малого порядка) — handshake
/// обязан прерваться (RFC 7748 §6.1, contributory behavior).
pub fn x25519(scalar: &[u8; 32], u: &[u8; 32]) -> Option<[u8; 32]> {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    let mut u_bytes = *u;
    u_bytes[31] &= 127;
    let x1 = fe_from_bytes(&u_bytes);
    let mut x2: Fe = [1, 0, 0, 0, 0];
    let mut z2: Fe = [0, 0, 0, 0, 0];
    let mut x3 = x1;
    let mut z3: Fe = [1, 0, 0, 0, 0];
    let mut swap = 0u64;
    for t in (0..=254i32).rev() {
        let bit = ((k[(t / 8) as usize] >> (t % 8)) & 1) as u64;
        swap ^= bit;
        fe_cswap(&mut x2, &mut x3, swap);
        fe_cswap(&mut z2, &mut z3, swap);
        swap = bit;
        let a = fe_add(&x2, &z2);
        let aa = fe_sq(&a);
        let b = fe_sub(&x2, &z2);
        let bb = fe_sq(&b);
        let e = fe_sub(&aa, &bb);
        let c = fe_add(&x3, &z3);
        let d = fe_sub(&x3, &z3);
        let da = fe_mul(&d, &a);
        let cb = fe_mul(&c, &b);
        let da_plus_cb = fe_add(&da, &cb);
        let da_minus_cb = fe_sub(&da, &cb);
        x3 = fe_sq(&da_plus_cb);
        z3 = fe_mul(&x1, &fe_sq(&da_minus_cb));
        x2 = fe_mul(&aa, &bb);
        z2 = fe_mul(&e, &fe_add(&aa, &fe_mul_small(&e, 121665)));
    }
    fe_cswap(&mut x2, &mut x3, swap);
    fe_cswap(&mut z2, &mut z3, swap);
    let result = fe_mul(&x2, &fe_invert(&z2));
    let bytes = fe_to_bytes(&result);
    if ct_eq(&bytes, &[0u8; 32]) {
        None
    } else {
        Some(bytes)
    }
}

/// Базовая точка Curve25519 (u = 9): публичный ключ из секретного скаляра.
pub const X25519_BASEPOINT: [u8; 32] = [
    9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0,
];

/// Публичный ключ X25519 из секретного скаляра (скаляр должен быть из
/// CSPRNG; здесь случайности нет и не генерируется).
pub fn x25519_public(secret: &[u8; 32]) -> Option<[u8; 32]> {
    x25519(secret, &X25519_BASEPOINT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex<const N: usize>(s: &str) -> [u8; N] {
        assert_eq!(s.len(), N * 2);
        let mut out = [0u8; N];
        for i in 0..N {
            out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    // FIPS 180-4 / NIST CAVP примеры SHA-256.
    #[test]
    fn sha256_fips_vectors() {
        assert_eq!(
            sha256(b"").unwrap(),
            hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
        assert_eq!(
            sha256(b"abc").unwrap(),
            hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        // 56 байт: граница padding (второй блок только под длину).
        assert_eq!(
            sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").unwrap(),
            hex("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
        );
        // Потоковая подача по байту даёт тот же дайджест.
        let mut h = Sha256::new();
        for byte in b"abc" {
            h.update(&[*byte]).unwrap();
        }
        assert_eq!(h.finish(), sha256(b"abc").unwrap());
    }

    // FIPS 180-4 примеры SHA-384 (пустой, "abc", 112-байтовый) плюс
    // границы padding блока 128 байт, сверенные с OpenSSL 3.0.
    #[test]
    fn sha384_fips_vectors() {
        assert_eq!(
            sha384(b""),
            hex("38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b")
        );
        assert_eq!(
            sha384(b"abc"),
            hex("cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7")
        );
        // 112 байт: padding не влезает в блок (граница 112 для SHA-512-семейства).
        assert_eq!(
            sha384(b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"),
            hex("09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039")
        );
        // 111/112/128 одинаковых байт: обе стороны границы и полный блок.
        assert_eq!(
            sha384(&[b'a'; 111]),
            hex("3c37955051cb5c3026f94d551d5b5e2ac38d572ae4e07172085fed81f8466b8f90dc23a8ffcdea0b8d8e58e8fdacc80a")
        );
        assert_eq!(
            sha384(&[b'a'; 112]),
            hex("187d4e07cb306103c69967bf544d0dfbe9042577599c73c330abc0cb64c61236d5ed565ee19119d8c31779a38f791fcd")
        );
        assert_eq!(
            sha384(&[b'a'; 128]),
            hex("edb12730a366098b3b2beac75a3bef1b0969b15c48e2163c23d96994f8d1bef760c7e27f3c464d3829f56c0d53808b0b")
        );
        // Потоковая подача частями даёт тот же дайджест; SHA-384 не
        // равен усечённому SHA-512 того же входа (другой IV).
        let mut h = Sha384::new();
        for chunk in [b"ab".as_slice(), b"c".as_slice()] {
            h.update(chunk);
        }
        assert_eq!(h.finish(), sha384(b"abc"));
        assert_ne!(&sha384(b"abc")[..], &sha512::sha512(&[b"abc"])[..48]);
    }

    // RFC 4231, случаи 1, 2, 3, 6 (ключ длиннее блока).
    #[test]
    fn hmac_rfc4231_vectors() {
        assert_eq!(
            hmac_sha256(&[0x0b; 20], b"Hi There"),
            hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
        );
        assert_eq!(
            hmac_sha256(b"Jefe", b"what do ya want for nothing?"),
            hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
        );
        assert_eq!(
            hmac_sha256(&[0xaa; 20], &[0xdd; 50]),
            hex("773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe")
        );
        assert_eq!(
            hmac_sha256(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            ),
            hex("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")
        );
    }

    // RFC 5869, случаи 1 и 3 (SHA-256).
    #[test]
    fn hkdf_rfc5869_vectors() {
        let ikm = [0x0b; 22];
        let salt = hex::<13>("000102030405060708090a0b0c");
        let info = hex::<10>("f0f1f2f3f4f5f6f7f8f9");
        assert_eq!(
            hkdf_extract(Some(&salt), &ikm),
            hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
        );
        let mut okm = [0u8; 42];
        hkdf(Some(&salt), &ikm, &info, &mut okm).unwrap();
        assert_eq!(
            okm,
            hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
        );
        // Случай 3: без salt и info.
        assert_eq!(
            hkdf_extract(None, &ikm),
            hex("19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04")
        );
        let mut okm3 = [0u8; 42];
        hkdf(None, &ikm, b"", &mut okm3).unwrap();
        assert_eq!(
            okm3,
            hex("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8")
        );
        // Предел expand: 255*32 допустимо, больше — отказ.
        let mut max = [0u8; 255 * 32];
        assert!(hkdf_expand(&[0u8; 32], b"", &mut max).is_some());
        let mut too_big = [0u8; 255 * 32 + 1];
        assert!(hkdf_expand(&[0u8; 32], b"", &mut too_big).is_none());
    }

    // RFC 8439 §2.3.2 (блок), §2.5.2 (Poly1305), §2.8.2 (AEAD).
    #[test]
    fn chacha20_poly1305_rfc8439_vectors() {
        let mut key = [0u8; 32];
        for (i, byte) in key.iter_mut().enumerate() {
            *byte = i as u8;
        }
        let nonce = hex::<12>("000000090000004a00000000");
        assert_eq!(
            chacha20_block(&key, &nonce, 1),
            hex("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e\
                 d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e")
        );
        let poly_key = hex::<32>("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
        assert_eq!(
            poly1305_mac(&poly_key, b"Cryptographic Forum Research Group"),
            hex("a8061dc1305136c6c22b8baf0c0127a9")
        );
        // Потоковая подача частями не меняет MAC.
        let mut mac = Poly1305::new(&poly_key);
        mac.update(b"Cryptographic ");
        mac.update(b"Forum Research Group");
        assert_eq!(mac.finish(), hex("a8061dc1305136c6c22b8baf0c0127a9"));

        let aead_key = hex::<32>("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let aead_nonce = hex::<12>("070000004041424344454647");
        let aad = hex::<12>("50515253c0c1c2c3c4c5c6c7");
        let plaintext: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let mut buf = [0u8; 114];
        buf.copy_from_slice(plaintext);
        let tag = chacha20_poly1305_encrypt(&aead_key, &aead_nonce, &aad, &mut buf);
        assert_eq!(
            buf,
            hex("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
                 3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3\
                 692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7\
                 bc3ff4def08e4b7a9de576d26586cec64b6116")
        );
        assert_eq!(tag, hex("1ae10b594f09e26a7e902ecbd0600691"));
        // Обратный ход восстанавливает текст.
        assert!(chacha20_poly1305_decrypt(
            &aead_key, &aead_nonce, &aad, &mut buf, &tag
        ));
        assert_eq!(&buf, plaintext);
    }

    #[test]
    fn aead_rejects_tampering_without_releasing_plaintext() {
        let key = [7u8; 32];
        let nonce = [3u8; 12];
        let mut buf = *b"secret payload";
        let tag = chacha20_poly1305_encrypt(&key, &nonce, b"aad", &mut buf);
        let ciphertext = buf;
        // Подмена шифртекста, AAD и тега — всё отказ, буфер не тронут.
        buf[0] ^= 1;
        let tampered = buf;
        assert!(!chacha20_poly1305_decrypt(&key, &nonce, b"aad", &mut buf, &tag));
        assert_eq!(buf, tampered);
        buf = ciphertext;
        assert!(!chacha20_poly1305_decrypt(&key, &nonce, b"bad", &mut buf, &tag));
        assert_eq!(buf, ciphertext);
        let mut bad_tag = tag;
        bad_tag[15] ^= 1;
        assert!(!chacha20_poly1305_decrypt(
            &key, &nonce, b"aad", &mut buf, &bad_tag
        ));
        assert_eq!(buf, ciphertext);
        // Пустой открытый текст и пустой AAD допустимы.
        let mut empty: [u8; 0] = [];
        let tag = chacha20_poly1305_encrypt(&key, &nonce, b"", &mut empty);
        assert!(chacha20_poly1305_decrypt(&key, &nonce, b"", &mut empty, &tag));
    }

    // RFC 7748 §5.2 (два вектора), §6.1 (публичный ключ Алисы), итерации.
    #[test]
    fn x25519_rfc7748_vectors() {
        assert_eq!(
            x25519(
                &hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
                &hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
            ),
            Some(hex(
                "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
            ))
        );
        assert_eq!(
            x25519(
                &hex("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca487b95e8d7a05"),
                &hex("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493")
            ),
            Some(hex(
                "31dee9a03bcb60b6d078c351df22d03482f1e1333d7989728413dfba909ce529"
            ))
        );
        let alice_secret =
            hex::<32>("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        assert_eq!(
            x25519_public(&alice_secret),
            Some(hex(
                "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
            ))
        );
        // Итерационный вектор RFC 7748 §5.2: 1 и 1000 применений.
        let mut k = X25519_BASEPOINT;
        let mut u = X25519_BASEPOINT;
        for i in 0..1000 {
            let next = x25519(&k, &u).unwrap();
            u = k;
            k = next;
            if i == 0 {
                assert_eq!(
                    k,
                    hex("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")
                );
            }
        }
        assert_eq!(
            k,
            hex("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51")
        );
    }

    #[test]
    fn x25519_dh_symmetry_and_small_order_rejection() {
        let a_secret = [0x11u8; 32];
        let b_secret = [0x42u8; 32];
        let a_public = x25519_public(&a_secret).unwrap();
        let b_public = x25519_public(&b_secret).unwrap();
        assert_eq!(
            x25519(&a_secret, &b_public),
            x25519(&b_secret, &a_public)
        );
        // Точки малого порядка дают all-zero → отказ, не «общий секрет».
        assert_eq!(x25519(&a_secret, &[0u8; 32]), None);
        let mut one = [0u8; 32];
        one[0] = 1;
        assert_eq!(x25519(&a_secret, &one), None);
    }

    #[test]
    fn ct_eq_basics() {
        assert!(ct_eq(b"", b""));
        assert!(ct_eq(&[1, 2, 3], &[1, 2, 3]));
        assert!(!ct_eq(&[1, 2, 3], &[1, 2, 4]));
        assert!(!ct_eq(&[1, 2], &[1, 2, 3]));
    }
}
