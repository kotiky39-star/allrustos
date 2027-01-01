//! WP16.5.5+16.5.6: TLS 1.3 клиентский handshake (RFC 8446) и record
//! layer, узкий профиль, без живой сети и без хранилища корней.
//!
//! Профиль (расширение — только явным решением, не fallback-ом):
//! только TLS 1.3, только `TLS_CHACHA20_POLY1305_SHA256` (0x1303),
//! только x25519 key_share, SNI, ALPN `http/1.1`, signature_algorithms
//! по возможностям 16.5.2: ed25519 (0x0807), ecdsa_secp256r1_sha256
//! (0x0403), ecdsa_secp384r1_sha384 (0x0503), rsa_pss_rsae_sha256
//! (0x0804, соль = длина хеша по RFC 8446 §4.2.3). Отдельного
//! signature_algorithms_cert нет: по RFC 8446 §4.2.3 тот же список
//! действует и для подписей цепочки. `rsa_pkcs1_*` в CertificateVerify
//! TLS 1.3 запрещён, поэтому не предлагается. Без 0-RTT, без PSK/resumption (NewSessionTicket
//! принимается и игнорируется), без клиентских сертификатов
//! (CertificateRequest — отказ).
//!
//! HelloRetryRequest обрабатывается, а не отклоняется: один повторный
//! ClientHello с новым x25519 key_share и cookie, если сервер её дал;
//! transcript заменяется на message_hash по RFC 8446 §4.4.1. Если HRR
//! просит другую группу — отказ (других групп в профиле нет). Второй
//! HRR — отказ.
//!
//! Проверка цепочки X.509 — трейт [`CertValidator`]; рабочая
//! реализация [`X509Validator`] поверх `abi::x509` (16.5.3): DER
//! цепочка + имя + время + хранилище корней параметром -> ok/err и
//! публичный ключ листа для CertificateVerify; прикладные данные не
//! отдаются и не принимаются до ok. Чего здесь НЕТ и что приходит
//! параметрами (16.5.4, решения Максима): сами корни (в код не
//! встраиваются), случайность — [`RandomSource`] вызывающего, отсутствие или
//! отказ источника — [`Error::NoRandom`], своей генерации нет;
//! доверенное время — `Config::now_unix`, `None` —
//! [`Error::NoTrustedTime`] до отправки ClientHello. Корней и
//! доверенного времени в ОС пока нет (энтропия — WP16.5.8a,
//! getrandom), модуль их не имитирует.
//!
//! Транспорт — абстракция [`Transport`] над байтовым потоком с
//! дедлайном-параметром (абсолютные монотонные мс; часы и соблюдение
//! дедлайна — на транспорте, ядро часов не имеет). Стык с userland
//! `net.rs` — `userland::tls13::TcpTransport` поверх `TcpStream`+poll.
//!
//! Record layer: фрагментация исходящих прикладных данных по
//! [`MAX_PLAINTEXT`], реассемблирование handshake-сообщений из
//! нескольких записей и нескольких сообщений в одной записи, AEAD
//! nonce = IV xor seq (RFC 8446 §5.3), лимиты размеров записей,
//! переполнение seq — отказ, а не wrap. Alert-ы: close_notify
//! отправляется в [`Client::close`], принятый close_notify — чистое
//! закрытие (`read_app` -> `Ok(0)`), fatal alert — ошибка без выдачи
//! данных; EOF без close_notify — [`Error::UnexpectedEof`] (защита от
//! truncation). KeyUpdate принимается с ротацией ключей (RFC 8446
//! §4.6.3), включая ответный при update_requested.
//!
//! Память: без alloc, фиксированные буферы внутри [`Client`]
//! (~85 КиБ: запись, исходящая запись, handshake-рейс до
//! [`MAX_HANDSHAKE_FLIGHT`]). Вызывающий обязан держать `Client` не на
//! маленьком стеке (Box/static). Секреты не зануляются автоматически
//! (как и в `abi::crypto`): не логировать, затирать при необходимости
//! самому. Аудита нет.

use crate::crypto::{
    chacha20_poly1305_decrypt, chacha20_poly1305_encrypt, ct_eq, ecdsa_p256_sha256_verify_der,
    ecdsa_p384_sha384_verify_der, ed25519_verify, hkdf_expand, hkdf_extract, hmac_sha256,
    rsa_pss_sha256_verify, sha256, x25519, x25519_public, Digest, Sha256,
};

/// Максимум открытого текста одной записи (RFC 8446 §5.1: 2^14).
pub const MAX_PLAINTEXT: usize = 16384;
/// Максимум шифртекста одной записи (2^14 + 256).
pub const MAX_CIPHERTEXT: usize = MAX_PLAINTEXT + 256;
const MAX_RECORD: usize = 5 + MAX_CIPHERTEXT;
/// Потолок суммарного серверного handshake-рейса (EE+Cert+CV+Finished).
/// Цепочка RSA 4096 с промежуточными обычно < 16 КиБ; больше — отказ.
pub const MAX_HANDSHAKE_FLIGHT: usize = 49152;
/// Потолок числа сертификатов в цепочке.
pub const MAX_CHAIN: usize = 8;

const CT_CHANGE_CIPHER_SPEC: u8 = 20;
const CT_ALERT: u8 = 21;
const CT_HANDSHAKE: u8 = 22;
const CT_APPLICATION_DATA: u8 = 23;

const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;
const HS_NEW_SESSION_TICKET: u8 = 4;
const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
const HS_CERTIFICATE: u8 = 11;
const HS_CERTIFICATE_VERIFY: u8 = 15;
const HS_FINISHED: u8 = 20;
const HS_KEY_UPDATE: u8 = 24;
const HS_MESSAGE_HASH: u8 = 254;

const CIPHER_CHACHA20_POLY1305_SHA256: u16 = 0x1303;
const GROUP_X25519: u16 = 0x001d;
const SIG_ED25519: u16 = 0x0807;
const SIG_ECDSA_P256_SHA256: u16 = 0x0403;
const SIG_ECDSA_P384_SHA384: u16 = 0x0503;
const SIG_RSA_PSS_RSAE_SHA256: u16 = 0x0804;

/// Ошибки TLS-клиента. `Handshake`/`Unsupported` несут короткую
/// статическую причину для диагностики; секретов в них нет.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Источник случайности не дан или отказал (16.5.4).
    NoRandom,
    /// Доверенное время не дано (16.5.4): проверка сроков невозможна.
    NoTrustedTime,
    /// Имя сервера не проходит проверку LDH для SNI.
    InvalidName,
    /// Транспорт вернул ошибку ввода-вывода.
    Transport,
    /// Дедлайн истёк (соблюдение — на транспорте).
    Timeout,
    /// EOF посреди записи/handshake или без close_notify.
    UnexpectedEof,
    /// Принят fatal alert с этим кодом; данные не выдавались.
    Alert(u8),
    /// Битый заголовок/размер записи.
    BadRecord,
    /// AEAD-тег не сошёлся (включая replay: seq другой — nonce другой).
    Decrypt,
    /// Нарушение handshake-протокола.
    Handshake(&'static str),
    /// Вне узкого профиля (группа, suite, версия, клиентский серт).
    Unsupported(&'static str),
    /// Валидатор цепочки отклонил сертификаты/имя/время.
    CertificateRejected,
    /// Подпись CertificateVerify не сошлась.
    CertificateVerify,
    /// Finished сервера не сошёлся с transcript.
    FinishedMismatch,
    /// seq исчерпан: отказ вместо повторного nonce.
    SeqOverflow,
    /// Сообщение/рейс больше лимита профиля.
    TooLarge,
}

/// Байтовый поток с дедлайном. `deadline_ms` — абсолютный момент на
/// монотонных часах вызывающего; транспорт обязан вернуть
/// [`Error::Timeout`], не дождавшись данных к сроку. `read` возвращает
/// `Ok(0)` только на EOF; короткие чтения допустимы.
pub trait Transport {
    fn read(&mut self, buf: &mut [u8], deadline_ms: u64) -> Result<usize, Error>;
    fn write_all(&mut self, buf: &[u8], deadline_ms: u64) -> Result<(), Error>;
}

/// Источник случайности вызывающего (CSPRNG 16.5.4, когда появится).
/// `false` — энтропии нет: handshake прерывается, замены нет.
pub trait RandomSource {
    fn fill(&mut self, buf: &mut [u8]) -> bool;
}

/// Публичный ключ листа, который валидатор извлёк из цепочки: нужен
/// для проверки CertificateVerify.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeafKey {
    Ed25519([u8; 32]),
    /// Несжатая точка P-256 `04||X||Y`.
    EcdsaP256([u8; 65]),
    /// Несжатая точка P-384 `04||X||Y`.
    EcdsaP384([u8; 97]),
    Rsa {
        modulus: [u8; 512],
        modulus_len: u16,
        exponent: [u8; 8],
        exponent_len: u8,
    },
}

impl LeafKey {
    /// RSA-ключ из big-endian модуля (2048–4096 бит) и экспоненты.
    pub fn rsa(modulus: &[u8], exponent: &[u8]) -> Option<Self> {
        if modulus.is_empty() || modulus.len() > 512 || exponent.is_empty() || exponent.len() > 8 {
            return None;
        }
        let mut m = [0u8; 512];
        m[..modulus.len()].copy_from_slice(modulus);
        let mut e = [0u8; 8];
        e[..exponent.len()].copy_from_slice(exponent);
        Some(Self::Rsa {
            modulus: m,
            modulus_len: modulus.len() as u16,
            exponent: e,
            exponent_len: exponent.len() as u8,
        })
    }
}

/// Проверка цепочки: DER-сертификаты leaf->...->(корень), имя
/// сервера и доверенное время. `Err(())` — любое недоверие:
/// handshake прерывается до прикладных данных. Реализация обязана
/// проверять подписи, сроки, имя (SAN), CA-флаги и корень из своего
/// хранилища; этот модуль ей доверяет результат и ключ листа.
/// Рабочая реализация — [`X509Validator`].
pub trait CertValidator {
    fn validate(
        &self,
        chain_der: &[&[u8]],
        server_name: &str,
        now_unix: i64,
    ) -> Result<LeafKey, ()>;
}

/// Реальный валидатор цепочки на `abi::x509` (16.5.3): подписи,
/// сроки по доверенному времени, имя по SAN, CA/pathLen/KU/EKU и
/// построение пути к якорю. Хранилище корней — параметр: срез
/// DER-сертификатов якорей, который даёт вызывающий; источник
/// корней — решение Максима в 16.5.4, корней в коде нет. Пустое
/// хранилище, пустая цепочка и неположительное время — отказ.
#[derive(Clone, Copy, Debug)]
pub struct X509Validator<'a> {
    roots: Roots<'a>,
}

/// Источник якорей валидатора: срез DER (тесты/вызывающий) или
/// проверенный бандл корней WP16.5.4.
#[derive(Clone, Copy, Debug)]
enum Roots<'a> {
    Slice(&'a [&'a [u8]]),
    Bundle(&'a crate::trust::RootBundle<'a>),
}

impl<'a> X509Validator<'a> {
    pub fn new(roots: &'a [&'a [u8]]) -> Self {
        Self { roots: Roots::Slice(roots) }
    }
    /// Валидатор поверх проверенного бандла корней (16.5.4): формат,
    /// отпечатки и самоподписанность CA уже проверены парсером бандла;
    /// срок бандла и доверенность времени проверяет гейт
    /// `trust::authorize` до handshake.
    pub fn from_bundle(bundle: &'a crate::trust::RootBundle<'a>) -> Self {
        Self { roots: Roots::Bundle(bundle) }
    }
}

impl CertValidator for X509Validator<'_> {
    fn validate(
        &self,
        chain_der: &[&[u8]],
        server_name: &str,
        now_unix: i64,
    ) -> Result<LeafKey, ()> {
        let (leaf, intermediates) = chain_der.split_first().ok_or(())?;
        let validated = match self.roots {
            Roots::Slice(roots) => crate::x509::validate(
                leaf,
                intermediates,
                &roots,
                server_name.as_bytes(),
                Some(now_unix),
            ),
            Roots::Bundle(bundle) => crate::x509::validate(
                leaf,
                intermediates,
                bundle,
                server_name.as_bytes(),
                Some(now_unix),
            ),
        }
        .map_err(|_| ())?;
        match validated.leaf.spki {
            crate::x509::PublicKey::Ed25519(key) => Ok(LeafKey::Ed25519(key)),
            crate::x509::PublicKey::EcP256(key) => Ok(LeafKey::EcdsaP256(key)),
            crate::x509::PublicKey::EcP384(key) => Ok(LeafKey::EcdsaP384(key)),
            crate::x509::PublicKey::Rsa { modulus, exponent } => {
                LeafKey::rsa(modulus, exponent).ok_or(())
            }
        }
    }
}

/// Параметры соединения. ALPN фиксирован `http/1.1` профилем.
#[derive(Clone, Copy, Debug)]
pub struct Config<'a> {
    pub server_name: &'a str,
    /// Абсолютный дедлайн handshake на монотонных часах транспорта.
    pub deadline_ms: u64,
    /// Доверенное настенное время (unix, секунды); `None` — отказ.
    pub now_unix: Option<i64>,
}

impl<'a> Config<'a> {
    /// Конфиг из результата гейта доверия 16.5.4: время уже проверено
    /// как достоверное, неопределённость и монотонность — гейтом.
    pub fn trusted(
        server_name: &'a str,
        deadline_ms: u64,
        authorized: &crate::trust::Authorized,
    ) -> Self {
        Self {
            server_name,
            deadline_ms,
            now_unix: Some(authorized.now_unix),
        }
    }
}

// --- Key schedule (RFC 8446 §7.1), только SHA-256 ---

fn expand_label(secret: &Digest, label: &str, context: &[u8], out: &mut [u8]) {
    // HkdfLabel: len u16 || label<7..255> ("tls13 "+label) || context<0..255>
    let mut info = [0u8; 2 + 1 + 6 + 32 + 1 + 32];
    let label_len = 6 + label.len();
    info[0] = (out.len() >> 8) as u8;
    info[1] = out.len() as u8;
    info[2] = label_len as u8;
    info[3..9].copy_from_slice(b"tls13 ");
    info[3 + 6..3 + label_len].copy_from_slice(label.as_bytes());
    let ctx_at = 3 + label_len;
    info[ctx_at] = context.len() as u8;
    info[ctx_at + 1..ctx_at + 1 + context.len()].copy_from_slice(context);
    let ok = hkdf_expand(secret, &info[..ctx_at + 1 + context.len()], out);
    debug_assert!(ok.is_some());
}

fn derive_secret(secret: &Digest, label: &str, transcript_hash: &Digest) -> Digest {
    let mut out = [0u8; 32];
    expand_label(secret, label, transcript_hash, &mut out);
    out
}

fn empty_hash() -> Digest {
    sha256(b"").expect("empty hash")
}

/// Early -> derived -> handshake secret по ECDHE (PSK нет: нули).
fn handshake_secret(ecdhe: &[u8; 32]) -> Digest {
    let early = hkdf_extract(None, &[0u8; 32]);
    let derived = derive_secret(&early, "derived", &empty_hash());
    hkdf_extract(Some(&derived), ecdhe)
}

/// Handshake -> derived -> master secret.
fn master_secret(handshake: &Digest) -> Digest {
    let derived = derive_secret(handshake, "derived", &empty_hash());
    hkdf_extract(Some(&derived), &[0u8; 32])
}

fn finished_key(traffic_secret: &Digest) -> Digest {
    let mut out = [0u8; 32];
    expand_label(traffic_secret, "finished", b"", &mut out);
    out
}

fn traffic_keys(secret: &Digest) -> RecordKeys {
    let mut key = [0u8; 32];
    let mut iv = [0u8; 12];
    expand_label(secret, "key", b"", &mut key);
    expand_label(secret, "iv", b"", &mut iv);
    RecordKeys { key, iv, seq: 0 }
}

// --- Record layer (RFC 8446 §5) ---

/// Ключи одного направления одной эпохи: AEAD-ключ, IV и seq.
/// nonce записи = IV xor seq (seq big-endian в младших 8 байтах).
#[derive(Clone, Copy)]
pub struct RecordKeys {
    key: [u8; 32],
    iv: [u8; 12],
    seq: u64,
}

impl RecordKeys {
    pub fn new(key: [u8; 32], iv: [u8; 12]) -> Self {
        Self { key, iv, seq: 0 }
    }

    fn nonce(&self) -> [u8; 12] {
        let mut nonce = self.iv;
        for (i, b) in self.seq.to_be_bytes().iter().enumerate() {
            nonce[4 + i] ^= b;
        }
        nonce
    }

    fn bump(&mut self) -> Result<(), Error> {
        self.seq = self.seq.checked_add(1).ok_or(Error::SeqOverflow)?;
        Ok(())
    }
}

/// Запечатать одну запись в `out` (нужно 5 + plain + 1 + 16 байт),
/// вернуть её длину. Открытый текст > [`MAX_PLAINTEXT`] — отказ:
/// фрагментация на вызывающем ([`Client::write_app`] режет сам).
pub fn seal_record(
    keys: &mut RecordKeys,
    content_type: u8,
    plaintext: &[u8],
    out: &mut [u8],
) -> Result<usize, Error> {
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(Error::TooLarge);
    }
    let cipher_len = plaintext.len() + 1 + 16;
    if out.len() < 5 + cipher_len {
        return Err(Error::TooLarge);
    }
    if keys.seq == u64::MAX {
        return Err(Error::SeqOverflow);
    }
    out[0] = CT_APPLICATION_DATA;
    out[1] = 0x03;
    out[2] = 0x03;
    out[3] = (cipher_len >> 8) as u8;
    out[4] = cipher_len as u8;
    out[5..5 + plaintext.len()].copy_from_slice(plaintext);
    out[5 + plaintext.len()] = content_type;
    let (header, body) = out.split_at_mut(5);
    let tag = chacha20_poly1305_encrypt(
        &keys.key,
        &keys.nonce(),
        header,
        &mut body[..plaintext.len() + 1],
    );
    body[plaintext.len() + 1..cipher_len].copy_from_slice(&tag);
    keys.bump()?;
    Ok(5 + cipher_len)
}

/// Открыть запись на месте: `record` — заголовок+шифртекст целиком.
/// Возвращает (внутренний тип, смещение открытого текста, его длина);
/// padding-нули в конце срезаются. При битом теге открытый текст не
/// выдаётся и seq не двигается (соединение после этого мертво).
pub fn open_record(
    keys: &mut RecordKeys,
    record: &mut [u8],
) -> Result<(u8, usize, usize), Error> {
    if record.len() < 5 + 1 + 16 || record.len() > MAX_RECORD {
        return Err(Error::BadRecord);
    }
    if record[0] != CT_APPLICATION_DATA || record[1] != 0x03 || record[2] != 0x03 {
        return Err(Error::BadRecord);
    }
    let cipher_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if cipher_len != record.len() - 5 || cipher_len > MAX_CIPHERTEXT {
        return Err(Error::BadRecord);
    }
    if keys.seq == u64::MAX {
        return Err(Error::SeqOverflow);
    }
    let plain_len = cipher_len - 16;
    let (header, body) = record.split_at_mut(5);
    let (cipher, tag) = body.split_at_mut(plain_len);
    let tag: [u8; 16] = tag.try_into().expect("16-byte tag");
    if !chacha20_poly1305_decrypt(&keys.key, &keys.nonce(), header, cipher, &tag) {
        return Err(Error::Decrypt);
    }
    keys.bump()?;
    // Внутренний тип — последний ненулевой байт; остальное padding.
    let mut end = plain_len;
    while end > 0 && cipher[end - 1] == 0 {
        end -= 1;
    }
    if end == 0 {
        return Err(Error::BadRecord);
    }
    let content_type = cipher[end - 1];
    if end - 1 > MAX_PLAINTEXT {
        return Err(Error::TooLarge);
    }
    Ok((content_type, 5, end - 1))
}

// --- Разбор/построение handshake-сообщений ---

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.pos.checked_add(n).ok_or(Error::Handshake("length overflow"))?;
        let slice = self.buf.get(self.pos..end).ok_or(Error::Handshake("truncated"))?;
        self.pos = end;
        Ok(slice)
    }
    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, Error> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn vec8(&mut self) -> Result<&'a [u8], Error> {
        let n = self.u8()? as usize;
        self.take(n)
    }
    fn vec16(&mut self) -> Result<&'a [u8], Error> {
        let n = self.u16()? as usize;
        self.take(n)
    }
    fn vec24(&mut self) -> Result<&'a [u8], Error> {
        let b = self.take(3)?;
        let n = ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | b[2] as usize;
        self.take(n)
    }
    fn done(&self) -> Result<(), Error> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(Error::Handshake("trailing bytes"))
        }
    }
    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
}

fn valid_server_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 || !name.is_ascii() {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// ClientHello в `out`, вернуть длину handshake-сообщения (с заголовком
/// типа/длины). `cookie` — только для повторного после HRR.
fn build_client_hello(
    out: &mut [u8],
    server_name: &str,
    random: &[u8; 32],
    session_id: &[u8; 32],
    public_key: &[u8; 32],
    cookie: Option<&[u8]>,
) -> Result<usize, Error> {
    let mut w = Writer { buf: out, pos: 0 };
    w.u8(HS_CLIENT_HELLO)?;
    let len_at = w.reserve3()?;
    w.u16(0x0303)?; // legacy_version
    w.bytes(random)?;
    w.u8(32)?;
    w.bytes(session_id)?; // legacy_session_id, middlebox compat
    w.u16(2)?;
    w.u16(CIPHER_CHACHA20_POLY1305_SHA256)?;
    w.u8(1)?;
    w.u8(0)?; // legacy_compression_methods = null
    let ext_len_at = w.reserve2()?;
    // server_name (SNI)
    w.u16(0)?;
    let at = w.reserve2()?;
    let list_at = w.reserve2()?;
    w.u8(0)?; // host_name
    w.u16(server_name.len() as u16)?;
    w.bytes(server_name.as_bytes())?;
    w.patch2(list_at)?;
    w.patch2(at)?;
    // supported_groups: только x25519
    w.u16(10)?;
    let at = w.reserve2()?;
    w.u16(2)?;
    w.u16(GROUP_X25519)?;
    w.patch2(at)?;
    // signature_algorithms по 16.5.2 (+ P-384/SHA-384 для 16.5.8)
    w.u16(13)?;
    let at = w.reserve2()?;
    w.u16(8)?;
    w.u16(SIG_ED25519)?;
    w.u16(SIG_ECDSA_P256_SHA256)?;
    w.u16(SIG_ECDSA_P384_SHA384)?;
    w.u16(SIG_RSA_PSS_RSAE_SHA256)?;
    w.patch2(at)?;
    // ALPN http/1.1
    w.u16(16)?;
    let at = w.reserve2()?;
    w.u16(9)?;
    w.u8(8)?;
    w.bytes(b"http/1.1")?;
    w.patch2(at)?;
    // supported_versions: только TLS 1.3
    w.u16(43)?;
    let at = w.reserve2()?;
    w.u8(2)?;
    w.u16(0x0304)?;
    w.patch2(at)?;
    // key_share x25519
    w.u16(51)?;
    let at = w.reserve2()?;
    w.u16(36)?;
    w.u16(GROUP_X25519)?;
    w.u16(32)?;
    w.bytes(public_key)?;
    w.patch2(at)?;
    // cookie из HRR, если есть
    if let Some(cookie) = cookie {
        w.u16(44)?;
        let at = w.reserve2()?;
        w.u16(cookie.len() as u16)?;
        w.bytes(cookie)?;
        w.patch2(at)?;
    }
    w.patch2(ext_len_at)?;
    w.patch3(len_at)?;
    Ok(w.pos)
}

struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl Writer<'_> {
    fn bytes(&mut self, data: &[u8]) -> Result<(), Error> {
        let end = self.pos + data.len();
        let dst = self.buf.get_mut(self.pos..end).ok_or(Error::TooLarge)?;
        dst.copy_from_slice(data);
        self.pos = end;
        Ok(())
    }
    fn u8(&mut self, v: u8) -> Result<(), Error> {
        self.bytes(&[v])
    }
    fn u16(&mut self, v: u16) -> Result<(), Error> {
        self.bytes(&v.to_be_bytes())
    }
    fn reserve2(&mut self) -> Result<usize, Error> {
        let at = self.pos;
        self.bytes(&[0, 0])?;
        Ok(at)
    }
    fn reserve3(&mut self) -> Result<usize, Error> {
        let at = self.pos;
        self.bytes(&[0, 0, 0])?;
        Ok(at)
    }
    fn patch2(&mut self, at: usize) -> Result<(), Error> {
        let n = self.pos - at - 2;
        let n = u16::try_from(n).map_err(|_| Error::TooLarge)?;
        self.buf[at..at + 2].copy_from_slice(&n.to_be_bytes());
        Ok(())
    }
    fn patch3(&mut self, at: usize) -> Result<(), Error> {
        let n = self.pos - at - 3;
        if n > 0x00ff_ffff {
            return Err(Error::TooLarge);
        }
        self.buf[at] = (n >> 16) as u8;
        self.buf[at + 1] = (n >> 8) as u8;
        self.buf[at + 2] = n as u8;
        Ok(())
    }
}

enum ServerHello {
    Normal { key_share: [u8; 32] },
    Retry { cookie: Option<(usize, usize)> }, // диапазон cookie в сообщении
}

/// Разбор ServerHello/HelloRetryRequest (тело без заголовка сообщения).
/// Строго по профилю: suite, версия, только предложенные расширения.
fn parse_server_hello(body: &[u8]) -> Result<ServerHello, Error> {
    let mut r = Reader::new(body);
    if r.u16()? != 0x0303 {
        return Err(Error::Unsupported("legacy_version"));
    }
    let random = r.take(32)?;
    let is_retry = ct_eq(random, &sha256(b"HelloRetryRequest").expect("hash"));
    // Downgrade sentinel (RFC 8446 §4.1.3): сервер TLS 1.2/1.1 при
    // предложенном 1.3 — отказ, хотя suite и так не совпал бы.
    if random[24..] == [0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01]
        || random[24..] == [0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x00]
    {
        return Err(Error::Unsupported("downgrade sentinel"));
    }
    let _session_id_echo = r.vec8()?;
    if r.u16()? != CIPHER_CHACHA20_POLY1305_SHA256 {
        return Err(Error::Unsupported("cipher suite"));
    }
    if r.u8()? != 0 {
        return Err(Error::Handshake("compression"));
    }
    let extensions = r.vec16()?;
    r.done()?;
    // Расширения — суффикс тела: база для диапазонов cookie в теле.
    let ext_base = body.len() - extensions.len();
    let mut er = Reader::new(extensions);
    let mut saw_versions = false;
    let mut key_share: Option<[u8; 32]> = None;
    let mut cookie: Option<(usize, usize)> = None;
    while er.remaining() > 0 {
        let ext_type = er.u16()?;
        let ext_body_at = er.pos + 2;
        let ext_body = er.vec16()?;
        match ext_type {
            43 => {
                // supported_versions: ровно 0x0304
                if ext_body != [0x03, 0x04] {
                    return Err(Error::Unsupported("supported_versions"));
                }
                saw_versions = true;
            }
            51 => {
                let mut kr = Reader::new(ext_body);
                let group = kr.u16()?;
                if is_retry {
                    // В HRR key_share — только выбранная группа.
                    if group != GROUP_X25519 {
                        return Err(Error::Unsupported("retry group"));
                    }
                    kr.done()?;
                } else {
                    if group != GROUP_X25519 {
                        return Err(Error::Unsupported("key_share group"));
                    }
                    let share = kr.vec16()?;
                    kr.done()?;
                    key_share = Some(
                        share
                            .try_into()
                            .map_err(|_| Error::Handshake("key_share length"))?,
                    );
                }
            }
            44 if is_retry => {
                let mut cr = Reader::new(ext_body);
                let value = cr.vec16()?;
                cr.done()?;
                let start = ext_base + ext_body_at + 2;
                cookie = Some((start, start + value.len()));
            }
            _ => return Err(Error::Unsupported("server extension")),
        }
    }
    if !saw_versions {
        return Err(Error::Unsupported("no supported_versions"));
    }
    if is_retry {
        Ok(ServerHello::Retry { cookie })
    } else {
        match key_share {
            Some(share) => Ok(ServerHello::Normal { key_share: share }),
            None => Err(Error::Handshake("no key_share")),
        }
    }
}

// --- Клиент ---

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Plain,
    HandshakeKeys,
    AppKeys,
}

/// Установленное соединение. ~85 КиБ фиксированных буферов: держать
/// в Box/static, не на маленьком стеке.
pub struct Client {
    rec: [u8; MAX_RECORD],
    out: [u8; MAX_RECORD],
    hs: [u8; MAX_HANDSHAKE_FLIGHT],
    hs_len: usize,
    hs_pos: usize,
    plain_off: usize,
    plain_len: usize,
    read_keys: RecordKeys,
    write_keys: RecordKeys,
    read_secret: Digest,
    write_secret: Digest,
    phase: Phase,
    alpn_http11: bool,
    peer_closed: bool,
    hrr_range: (usize, usize, usize),
    sent_hello: bool,
    sent_close: bool,
}

impl Client {
    /// Полный handshake поверх транспорта. Прикладные данные по этому
    /// соединению возможны только после возврата Ok: цепочка, имя,
    /// время, CertificateVerify и Finished уже проверены.
    pub fn connect<T: Transport>(
        transport: &mut T,
        config: &Config<'_>,
        random: Option<&mut dyn RandomSource>,
        validator: &dyn CertValidator,
    ) -> Result<Self, Error> {
        let mut client = Self {
            rec: [0; MAX_RECORD],
            out: [0; MAX_RECORD],
            hs: [0; MAX_HANDSHAKE_FLIGHT],
            hs_len: 0,
            hs_pos: 0,
            plain_off: 0,
            plain_len: 0,
            read_keys: RecordKeys::new([0; 32], [0; 12]),
            write_keys: RecordKeys::new([0; 32], [0; 12]),
            read_secret: [0; 32],
            write_secret: [0; 32],
            phase: Phase::Plain,
            alpn_http11: false,
            peer_closed: false,
            hrr_range: (0, 0, 0),
            sent_hello: false,
            sent_close: false,
        };
        match client.handshake(transport, config, random, validator) {
            Ok(()) => Ok(client),
            Err(e) => {
                // Best-effort fatal alert; исходная ошибка важнее.
                let code = match e {
                    Error::CertificateRejected => 42, // bad_certificate
                    Error::Decrypt => 20,             // bad_record_mac
                    Error::Unsupported(_) => 40,      // handshake_failure
                    Error::TooLarge => 47,            // illegal_parameter
                    _ => 50,                         // decode_error
                };
                if client.sent_hello
                    && !matches!(e, Error::Alert(_) | Error::Transport | Error::Timeout)
                {
                    client.send_alert(transport, config.deadline_ms, 2, code);
                }
                Err(e)
            }
        }
    }

    fn handshake<T: Transport>(
        &mut self,
        transport: &mut T,
        config: &Config<'_>,
        random: Option<&mut dyn RandomSource>,
        validator: &dyn CertValidator,
    ) -> Result<(), Error> {
        if !valid_server_name(config.server_name) {
            return Err(Error::InvalidName);
        }
        let now_unix = config.now_unix.ok_or(Error::NoTrustedTime)?;
        let random = random.ok_or(Error::NoRandom)?;
        let deadline = config.deadline_ms;

        let mut seed = [0u8; 96];
        if !random.fill(&mut seed) {
            return Err(Error::NoRandom);
        }
        let client_random: [u8; 32] = seed[0..32].try_into().expect("32");
        let session_id: [u8; 32] = seed[32..64].try_into().expect("32");
        let mut secret: [u8; 32] = seed[64..96].try_into().expect("32");

        let mut transcript = Sha256::new();
        // ClientHello #1.
        let public = x25519_public(&secret).ok_or(Error::Handshake("bad ephemeral"))?;
        let ch_len = build_client_hello(
            &mut self.out[5..],
            config.server_name,
            &client_random,
            &session_id,
            &public,
            None,
        )?;
        let ch1_hash = sha256(&self.out[5..5 + ch_len]).ok_or(Error::TooLarge)?;
        transcript.update(&self.out[5..5 + ch_len]);
        self.sent_hello = true;
        self.write_plain_record(transport, deadline, CT_HANDSHAKE, ch_len)?;

        let server_share = match self.read_server_hello(transport, deadline, &mut transcript)? {
            ServerHello::Normal { key_share } => key_share,
            ServerHello::Retry { cookie } => {
                // Transcript заменяется: message_hash(CH1) || HRR || CH2
                // (RFC 8446 §4.4.1). HRR уже добавлен read_server_hello
                // в старый transcript — пересобираем: он вернул HRR в
                // hs-буфере до consume? Нет: см. read_server_hello —
                // для Retry transcript не трогается, сообщение остаётся
                // в буфере, обрабатываем здесь.
                let (msg_start, body_start, msg_end) = self.hrr_range;
                let mut synthetic = [0u8; 4 + 32];
                synthetic[0] = HS_MESSAGE_HASH;
                synthetic[3] = 32;
                synthetic[4..].copy_from_slice(&ch1_hash);
                transcript = Sha256::new();
                transcript.update(&synthetic);
                transcript.update(&self.hs[msg_start..msg_end]);
                let cookie_len = match cookie {
                    Some((start, end)) => {
                        let len = end - start;
                        if len > 2048 {
                            return Err(Error::TooLarge);
                        }
                        self.hs.copy_within(body_start + start..body_start + end, 0);
                        len
                    }
                    None => 0,
                };
                self.hs_len = cookie_len;
                self.hs_pos = 0;
                if !random.fill(&mut secret) {
                    return Err(Error::NoRandom);
                }
                let public = x25519_public(&secret).ok_or(Error::Handshake("bad ephemeral"))?;
                let ch2_len = build_client_hello(
                    &mut self.out[5..],
                    config.server_name,
                    &client_random,
                    &session_id,
                    &public,
                    Some(&self.hs[..cookie_len]),
                )?;
                transcript.update(&self.out[5..5 + ch2_len]);
                self.write_plain_record(transport, deadline, CT_HANDSHAKE, ch2_len)?;
                self.hs_len = 0;
                match self.read_server_hello(transport, deadline, &mut transcript)? {
                    ServerHello::Normal { key_share } => key_share,
                    ServerHello::Retry { .. } => {
                        return Err(Error::Handshake("second HelloRetryRequest"));
                    }
                }
            }
        };

        let ecdhe = x25519(&secret, &server_share).ok_or(Error::Handshake("small-order share"))?;
        let hs_secret = handshake_secret(&ecdhe);
        let hello_hash = transcript.clone().finish();
        let c_hs = derive_secret(&hs_secret, "c hs traffic", &hello_hash);
        let s_hs = derive_secret(&hs_secret, "s hs traffic", &hello_hash);
        self.write_keys = traffic_keys(&c_hs);
        self.read_keys = traffic_keys(&s_hs);
        self.phase = Phase::HandshakeKeys;

        // EncryptedExtensions -> Certificate -> CertificateVerify -> Finished.
        let mut leaf_key: Option<LeafKey> = None;
        for expected in [
            HS_ENCRYPTED_EXTENSIONS,
            HS_CERTIFICATE,
            HS_CERTIFICATE_VERIFY,
            HS_FINISHED,
        ] {
            let (msg_type, body_start, msg_end) = loop {
                if let Some(m) = self.peek_message() {
                    break m;
                }
                self.pump(transport, deadline, true)?;
            };
            if msg_type != expected {
                return Err(Error::Handshake("unexpected handshake message"));
            }
            let body = &self.hs[body_start..msg_end];
            match expected {
                HS_ENCRYPTED_EXTENSIONS => {
                    self.alpn_http11 = parse_encrypted_extensions(body)?;
                }
                HS_CERTIFICATE => {
                    leaf_key = Some(parse_certificate(
                        body,
                        config.server_name,
                        now_unix,
                        validator,
                    )?);
                }
                HS_CERTIFICATE_VERIFY => {
                    let key = leaf_key.ok_or(Error::Handshake("no leaf key"))?;
                    verify_certificate_verify(body, &key, &transcript.clone().finish())?;
                }
                HS_FINISHED => {
                    let expected_mac =
                        hmac_sha256(&finished_key(&s_hs), &transcript.clone().finish());
                    if body.len() != 32 || !ct_eq(body, &expected_mac) {
                        return Err(Error::FinishedMismatch);
                    }
                }
                _ => unreachable!(),
            }
            transcript.update(&self.hs[self.hs_pos..msg_end]);
            self.consume(msg_end);
        }
        if self.hs_pos != self.hs_len {
            // Лишние байты в handshake-эпохе после Finished.
            return Err(Error::Handshake("trailing handshake bytes"));
        }
        self.hs_len = 0;
        self.hs_pos = 0;

        // Прикладные секреты по transcript до серверного Finished.
        let master = master_secret(&hs_secret);
        let flight_hash = transcript.clone().finish();
        self.write_secret = derive_secret(&master, "c ap traffic", &flight_hash);
        self.read_secret = derive_secret(&master, "s ap traffic", &flight_hash);

        // Клиентский Finished — ещё handshake-ключами.
        let verify_data = hmac_sha256(&finished_key(&c_hs), &flight_hash);
        let mut finished = [0u8; 4 + 32];
        finished[0] = HS_FINISHED;
        finished[3] = 32;
        finished[4..].copy_from_slice(&verify_data);
        let n = seal_record(&mut self.write_keys, CT_HANDSHAKE, &finished, &mut self.out)?;
        transport.write_all(&self.out[..n], deadline)?;

        self.write_keys = traffic_keys(&self.write_secret);
        self.read_keys = traffic_keys(&self.read_secret);
        self.phase = Phase::AppKeys;
        Ok(())
    }

    /// Ждать ServerHello/HRR. Normal добавляется в transcript и
    /// потребляется; Retry остаётся в hs-буфере (диапазон в hrr_range),
    /// transcript пересобирает вызывающий.
    fn read_server_hello<T: Transport>(
        &mut self,
        transport: &mut T,
        deadline: u64,
        transcript: &mut Sha256,
    ) -> Result<ServerHello, Error> {
        let (msg_type, body_start, msg_end) = loop {
            if let Some(m) = self.peek_message() {
                break m;
            }
            self.pump(transport, deadline, false)?;
        };
        if msg_type != HS_SERVER_HELLO {
            return Err(Error::Handshake("expected ServerHello"));
        }
        let parsed = parse_server_hello(&self.hs[body_start..msg_end])?;
        match parsed {
            ServerHello::Normal { .. } => {
                transcript.update(&self.hs[self.hs_pos..msg_end]);
                self.consume(msg_end);
            }
            ServerHello::Retry { .. } => {
                self.hrr_range = (self.hs_pos, body_start, msg_end);
            }
        }
        Ok(parsed)
    }

    /// Сервер выбрал ALPN http/1.1 (отсутствие ALPN допустимо).
    pub fn alpn_http11(&self) -> bool {
        self.alpn_http11
    }

    /// Отправить прикладные данные, фрагментируя по MAX_PLAINTEXT.
    pub fn write_app<T: Transport>(
        &mut self,
        transport: &mut T,
        deadline_ms: u64,
        mut data: &[u8],
    ) -> Result<(), Error> {
        if self.phase != Phase::AppKeys || self.sent_close {
            return Err(Error::Handshake("write after close"));
        }
        while !data.is_empty() {
            let chunk = data.len().min(MAX_PLAINTEXT);
            let n = seal_record(
                &mut self.write_keys,
                CT_APPLICATION_DATA,
                &data[..chunk],
                &mut self.out,
            )?;
            transport.write_all(&self.out[..n], deadline_ms)?;
            data = &data[chunk..];
        }
        Ok(())
    }

    /// Прочитать прикладные данные. `Ok(0)` — чистое закрытие по
    /// close_notify. Post-handshake сообщения (NewSessionTicket,
    /// KeyUpdate) обрабатываются прозрачно.
    pub fn read_app<T: Transport>(
        &mut self,
        transport: &mut T,
        deadline_ms: u64,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if self.plain_len > 0 {
                let n = self.plain_len.min(out.len());
                out[..n].copy_from_slice(&self.rec[self.plain_off..self.plain_off + n]);
                self.plain_off += n;
                self.plain_len -= n;
                return Ok(n);
            }
            if self.peer_closed {
                return Ok(0);
            }
            // Накопленные post-handshake сообщения.
            if let Some((msg_type, body_start, msg_end)) = self.peek_message() {
                // Из тела нужен только флаг KeyUpdate: извлечь до consume.
                let key_update = if msg_type == HS_KEY_UPDATE {
                    let body = &self.hs[body_start..msg_end];
                    if body.len() != 1 || body[0] > 1 {
                        return Err(Error::Handshake("bad KeyUpdate"));
                    }
                    Some(body[0] == 1)
                } else {
                    None
                };
                self.consume(msg_end);
                self.handle_post_handshake(transport, deadline_ms, msg_type, key_update)?;
                continue;
            }
            let (record_type, payload_len) = self.read_record(transport, deadline_ms)?;
            match record_type {
                CT_APPLICATION_DATA => {
                    let (inner, off, len) =
                        open_record(&mut self.read_keys, &mut self.rec[..5 + payload_len])?;
                    match inner {
                        CT_APPLICATION_DATA => {
                            self.plain_off = off;
                            self.plain_len = len;
                        }
                        CT_HANDSHAKE => {
                            self.append_hs(off, len)?;
                        }
                        CT_ALERT => return self.handle_alert(off, len),
                        _ => return Err(Error::BadRecord),
                    }
                }
                CT_ALERT => {
                    // Открытый alert после handshake — только fatal/EOF.
                    return Err(self.plain_alert_error(payload_len));
                }
                _ => return Err(Error::BadRecord),
            }
        }
    }

    /// Отправить close_notify (best-effort при ошибке транспорта —
    /// ошибка возвращается, соединение всё равно считается закрытым).
    pub fn close<T: Transport>(
        &mut self,
        transport: &mut T,
        deadline_ms: u64,
    ) -> Result<(), Error> {
        if self.sent_close {
            return Ok(());
        }
        self.sent_close = true;
        self.send_alert(transport, deadline_ms, 1, 0);
        Ok(())
    }

    fn handle_alert(&mut self, off: usize, len: usize) -> Result<usize, Error> {
        if len != 2 {
            return Err(Error::BadRecord);
        }
        let (level, code) = (self.rec[off], self.rec[off + 1]);
        if code == 0 {
            self.peer_closed = true;
            return Ok(0);
        }
        let _ = level;
        Err(Error::Alert(code))
    }

    fn plain_alert_error(&self, payload_len: usize) -> Error {
        if payload_len == 2 && self.rec[5 + 1] != 0 {
            Error::Alert(self.rec[5 + 1])
        } else {
            Error::UnexpectedEof
        }
    }

    fn handle_post_handshake<T: Transport>(
        &mut self,
        transport: &mut T,
        deadline_ms: u64,
        msg_type: u8,
        key_update: Option<bool>,
    ) -> Result<(), Error> {
        match msg_type {
            HS_NEW_SESSION_TICKET => Ok(()), // resumption не поддерживается
            HS_KEY_UPDATE => {
                let update_requested = key_update.unwrap_or(false);
                self.read_secret = next_traffic_secret(&self.read_secret);
                self.read_keys = traffic_keys(&self.read_secret);
                if update_requested && !self.sent_close {
                    let msg = [HS_KEY_UPDATE, 0, 0, 1, 0];
                    let n = seal_record(&mut self.write_keys, CT_HANDSHAKE, &msg, &mut self.out)?;
                    transport.write_all(&self.out[..n], deadline_ms)?;
                    self.write_secret = next_traffic_secret(&self.write_secret);
                    self.write_keys = traffic_keys(&self.write_secret);
                }
                Ok(())
            }
            _ => Err(Error::Unsupported("post-handshake message")),
        }
    }

    fn send_alert<T: Transport>(
        &mut self,
        transport: &mut T,
        deadline_ms: u64,
        level: u8,
        code: u8,
    ) {
        let alert = [level, code];
        match self.phase {
            Phase::Plain => {
                self.out[0] = CT_ALERT;
                self.out[1] = 0x03;
                self.out[2] = 0x03;
                self.out[3] = 0;
                self.out[4] = 2;
                self.out[5] = level;
                self.out[6] = code;
                let _ = transport.write_all(&self.out[..7], deadline_ms);
            }
            _ => {
                if let Ok(n) = seal_record(&mut self.write_keys, CT_ALERT, &alert, &mut self.out) {
                    let _ = transport.write_all(&self.out[..n], deadline_ms);
                }
            }
        }
    }

    fn write_plain_record<T: Transport>(
        &mut self,
        transport: &mut T,
        deadline_ms: u64,
        record_type: u8,
        payload_len: usize,
    ) -> Result<(), Error> {
        self.out[0] = record_type;
        self.out[1] = 0x03;
        self.out[2] = 0x03;
        self.out[3] = (payload_len >> 8) as u8;
        self.out[4] = payload_len as u8;
        transport.write_all(&self.out[..5 + payload_len], deadline_ms)
    }

    /// Прочитать одну запись в `rec`: (тип, длина payload).
    fn read_record<T: Transport>(
        &mut self,
        transport: &mut T,
        deadline_ms: u64,
    ) -> Result<(u8, usize), Error> {
        self.read_exact(transport, deadline_ms, 0, 5)?;
        let record_type = self.rec[0];
        let version = u16::from_be_bytes([self.rec[1], self.rec[2]]);
        let len = u16::from_be_bytes([self.rec[3], self.rec[4]]) as usize;
        if !matches!(
            record_type,
            CT_CHANGE_CIPHER_SPEC | CT_ALERT | CT_HANDSHAKE | CT_APPLICATION_DATA
        ) || !(0x0301..=0x0303).contains(&version)
        {
            return Err(Error::BadRecord);
        }
        let limit = if record_type == CT_APPLICATION_DATA {
            MAX_CIPHERTEXT
        } else {
            MAX_PLAINTEXT
        };
        if len > limit {
            return Err(Error::TooLarge);
        }
        self.read_exact(transport, deadline_ms, 5, len)?;
        Ok((record_type, len))
    }

    fn read_exact<T: Transport>(
        &mut self,
        transport: &mut T,
        deadline_ms: u64,
        at: usize,
        len: usize,
    ) -> Result<(), Error> {
        let mut filled = 0;
        while filled < len {
            let n = transport.read(&mut self.rec[at + filled..at + len], deadline_ms)?;
            if n == 0 {
                return Err(Error::UnexpectedEof);
            }
            filled += n;
        }
        Ok(())
    }

    /// Прочитать запись и добавить handshake-открытый текст в hs-буфер.
    /// CCS (middlebox compat) игнорируется, alert — ошибка.
    fn pump<T: Transport>(
        &mut self,
        transport: &mut T,
        deadline_ms: u64,
        encrypted: bool,
    ) -> Result<(), Error> {
        let (record_type, payload_len) = self.read_record(transport, deadline_ms)?;
        match record_type {
            CT_CHANGE_CIPHER_SPEC => {
                if payload_len == 1 && self.rec[5] == 1 {
                    Ok(())
                } else {
                    Err(Error::BadRecord)
                }
            }
            CT_ALERT => Err(self.plain_alert_error(payload_len)),
            CT_HANDSHAKE if !encrypted => self.append_hs(5, payload_len),
            CT_APPLICATION_DATA if encrypted => {
                let (inner, off, len) =
                    open_record(&mut self.read_keys, &mut self.rec[..5 + payload_len])?;
                match inner {
                    CT_HANDSHAKE => self.append_hs(off, len),
                    CT_ALERT => {
                        if len == 2 && self.rec[off + 1] != 0 {
                            Err(Error::Alert(self.rec[off + 1]))
                        } else {
                            Err(Error::UnexpectedEof)
                        }
                    }
                    _ => Err(Error::BadRecord),
                }
            }
            _ => Err(Error::BadRecord),
        }
    }

    fn append_hs(&mut self, off: usize, len: usize) -> Result<(), Error> {
        if self.hs_pos > 0 {
            self.hs.copy_within(self.hs_pos..self.hs_len, 0);
            self.hs_len -= self.hs_pos;
            self.hs_pos = 0;
        }
        if self.hs_len + len > MAX_HANDSHAKE_FLIGHT {
            return Err(Error::TooLarge);
        }
        let (rec, hs) = (&self.rec, &mut self.hs);
        hs[self.hs_len..self.hs_len + len].copy_from_slice(&rec[off..off + len]);
        self.hs_len += len;
        Ok(())
    }

    /// Полное handshake-сообщение в буфере: (тип, начало тела, конец).
    fn peek_message(&self) -> Option<(u8, usize, usize)> {
        let avail = self.hs_len - self.hs_pos;
        if avail < 4 {
            return None;
        }
        let at = self.hs_pos;
        let body_len =
            ((self.hs[at + 1] as usize) << 16) | ((self.hs[at + 2] as usize) << 8) | self.hs[at + 3] as usize;
        if avail < 4 + body_len {
            return None;
        }
        Some((self.hs[at], at + 4, at + 4 + body_len))
    }

    fn consume(&mut self, msg_end: usize) {
        self.hs_pos = msg_end;
        if self.hs_pos == self.hs_len {
            self.hs_pos = 0;
            self.hs_len = 0;
        }
    }
}

fn next_traffic_secret(secret: &Digest) -> Digest {
    let mut out = [0u8; 32];
    expand_label(secret, "traffic upd", b"", &mut out);
    out
}

/// EncryptedExtensions: только SNI (пустой) и ALPN http/1.1.
fn parse_encrypted_extensions(body: &[u8]) -> Result<bool, Error> {
    let mut r = Reader::new(body);
    let extensions = r.vec16()?;
    r.done()?;
    let mut er = Reader::new(extensions);
    let mut alpn = false;
    let mut seen: u32 = 0;
    while er.remaining() > 0 {
        let ext_type = er.u16()?;
        let ext_body = er.vec16()?;
        let bit = match ext_type {
            0 => 1,
            16 => 2,
            _ => return Err(Error::Unsupported("encrypted extension")),
        };
        if seen & bit != 0 {
            return Err(Error::Handshake("duplicate extension"));
        }
        seen |= bit;
        match ext_type {
            0 => {
                if !ext_body.is_empty() {
                    return Err(Error::Handshake("SNI extension not empty"));
                }
            }
            16 => {
                let mut ar = Reader::new(ext_body);
                let list = ar.vec16()?;
                ar.done()?;
                let mut lr = Reader::new(list);
                let proto = lr.vec8()?;
                lr.done()?;
                if proto != b"http/1.1" {
                    return Err(Error::Unsupported("ALPN protocol"));
                }
                alpn = true;
            }
            _ => unreachable!(),
        }
    }
    Ok(alpn)
}

/// Certificate: контекст пуст, 1..=MAX_CHAIN DER-записей; дальше —
/// валидатор (16.5.3). Здесь X.509 не разбирается.
fn parse_certificate(
    body: &[u8],
    server_name: &str,
    now_unix: i64,
    validator: &dyn CertValidator,
) -> Result<LeafKey, Error> {
    let mut r = Reader::new(body);
    if !r.vec8()?.is_empty() {
        return Err(Error::Handshake("certificate context"));
    }
    let entries = r.vec24()?;
    r.done()?;
    let mut er = Reader::new(entries);
    let mut ranges = [(0usize, 0usize); MAX_CHAIN];
    let mut count = 0usize;
    while er.remaining() > 0 {
        if count == MAX_CHAIN {
            return Err(Error::TooLarge);
        }
        let cert_at = er.pos + 3;
        let cert = er.vec24()?;
        if cert.is_empty() {
            return Err(Error::Handshake("empty certificate"));
        }
        let _extensions = er.vec16()?;
        ranges[count] = (cert_at, cert_at + cert.len());
        count += 1;
    }
    if count == 0 {
        return Err(Error::Handshake("empty certificate chain"));
    }
    // Диапазоны — внутри entries, который является срезом body.
    let base = body.len() - entries.len();
    let mut chain: [&[u8]; MAX_CHAIN] = [&[]; MAX_CHAIN];
    for (i, (start, end)) in ranges[..count].iter().enumerate() {
        chain[i] = &body[base + start..base + end];
    }
    validator
        .validate(&chain[..count], server_name, now_unix)
        .map_err(|()| Error::CertificateRejected)
}

/// CertificateVerify (RFC 8446 §4.4.3): подпись над
/// 64 пробела || контекст || 0x00 || transcript_hash(CH..Certificate).
fn verify_certificate_verify(
    body: &[u8],
    leaf_key: &LeafKey,
    transcript_hash: &Digest,
) -> Result<(), Error> {
    let mut r = Reader::new(body);
    let alg = r.u16()?;
    let signature = r.vec16()?;
    r.done()?;
    let mut content = [0u8; 64 + 33 + 1 + 32];
    content[..64].fill(0x20);
    content[64..64 + 33].copy_from_slice(b"TLS 1.3, server CertificateVerify");
    content[64 + 33] = 0;
    content[64 + 34..].copy_from_slice(transcript_hash);
    let ok = match (alg, leaf_key) {
        (SIG_ED25519, LeafKey::Ed25519(key)) => {
            let sig: &[u8; 64] = signature.try_into().map_err(|_| Error::CertificateVerify)?;
            ed25519_verify(key, &content, sig)
        }
        (SIG_ECDSA_P256_SHA256, LeafKey::EcdsaP256(key)) => {
            ecdsa_p256_sha256_verify_der(key, &content, signature)
        }
        (SIG_ECDSA_P384_SHA384, LeafKey::EcdsaP384(key)) => {
            ecdsa_p384_sha384_verify_der(key, &content, signature)
        }
        (
            SIG_RSA_PSS_RSAE_SHA256,
            LeafKey::Rsa { modulus, modulus_len, exponent, exponent_len },
        ) => rsa_pss_sha256_verify(
            &modulus[..*modulus_len as usize],
            &exponent[..*exponent_len as usize],
            &content,
            signature,
            32, // соль = длина хеша, RFC 8446 §4.2.3
        ),
        _ => return Err(Error::Unsupported("CertificateVerify algorithm/key")),
    };
    if ok {
        Ok(())
    } else {
        Err(Error::CertificateVerify)
    }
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

    // RFC 8448 §3 (Simple 1-RTT Handshake), значения трассы: early
    // secret, derived, handshake secret по ECDHE-входу, master secret,
    // s hs traffic secret и его IV. Трасса использует AES-128-GCM,
    // поэтому ключ проверяем expand-label длиной 16 (HkdfLabel несёт
    // длину: 32-байтный ключ ChaCha из того же секрета другой), а IV
    // (12 байт) совпадает с трассой точно.
    #[test]
    fn rfc8448_key_schedule() {
        let early = hkdf_extract(None, &[0u8; 32]);
        assert_eq!(
            early,
            hex::<32>("33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a")
        );
        let derived = derive_secret(&early, "derived", &empty_hash());
        assert_eq!(
            derived,
            hex::<32>("6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba")
        );
        let ecdhe = hex::<32>("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d");
        let hs = hkdf_extract(Some(&derived), &ecdhe);
        assert_eq!(
            hs,
            hex::<32>("1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac")
        );
        assert_eq!(handshake_secret(&ecdhe), hs);
        // Master: соль из трассы — derived от handshake secret.
        let master_salt =
            hex::<32>("43de77e0c77713859a944db9db2590b53190a65b3ee2e4f12dd7a0bb7ce254b4");
        assert_eq!(derive_secret(&hs, "derived", &empty_hash()), master_salt);
        assert_eq!(
            master_secret(&hs),
            hex::<32>("18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919")
        );
        // s hs traffic secret трассы -> key (16) и iv (12).
        let s_hs = hex::<32>("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38");
        let mut key16 = [0u8; 16];
        expand_label(&s_hs, "key", b"", &mut key16);
        assert_eq!(key16, hex::<16>("3fce516009c21727d0f2e4e86ee403bc"));
        let keys = traffic_keys(&s_hs);
        assert_eq!(keys.iv, hex::<12>("5d313eb2671276ee13000b30"));
    }

    #[test]
    fn record_seal_open_roundtrip_and_replay() {
        let mut tx = RecordKeys::new([7u8; 32], [9u8; 12]);
        let mut rx = RecordKeys::new([7u8; 32], [9u8; 12]);
        let mut buf = [0u8; 256];
        let n = seal_record(&mut tx, CT_APPLICATION_DATA, b"hello tls", &mut buf).unwrap();
        let mut record = buf;
        let (inner, off, len) = open_record(&mut rx, &mut record[..n]).unwrap();
        assert_eq!(inner, CT_APPLICATION_DATA);
        assert_eq!(&record[off..off + len], b"hello tls");
        // Replay той же записи: seq ушёл вперёд, nonce другой, тег мимо.
        let mut replay = buf;
        assert_eq!(open_record(&mut rx, &mut replay[..n]), Err(Error::Decrypt));
        // Чужой ключ — тоже Decrypt, открытый текст не выдаётся.
        let mut foreign = RecordKeys::new([8u8; 32], [9u8; 12]);
        let mut record2 = buf;
        assert_eq!(open_record(&mut foreign, &mut record2[..n]), Err(Error::Decrypt));
    }

    #[test]
    fn record_padding_and_limits() {
        let mut tx = RecordKeys::new([1u8; 32], [2u8; 12]);
        let mut rx = RecordKeys::new([1u8; 32], [2u8; 12]);
        // Запись с padding: открытый текст "ab" || тип || нули,
        // запечатана вручную тем же AEAD.
        let mut plain = [0u8; 16];
        plain[0] = b'a';
        plain[1] = b'b';
        plain[2] = CT_APPLICATION_DATA;
        let mut record = [0u8; 5 + 16 + 16];
        record[0] = CT_APPLICATION_DATA;
        record[1] = 0x03;
        record[2] = 0x03;
        record[3] = 0;
        record[4] = 32;
        record[5..21].copy_from_slice(&plain);
        let (header, body) = record.split_at_mut(5);
        let tag = chacha20_poly1305_encrypt(&tx.key, &tx.nonce(), header, &mut body[..16]);
        body[16..32].copy_from_slice(&tag);
        let (inner, off, len) = open_record(&mut rx, &mut record).unwrap();
        assert_eq!((inner, len), (CT_APPLICATION_DATA, 2));
        assert_eq!(&record[off..off + len], b"ab");
        // Слишком большой открытый текст — отказ до шифрования.
        let big = [0u8; MAX_PLAINTEXT + 1];
        let mut out = [0u8; MAX_RECORD];
        assert_eq!(
            seal_record(&mut tx, CT_APPLICATION_DATA, &big, &mut out),
            Err(Error::TooLarge)
        );
        // Обрезанная запись.
        let mut short = [CT_APPLICATION_DATA, 0x03, 0x03, 0, 10, 1, 2, 3];
        assert_eq!(open_record(&mut rx, &mut short), Err(Error::BadRecord));
    }

    #[test]
    fn seq_overflow_refused() {
        let mut keys = RecordKeys::new([3u8; 32], [4u8; 12]);
        keys.seq = u64::MAX;
        let mut out = [0u8; 64];
        assert_eq!(
            seal_record(&mut keys, CT_APPLICATION_DATA, b"x", &mut out),
            Err(Error::SeqOverflow)
        );
        let mut record = [0u8; 64];
        record[0] = CT_APPLICATION_DATA;
        record[1] = 0x03;
        record[2] = 0x03;
        record[4] = 59;
        assert_eq!(open_record(&mut keys, &mut record), Err(Error::SeqOverflow));
    }

    #[test]
    fn client_hello_profile() {
        let mut out = [0u8; 1024];
        let n = build_client_hello(
            &mut out,
            "example.com",
            &[1u8; 32],
            &[2u8; 32],
            &[3u8; 32],
            None,
        )
        .unwrap();
        let ch = &out[..n];
        assert_eq!(ch[0], HS_CLIENT_HELLO);
        // Только одна suite 0x1303, SNI и ALPN на месте.
        assert!(ch.windows(2).any(|w| w == [0x13, 0x03]));
        assert!(ch.windows(11).any(|w| w == b"example.com"));
        assert!(ch.windows(8).any(|w| w == b"http/1.1"));
        assert!(!valid_server_name("-bad.example"));
        assert!(!valid_server_name("bad..example"));
        assert!(!valid_server_name(""));
        assert!(valid_server_name("api.example.com"));
    }
}
