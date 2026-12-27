//! WP10.4: подпись модулей ядра (формат, проверка, политика).
//!
//! Формат — трейлер в конце файла `.ko` (ELF-часть не меняется, загрузчик
//! получает её без трейлера):
//! `magic "QAHKSIG1" | key_id u32 LE | reserved u32 (=0) |
//!   sha256(elf) 32 | ed25519_signature 64`, всего [`TRAILER_LEN`] байт.
//! Подпись — Ed25519 (существующий [`crate::crypto`], без крейтов) над
//! `DOMAIN || key_id LE || sha256(elf)`: домен отделяет подпись модуля от
//! подписей релизов WP16.2 и TLS, key_id внутри подписанного сообщения не
//! даёт переклеить трейлер на другой доверенный ключ.
//!
//! Режимы: `warn` (по умолчанию — существующие неподписанные модули не
//! ломаются, решение пишется в журнал) и `enforce` (неподписанный или
//! битый модуль `insmod` отклоняет). Доверенные ключи и режим — файл
//! конфигурации `/lib/modules/module-signing.conf` (парсер [`parse_config`]);
//! боевой ключ — решение владельца, в репозитории его нет, тестовый ключ
//! смоуков честно помечен TEST ONLY и живёт только в образе сборки.
//!
//! Честные ограничения: подпись доказывает происхождение и целостность
//! файла, а не безопасность кода; отзыва ключей и срока действия нет
//! (ротация = новый конфиг); конфиг на том же диске, что и модули, —
//! защита от подмены требует доверенного хранилища (решение владельца,
//! как корневое хранилище TLS 16.5.4).

use crate::crypto::{ed25519_verify, sha256};

pub const MAGIC: &[u8; 8] = b"QAHKSIG1";
pub const TRAILER_LEN: usize = 8 + 4 + 4 + 32 + 64;
pub const DOMAIN: &[u8] = b"QAH-MODULE-SIG-V1\0";
pub const MAX_KEYS: usize = 8;
/// Путь файла конфигурации в госте.
pub const CONFIG_PATH: &str = "/lib/modules/module-signing.conf";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Warn,
    Enforce,
}

impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Mode::Warn => "warn",
            Mode::Enforce => "enforce",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TrustedKey {
    pub id: u32,
    pub public_key: [u8; 32],
    /// Ключ помечен в конфиге как тестовый (TEST ONLY): показывается в
    /// `modsig keys`, чтобы тестовое доверие не выглядело боевым.
    pub test_only: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub mode: Mode,
    pub keys: [Option<TrustedKey>; MAX_KEYS],
}

impl Config {
    /// Без конфига: warn и ни одного доверенного ключа (модули грузятся
    /// с предупреждением, подписанный модуль доверенным не считается).
    pub const fn default_warn() -> Self {
        Self { mode: Mode::Warn, keys: [None; MAX_KEYS] }
    }

    pub fn key_count(&self) -> usize {
        self.keys.iter().flatten().count()
    }

    pub fn find(&self, id: u32) -> Option<TrustedKey> {
        self.keys.iter().flatten().find(|k| k.id == id).copied()
    }
}

/// Разбор `/lib/modules/module-signing.conf`: строки `mode warn|enforce` и
/// `key <id> <hex64> [test-only]`, `#` — комментарий. Ошибка — строка-
/// причина; вызывающий обязан не молчать (ядро при битом конфиге уходит
/// в enforce без ключей: fail closed, а не тихое доверие).
pub fn parse_config(data: &[u8]) -> Result<Config, &'static str> {
    let text = core::str::from_utf8(data).map_err(|_| "config is not utf-8")?;
    let mut config = Config::default_warn();
    let mut seen_mode = false;
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        match parts.next() {
            Some("mode") => {
                if seen_mode {
                    return Err("duplicate mode line");
                }
                seen_mode = true;
                config.mode = match parts.next() {
                    Some("warn") => Mode::Warn,
                    Some("enforce") => Mode::Enforce,
                    _ => return Err("mode must be warn or enforce"),
                };
                if parts.next().is_some() {
                    return Err("trailing data on mode line");
                }
            }
            Some("key") => {
                let id: u32 = parts
                    .next()
                    .and_then(|s| s.parse().ok())
                    .filter(|&id| id != 0)
                    .ok_or("key id must be a nonzero u32")?;
                let hex = parts.next().ok_or("key line needs a 64-hex public key")?;
                let public_key = parse_hex32(hex).ok_or("public key must be 64 hex chars")?;
                let test_only = match parts.next() {
                    None => false,
                    Some("test-only") => true,
                    Some(_) => return Err("unknown key flag (only test-only)"),
                };
                if parts.next().is_some() {
                    return Err("trailing data on key line");
                }
                if config.find(id).is_some() {
                    return Err("duplicate key id");
                }
                let slot = config
                    .keys
                    .iter_mut()
                    .find(|k| k.is_none())
                    .ok_or("too many trusted keys (max 8)")?;
                *slot = Some(TrustedKey { id, public_key, test_only });
            }
            _ => return Err("unknown config directive"),
        }
    }
    Ok(config)
}

fn parse_hex32(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let nibble = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = (nibble(bytes[2 * i])? << 4) | nibble(bytes[2 * i + 1])?;
    }
    Some(out)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    /// Трейлера нет.
    Unsigned,
    /// Хэш сошёлся, ключ доверенный, подпись верна.
    Valid { key_id: u32, test_only: bool },
    /// Трейлер есть, но проверка не прошла (причина для журнала/отказа).
    Invalid(&'static str),
}

impl Verdict {
    pub fn describe(self) -> &'static str {
        match self {
            Verdict::Unsigned => "unsigned",
            Verdict::Valid { .. } => "valid signature",
            Verdict::Invalid(why) => why,
        }
    }
}

/// ELF-часть файла: без трейлера, если он есть. Подписанный модуль
/// компонуется по этим байтам, а не по всему файлу.
pub fn elf_part(data: &[u8]) -> &[u8] {
    match split(data) {
        Some((elf, _)) => elf,
        None => data,
    }
}

fn split(data: &[u8]) -> Option<(&[u8], &[u8])> {
    if data.len() <= TRAILER_LEN {
        return None;
    }
    let (elf, trailer) = data.split_at(data.len() - TRAILER_LEN);
    if &trailer[..8] == MAGIC {
        Some((elf, trailer))
    } else {
        None
    }
}

/// Проверка подписи файла по доверенным ключам конфига.
pub fn verify(data: &[u8], config: &Config) -> Verdict {
    let Some((elf, trailer)) = split(data) else {
        return Verdict::Unsigned;
    };
    let key_id = u32::from_le_bytes(trailer[8..12].try_into().unwrap());
    let reserved = u32::from_le_bytes(trailer[12..16].try_into().unwrap());
    if reserved != 0 {
        return Verdict::Invalid("signature trailer reserved field is nonzero");
    }
    let Some(digest) = sha256(elf) else {
        return Verdict::Invalid("module too large to hash");
    };
    if digest != trailer[16..48] {
        return Verdict::Invalid("sha256 mismatch (module bytes were modified)");
    }
    let Some(key) = config.find(key_id) else {
        return Verdict::Invalid("signing key is not trusted");
    };
    let mut message = [0u8; DOMAIN.len() + 4 + 32];
    message[..DOMAIN.len()].copy_from_slice(DOMAIN);
    message[DOMAIN.len()..DOMAIN.len() + 4].copy_from_slice(&key_id.to_le_bytes());
    message[DOMAIN.len() + 4..].copy_from_slice(&digest);
    let signature: [u8; 64] = trailer[48..112].try_into().unwrap();
    if ed25519_verify(&key.public_key, &message, &signature) {
        Verdict::Valid { key_id, test_only: key.test_only }
    } else {
        Verdict::Invalid("ed25519 signature does not verify")
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Decision {
    Allow,
    /// Загрузить, но журнал обязан показать предупреждение.
    AllowWarn,
    Deny,
}

pub fn decide(mode: Mode, verdict: Verdict) -> Decision {
    match (mode, verdict) {
        (_, Verdict::Valid { .. }) => Decision::Allow,
        (Mode::Warn, _) => Decision::AllowWarn,
        (Mode::Enforce, _) => Decision::Deny,
    }
}
