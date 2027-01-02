//! WP10.6.3: формат хранения владельца и mode поверх FAT.
//!
//! FAT не хранит uid/gid/mode, поэтому ядро держит sidecar-базу
//! `/.qah-perm` на корневом томе (политика и синхронизация с
//! созданием/удалением — `kernel/src/vfs/perm.rs`; проверки доступа
//! WP10.6.4 здесь не делаются). Этот модуль — только чистый формат:
//! кодирование, строгий разбор и поиск, без аллокаций, чтобы тот же
//! код гонялся хост-тестами (`make unit`).
//!
//! Формат текстовый, одна запись на строку:
//!
//! ```text
//! QAH-PERM-DB 1
//! <uid> <gid> <mode-octal> <path-escaped>
//! ...
//! END <count> <crc32-hex8>
//! ```
//!
//! CRC32 (IEEE) считается по всем байтам до строки `END`. Путь —
//! абсолютный, в остатке строки; `\\`, `\n`, `\r` экранируются
//! обратным слэшем, остальные байты как есть (UTF-8). Разбор строгий:
//! любая порча — битый заголовок/футер, несовпадение CRC или числа
//! записей, дубликат пути (сравнение без учёта регистра, как FAT),
//! mode вне `0..=0o7777`, относительный или слишком длинный путь,
//! неизвестный escape — делает ВСЮ базу невалидной. Частично битая
//! база не применяется никогда: вызывающий обязан трактовать ошибку
//! как «записей нет и новые не пишутся» (fail-safe), а не как повод
//! выдумать владельца.

/// Потолок числа записей в базе.
pub const MAX_RECORDS: usize = 8192;
/// Потолок длины пути в байтах (до экранирования).
pub const MAX_PATH: usize = 512;
/// Потолок размера файла базы в байтах.
pub const MAX_DB_BYTES: usize = 1 << 20;
/// Mode нового файла по умолчанию (umask — WP10.6.5).
pub const DEFAULT_FILE_MODE: u16 = 0o644;
/// Mode нового каталога по умолчанию.
pub const DEFAULT_DIR_MODE: u16 = 0o755;
/// Mode системного `/tmp`: sticky + запись всем (WP10.6.4).
pub const TMP_DIR_MODE: u16 = 0o1777;

/// Биты запрашиваемого доступа для [`permits`].
pub const ACCESS_READ: u16 = 0o4;
pub const ACCESS_WRITE: u16 = 0o2;
pub const ACCESS_EXEC: u16 = 0o1;

/// WP10.6.4: чистая проверка доступа POSIX по записи владельца.
/// Класс выбирается строго: владелец, иначе группа (по gid), иначе
/// прочие — владелец не получает права группы/прочих вдобавок. Root
/// обходит чтение и запись; исполнение root разрешено только при
/// хотя бы одном бите x (семантика Linux), хотя ядро до WP10.6.5
/// бит исполнения при запуске не проверяет (chmod ещё нет).
pub fn permits(record: PermRecord, uid: u32, gid: u32, want: u16) -> bool {
    if uid == 0 {
        return want & ACCESS_EXEC == 0 || record.mode & 0o111 != 0;
    }
    let class = if uid == record.uid {
        record.mode >> 6
    } else if gid == record.gid {
        record.mode >> 3
    } else {
        record.mode
    } & 0o7;
    class & want == want
}

/// WP10.6.4: sticky-каталог — удалить запись каталога может только
/// владелец файла, владелец каталога или root. `file` — эффективная
/// запись удаляемого объекта (для файла без записи вызывающий даёт
/// политику по умолчанию, владелец там root). Каталог без sticky
/// ограничений не добавляет: решает запись+исполнение на каталоге.
pub fn sticky_delete_allowed(dir: PermRecord, file: PermRecord, uid: u32) -> bool {
    dir.mode & 0o1000 == 0 || uid == 0 || uid == file.uid || uid == dir.uid
}

const HEADER: &[u8] = b"QAH-PERM-DB 1\n";

/// Владелец и права одного файла.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PermRecord {
    pub uid: u32,
    pub gid: u32,
    /// Только биты `0o7777` (rwx для owner/group/other + suid/sgid/sticky).
    pub mode: u16,
}

/// Почему база невалидна. Любой вариант = база целиком не применяется.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PermDbError {
    /// Пустой файл, нет заголовка или футера, лишние байты после футера.
    Framing,
    /// CRC32 не совпал.
    Crc,
    /// Число записей в футере не совпало с фактическим.
    Count,
    /// Строка записи не разбирается (числа, mode, путь, escape).
    Record,
    /// Дубликат пути без учёта регистра.
    Duplicate,
    /// Превышен потолок записей/размера.
    TooLarge,
}

/// Равенство путей без учёта регистра, включая кириллицу — та же
/// семантика, что у имён FAT (`fat::eq_case_fold`).
pub fn path_eq_fold(a: &str, b: &str) -> bool {
    a.chars()
        .flat_map(char::to_lowercase)
        .eq(b.chars().flat_map(char::to_lowercase))
}

/// CRC-32 (IEEE, как в GPT и zlib.crc32).
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn parse_u32(field: &[u8]) -> Option<u32> {
    if field.is_empty() || field.len() > 10 {
        return None;
    }
    let mut value: u64 = 0;
    for &b in field {
        if !b.is_ascii_digit() {
            return None;
        }
        value = value * 10 + u64::from(b - b'0');
    }
    u32::try_from(value).ok()
}

fn parse_mode(field: &[u8]) -> Option<u16> {
    if field.is_empty() || field.len() > 4 {
        return None;
    }
    let mut value: u16 = 0;
    for &b in field {
        if !(b'0'..=b'7').contains(&b) {
            return None;
        }
        value = value.checked_mul(8)?.checked_add(u16::from(b - b'0'))?;
    }
    (value <= 0o7777).then_some(value)
}

/// Длина пути после снятия экранирования; `None` — битый escape или
/// путь не абсолютный/слишком длинный. Заодно проверяет UTF-8 уже
/// снятого пути нельзя без буфера, поэтому UTF-8 проверяется по
/// исходной строке вызывающим через `core::str::from_utf8` на всём
/// файле (экранирование ASCII-байт UTF-8 не ломает).
fn unescaped_len(escaped: &[u8]) -> Option<usize> {
    let mut len = 0usize;
    let mut i = 0usize;
    while i < escaped.len() {
        match escaped[i] {
            b'\\' => {
                match escaped.get(i + 1) {
                    Some(b'\\' | b'n' | b'r') => {}
                    _ => return None,
                }
                i += 2;
            }
            b'\n' | b'\r' => return None,
            _ => i += 1,
        }
        len += 1;
    }
    (len <= MAX_PATH).then_some(len)
}

/// Снимает экранирование пути в `out`; возвращает длину или `None`.
pub fn unescape_path(escaped: &str, out: &mut [u8]) -> Option<usize> {
    let bytes = escaped.as_bytes();
    let mut written = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let byte = match bytes[i] {
            b'\\' => {
                let b = match bytes.get(i + 1) {
                    Some(b'\\') => b'\\',
                    Some(b'n') => b'\n',
                    Some(b'r') => b'\r',
                    _ => return None,
                };
                i += 2;
                b
            }
            b'\n' | b'\r' => return None,
            b => {
                i += 1;
                b
            }
        };
        if written >= out.len() {
            return None;
        }
        out[written] = byte;
        written += 1;
    }
    Some(written)
}

/// Одна разобранная строка записи: путь ещё экранирован.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RawRecord<'a> {
    pub record: PermRecord,
    pub path_escaped: &'a str,
}

fn parse_record_line(line: &[u8]) -> Result<RawRecord<'_>, PermDbError> {
    // "<uid> <gid> <mode> <path>": путь — остаток строки как есть.
    let mut fields = [0usize; 3];
    let mut pos = 0usize;
    for slot in &mut fields {
        match line[pos..].iter().position(|&b| b == b' ') {
            Some(off) if off > 0 => {
                *slot = pos + off;
                pos += off + 1;
            }
            _ => return Err(PermDbError::Record),
        }
    }
    let uid = parse_u32(&line[..fields[0]]).ok_or(PermDbError::Record)?;
    let gid = parse_u32(&line[fields[0] + 1..fields[1]]).ok_or(PermDbError::Record)?;
    let mode = parse_mode(&line[fields[1] + 1..fields[2]]).ok_or(PermDbError::Record)?;
    let path = &line[pos..];
    if path.first() != Some(&b'/') || unescaped_len(path).is_none() {
        return Err(PermDbError::Record);
    }
    let path_escaped = core::str::from_utf8(path).map_err(|_| PermDbError::Record)?;
    Ok(RawRecord { record: PermRecord { uid, gid, mode }, path_escaped })
}

/// Итератор записей уже проверенной базы. Конструируется только через
/// [`validate`], поэтому строки здесь заведомо разбираются; на всякий
/// случай битая строка просто завершает итерацию.
pub struct Records<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Records<'a> {
    type Item = RawRecord<'a>;
    fn next(&mut self) -> Option<RawRecord<'a>> {
        if self.rest.is_empty() {
            return None;
        }
        let nl = self.rest.iter().position(|&b| b == b'\n')?;
        let (line, rest) = self.rest.split_at(nl);
        self.rest = &rest[1..];
        parse_record_line(line).ok()
    }
}

/// Полная строгая проверка базы; при успехе — итератор записей и их
/// число. Дубликаты проверяются попарно по снятым путям в стековых
/// буферах: база ограничена [`MAX_RECORDS`], а проверка идёт при
/// загрузке, не на каждый доступ.
pub fn validate(data: &[u8]) -> Result<(Records<'_>, usize), PermDbError> {
    if data.len() > MAX_DB_BYTES {
        return Err(PermDbError::TooLarge);
    }
    if core::str::from_utf8(data).is_err() {
        return Err(PermDbError::Record);
    }
    let body = data.strip_prefix(HEADER).ok_or(PermDbError::Framing)?;
    // Футер — последняя строка, файл обязан заканчиваться переводом строки.
    if body.last() != Some(&b'\n') {
        return Err(PermDbError::Framing);
    }
    let footer_start = body[..body.len() - 1]
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |i| i + 1);
    let (records_bytes, footer) = body.split_at(footer_start);
    let footer = &footer[..footer.len() - 1];
    let mut parts = footer.split(|&b| b == b' ');
    if parts.next() != Some(b"END".as_slice()) {
        return Err(PermDbError::Framing);
    }
    let count_field = parts.next().ok_or(PermDbError::Framing)?;
    let crc_field = parts.next().ok_or(PermDbError::Framing)?;
    if parts.next().is_some() || crc_field.len() != 8 {
        return Err(PermDbError::Framing);
    }
    let declared = parse_u32(count_field).ok_or(PermDbError::Framing)? as usize;
    let declared_crc = u32::from_str_radix(
        core::str::from_utf8(crc_field).map_err(|_| PermDbError::Framing)?,
        16,
    )
    .map_err(|_| PermDbError::Framing)?;
    if crc32(&data[..data.len() - footer.len() - 1]) != declared_crc {
        return Err(PermDbError::Crc);
    }
    if declared > MAX_RECORDS {
        return Err(PermDbError::TooLarge);
    }
    // Разбор каждой строки + дубликаты. Пути сравниваются снятыми:
    // экранирование однозначно, но регистр букв — нет.
    let mut count = 0usize;
    let mut rest = records_bytes;
    while !rest.is_empty() {
        let nl = rest.iter().position(|&b| b == b'\n').ok_or(PermDbError::Record)?;
        let line = &rest[..nl];
        let raw = parse_record_line(line)?;
        let mut mine = [0u8; MAX_PATH];
        let mine_len = unescape_path(raw.path_escaped, &mut mine).ok_or(PermDbError::Record)?;
        let mine = core::str::from_utf8(&mine[..mine_len]).map_err(|_| PermDbError::Record)?;
        let mut earlier = records_bytes;
        while earlier.len() > rest.len() {
            let enl = earlier.iter().position(|&b| b == b'\n').ok_or(PermDbError::Record)?;
            let other = parse_record_line(&earlier[..enl])?;
            let mut buf = [0u8; MAX_PATH];
            let len = unescape_path(other.path_escaped, &mut buf).ok_or(PermDbError::Record)?;
            let other_path =
                core::str::from_utf8(&buf[..len]).map_err(|_| PermDbError::Record)?;
            if path_eq_fold(mine, other_path) {
                return Err(PermDbError::Duplicate);
            }
            earlier = &earlier[enl + 1..];
        }
        count += 1;
        rest = &rest[nl + 1..];
    }
    if count != declared {
        return Err(PermDbError::Count);
    }
    Ok((Records { rest: records_bytes }, count))
}

/// Поиск записи по пути в уже проверенной базе (без учёта регистра).
/// `None` — записи честно нет; вызывающий не выдумывает владельца.
pub fn lookup(data: &[u8], path: &str) -> Result<Option<PermRecord>, PermDbError> {
    let (records, _) = validate(data)?;
    for raw in records {
        let mut buf = [0u8; MAX_PATH];
        let Some(len) = unescape_path(raw.path_escaped, &mut buf) else {
            return Err(PermDbError::Record);
        };
        let stored = core::str::from_utf8(&buf[..len]).map_err(|_| PermDbError::Record)?;
        if path_eq_fold(stored, path) {
            return Ok(Some(raw.record));
        }
    }
    Ok(None)
}

/// Заголовок базы.
pub fn header() -> &'static [u8] {
    HEADER
}

/// Кодирует строку записи в `out`; `None` — не влезает или путь плох.
pub fn encode_record(out: &mut [u8], path: &str, record: PermRecord) -> Option<usize> {
    if !path.starts_with('/') || path.len() > MAX_PATH || record.mode > 0o7777 {
        return None;
    }
    let mut w = Writer { buf: out, pos: 0 };
    w.u32(record.uid)?;
    w.byte(b' ')?;
    w.u32(record.gid)?;
    w.byte(b' ')?;
    w.octal(record.mode)?;
    w.byte(b' ')?;
    for &b in path.as_bytes() {
        match b {
            b'\\' => w.bytes(b"\\\\")?,
            b'\n' => w.bytes(b"\\n")?,
            b'\r' => w.bytes(b"\\r")?,
            _ => w.byte(b)?,
        }
    }
    w.byte(b'\n')?;
    Some(w.pos)
}

/// Кодирует футер по уже собранному телу базы (заголовок + записи).
pub fn encode_footer(out: &mut [u8], body: &[u8], count: usize) -> Option<usize> {
    let mut w = Writer { buf: out, pos: 0 };
    w.bytes(b"END ")?;
    w.u32(u32::try_from(count).ok()?)?;
    w.byte(b' ')?;
    let crc = crc32(body);
    for shift in (0..8).rev() {
        let nibble = ((crc >> (shift * 4)) & 0xF) as u8;
        w.byte(if nibble < 10 { b'0' + nibble } else { b'a' + nibble - 10 })?;
    }
    w.byte(b'\n')?;
    Some(w.pos)
}

struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl Writer<'_> {
    fn byte(&mut self, b: u8) -> Option<()> {
        *self.buf.get_mut(self.pos)? = b;
        self.pos += 1;
        Some(())
    }
    fn bytes(&mut self, bytes: &[u8]) -> Option<()> {
        for &b in bytes {
            self.byte(b)?;
        }
        Some(())
    }
    fn u32(&mut self, mut value: u32) -> Option<()> {
        let mut digits = [0u8; 10];
        let mut n = 0usize;
        loop {
            digits[n] = b'0' + (value % 10) as u8;
            n += 1;
            value /= 10;
            if value == 0 {
                break;
            }
        }
        for i in (0..n).rev() {
            self.byte(digits[i])?;
        }
        Some(())
    }
    fn octal(&mut self, value: u16) -> Option<()> {
        // Минимум три цифры: 0644 читается как mode, а не как число.
        for shift in [9, 6, 3, 0] {
            if shift == 9 && value < 0o1000 {
                continue;
            }
            self.byte(b'0' + ((value >> shift) & 0o7) as u8)?;
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build(entries: &[(&str, PermRecord)]) -> Vec<u8> {
        let mut out = Vec::from(header());
        for (path, record) in entries {
            let mut line = [0u8; 1200];
            let n = encode_record(&mut line, path, *record).expect("encode");
            out.extend_from_slice(&line[..n]);
        }
        let mut footer = [0u8; 64];
        let n = encode_footer(&mut footer, &out.clone(), entries.len()).expect("footer");
        out.extend_from_slice(&footer[..n]);
        out
    }

    fn rec(uid: u32, gid: u32, mode: u16) -> PermRecord {
        PermRecord { uid, gid, mode }
    }

    #[test]
    fn roundtrip_and_case_fold_lookup() {
        let db = build(&[
            ("/own-a.txt", rec(1000, 1000, 0o644)),
            ("/Dir/Файл.txt", rec(0, 0, 0o755)),
            ("/sp ace\\back\nline", rec(7, 8, 0o600)),
        ]);
        let (records, count) = validate(&db).expect("valid");
        assert_eq!(count, 3);
        assert_eq!(records.count(), 3);
        assert_eq!(lookup(&db, "/OWN-A.TXT").unwrap(), Some(rec(1000, 1000, 0o644)));
        assert_eq!(lookup(&db, "/dir/файл.txt").unwrap(), Some(rec(0, 0, 0o755)));
        assert_eq!(lookup(&db, "/sp ace\\back\nline").unwrap(), Some(rec(7, 8, 0o600)));
        assert_eq!(lookup(&db, "/missing").unwrap(), None);
    }

    #[test]
    fn empty_db_is_valid_but_empty_file_is_not() {
        let db = build(&[]);
        assert_eq!(validate(&db).map(|(_, n)| n), Ok(0));
        assert_eq!(lookup(&db, "/x").unwrap(), None);
        assert!(validate(b"").is_err());
        assert!(validate(b"garbage\n").is_err());
    }

    #[test]
    fn corruption_is_rejected_wholesale() {
        let db = build(&[("/a.txt", rec(1000, 1000, 0o644)), ("/b.txt", rec(0, 0, 0o600))]);
        // Один перевёрнутый бит в записи — CRC ловит.
        let mut bad = db.clone();
        let at = bad.iter().position(|&b| b == b'a').unwrap();
        bad[at] = b'z';
        assert_eq!(validate(&bad).err(), Some(PermDbError::Crc));
        // Усечённый файл и мусор после футера.
        assert!(validate(&db[..db.len() - 3]).is_err());
        let mut tail = db.clone();
        tail.extend_from_slice(b"extra\n");
        assert!(validate(&tail).is_err());
        // Подменённый uid с пересчитанным CRC всё равно разбирается как
        // запись (формат не подпись), но битый mode — нет.
        let forged = build(&[("/a.txt", rec(0, 0, 0o777))]);
        assert_eq!(lookup(&forged, "/a.txt").unwrap(), Some(rec(0, 0, 0o777)));
    }

    #[test]
    fn strict_records() {
        // Дубликат без учёта регистра.
        let dup = build(&[("/A.txt", rec(1, 1, 0o644)), ("/a.TXT", rec(2, 2, 0o644))]);
        assert_eq!(validate(&dup).err(), Some(PermDbError::Duplicate));
        // mode вне 0o7777 не кодируется; вручную собранный — не валиден.
        assert!(encode_record(&mut [0u8; 64], "/a", rec(0, 0, 0o10000)).is_none());
        let mut raw = Vec::from(header());
        raw.extend_from_slice(b"0 0 10000 /a\n");
        let mut footer = [0u8; 64];
        let n = encode_footer(&mut footer, &raw.clone(), 1).unwrap();
        raw.extend_from_slice(&footer[..n]);
        assert_eq!(validate(&raw).err(), Some(PermDbError::Record));
        // Относительный путь и битый escape.
        assert!(encode_record(&mut [0u8; 64], "relative", rec(0, 0, 0o644)).is_none());
        let mut raw = Vec::from(header());
        raw.extend_from_slice(b"0 0 644 /a\\q\n");
        let n = encode_footer(&mut footer, &raw.clone(), 1).unwrap();
        raw.extend_from_slice(&footer[..n]);
        assert_eq!(validate(&raw).err(), Some(PermDbError::Record));
        // Счётчик футера врёт.
        let mut raw = Vec::from(header());
        let mut line = [0u8; 64];
        let ln = encode_record(&mut line, "/a", rec(0, 0, 0o644)).unwrap();
        raw.extend_from_slice(&line[..ln]);
        let n = encode_footer(&mut footer, &raw.clone(), 2).unwrap();
        raw.extend_from_slice(&footer[..n]);
        assert_eq!(validate(&raw).err(), Some(PermDbError::Count));
    }

    #[test]
    fn access_classes_owner_group_other_root() {
        let file = rec(1000, 1000, 0o644);
        // Владелец: rw, без x.
        assert!(permits(file, 1000, 1000, ACCESS_READ | ACCESS_WRITE));
        assert!(!permits(file, 1000, 1000, ACCESS_EXEC));
        // Группа и прочие: только чтение.
        assert!(permits(file, 1001, 1000, ACCESS_READ));
        assert!(!permits(file, 1001, 1000, ACCESS_WRITE));
        assert!(permits(file, 1001, 1001, ACCESS_READ));
        assert!(!permits(file, 1001, 1001, ACCESS_WRITE));
        // 0600: чужому закрыто полностью, группе тоже.
        let secret = rec(1000, 1000, 0o600);
        assert!(permits(secret, 1000, 9999, ACCESS_READ | ACCESS_WRITE));
        assert!(!permits(secret, 1001, 1000, ACCESS_READ));
        assert!(!permits(secret, 1001, 1001, ACCESS_READ));
        // 0664: группа пишет по gid, прочие — нет.
        let group = rec(1000, 1000, 0o664);
        assert!(permits(group, 1001, 1000, ACCESS_WRITE));
        assert!(!permits(group, 1002, 1002, ACCESS_WRITE));
        // Владелец не добирает права прочих: 0404 владельцу без записи.
        let odd = rec(1000, 1000, 0o404);
        assert!(!permits(odd, 1000, 1000, ACCESS_WRITE));
        assert!(permits(odd, 1001, 1001, ACCESS_READ));
        // Root: чтение/запись всегда, исполнение — только с битом x.
        assert!(permits(secret, 0, 0, ACCESS_READ | ACCESS_WRITE));
        assert!(!permits(secret, 0, 0, ACCESS_EXEC));
        assert!(permits(rec(1000, 1000, 0o100), 0, 0, ACCESS_EXEC));
        // Каталог 0755: прочие r+x без w; /tmp 1777: всем rwx.
        assert!(permits(rec(0, 0, 0o755), 1000, 1000, ACCESS_READ | ACCESS_EXEC));
        assert!(!permits(rec(0, 0, 0o755), 1000, 1000, ACCESS_WRITE));
        assert!(permits(rec(0, 0, TMP_DIR_MODE), 1000, 1000, 0o7));
    }

    #[test]
    fn sticky_delete_rules() {
        let tmp = rec(0, 0, TMP_DIR_MODE);
        let mine = rec(1000, 1000, 0o644);
        let foreign = rec(1001, 1001, 0o644);
        assert!(sticky_delete_allowed(tmp, mine, 1000));
        assert!(!sticky_delete_allowed(tmp, mine, 1001));
        assert!(sticky_delete_allowed(tmp, foreign, 0));
        // Владелец каталога удаляет чужой файл даже при sticky.
        let own_dir = rec(1000, 1000, 0o1755);
        assert!(sticky_delete_allowed(own_dir, foreign, 1000));
        assert!(!sticky_delete_allowed(own_dir, foreign, 1002));
        // Без sticky ограничений нет (решает запись на каталоге).
        let plain = rec(1000, 1000, 0o755);
        assert!(sticky_delete_allowed(plain, foreign, 1002));
    }

    #[test]
    fn crc32_known_vector() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }
}
