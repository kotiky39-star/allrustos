//! Offline Responses body preview. No transport, credential or consent state.

pub const DESTINATION: &[u8] = b"https://api.openai.com/v1/responses";
pub const MODEL: &[u8] = b"gpt-6.3-astra";
pub const MAX_TEXT: usize = 1024;
const MAX_BODY: usize = 6 * MAX_TEXT + 96;
pub const TEXT_TOP: u32 = 130;
pub const MARGIN: u32 = 24;
const PREFIX: &[u8] = b"{\"model\":\"";
const INPUT: &[u8] = b"\",\"input\":\"";
const END: &[u8] = b"\",\"store\":false}";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    Empty,
    TooLong,
    Utf8,
    File,
    Buffer,
}
impl Refusal {
    pub fn label(self) -> &'static str {
        match self {
            Self::Empty => "empty input",
            Self::TooLong => "input exceeds 1024 bytes",
            Self::Utf8 => "input must be UTF-8",
            Self::File => "cannot read selected file",
            Self::Buffer => "body limit",
        }
    }
}

pub fn load(
    buf: &mut [u8; MAX_TEXT],
    mut read: impl FnMut(&mut [u8]) -> Result<usize, Refusal>,
) -> Result<&[u8], Refusal> {
    let mut at = 0;
    while at < buf.len() {
        let n = read(&mut buf[at..])?;
        if n > buf.len() - at {
            return Err(Refusal::File);
        }
        if n == 0 {
            return if at == 0 {
                Err(Refusal::Empty)
            } else {
                Ok(&buf[..at])
            };
        }
        at += n;
    }
    let mut tail = [0];
    match read(&mut tail)? {
        0 => Ok(&buf[..at]),
        1 => Err(Refusal::TooLong),
        _ => Err(Refusal::File),
    }
}

/// The body is kept in memory and reviewed as printable ASCII exactly.
/// Deliberately no Debug impl, no network side, no key and no history.
pub struct Body {
    raw: [u8; MAX_BODY],
    used: usize,
}

impl Body {
    fn append(&mut self, data: &[u8]) -> Result<(), Refusal> {
        let into = self
            .raw
            .get_mut(self.used..self.used + data.len())
            .ok_or(Refusal::Buffer)?;
        into.copy_from_slice(data);
        self.used += data.len();
        Ok(())
    }

    fn escaped(&mut self, ch: char) -> Result<(), Refusal> {
        // ASCII arm leaves no vertical breaks, control sequences, bidi,
        // zero-width glyphs or raw non-ASCII in the byte preview.
        match ch {
            '"' => self.append(b"\\\""),
            '\\' => self.append(b"\\\\"),
            '\u{08}' => self.append(b"\\b"),
            '\u{0c}' => self.append(b"\\f"),
            '\n' => self.append(b"\\n"),
            '\r' => self.append(b"\\r"),
            '\t' => self.append(b"\\t"),
            ' '..='~' => self.append(&[ch as u8]),
            _ => {
                let mut units = [0u16; 2];
                for &mut unit in ch.encode_utf16(&mut units) {
                    const HEX: &[u8; 16] = b"0123456789abcdef";
                    self.append(&[
                        b'\\',
                        b'u',
                        HEX[(unit >> 12) as usize],
                        HEX[((unit >> 8) & 15) as usize],
                        HEX[((unit >> 4) & 15) as usize],
                        HEX[(unit & 15) as usize],
                    ])?;
                }
                Ok(())
            }
        }
    }

    pub fn bytes(&self) -> &[u8] {
        &self.raw[..self.used]
    }
}

pub fn prepare(input: &[u8]) -> Result<Body, Refusal> {
    if input.is_empty() {
        return Err(Refusal::Empty);
    }
    if input.len() > MAX_TEXT {
        return Err(Refusal::TooLong);
    }
    let text = core::str::from_utf8(input).map_err(|_| Refusal::Utf8)?;
    let mut body = Body {
        raw: [0; MAX_BODY],
        used: 0,
    };
    body.append(PREFIX)?;
    body.append(MODEL)?;
    body.append(INPUT)?;
    for ch in text.chars() {
        body.escaped(ch)?;
    }
    body.append(END)?;
    Ok(body)
}

/// Visible chunking based on the real 8x16 QAH userland text raster.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Viewport {
    columns: usize,
    rows: usize,
}

impl Viewport {
    pub fn from_window(w: u32, h: u32) -> Option<Self> {
        if w < 360 || h < 220 {
            return None;
        }
        let columns = ((w - MARGIN * 2) / 8).min(120) as usize;
        let rows = ((h - TEXT_TOP - 42) / 16).min(36) as usize;
        (rows != 0 && columns != 0).then_some(Self { columns, rows })
    }

    fn span(self) -> usize {
        self.columns * self.rows
    }

    pub fn pages(self, body: &Body) -> usize {
        body.bytes().len().div_ceil(self.span())
    }

    pub fn page_at(self, body: &Body, index: usize) -> Option<Page<'_>> {
        (index < self.pages(body)).then(|| {
            let start = index * self.span();
            let end = (start + self.span()).min(body.bytes().len());
            Page {
                start,
                end,
                lines: body.bytes()[start..end].chunks(self.columns),
            }
        })
    }

    pub fn index_at(self, body: &Body, first_byte: usize) -> usize {
        (first_byte / self.span()).min(self.pages(body) - 1)
    }
}

pub struct Page<'a> {
    pub start: usize,
    pub end: usize,
    pub lines: core::slice::Chunks<'a, u8>,
}
