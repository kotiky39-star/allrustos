//! Build-only guards for the reviewed WP11.6 pair, not a runtime trust primitive.
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

#[derive(Clone, Copy, Debug)]
pub enum Role {
    Init,
    Statusd,
}

pub const INPUT_DIR: &str = "../build/wp116-boot-elf-pair";
pub const PAIR: [Role; 2] = [Role::Init, Role::Statusd];

impl Role {
    pub fn file(self) -> &'static str {
        match self {
            Self::Init => "init.elf",
            Self::Statusd => "statusd.elf",
        }
    }

    fn exact(self) -> (usize, &'static str) {
        match self {
            // WP16.5.8a: re-pin по факту сборки (userland::getrandom/
            // OsEntropy изменили библиотеку userland).
            Self::Init => (
                25880,
                "646f37a5ce5902520a59c43c72d4f6b07744404badabae2cefbe64b60f7c1d69",
            ),
            Self::Statusd => (
                33928,
                "7033e13fa2f4c7201a37922c9eda6d4bf0e35247a85b738ec0e35bf587aac71d",
            ),
        }
    }
}

fn shape(bytes: &[u8]) -> Result<(), &'static str> {
    let h = bytes.get(..64).ok_or("short ELF header")?;
    if &h[..7] != b"\x7fELF\x02\x01\x01" {
        return Err("not little-endian ELF64");
    }
    let u16_at = |i| u16::from_le_bytes([h[i], h[i + 1]]);
    let u64_at = |i| u64::from_le_bytes(h[i..i + 8].try_into().unwrap());
    if u16_at(18) != 62 {
        return Err("wrong ELF machine (expected x86-64)");
    }
    if u16_at(16) != 2 || u64_at(24) != 0x0040_0000 {
        return Err("wrong ELF type or entry (expected reviewed ET_EXEC at 0x400000)");
    }
    if u16_at(52) != 64 || u16_at(54) != 56 || u16_at(56) == 0 {
        return Err("wrong program header shape");
    }
    let table = u64_at(32);
    if table < 64
        || table
            .checked_add(u64::from(u16_at(56)) * 56)
            .is_none_or(|end| end > bytes.len() as u64)
    {
        return Err("program headers outside input");
    }
    Ok(())
}

pub fn verify_bytes(role: Role, bytes: &[u8]) -> Result<(), String> {
    shape(bytes).map_err(|why| format!("{}: {why}", role.file()))?;
    let (length, expected) = role.exact();
    if bytes.len() != length {
        return Err(format!("{}: wrong byte length; need {length}", role.file()));
    }
    // Hash the *captured bytes* that will be written into OUT_DIR, not a second
    // opening of the build input. This is a build pin, not boot authentication.
    let mut sha = Command::new("sha256sum")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("sha256sum unavailable: {e}"))?;
    let written = sha
        .stdin
        .take()
        .ok_or("missing sha256sum stdin")?
        .write_all(bytes);
    let output = sha
        .wait_with_output()
        .map_err(|e| format!("sha256sum wait: {e}"))?;
    written.map_err(|e| format!("sha256sum stdin: {e}"))?;
    if !output.status.success() {
        return Err("sha256sum failed".into());
    }
    let digest = std::str::from_utf8(&output.stdout)
        .map_err(|_| "sha256sum returned invalid text")?
        .split_ascii_whitespace()
        .next();
    if digest != Some(expected) {
        return Err(format!(
            "{}: exact SHA-256 mismatch; rebuild the reviewed pair",
            role.file()
        ));
    }
    Ok(())
}

/// Reject missing/swapped/stale inputs before writing either output.
pub fn capture_pair(input: &Path, out: &Path) -> Result<(), String> {
    let get = |role: Role| -> Result<Vec<u8>, String> {
        let path = input.join(role.file());
        let bytes = std::fs::read(&path).map_err(|e| {
            format!(
                "{}: {e}; use the wp116-boot-elf-inputs make target",
                path.display()
            )
        })?;
        verify_bytes(role, &bytes)?;
        Ok(bytes)
    };
    let pair = [get(PAIR[0])?, get(PAIR[1])?];
    for (role, bytes) in PAIR.into_iter().zip(pair) {
        std::fs::write(out.join(role.file()), bytes)
            .map_err(|e| format!("could not write embedded {}: {e}", role.file()))?;
    }
    Ok(())
}
