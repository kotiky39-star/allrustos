//! Host tests for the kernel's on-disk codec, RTC sampling and dumpcat renderer.
extern crate alloc;

#[allow(dead_code)]
#[path = "../kernel/src/crashdump/format.rs"]
mod format;
#[allow(dead_code)]
#[path = "../kernel/src/rtc/calendar.rs"]
mod rtc;
#[cfg(not(test))]
#[allow(dead_code)]
#[path = "../kernel/src/kallsyms.rs"]
mod kallsyms;

use format::*;

fn fixture(build_id: u64, address: u64) -> DumpHeader {
    let boot = rtc::DateTime { year: 2026, month: 12, day: 17, hour: 10, minute: 0, second: 0 };
    let mut header = DumpHeader {
        magic: MAGIC, version: VERSION, size: HEADER_SIZE as u32, seq: 1, kind: KIND_PANIC,
        cpu: 0, pid: 1, vector: 0, frames: 2, error_code: 0, uptime_ms: 5000,
        boot_rtc: boot.pack(), crash_rtc: rtc::DateTime { second: 5, ..boot }.pack(), build_id,
        regs_valid: 0, halted: 1, halt_targets: 1, msg_len: 12, loc_len: 0,
        stack_len: 0, code_len: 0, log_len: 0, stack_off: HEADER_SIZE as u32,
        code_off: HEADER_SIZE as u32, log_off: HEADER_SIZE as u32, checksum: 0,
        regs: [0; 20], cr: [0; 4], backtrace: [0; MAX_FRAMES], stack_addr: 0,
        code_addr: address.wrapping_sub(CODE_BEFORE), msg: [0; 256], loc: [0; 128],
    };
    header.msg[..12].copy_from_slice(b"host fixture");
    header.regs[16] = address;
    header.backtrace[..2].copy_from_slice(&[address, address + 1]);
    header
}

#[cfg(test)]
fn no_lookup(data: &[u8], current: u64) -> String {
    render(data, current, |_| panic!("unexpected symbol lookup"), &[""; 32]).unwrap().join("\n")
}

#[test]
fn legacy_and_unknown() {
    let mut data = [0; DUMP_SIZE];
    assert!(header_of(&data).unwrap().is_none());
    for (version, saved, current) in [(1, 7, 7), (2, 0, 7), (2, 7, 0), (2, 0, 0), (2, 7, 8)] {
        let mut header = fixture(saved, 0x1234);
        header.version = version;
        if version == 2 { header.crash_rtc = u64::MAX; }
        encode(&mut data, header);
        let text = no_lookup(&data, current);
        assert!(text.contains(if current == 8 { "build-id mismatch" } else { "unknown build-id" }));
        assert!(text.contains("crash time: unknown"));
        assert!(text.contains("#0  0x0000000000001234\n"));
    }
}

#[test]
fn corrupt_header() {
    let mut data = [0; DUMP_SIZE];
    let mut header = fixture(7, 42);
    encode(&mut data, header);
    for length in [0, 8, 112, 896, 1023] {
        assert!(header_of(&data[..length]).is_err());
    }
    for size in [0u32, 1, 111, 1023, 65537, u32::MAX] {
        data[12..16].copy_from_slice(&size.to_le_bytes());
        assert!(no_lookup(&data, 7).contains("invalid size"));
    }
    encode(&mut data, header);
    data[904] ^= 1;
    assert!(no_lookup(&data, 7).contains("checksum MISMATCH"));
    header.log_off = u32::MAX;
    encode(&mut data, header);
    assert!(no_lookup(&data, 7).contains("invalid section"));
    header.version = 3;
    encode(&mut data, header);
    assert!(no_lookup(&data, 7).contains("unsupported version"));
}

#[test]
fn cmos() {
    let mut registers = [0u8; 128];
    registers[13] = 128;
    registers[4] = 0x92;
    registers[7] = 0x29;
    registers[8] = 2;
    registers[9] = 0x24;
    registers[50] = 0x20;
    let read = |values: &[u8]| rtc::sample(50, |reg| values[reg as usize]);
    let date = read(&registers).unwrap();
    assert_eq!((date.year, date.hour), (2024, 12));
    for (index, bad) in [(0, 0x1a), (4, 0), (9, 0x23), (10, 128), (11, 128), (13, 0)] {
        let mut invalid = registers;
        invalid[index] = bad;
        assert!(read(&invalid).is_none());
    }
    registers[11] = 6;
    registers[4] = 23;
    registers[7] = 28;
    registers[9] = 26;
    assert_eq!(rtc::sample(0, |reg| registers[reg as usize]).unwrap().year, 2026);
    assert!(rtc::sample(0, |reg| {
        if reg == 0 { registers[0] += 1; }
        registers[reg as usize]
    }).is_none());
}

#[cfg(not(test))]
fn main() {
    let mut args = std::env::args().skip(1);
    let elf = std::fs::read(args.next().unwrap()).unwrap();
    let dump = args.next().unwrap();
    let table = elf.windows(8).enumerate().find_map(|(offset, magic)| {
        let data = &elf[offset..];
        (magic == b"KSYMTAB2" && kallsyms::validate(data).is_ok()).then_some(data)
    }).unwrap();
    let current = u64::from_be_bytes(table[24..32].try_into().unwrap());
    assert_ne!(current, 0);
    let address = args.next();
    if let Some(hex) = &address {
        let mut data = [0; DUMP_SIZE];
        encode(&mut data, fixture(current, u64::from_str_radix(hex, 16).unwrap()));
        std::fs::write(&dump, data).unwrap();
    }
    let data = std::fs::read(dump).unwrap();
    let lines = render(&data, current, |probe| kallsyms::lookup_in(table, probe), &[""; 32]).unwrap();
    println!("{}", lines.join("\n"));
    let frames: Vec<_> = lines.iter().filter(|line| line.starts_with("    #")).collect();
    assert_eq!(frames.len(), 2);
    if address.is_some() {
        assert!(lines.iter().any(|line| line.contains("(match)")));
        assert!(frames.iter().all(|line| line.contains("::cmd_crash+")));
    } else {
        assert!(lines.iter().any(|line| line.contains("build-id mismatch")));
        assert!(frames.iter().all(|line| line.split_whitespace().count() == 2));
    }
}
