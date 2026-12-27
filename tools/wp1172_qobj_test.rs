//! WP11.7.2 host tests for the QOBJ object format, QARC archive and
//! qasld linker core (`userland/src/qasm.rs` object mode +
//! `userland/src/qobj.rs`): symbol/relocation tables, two-object hello
//! layout, archive member pulling, duplicate/unresolved negatives,
//! malformed inputs and byte-for-byte determinism (same inputs, same
//! bytes, hence same sha256). The guest smoke in tools/smoketest.py
//! covers assemble+archive+link+exec inside QAH.
extern crate alloc;

#[path = "../userland/src/qasm.rs"]
mod qasm;
#[path = "../userland/src/qobj.rs"]
mod qobj;

use qasm::{BASE, RelocKind, SEC_BSS, SEC_DATA, SEC_TEXT, SEC_UNDEF, TEXT_VADDR};
use qobj::{create_archive, link, parse_archive, parse_object, write_object};

fn object(src: &str) -> Vec<u8> {
    let parts = qasm::assemble_object_parts(src)
        .unwrap_or_else(|e| panic!("assemble_object failed: {e}\nsource:\n{src}"));
    write_object(&parts).unwrap_or_else(|e| panic!("write_object failed: {e}"))
}

fn named(name: &str, src: &str) -> (String, Vec<u8>) {
    (String::from(name), object(src))
}

fn link_err(inputs: &[(String, Vec<u8>)]) -> String {
    link(inputs).expect_err("link must fail").message
}

const MAIN: &str = "\
.equ SYS_EXIT, 0
.text
.globl _start
_start:
 call print_hello
 mov rdi, rax
 mov rax, SYS_EXIT
 int 0x80
";

const LIB: &str = "\
.equ SYS_WRITE, 1
.text
.globl print_hello
print_hello:
 mov rax, SYS_WRITE
 mov rdi, 1
 mov rsi, [rip + msg_ptr]
 mov rdx, msg_len
 int 0x80
 mov rax, 7
 ret
.data
msg_ptr: .quad msg
msg: .ascii \"qasm hello from two objects\\n\"
.equ msg_len, 28
";

#[test]
fn object_tables_symbols_and_relocations() {
    let main = parse_object(&object(MAIN)).unwrap();
    let start = main.symbols.iter().find(|s| s.name == "_start").unwrap();
    assert!(start.global && start.section == SEC_TEXT && start.value == 0);
    let print = main.symbols.iter().find(|s| s.name == "print_hello").unwrap();
    assert!(print.global && print.section == SEC_UNDEF);
    // call print_hello: one REL32 at offset 1, addend -4 (field is last).
    assert_eq!(main.relocs.len(), 1);
    let reloc = &main.relocs[0];
    assert_eq!(reloc.kind, RelocKind::Rel32);
    assert_eq!((reloc.section, reloc.offset, reloc.addend), (SEC_TEXT, 1, -4));
    assert_eq!(main.symbols[reloc.symbol.unwrap() as usize].name, "print_hello");

    let lib = parse_object(&object(LIB)).unwrap();
    let msg = lib.symbols.iter().find(|s| s.name == "msg").unwrap();
    assert!(!msg.global && msg.section == SEC_DATA && msg.value == 8);
    // [rip + msg_ptr] is REL32; .quad msg is ABS64 in .data.
    let kinds: Vec<RelocKind> = lib.relocs.iter().map(|r| r.kind).collect();
    assert_eq!(kinds, [RelocKind::Rel32, RelocKind::Abs64]);
    let abs64 = &lib.relocs[1];
    assert_eq!((abs64.section, abs64.offset, abs64.addend), (SEC_DATA, 0, 0));
    assert_eq!(lib.symbols[abs64.symbol.unwrap() as usize].name, "msg");
    // Deterministic object bytes.
    assert_eq!(object(MAIN), object(MAIN));
    assert_eq!(object(LIB), object(LIB));
}

#[test]
fn absolute_and_relative_relocation_forms() {
    // ABS32: imm32 label, .long label, absolute [label] disp32.
    // REL32: jcc to local label, [rip + label] with trailing imm.
    let src = "\
.text
.globl _start
_start:
 mov rsi, msg
 mov rax, [msg]
 cmp rax, 0
 je done
 mov qword [rip + slot], msg
done:
 ret
.data
msg: .ascii \"x\"
slot: .quad 0
ptr32: .long msg
";
    let parts = parse_object(&object(src)).unwrap();
    let kinds: Vec<RelocKind> = parts.relocs.iter().map(|r| r.kind).collect();
    assert_eq!(
        kinds,
        [
            RelocKind::Abs32, // mov rsi, msg (C7 imm32)
            RelocKind::Abs32, // mov rax, [msg] (disp32)
            RelocKind::Rel32, // je done
            RelocKind::Rel32, // [rip + slot] disp32
            RelocKind::Abs32, // imm32 msg after the rip disp
            RelocKind::Abs32, // .long msg
        ]
    );
    // The rip disp addend accounts for the imm32 after the field:
    // field = S + A - P must land on slot from the instruction end.
    let rip = &parts.relocs[3];
    assert_eq!(rip.addend, -8);
    // Linking a single object resolves everything; slot gets msg addr.
    let elf = link(&[named("one.qo", src)]).unwrap();
    let entry = u64::from_le_bytes(elf[24..32].try_into().unwrap());
    assert_eq!(entry, TEXT_VADDR);
    // .data is the page after the text page: msg at BASE+0x2000.
    let data_at = 0x2000usize;
    assert_eq!(elf[data_at], b'x');
    // mov qword [rip + slot], msg at text offset 25: rip disp at 28
    // targets slot (BASE+0x2001), imm32 at 32 is the address of msg.
    let rip_disp = i32::from_le_bytes(elf[0x1000 + 28..0x1000 + 32].try_into().unwrap());
    assert_eq!(TEXT_VADDR + 36 + rip_disp as u64, BASE + 0x2001);
    let imm = u32::from_le_bytes(elf[0x1000 + 32..0x1000 + 36].try_into().unwrap());
    assert_eq!(u64::from(imm), BASE + 0x2000);
    let ptr32 = u32::from_le_bytes(elf[data_at + 9..data_at + 13].try_into().unwrap());
    assert_eq!(u64::from(ptr32), BASE + 0x2000);
}

#[test]
fn two_object_hello_links_and_is_deterministic() {
    let inputs = [named("main.qo", MAIN), named("lib.qo", LIB)];
    let elf = link(&inputs).unwrap();
    assert_eq!(&elf[..4], b"\x7fELF");
    assert_eq!(u16::from_le_bytes(elf[16..18].try_into().unwrap()), 2); // ET_EXEC
    let entry = u64::from_le_bytes(elf[24..32].try_into().unwrap());
    assert_eq!(entry, TEXT_VADDR);
    // call at _start targets print_hello right after main's .text.
    let main_text_len = parse_object(&object(MAIN)).unwrap().text.len() as u64;
    assert_eq!(elf[0x1000], 0xE8);
    let rel = i32::from_le_bytes(elf[0x1001..0x1005].try_into().unwrap());
    assert_eq!(TEXT_VADDR + 5 + rel as u64, TEXT_VADDR + main_text_len);
    // Message and its ABS64 pointer land in the data page.
    let msg = b"qasm hello from two objects\n";
    let at = elf.windows(msg.len()).position(|w| w == msg).unwrap();
    let ptr = u64::from_le_bytes(elf[at - 8..at].try_into().unwrap());
    assert_eq!(ptr, BASE + (at - 8) as u64 + 8);
    // Same inputs, same bytes (hence same sha256).
    assert_eq!(elf, link(&inputs).unwrap());
    // Object order is layout order: lib first moves _start.
    let swapped = link(&[named("lib.qo", LIB), named("main.qo", MAIN)]).unwrap();
    let lib_text_len = parse_object(&object(LIB)).unwrap().text.len() as u64;
    let entry = u64::from_le_bytes(swapped[24..32].try_into().unwrap());
    assert_eq!(entry, TEXT_VADDR + lib_text_len);
}

#[test]
fn archive_pulls_only_needed_members() {
    let archive = create_archive(&[
        (String::from("lib.qo"), object(LIB)),
        // Defines a duplicate _start and an unresolved reference; must
        // not be pulled, so neither may break the link.
        (
            String::from("junk.qo"),
            object(".text\n.globl _start\n_start:\n call nowhere_fn\n"),
        ),
    ])
    .unwrap();
    assert_eq!(archive, create_archive(&[
        (String::from("lib.qo"), object(LIB)),
        (
            String::from("junk.qo"),
            object(".text\n.globl _start\n_start:\n call nowhere_fn\n"),
        ),
    ]).unwrap());
    let members = parse_archive(&archive).unwrap();
    assert_eq!(members.len(), 2);
    assert_eq!(members[0].0, "lib.qo");
    let elf = link(&[
        named("main.qo", MAIN),
        (String::from("lib.qa"), archive.clone()),
    ])
    .unwrap();
    assert_eq!(elf, link(&[named("main.qo", MAIN), named("lib.qo", LIB)]).unwrap());
    // Archive before the object that needs it still resolves.
    let elf2 = link(&[(String::from("lib.qa"), archive), named("main.qo", MAIN)]).unwrap();
    assert_eq!(elf, elf2);
    // Transitive pull: member a needs a symbol from member b.
    let chain = create_archive(&[
        (String::from("b.qo"), object(".text\n.globl deep\ndeep:\n mov rax, 7\n ret\n")),
        (String::from("a.qo"), object(".text\n.globl print_hello\nprint_hello:\n jmp deep\n")),
    ])
    .unwrap();
    link(&[named("main.qo", MAIN), (String::from("chain.qa"), chain)]).unwrap();
}

#[test]
fn duplicate_and_unresolved_symbols_are_named() {
    let dup_a = ".text\n.globl f\nf:\n ret\n";
    let dup_b = ".text\n.globl f\nf:\n nop\n ret\n";
    let message = link_err(&[named("a.qo", dup_a), named("b.qo", dup_b)]);
    assert_eq!(
        message,
        "duplicate symbol 'f' in b.qo (already defined in a.qo)"
    );
    // Duplicate inside one object (crafted parts, assembler forbids it).
    let mut parts = qasm::assemble_object_parts(dup_a).unwrap();
    let again = parts.symbols.iter().find(|s| s.name == "f").unwrap().clone();
    parts.symbols.push(again);
    let message = link_err(&[(String::from("a.qo"), write_object(&parts).unwrap())]);
    assert!(message.contains("duplicate symbol 'f' in a.qo"), "{message}");

    let message = link_err(&[named(
        "u.qo",
        ".text\n.globl _start\n_start:\n call missing_fn\n call other_missing\n",
    )]);
    assert_eq!(
        message,
        "unresolved symbols: 'missing_fn' referenced by u.qo, \
         'other_missing' referenced by u.qo"
    );
    let message = link_err(&[named(
        "u.qo",
        ".text\n.globl _start\n_start:\n call missing_fn\n",
    )]);
    assert_eq!(message, "unresolved symbol 'missing_fn' referenced by u.qo");
    // A local symbol in another object does not resolve an extern.
    let message = link_err(&[
        named("u.qo", ".text\n.globl _start\n_start:\n call helper\n"),
        named("v.qo", ".text\nhelper:\n ret\n"),
    ]);
    assert!(message.contains("unresolved symbol 'helper'"), "{message}");
    // Same local name in two objects is fine.
    link(&[
        named("a.qo", ".text\n.globl _start\n_start:\n call local\nlocal:\n ret\n"),
        named("b.qo", ".text\n.globl other\nother:\n call local\nlocal:\n ret\n"),
    ])
    .unwrap();
}

#[test]
fn bss_alignment_and_entry_rules() {
    // Odd-sized text in a, .align 16 text in b: b chunk is aligned,
    // gap filled with nop; .bss chunks follow .data in memsz only.
    let a = ".text\n.globl _start\n_start:\n call f\n int3\n.data\nbyte_a: .byte 1\n.bss\nbuf_a: .zero 3\n";
    let b = ".text\n.align 16\n.globl f\nf:\n ret\n.data\n.align 8\nquad_b: .quad buf_a\n.bss\n.align 16\nbuf_b: .zero 5\n.globl buf_a\n";
    // buf_a is defined in a but only exported from b's declaration:
    // a must export it for b's ABS64 to resolve.
    let a = a.replace(".bss\nbuf_a:", ".bss\n.globl buf_a\nbuf_a:");
    let elf = link(&[named("a.qo", &a), named("b.qo", b)]).unwrap();
    let a_text = parse_object(&object(&a)).unwrap().text.len();
    let f_at = (a_text + 15) / 16 * 16;
    assert_eq!(elf[0x1000 + f_at], 0xC3); // ret of f
    assert!(elf[0x1000 + a_text..0x1000 + f_at].iter().all(|b| *b == 0x90));
    // Data segment header: filesz covers data, memsz adds bss+padding.
    let phdr = 64 + 56;
    let filesz = u64::from_le_bytes(elf[phdr + 32..phdr + 40].try_into().unwrap());
    let memsz = u64::from_le_bytes(elf[phdr + 40..phdr + 48].try_into().unwrap());
    assert_eq!(filesz, 1 + 7 + 8); // byte_a, align pad, quad_b
    assert!(memsz > filesz + 3 + 5);
    // quad_b holds the address of buf_a (in .bss after .data).
    let data_vaddr = u64::from_le_bytes(elf[phdr + 16..phdr + 24].try_into().unwrap());
    let quad_b = u64::from_le_bytes(
        elf[(data_vaddr - BASE) as usize + 8..(data_vaddr - BASE) as usize + 16]
            .try_into()
            .unwrap(),
    );
    assert_eq!(quad_b, data_vaddr + filesz);
    // _start outside .text is an error naming the object.
    let message = link_err(&[named("a.qo", ".text\n nop\n.data\n.globl _start\n_start: .byte 1\n")]);
    assert!(message.contains("_start must be in .text"), "{message}");
    // No _start: entry is the start of .text.
    let elf = link(&[named("a.qo", ".text\n ret\n")]).unwrap();
    assert_eq!(u64::from_le_bytes(elf[24..32].try_into().unwrap()), TEXT_VADDR);
    // Data-only objects link to an empty .text error.
    let message = link_err(&[named("a.qo", ".data\n.globl x\nx: .byte 1\n")]);
    assert!(message.contains("empty .text"), "{message}");
    let _ = SEC_BSS;
}

#[test]
fn object_mode_rejects_narrow_label_fields() {
    for src in [
        ".text\n_start:\n mov al, msg\n.data\nmsg: .byte 1\n",
        ".text\n_start:\n mov ax, msg\n.data\nmsg: .byte 1\n",
        ".data\nmsg: .byte 1\nptr: .byte msg\n.text\n_start:\n ret\n",
        ".data\nmsg: .byte 1\nptr: .word msg\n.text\n_start:\n ret\n",
    ] {
        let error = qasm::assemble_object_parts(src).expect_err("must fail");
        assert!(error.message.contains("32/64-bit"), "{src}: {error}");
    }
    // Numeric absolute branch target becomes a symbol-less REL32.
    let parts = parse_object(&object(".text\n.globl _start\n_start:\n jmp 0x401000\n")).unwrap();
    assert_eq!(parts.relocs.len(), 1);
    assert_eq!(parts.relocs[0].symbol, None);
    let elf = link(&[named("a.qo", ".text\n.globl _start\n_start:\n jmp 0x401000\n")]).unwrap();
    let rel = i32::from_le_bytes(elf[0x1001..0x1005].try_into().unwrap());
    assert_eq!(rel, -5);
    // ABS32 overflow is named.
    let message = link_err(&[named(
        "a.qo",
        ".text\n.globl _start\n_start:\n ret\n.data\n.globl x\nx: .long x + 0xffffffff\n",
    )]);
    assert!(message.contains("relocation ABS32 against 'x' in a.qo overflows"), "{message}");
}

#[test]
fn malformed_objects_and_archives_are_rejected() {
    let good = object(MAIN);
    assert!(parse_object(&good[..20]).is_err()); // truncated header
    let mut bad = good.clone();
    bad[0] = b'X';
    assert!(parse_object(&bad).unwrap_err().message.contains("bad magic"));
    let mut bad = good.clone();
    bad[4] = 2; // version
    assert!(parse_object(&bad).unwrap_err().message.contains("version 2"));
    let mut bad = good.clone();
    bad.push(0); // trailing byte
    assert!(parse_object(&bad).is_err());
    let mut bad = good.clone();
    bad.truncate(good.len() - 1);
    assert!(parse_object(&bad).is_err());
    // Linker names the offending input.
    let message = link_err(&[(String::from("x.qo"), vec![1, 2, 3])]);
    assert_eq!(message, "x.qo: not a QOBJ object or QARC archive");
    assert_eq!(link_err(&[]), "no input objects");

    // Archive negatives.
    assert!(create_archive(&[]).is_err());
    assert!(create_archive(&[(String::from("a/b.qo"), good.clone())]).is_err());
    assert!(create_archive(&[
        (String::from("a.qo"), good.clone()),
        (String::from("a.qo"), good.clone()),
    ])
    .unwrap_err()
    .message
    .contains("duplicate archive member 'a.qo'"));
    assert!(create_archive(&[(String::from("a.qo"), vec![0; 10])]).is_err());
    let archive = create_archive(&[(String::from("a.qo"), good)]).unwrap();
    let mut bad = archive.clone();
    bad.push(0);
    assert!(parse_archive(&bad).is_err());
    let mut bad = archive;
    bad.truncate(bad.len() - 1);
    assert!(parse_archive(&bad).is_err());
}

#[test]
fn shipped_examples_link() {
    let main = include_str!("../disk/docs/qasm-main.s");
    let lib = include_str!("../disk/docs/qasm-lib.s");
    let archive = create_archive(&[(String::from("qobj-lib.qo"), object(lib))]).unwrap();
    let elf = link(&[
        named("qobj-main.qo", main),
        (String::from("qobj-lib.qa"), archive),
    ])
    .unwrap();
    assert_eq!(u64::from_le_bytes(elf[24..32].try_into().unwrap()), TEXT_VADDR);
    assert!(elf.windows(28).any(|w| w == b"qasm hello from two objects\n"));
    // Direct mode cannot assemble main alone: print_hello is external.
    let error = qasm::assemble(main).expect_err("direct mode must fail");
    assert!(error.message.contains("undefined label 'print_hello'"), "{error}");
}
