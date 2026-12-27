//! WP11.7.1 host tests for the qasm assembler core
//! (`userland/src/qasm.rs`): encodings against hand-checked x86-64
//! bytes, ELF layout, labels/data, and line-numbered negatives.
//! The guest smoke in tools/smoketest.py covers assemble+exec inside QAH.
extern crate alloc;

#[path = "../userland/src/qasm.rs"]
mod qasm;

use qasm::{BASE, TEXT_VADDR, assemble, assemble_object_parts};

fn elf(src: &str) -> Vec<u8> {
    assemble(src).unwrap_or_else(|e| panic!("assemble failed: {e}\nsource:\n{src}"))
}

/// Bytes of .text (first PT_LOAD minus the header page).
fn text(src: &str) -> Vec<u8> {
    let elf = elf(src);
    let filesz = u64::from_le_bytes(elf[64 + 32..64 + 40].try_into().unwrap());
    elf[0x1000..filesz as usize].to_vec()
}

/// Assembles one instruction at _start and returns its encoding.
fn insn(src: &str) -> Vec<u8> {
    text(&format!("_start:\n{src}\n"))
}

fn err_line(src: &str) -> (usize, String) {
    let error = assemble(src).expect_err("assembly must fail");
    (error.line, error.message)
}

#[test]
fn register_and_immediate_encodings() {
    assert_eq!(insn("mov rax, rbx"), [0x48, 0x89, 0xD8]);
    assert_eq!(insn("mov eax, ebx"), [0x89, 0xD8]);
    assert_eq!(insn("mov ax, bx"), [0x66, 0x89, 0xD8]);
    assert_eq!(insn("mov al, bl"), [0x88, 0xD8]);
    assert_eq!(insn("mov spl, al"), [0x40, 0x88, 0xC4]);
    assert_eq!(insn("mov r8, r9"), [0x4D, 0x89, 0xC8]);
    assert_eq!(insn("mov rax, 5"), [0x48, 0xC7, 0xC0, 5, 0, 0, 0]);
    assert_eq!(insn("mov eax, -1"), [0xB8, 0xFF, 0xFF, 0xFF, 0xFF]);
    assert_eq!(insn("mov al, 'A'"), [0xB0, 65]);
    assert_eq!(
        insn("mov r8, 0x123456789abcdef0"),
        [0x49, 0xB8, 0xF0, 0xDE, 0xBC, 0x9A, 0x78, 0x56, 0x34, 0x12]
    );
    assert_eq!(insn("add rax, 5"), [0x48, 0x83, 0xC0, 5]);
    assert_eq!(insn("add rax, 500"), [0x48, 0x81, 0xC0, 0xF4, 1, 0, 0]);
    assert_eq!(insn("sub rsp, 32"), [0x48, 0x83, 0xEC, 32]);
    assert_eq!(insn("xor eax, eax"), [0x31, 0xC0]);
    assert_eq!(insn("cmp rcx, 7"), [0x48, 0x83, 0xF9, 7]);
    assert_eq!(insn("and rax, 0xff"), [0x48, 0x81, 0xE0, 0xFF, 0, 0, 0]);
    assert_eq!(insn("or rax, rbx"), [0x48, 0x09, 0xD8]);
    assert_eq!(insn("test rax, rax"), [0x48, 0x85, 0xC0]);
    assert_eq!(insn("test al, 1"), [0xF6, 0xC0, 1]);
    assert_eq!(insn("xchg rax, rbx"), [0x48, 0x87, 0xD8]);
    assert_eq!(insn("inc rcx"), [0x48, 0xFF, 0xC1]);
    assert_eq!(insn("dec rcx"), [0x48, 0xFF, 0xC9]);
    assert_eq!(insn("neg rax"), [0x48, 0xF7, 0xD8]);
    assert_eq!(insn("not rax"), [0x48, 0xF7, 0xD0]);
    assert_eq!(insn("shl rax, 3"), [0x48, 0xC1, 0xE0, 3]);
    assert_eq!(insn("shr rax, cl"), [0x48, 0xD3, 0xE8]);
    assert_eq!(insn("sar rax, 1"), [0x48, 0xC1, 0xF8, 1]);
}

#[test]
fn memory_encodings() {
    assert_eq!(insn("mov rax, [rbx]"), [0x48, 0x8B, 0x03]);
    assert_eq!(insn("mov [rbx + 8], rax"), [0x48, 0x89, 0x43, 8]);
    assert_eq!(insn("mov rax, [rbx + rcx*4 + 16]"), [0x48, 0x8B, 0x44, 0x8B, 16]);
    assert_eq!(insn("mov [rsp], rax"), [0x48, 0x89, 0x04, 0x24]);
    assert_eq!(insn("mov rax, [rbp]"), [0x48, 0x8B, 0x45, 0]);
    assert_eq!(insn("mov rax, [r12]"), [0x49, 0x8B, 0x04, 0x24]);
    assert_eq!(insn("mov byte [rax], 65"), [0xC6, 0x00, 65]);
    assert_eq!(insn("mov qword [rax], 5"), [0x48, 0xC7, 0x00, 5, 0, 0, 0]);
    assert_eq!(insn("inc qword [rax]"), [0x48, 0xFF, 0x00]);
    assert_eq!(insn("movzx eax, byte [rbx]"), [0x0F, 0xB6, 0x03]);
    // Absolute label address: disp32 form with SIB base=101.
    let code = text("_start:\n mov rax, [value]\n.data\nvalue: .quad 42\n");
    assert_eq!(&code[..4], [0x48, 0x8B, 0x04, 0x25]);
    let addr = u32::from_le_bytes(code[4..8].try_into().unwrap());
    assert_eq!(u64::from(addr), BASE + 0x2000);
    // lea with a label immediate and rip-relative must agree.
    let code = text("_start:\n lea rsi, [rip + msg]\n mov rdi, msg\n.data\nmsg: .ascii \"x\"\n");
    let lea_disp = i32::from_le_bytes(code[3..7].try_into().unwrap());
    let lea_target = (TEXT_VADDR + 7) as i64 + i64::from(lea_disp);
    let mov_addr = u32::from_le_bytes(code[10..14].try_into().unwrap());
    assert_eq!(lea_target, i64::from(mov_addr));
}

#[test]
fn control_flow_and_stack() {
    assert_eq!(insn("push rbp"), [0x55]);
    assert_eq!(insn("push r12"), [0x41, 0x54]);
    assert_eq!(insn("pop r12"), [0x41, 0x5C]);
    assert_eq!(insn("push 42"), [0x6A, 42]);
    assert_eq!(insn("push 1000"), [0x68, 0xE8, 0x03, 0, 0]);
    assert_eq!(insn("ret"), [0xC3]);
    assert_eq!(insn("ret 16"), [0xC2, 16, 0]);
    assert_eq!(insn("syscall"), [0x0F, 0x05]);
    assert_eq!(insn("int 0x80"), [0xCD, 0x80]);
    // Backward conditional jump: rel32 back over inc+cmp+jne.
    let code = text("_start:\nloop: inc rcx\n cmp rcx, 7\n jne loop\n ret\n");
    let jne = &code[7..13];
    assert_eq!(&jne[..2], [0x0F, 0x85]);
    assert_eq!(i32::from_le_bytes(jne[2..6].try_into().unwrap()), -13);
    // Forward call over a ret.
    let code = text("_start:\n call f\n ret\nf: ret\n");
    assert_eq!(code[0], 0xE8);
    assert_eq!(i32::from_le_bytes(code[1..5].try_into().unwrap()), 1);
}

#[test]
fn elf_layout() {
    let src = "_start:\n nop\n.data\nmsg: .ascii \"hi\\n\"\n.bss\nbuf: .zero 64\n";
    let elf = elf(src);
    assert_eq!(&elf[..4], b"\x7fELF");
    assert_eq!(u16::from_le_bytes(elf[16..18].try_into().unwrap()), 2); // ET_EXEC
    assert_eq!(u16::from_le_bytes(elf[18..20].try_into().unwrap()), 62); // x86-64
    let entry = u64::from_le_bytes(elf[24..32].try_into().unwrap());
    assert_eq!(entry, TEXT_VADDR);
    assert_eq!(u16::from_le_bytes(elf[56..58].try_into().unwrap()), 2); // phnum
    let phdr = |i: usize| {
        let at = 64 + i * 56;
        let field = |off: usize| u64::from_le_bytes(elf[at + off..at + off + 8].try_into().unwrap());
        (
            u32::from_le_bytes(elf[at + 4..at + 8].try_into().unwrap()),
            field(8),
            field(16),
            field(32),
            field(40),
        )
    };
    // R+X segment covers headers + text from BASE.
    assert_eq!(phdr(0), (5, 0, BASE, 0x1001, 0x1001));
    // R+W segment: data page, memsz includes .bss, filesz does not.
    assert_eq!(phdr(1), (6, 0x2000, BASE + 0x2000, 3, 3 + 64));
    assert_eq!(&elf[0x2000..0x2003], b"hi\n");
    // Deterministic: same source, same bytes.
    assert_eq!(elf, self::elf(src));
}

#[test]
fn entry_point_and_data_directives() {
    // Without _start the entry is the start of .text.
    let elf = elf("nop\nret\n");
    assert_eq!(u64::from_le_bytes(elf[24..32].try_into().unwrap()), TEXT_VADDR);
    // _start after other code moves the entry.
    let elf = self::elf("nop\n_start: ret\n");
    assert_eq!(u64::from_le_bytes(elf[24..32].try_into().unwrap()), TEXT_VADDR + 1);
    // .equ, .byte/.word/.long/.quad with a label value, .align padding.
    let elf = self::elf(
        ".equ ANSWER, 42\n_start:\n mov rax, ANSWER\n.data\n.align 8\nvals: .byte 1, -1\n.word 0x1234\n.long vals\n.quad _start\n",
    );
    let data = &elf[0x2000..0x2000 + 2 + 2 + 4 + 8];
    assert_eq!(&data[..4], [1, 0xFF, 0x34, 0x12]);
    assert_eq!(
        u32::from_le_bytes(data[4..8].try_into().unwrap()),
        (BASE + 0x2000) as u32
    );
    assert_eq!(
        u64::from_le_bytes(data[8..16].try_into().unwrap()),
        TEXT_VADDR
    );
}

#[test]
fn shipped_example_assembles() {
    let src = include_str!("../disk/docs/qasm-hello.s");
    let elf = elf(src);
    assert_eq!(u64::from_le_bytes(elf[24..32].try_into().unwrap()), TEXT_VADDR);
    // The same source as an object (WP11.7.2): _start is global, msg local.
    let object = assemble_object_parts(src).unwrap();
    let start = object.symbols.iter().find(|s| s.name == "_start").unwrap();
    assert!(start.global);
    let msg = object.symbols.iter().find(|s| s.name == "msg").unwrap();
    assert!(!msg.global);
}

#[test]
fn negatives_carry_line_numbers() {
    assert_eq!(err_line("_start:\n frobnicate rax\n").0, 2);
    assert!(err_line("_start:\n frobnicate rax\n").1.contains("unknown instruction"));
    assert_eq!(err_line("_start:\n jmp nowhere\n").0, 2);
    assert!(err_line("_start:\n jmp nowhere\n").1.contains("undefined label 'nowhere'"));
    assert_eq!(err_line("x: nop\nx: ret\n").0, 2);
    assert_eq!(err_line("_start:\n mov rax, bl\n").0, 2);
    assert_eq!(err_line("_start:\n mov rax, [rsp*2]\n").0, 2);
    assert_eq!(err_line("_start:\n mov ah, 1\n").0, 2);
    assert_eq!(err_line(".data\n nop\n").0, 2);
    assert_eq!(err_line("_start:\n .bogus 1\n").0, 2);
    assert_eq!(err_line("_start:\n mov al, 300\n").0, 2);
    assert_eq!(err_line(".data\nmsg: .ascii \"x\"\n").0, 1); // empty .text
    assert_eq!(err_line("_start:\n mov rax,\n").0, 2);
    assert_eq!(err_line("_start:\n push eax\n").0, 2);
}
