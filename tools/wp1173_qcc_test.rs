//! WP11.7.3 host tests for the qcc mini-compiler core
//! (`userland/src/qcc.rs`): the shipped wc example compiles to qasm
//! assembly and assembles to an ELF, language features and the
//! runtime surface compile, and syntax/type negatives carry line
//! numbers. The guest smoke in tools/smoketest.py covers the full
//! qcc -> qasm -> ELF chain and execution inside QAH.
extern crate alloc;

#[path = "../userland/src/qcc.rs"]
mod qcc;
// Only assemble() is used here; the object-mode surface of qasm is
// covered by tools/wp1172_qobj_test.rs.
#[allow(dead_code)]
#[path = "../userland/src/qasm.rs"]
mod qasm;

fn asm(src: &str) -> String {
    qcc::compile(src).unwrap_or_else(|e| panic!("compile failed: {e}\nsource:\n{src}"))
}

fn elf(src: &str) -> Vec<u8> {
    let asm = asm(src);
    qasm::assemble(&asm).unwrap_or_else(|e| panic!("assemble failed: {e}\nasm:\n{asm}"))
}

fn err(src: &str) -> (usize, String) {
    let error = qcc::compile(src).expect_err("compilation must fail");
    (error.line, error.message)
}

#[test]
fn shipped_wc_example_compiles_and_assembles() {
    let src = include_str!("../disk/docs/qcc-wc.qc");
    let asm = asm(src);
    // Entry, user functions and the assembler runtime are all in the
    // inspectable intermediate text.
    for needle in [
        ".globl _start",
        "_start:",
        "call main",
        "main:",
        "is_space:",
        "print_i64:",
        "eprint_str:",
        "open_read:",
        "read_fd:",
        "__q_udivmod:",
        "buf:",
        ".zero 4096",
    ] {
        assert!(asm.contains(needle), "generated .s misses {needle}");
    }
    let elf = elf(src);
    assert_eq!(&elf[..4], b"\x7fELF");
    assert_eq!(u16::from_le_bytes(elf[16..18].try_into().unwrap()), 2); // ET_EXEC
    let entry = u64::from_le_bytes(elf[24..32].try_into().unwrap());
    assert_eq!(entry, qasm::TEXT_VADDR);
    // Deterministic: same source, same .s and same ELF bytes.
    assert_eq!(asm, self::asm(src));
    assert_eq!(elf, self::elf(src));
}

#[test]
fn language_features_compile_and_assemble() {
    let src = r#"
        i64 counter = 40;
        u8 greeting[] = "hi";
        i64 table[5] = {10, 20, 30};
        i64* counter_ptr = &counter;
        i64 fib(i64 n) {
            if (n < 2) { return n; }
            return fib(n - 1) + fib(n - 2);
        }
        i64 is_even(i64 n);
        i64 is_odd(i64 n) { return n == 0 ? 0 : is_even(n - 1); }
        i64 is_even(i64 n) { return n == 0 ? 1 : is_odd(n - 1); }
        void bump(i64* p, i64 by) { *p += by; }
        i64 main(i64 argc, u8** argv) {
            bump(counter_ptr, 2);
            i64 a[6] = {1, 2, 3, 4, 5, 6};
            i64 sum = 0;
            for (i64 i = 0; i < 6; i++) { sum += a[i] * a[i]; }
            i64* p = a;
            p += 3;
            u8 small = 200;
            small += 100;
            u64 big = 18446744073709551615;
            i64 j = 0;
            do { j += 3; } while (j < 10);
            while (j < 100) { j++; if (j == 50) { continue; } if (j > 60) { break; } }
            print_i64(fib(10) + is_even(4) + sum + *p + small + j);
            print_u64(big / 3 + big % 3);
            print_i64(sizeof(a) + sizeof(greeting) + (i64)(u8)300);
            print_str(greeting);
            print_str(argv[0]);
            return argc > 0 ? 0 : 1;
        }
    "#;
    let asm = asm(src);
    assert!(asm.contains("call fib"));
    assert!(asm.contains("call __q_mul"));
    assert!(asm.contains("call __q_udiv"));
    assert!(asm.contains("call __q_umod"));
    // qasm has no mul/div instructions; helpers do it in software.
    assert!(!asm.contains("imul"));
    let _ = elf(src);
}

#[test]
fn runtime_surface_is_typed() {
    let src = r#"
        i64 main(i64 argc, u8** argv) {
            u8 buf[64];
            i64 n = read_file(argv[0], buf, 64);
            i64 fd = open_read(argv[0]);
            n += read_fd(fd, buf, 64);
            n += write_fd(1, buf, n);
            close_fd(fd);
            print_str("x");
            eprint_str("y");
            print_i64(-1);
            print_u64(1);
            print_char('z');
            n += strlen("abc");
            memcpy(buf, "ab", 3);
            memset(buf, 0, 64);
            if (argc > 100) { exit(1); }
            return n;
        }
    "#;
    let _ = elf(src);
    // Wrong runtime argument type and count are line-numbered errors.
    assert_eq!(err("i64 main() {\n print_str(5);\n return 0;\n}").0, 2);
    assert_eq!(err("i64 main() {\n print_i64(1, 2);\n return 0;\n}").0, 2);
    assert!(err("i64 main() {\n print_i64(1, 2);\n return 0;\n}")
        .1
        .contains("expects 1 argument(s), got 2"));
}

#[test]
fn string_escapes_and_dedup() {
    let src = "i64 main() { print_str(\"A\\x00\\xff\\n\"); print_str(\"same\"); \
               print_str(\"same\"); return 0; }";
    let asm = asm(src);
    // Non-printable bytes go out as an honest .byte list.
    assert!(asm.contains(".byte 65, 0, 255, 10"), "asm:\n{asm}");
    // Identical literals share one label definition.
    assert_eq!(asm.matches(".ascii \"same\"").count(), 1);
    let _ = elf(src);
}

#[test]
fn global_initializers() {
    let src = r#"
        i64 answer = 6 * 7;
        i64 min_val = -9223372036854775807 - 1;
        u8 flag = 7;
        u8 name[8] = "qcc";
        i64 vals[4] = {1, -2};
        u8* msg = "hello";
        i64* vals_ptr = &vals[1];
        i64 main() {
            print_i64(answer + min_val / -1 + flag + vals[0] + *vals_ptr);
            print_str(name);
            print_str(msg);
            return 0;
        }
    "#;
    let asm = asm(src);
    assert!(asm.contains("answer:\n    .quad 42"), "asm:\n{asm}");
    assert!(asm.contains(".quad -9223372036854775807-1"), "asm:\n{asm}");
    assert!(asm.contains("vals_ptr:\n    .quad vals+8"), "asm:\n{asm}");
    let _ = elf(src);
    // INT64_MIN as a literal expression also assembles (qasm number
    // parsing edge in the immediate).
    let _ = elf("i64 main() { print_i64(0x8000000000000000); return 0; }");
}

#[test]
fn syntax_negatives_carry_line_numbers() {
    // Missing semicolon: error at the next token's line.
    assert_eq!(err("i64 main() {\n return 1\n}").0, 3);
    assert_eq!(err("i64 main() {\n return 1 +;\n}").0, 2);
    assert_eq!(err("i64 main() {\n print_str(\"open);\n return 0;\n}").0, 2);
    assert!(err("#include <stdio.h>\ni64 main() { return 0; }")
        .1
        .contains("preprocessor"));
    assert_eq!(err("#include <stdio.h>\ni64 main() { return 0; }").0, 1);
    assert!(err("int main() { return 0; }").1.contains("not supported"));
    assert_eq!(err("i64 f() { return 1; }").0, 1);
    assert!(err("i64 f() { return 1; }").1.contains("no main"));
    assert_eq!(err("i64 main() { break; return 0; }").0, 1);
    assert!(err("i64 main() { break; return 0; }")
        .1
        .contains("outside a loop"));
    assert_eq!(
        err("i64 f() { return 1; }\ni64 f() { return 2; }\ni64 main() { return f(); }").0,
        2
    );
    assert_eq!(err("i64 main() {\n i64 x = 1;\n i64 x = 2;\n return x;\n}").0, 3);
    assert!(err("i64 print_str(u8* s) { return 0; }\ni64 main() { return 0; }")
        .1
        .contains("runtime function"));
    assert_eq!(err("i64 main() {\n /* open\n return 0;\n}").0, 2);
}

#[test]
fn type_negatives_carry_line_numbers() {
    let cases: &[(&str, usize, &str)] = &[
        ("i64 main() {\n i64 x = \"hi\";\n return x;\n}", 2, "type mismatch"),
        ("i64 main() {\n u8* p = 5;\n return 0;\n}", 2, "type mismatch"),
        ("i64 main() {\n i64 x = 1;\n return *x;\n}", 3, "not a pointer"),
        ("i64 main() {\n return missing();\n}", 2, "unknown function"),
        ("i64 main() {\n return y;\n}", 2, "unknown identifier"),
        ("u8* f() { return \"x\"; }\ni64 main() {\n return f();\n}", 3, "type mismatch"),
        ("i64 main() {\n i64 a[3];\n a = 0;\n return 0;\n}", 3, "assign to an array"),
        ("i64 main() {\n i64 x = 1;\n return x[0];\n}", 3, "not a pointer or array"),
        ("void g() { }\ni64 main() {\n i64 x = g();\n return x;\n}", 3, "type mismatch"),
        ("i64 main() {\n u8* p = \"x\";\n return p + p;\n}", 3, "invalid operands"),
        ("i64 main() {\n u8* p = \"x\";\n return p == 5;\n}", 3, "invalid operands"),
        ("i64 f(i64 a) { return a; }\ni64 main() {\n return f(1, 2);\n}", 3, "expects 1"),
        ("void main() { }", 1, "main must be"),
        ("i64 main(i64 argc) { return argc; }", 1, "main must be"),
        ("i64 main() {\n return;\n}", 2, "must return a value"),
        ("void g() {\n return 1;\n}\ni64 main() { g(); return 0; }", 2, "void function"),
        ("i64 g(i64);\ni64 main() {\n return g(1);\n}", 3, "declared but not defined"),
        ("i64 main() {\n i64 x = 1;\n x();\n return 0;\n}", 3, "not a function"),
    ];
    for (src, line, needle) in cases {
        let (got_line, message) = err(src);
        assert_eq!(got_line, *line, "source:\n{src}\nerror: {message}");
        assert!(
            message.contains(needle),
            "source:\n{src}\nerror '{message}' misses '{needle}'"
        );
    }
}
