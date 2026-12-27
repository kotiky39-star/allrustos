//! WP16.9.1/16.9.2 host tests for the native-build core
//! (`userland/src/nativebuild.rs`): the qcc -> qasm -c -> qasld chain
//! in memory with a step log and line-numbered errors, broken-source
//! and link negatives (no ELF is produced), candidate composition
//! validation against the image manifest, manifest comparison
//! (hash/size/composition mismatches block), and the candidate
//! report boundaries (unsigned, not installed, kernel built
//! externally). Guest execution and booting a candidate in a
//! separate QEMU instance are tools/smoketest.py steps and
//! tools/wp169_candidate_check.py (targeted, not unit).
extern crate alloc;

// Only the surface nativebuild uses; full coverage lives in
// the per-tool host tests (wp117/wp1172/wp1173/wp1174).
#[allow(dead_code)]
#[path = "../userland/src/qasm.rs"]
mod qasm;
#[allow(dead_code)]
#[path = "../userland/src/qcc.rs"]
mod qcc;
#[allow(dead_code)]
#[path = "../userland/src/qobj.rs"]
mod qobj;
#[allow(dead_code)]
#[path = "../userland/src/imgtool.rs"]
mod imgtool;
#[path = "../userland/src/nativebuild.rs"]
mod nativebuild;

use imgtool::ManifestEntry;
use nativebuild::{
    build_app, classify, compare_manifests, is_elf_exec, report_text,
    validate_candidate_components, ImageResult, RunResult, SourceInput, SourceKind,
};

fn input(path: &str, text: &str) -> SourceInput {
    SourceInput {
        path: String::from(path),
        data: text.as_bytes().to_vec(),
    }
}

const HELLO_QC: &str = "\
i64 main(i64 argc, u8** argv) {
    print_str(\"native: hello from qcc\\n\");
    return 0;
}
";

const LIB_S: &str = "\
        .text
        .globl nb_answer
nb_answer:
        mov rax, 42
        ret
";

const MAIN_S: &str = "\
        .equ SYS_EXIT, 0
        .text
        .globl _start
_start:
        call nb_answer
        mov rdi, rax
        mov rax, SYS_EXIT
        int 0x80
";

#[test]
fn classify_by_extension() {
    assert_eq!(classify("/docs/a.qc"), Some(SourceKind::Qcc));
    assert_eq!(classify("/docs/a.s"), Some(SourceKind::Asm));
    assert_eq!(classify("/a.qo"), Some(SourceKind::Object));
    assert_eq!(classify("/a.qa"), Some(SourceKind::Archive));
    assert_eq!(classify("/a.rs"), None);
    assert_eq!(classify("/a"), None);
}

#[test]
fn qcc_plus_asm_chain_builds_elf_with_log() {
    let inputs = vec![
        input("/docs/native-hello.qc", HELLO_QC),
        input("/docs/native-lib.s", LIB_S),
    ];
    let built = build_app(&inputs, "/bin/native-hello.elf").expect("chain must build");
    assert!(is_elf_exec(&built.elf), "output must be ELF64 ET_EXEC");
    assert_eq!(built.sources.len(), 2);
    let log = built.log.join("\n");
    assert!(log.contains("native-build: qcc /docs/native-hello.qc -> native-hello.s"), "{log}");
    assert!(log.contains("native-build: qasm -c native-hello.s -> native-hello.qo"), "{log}");
    assert!(log.contains("native-build: qasm -c /docs/native-lib.s -> native-lib.qo"), "{log}");
    assert!(
        log.contains("native-build: qasld native-hello.qo native-lib.qo -> /bin/native-hello.elf"),
        "{log}"
    );
    // Deterministic: same inputs, byte-identical ELF (same sha256).
    let again = build_app(&inputs, "/bin/native-hello.elf").expect("rebuild");
    assert_eq!(built.elf, again.elf);
    assert_eq!(built.sources, again.sources);
}

#[test]
fn asm_main_calls_asm_lib_through_linker() {
    let inputs = vec![input("/main.s", MAIN_S), input("/lib.s", LIB_S)];
    let built = build_app(&inputs, "/app.elf").expect("asm chain must build");
    assert!(is_elf_exec(&built.elf));
}

#[test]
fn broken_qcc_blocks_with_line_and_no_elf() {
    let bad = "i64 main() {\n    return 1 +;\n}\n";
    let error = build_app(&[input("/bad.qc", bad)], "/bin/bad.elf")
        .expect_err("broken qcc must fail");
    assert!(error.message.starts_with("/bad.qc: line 2:"), "{}", error.message);
}

#[test]
fn broken_asm_blocks_with_line() {
    let bad = ".text\n.globl _start\n_start:\n        frobnicate rax\n";
    let error = build_app(&[input("/bad.s", bad)], "/bad.elf")
        .expect_err("broken asm must fail");
    assert!(error.message.starts_with("/bad.s: line 4:"), "{}", error.message);
}

#[test]
fn duplicate_and_unresolved_symbols_block_with_names() {
    let dup = vec![input("/a.s", LIB_S), input("/b.s", LIB_S)];
    let error = build_app(&dup, "/x.elf").expect_err("duplicate must fail");
    assert!(error.message.contains("duplicate symbol 'nb_answer'"), "{}", error.message);

    let undef = ".text\n.globl _start\n_start:\n        call missing_fn\n";
    let error = build_app(&[input("/u.s", undef)], "/x.elf")
        .expect_err("unresolved must fail");
    assert!(error.message.contains("unresolved symbol 'missing_fn'"), "{}", error.message);
}

#[test]
fn two_qcc_units_collide_on_runtime_honestly() {
    // One qcc program is one translation unit with its own runtime;
    // linking two is a duplicate-symbol error with names, not UB.
    let inputs = vec![input("/a.qc", HELLO_QC), input("/b.qc", HELLO_QC)];
    let error = build_app(&inputs, "/x.elf").expect_err("two qcc units must fail");
    assert!(error.message.contains("duplicate symbol"), "{}", error.message);
}

#[test]
fn bad_inputs_block() {
    assert!(build_app(&[], "/x.elf").is_err());
    let error = build_app(&[input("/a.rs", "fn main() {}")], "/x.elf")
        .expect_err("unknown kind must fail");
    assert!(error.message.contains("unknown source kind"), "{}", error.message);
    let dup = vec![input("/a.s", LIB_S), input("/a.s", LIB_S)];
    let error = build_app(&dup, "/x.elf").expect_err("duplicate input must fail");
    assert!(error.message.contains("duplicate input"), "{}", error.message);
    let not_utf8 = SourceInput { path: String::from("/a.qc"), data: vec![0xFF, 0xFE] };
    let error = build_app(&[not_utf8], "/x.elf").expect_err("non-UTF8 must fail");
    assert!(error.message.contains("not UTF-8"), "{}", error.message);
}

fn entry(path: &str, size: u64, fill: u8) -> ManifestEntry {
    ManifestEntry {
        path: String::from(path),
        size,
        digest: [fill; 32],
    }
}

#[test]
fn candidate_composition_requires_kernel_loader_and_native_app() {
    let manifest = vec![
        entry("/kernel.elf", 100, 1),
        entry("/EFI/BOOT/BOOTX64.EFI", 50, 2),
        entry("/bin/native-hello.elf", 10, 3),
        entry("/bin/mkimage.elf", 20, 4),
    ];
    let apps = vec![String::from("/bin/native-hello.elf")];
    assert!(validate_candidate_components(&manifest, &apps).is_ok());

    let no_kernel = &manifest[1..];
    let problems = validate_candidate_components(no_kernel, &apps).unwrap_err();
    assert!(problems.iter().any(|p| p.contains("/kernel.elf")), "{problems:?}");

    let missing_app = vec![String::from("/bin/other.elf")];
    let problems = validate_candidate_components(&manifest, &missing_app).unwrap_err();
    assert!(problems.iter().any(|p| p.contains("not in the image manifest")), "{problems:?}");

    let outside = vec![String::from("/native-hello.elf")];
    let problems = validate_candidate_components(&manifest, &outside).unwrap_err();
    assert!(problems.iter().any(|p| p.contains("not under /bin/")), "{problems:?}");

    let problems = validate_candidate_components(&manifest, &[]).unwrap_err();
    assert!(problems.iter().any(|p| p.contains("no natively built")), "{problems:?}");
}

#[test]
fn manifest_mismatch_blocks() {
    let expected = vec![entry("/kernel.elf", 100, 1), entry("/bin/app.elf", 10, 3)];
    assert!(compare_manifests(&expected, &expected).is_empty());

    let mut tampered = expected.clone();
    tampered[0].digest = [9; 32];
    let problems = compare_manifests(&expected, &tampered);
    assert_eq!(problems.len(), 1);
    assert!(problems[0].contains("/kernel.elf: sha256"), "{problems:?}");

    let mut resized = expected.clone();
    resized[1].size = 11;
    assert!(compare_manifests(&expected, &resized)[0].contains("size"));

    let shrunk = &expected[..1];
    assert!(compare_manifests(&expected, shrunk)[0].contains("missing /bin/app.elf"));

    let mut grown = expected.clone();
    grown.push(entry("/bin/extra.elf", 1, 5));
    assert!(compare_manifests(&expected, &grown)[0].contains("unexpected /bin/extra.elf"));
}

#[test]
fn report_states_boundaries_and_blocking() {
    let built = build_app(&[input("/docs/native-hello.qc", HELLO_QC)], "/bin/app.elf")
        .expect("build");
    let run = RunResult { args: String::new(), exit_code: 0, expected_exit: 0 };
    let image = ImageResult {
        path: String::from("/cand.img"),
        size_mib: 16,
        digest: [7; 32],
        manifest_path: String::from("/cand.manifest"),
        files: 99,
    };
    let report = report_text(
        "app",
        &built.sources,
        "/bin/app.elf",
        built.elf.len() as u64,
        &built.sources[0].digest,
        Some(&run),
        Some(&image),
        None,
    );
    assert!(report.starts_with("# qah-native-build-report v1\n"), "{report}");
    assert!(report.contains("source: "), "{report}");
    assert!(report.contains("/docs/native-hello.qc"), "{report}");
    assert!(run.ok());
    assert!(report.contains("run: exit 0 (expected 0)"), "{report}");
    assert!(report.contains("image-path: /cand.img"), "{report}");
    assert!(report.contains("unsigned: yes"), "{report}");
    assert!(report.contains("installed: no"), "{report}");
    assert!(report.contains("kernel: built externally"), "{report}");
    assert!(report.contains("result: ok"), "{report}");

    let blocked = report_text(
        "app",
        &built.sources,
        "/bin/app.elf",
        0,
        &[0; 32],
        Some(&RunResult { args: String::new(), exit_code: 3, expected_exit: 0 }),
        None,
        Some("run exit 3 != expected 0; packaging blocked (red test)"),
    );
    assert!(blocked.contains("result: blocked: run exit 3"), "{blocked}");
}
