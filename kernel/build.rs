//! Передаёт линковщику скрипт ядра (абсолютный путь — не зависит от cwd cargo).
fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR");
    println!("cargo:rustc-link-arg=-T{dir}/linker.ld");
    println!("cargo:rustc-link-arg=-zmax-page-size=0x1000");
    println!("cargo:rerun-if-changed=linker.ld");
    println!("cargo:rerun-if-changed=x86_64-cos-kernel.json");
    scoped_fixture(&dir);
}

fn scoped_fixture(dir: &str) {
    if std::env::var_os("CARGO_FEATURE_WP94_SCOPED_ALLOC").is_none() {
        return;
    }
    use std::{path::PathBuf, process::Command};
    println!("cargo:rerun-if-changed=modules/wp94_scoped_alloc.rs");
    println!("cargo:rerun-if-changed=../abi/src/module_alloc_v2.rs");
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    let rustc = std::env::var_os("RUSTC").expect("RUSTC");
    let host = std::env::var_os("HOST").expect("HOST");
    let sys = Command::new(&rustc)
        .args(["--print", "sysroot"])
        .output()
        .expect("rustc sysroot");
    assert!(sys.status.success());
    let lld = PathBuf::from(String::from_utf8(sys.stdout).expect("sysroot utf8").trim())
        .join("lib/rustlib")
        .join(host)
        .join("bin/rust-lld");
    let obj = out.join("wp94-scoped.o");
    let elf = out.join("wp94-scoped.ko");
    let fixture = PathBuf::from(dir).join("modules/wp94_scoped_alloc.rs");
    assert!(
        Command::new(rustc)
            .args([
                "--edition",
                "2024",
                "-D",
                "warnings",
                "--target",
                "x86_64-unknown-none",
                "--crate-type",
                "lib",
                "--crate-name",
                "wp94_scoped",
                "--emit",
                "obj",
                "-C",
                "opt-level=2",
                "-C",
                "relocation-model=pic",
                "-C",
                "panic=abort",
                "-Z",
                "plt=yes",
                "-C",
                "force-frame-pointers=yes",
            ])
            .arg(fixture)
            .arg("-o")
            .arg(&obj)
            .status()
            .expect("compile scoped fixture")
            .success()
    );
    assert!(
        Command::new(lld)
            .args([
                "-flavor",
                "gnu",
                "-shared",
                "--hash-style=sysv",
                "-z",
                "relro",
                "-z",
                "now",
                "-soname",
                "wp94-scoped.ko",
                "-o",
            ])
            .arg(elf)
            .arg(obj)
            .status()
            .expect("link scoped fixture")
            .success()
    );
}
