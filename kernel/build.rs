//! Передаёт линковщику скрипт ядра (абсолютный путь — не зависит от cwd cargo).
fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR");
    if std::env::var_os("CARGO_FEATURE_WP131_LIVE_VFS").is_some() {
        println!("cargo:rustc-link-arg=-T{dir}/linker-live-vfs.ld");
        println!("cargo:rerun-if-changed=linker-live-vfs.ld");
    } else {
        println!("cargo:rustc-link-arg=-T{dir}/linker.ld");
    }
    println!("cargo:rustc-link-arg=-zmax-page-size=0x1000");
    println!("cargo:rerun-if-changed=linker.ld");
    println!("cargo:rerun-if-changed=x86_64-cos-kernel.json");
}
