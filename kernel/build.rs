//! Передаёт линковщику скрипт ядра (абсолютный путь — не зависит от cwd cargo).
#[cfg(feature = "wp116-boot-elf-pair")]
mod wp116_boot_elf_build;

fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR");
    println!("cargo:rustc-link-arg=-T{dir}/linker.ld");
    println!("cargo:rustc-link-arg=-zmax-page-size=0x1000");
    // WP10.3.2: перемещаемый образ (PIC + -pie из target JSON). Ядро
    // самодостаточно: неопределённые символы и ленивое связывание дали бы
    // релокации, которые загрузчик не умеет (только R_X86_64_RELATIVE),
    // поэтому оба случая — ошибка линковки, а не сюрприз при загрузке.
    println!("cargo:rustc-link-arg=-zdefs");
    println!("cargo:rustc-link-arg=-znow");
    println!("cargo:rustc-link-arg=-ztext");
    println!("cargo:rerun-if-changed=linker.ld");
    println!("cargo:rerun-if-changed=x86_64-cos-kernel.json");
    #[cfg(feature = "wp116-boot-elf-pair")]
    {
        use std::path::Path;
        let input = Path::new(&dir).join(wp116_boot_elf_build::INPUT_DIR);
        for role in wp116_boot_elf_build::PAIR {
            println!("cargo:rerun-if-changed={}", input.join(role.file()).display());
        }
        let out = std::env::var_os("OUT_DIR").expect("OUT_DIR");
        wp116_boot_elf_build::capture_pair(&input, Path::new(&out))
            .unwrap_or_else(|why| panic!("WP11.6 embedded boot pair: {why}"));
    }
}
