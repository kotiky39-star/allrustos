//! native-build — WP16.9.1/16.9.2: сборка приложения и образа-
//! кандидата внутри QAH (ring 3).
//!
//! `native-build build <src.qc|src.s|obj.qo|lib.qa>... -o <app.elf>
//! [--run [--run-args <args>] [--expect-exit N]] [--pack-image
//! <out.img> [--size-mib N] [--manifest <file>]] [--log <file>]
//! [--report <file>]` собирает приложение цепочкой qcc → qasm -c →
//! qasld (ядро `userland::nativebuild`, лог по шагам, ошибки по
//! строкам), по `--run` запускает результат как проверку и только
//! после неё упаковывает кандидат-образ через `/bin/mkimage.elf`
//! (компоненты: ядро, BOOTX64.EFI, `/bin`, `/lib` и само приложение).
//! Битый исходник или красный запуск блокируют упаковку: ELF и образ
//! при ошибке удаляются, кандидат либо целый, либо отсутствует.
//!
//! `native-build candidate --app /bin/<app.elf>... -o <out.img>
//! [--size-mib N] [--manifest <file>] [--report <file>]` собирает
//! загрузочный образ-кандидат из компонентов на диске (внешне
//! собранное ядро + нативно собранные приложения), проверяет состав
//! по sha256-манифесту и образ чтением обратно (`mkimage check`).
//! `native-build verify <image> [--manifest <file>]
//! [--expect-sha256 <hex>]` — та же проверка готового кандидата;
//! несоответствие манифеста или хэша — `BLOCKED`, код 1.
//!
//! Без подписи выпуска и без установки в работающую систему: только
//! кандидат-артефакт и отчёт. Ключ выпуска в госте не хранится,
//! подписание внешнее; установка — WP16.3/WP16.4 после независимой
//! подписи и подтверждения владельца. Ядро в кандидате собрано
//! внешне (Rust-тулчейна в QAH нет) — формулировка WP16.9 требует
//! решения владельца. Проверка кандидата отдельным экземпляром —
//! `tools/wp169_candidate_check.py` на хосте.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use abi::crypto::{sha256, Digest, Sha256};
use abi::sys::open_flags::O_RDONLY;
use userland::imgtool;
use userland::io::File;
use userland::nativebuild::{
    self, ImageResult, RunResult, SourceDigest, SourceInput, MAX_OBJECT,
};
use userland::{Args, entry, eprintln, println};

entry!(main);

const MKIMAGE: &str = "/bin/mkimage.elf";
const DEFAULT_SIZE_MIB: u32 = 16;

fn usage() -> i32 {
    eprintln!("usage: native-build build <src.qc|src.s|obj.qo|lib.qa>... -o <app.elf>");
    eprintln!("                    [--run [--run-args <args>] [--expect-exit N]]");
    eprintln!("                    [--pack-image <out.img> [--size-mib N] [--manifest <file>]]");
    eprintln!("                    [--log <file>] [--report <file>]");
    eprintln!("       native-build candidate --app /bin/<app.elf>... -o <out.img>");
    eprintln!("                    [--size-mib N] [--manifest <file>] [--report <file>]");
    eprintln!("       native-build verify <image> [--manifest <file>] [--expect-sha256 <hex>]");
    2
}

fn help() -> i32 {
    println!("native-build - build apps and a candidate image inside QAH (WP16.9)");
    println!("build:     qcc -> qasm -c -> qasld, optional --run check, then");
    println!("           --pack-image via mkimage; broken source or red run");
    println!("           blocks packaging (outputs removed)");
    println!("candidate: bootable image from components on disk (externally");
    println!("           built kernel + natively built /bin apps), manifest");
    println!("           composition and read-back check");
    println!("verify:    manifest/sha256 check of a candidate; mismatch BLOCKED");
    println!("unsigned candidate only: no release key in guest, not installed;");
    println!("example: /docs/native-hello.qc + /docs/native-lib.s");
    0
}

/// Пути для spawn-аргументов: пробелы в аргументах spawn не
/// экранируются, поэтому такой путь — честная ошибка, не тихая порча.
fn spawnable(path: &str) -> bool {
    !path.is_empty() && !path.bytes().any(|b| b == b' ' || b == b'\t')
}

fn read_input(path: &str) -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; MAX_OBJECT];
    let len = userland::fs::read_bounded(path, &mut buf)
        .map_err(|error| format!("{path}: {error}"))?;
    buf.truncate(len);
    Ok(buf)
}

fn file_digest(path: &str) -> Result<(u64, Digest), String> {
    let mut file = File::open(path, O_RDONLY).map_err(|error| format!("{path}: {error}"))?;
    let mut sha = Sha256::new();
    let mut total = 0u64;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|error| format!("{path}: {error}"))?;
        if n == 0 {
            break;
        }
        sha.update(&buf[..n])
            .ok_or_else(|| format!("{path}: too large to hash"))?;
        total += n as u64;
    }
    file.close().map_err(|error| format!("{path}: {error}"))?;
    Ok((total, sha.finish()))
}

fn write_text(path: &str, text: &str) -> Result<(), String> {
    userland::fs::write(path, text.as_bytes()).map_err(|error| format!("{path}: {error}"))
}

fn remove_quiet(path: &str) {
    let _ = userland::fs::remove_file(path);
}

/// Запуск дочернего инструмента с наследованием консоли: его лог —
/// часть лога сборки, код выхода решает, идём ли дальше.
fn spawn_tool(path: &str, args: &str) -> Result<i32, String> {
    match userland::process::spawn_wait(path, args) {
        Ok((_, status)) => Ok(status.raw()),
        Err(error) => Err(format!("cannot run {path}: {error}")),
    }
}

/// Собирает кандидат-образ через mkimage, проверяет состав по
/// манифесту и образ чтением обратно. При любой ошибке образ
/// удаляется: кандидат либо целый, либо отсутствует.
fn pack_candidate_image(
    image: &str,
    size_mib: u32,
    manifest_path: &str,
    native_apps: Option<&[String]>,
    extra_paths: &[String],
) -> Result<ImageResult, String> {
    for path in [image, manifest_path] {
        if !spawnable(path) {
            return Err(format!("path {path:?} cannot be passed to mkimage (spaces)"));
        }
    }
    let mut paths = String::from("kernel.elf EFI/BOOT/BOOTX64.EFI bin lib");
    for extra in extra_paths {
        if !spawnable(extra) {
            return Err(format!("path {extra:?} cannot be passed to mkimage (spaces)"));
        }
        paths.push(' ');
        paths.push_str(extra);
    }
    let build_args = format!(
        "build / -o {image} --size-mib {size_mib} --manifest {manifest_path} {paths}"
    );
    let code = spawn_tool(MKIMAGE, &build_args)?;
    if code != 0 {
        remove_quiet(image);
        return Err(format!("mkimage build failed with exit {code}"));
    }
    // Состав кандидата по манифесту: ядро, загрузчик и нативные
    // приложения обязаны быть внутри, а не только на диске рядом.
    let manifest_bytes = read_input(manifest_path)?;
    let manifest_text = core::str::from_utf8(&manifest_bytes)
        .map_err(|_| format!("{manifest_path}: not valid UTF-8"))?;
    let manifest = imgtool::parse_manifest(manifest_text)
        .map_err(|error| format!("{manifest_path}: {error}"))?;
    if let Some(apps) = native_apps {
        if let Err(problems) = nativebuild::validate_candidate_components(&manifest, apps) {
        remove_quiet(image);
        return Err(format!(
            "candidate composition blocked: {}",
            problems.join("; ")
            ));
        }
    }
    let check_args = format!("check {image} --manifest {manifest_path}");
    let code = spawn_tool(MKIMAGE, &check_args)?;
    if code != 0 {
        remove_quiet(image);
        return Err(format!(
            "mkimage check failed with exit {code} (manifest mismatch blocks the candidate)"
        ));
    }
    let (_, digest) = file_digest(image)?;
    Ok(ImageResult {
        path: String::from(image),
        size_mib,
        digest,
        manifest_path: String::from(manifest_path),
        files: manifest.len(),
    })
}

fn print_candidate(image: &ImageResult) {
    println!(
        "native-build: candidate image {} ({} MiB, {} files, sha256 {})",
        image.path,
        image.size_mib,
        image.files,
        imgtool::hex(&image.digest)
    );
    println!("native-build: unsigned candidate only; not installed");
}

struct BuildOpts {
    inputs: Vec<String>,
    output: Option<String>,
    run: bool,
    run_args: String,
    expect_exit: i32,
    pack_image: Option<String>,
    size_mib: u32,
    manifest: Option<String>,
    log: Option<String>,
    report: Option<String>,
}

fn cmd_build(args: &Args) -> i32 {
    let mut opts = BuildOpts {
        inputs: Vec::new(),
        output: None,
        run: false,
        run_args: String::new(),
        expect_exit: 0,
        pack_image: None,
        size_mib: DEFAULT_SIZE_MIB,
        manifest: None,
        log: None,
        report: None,
    };
    let mut i = 2;
    while i < args.count() {
        let value = |i: usize| args.get(i + 1).map(String::from);
        match args.get(i) {
            Some("-o") => {
                opts.output = value(i);
                i += 2;
            }
            Some("--run") => {
                opts.run = true;
                i += 1;
            }
            Some("--run-args") => {
                let Some(v) = value(i) else { return usage() };
                opts.run_args = v;
                i += 2;
            }
            Some("--expect-exit") => {
                match args.get(i + 1).and_then(|s| s.parse::<i32>().ok()) {
                    Some(n) => opts.expect_exit = n,
                    None => return usage(),
                }
                i += 2;
            }
            Some("--pack-image") => {
                opts.pack_image = value(i);
                i += 2;
            }
            Some("--size-mib") => {
                match args.get(i + 1).and_then(|s| s.parse::<u32>().ok()) {
                    Some(n) => opts.size_mib = n,
                    None => return usage(),
                }
                i += 2;
            }
            Some("--manifest") => {
                opts.manifest = value(i);
                i += 2;
            }
            Some("--log") => {
                opts.log = value(i);
                i += 2;
            }
            Some("--report") => {
                opts.report = value(i);
                i += 2;
            }
            Some(path) if !path.starts_with('-') => {
                opts.inputs.push(String::from(path));
                i += 1;
            }
            _ => return usage(),
        }
    }
    let Some(output) = opts.output.clone() else {
        return usage();
    };
    if opts.inputs.is_empty() {
        return usage();
    }

    // Отчёт и лог пишутся и при блокировке: причина обязана остаться
    // на диске, а не только в консоли. ELF и образ при ошибке
    // удаляются, чтобы устаревший артефакт не сошёл за свежий.
    let mut log_lines: Vec<String> = Vec::new();
    let finish = |log_lines: &[String],
                  sources: &[SourceDigest],
                  run: Option<&RunResult>,
                  image: Option<&ImageResult>,
                  blocked: Option<&str>|
     -> i32 {
        if let Some(path) = &opts.log {
            let mut text = log_lines.join("\n");
            if !text.is_empty() {
                text.push('\n');
            }
            if let Err(error) = write_text(path, &text) {
                eprintln!("native-build: {error}");
                return 1;
            }
        }
        if let Some(path) = &opts.report {
            let (size, digest) = match file_digest(&output) {
                Ok(pair) => pair,
                Err(_) => (0, [0u8; 32]),
            };
            let text = nativebuild::report_text(
                "app",
                sources,
                &output,
                size,
                &digest,
                run,
                image,
                blocked,
            );
            if let Err(error) = write_text(path, &text) {
                eprintln!("native-build: {error}");
                return 1;
            }
        }
        if blocked.is_some() {
            1
        } else {
            0
        }
    };

    let mut inputs: Vec<SourceInput> = Vec::new();
    for path in &opts.inputs {
        match read_input(path) {
            Ok(data) => inputs.push(SourceInput {
                path: path.clone(),
                data,
            }),
            Err(error) => {
                eprintln!("native-build: {error}");
                remove_quiet(&output);
                if let Some(image) = &opts.pack_image {
                    remove_quiet(image);
                }
                return finish(&log_lines, &[], None, None, Some(&error));
            }
        }
    }
    let built = match nativebuild::build_app(&inputs, &output) {
        Ok(built) => built,
        Err(error) => {
            for line in &error.log {
                println!("{line}");
            }
            eprintln!("native-build: {}", error.message);
            eprintln!("native-build: packaging blocked (broken source)");
            remove_quiet(&output);
            if let Some(image) = &opts.pack_image {
                remove_quiet(image);
            }
            let mut log = error.log.clone();
            log.push(format!("native-build: {}", error.message));
            return finish(&log, &[], None, None, Some(&error.message));
        }
    };
    log_lines = built.log.clone();
    for line in &log_lines {
        println!("{line}");
    }
    if let Err(error) = userland::fs::write(&output, &built.elf)
        .map_err(|error| format!("{output}: {error}"))
    {
        eprintln!("native-build: {error}");
        remove_quiet(&output);
        if let Some(image) = &opts.pack_image {
            remove_quiet(image);
        }
        return finish(&log_lines, &built.sources, None, None, Some(&error));
    }
    let elf_digest = sha256(&built.elf).expect("bounded elf hashes");
    println!(
        "native-build: built {output} ({} bytes, sha256 {})",
        built.elf.len(),
        imgtool::hex(&elf_digest)
    );

    // Запуск — проверка перед упаковкой: красный тест блокирует
    // образ, сам ELF остаётся для разбора.
    let mut run_result: Option<RunResult> = None;
    if opts.run {
        if !spawnable(&output) {
            let error = format!("path {output:?} cannot be spawned (spaces)");
            eprintln!("native-build: {error}");
            if let Some(image) = &opts.pack_image {
                remove_quiet(image);
            }
            return finish(&log_lines, &built.sources, None, None, Some(&error));
        }
        match spawn_tool(&output, &opts.run_args) {
            Ok(code) => {
                println!("native-build: run {output} exit {code}");
                log_lines.push(format!("native-build: run {output} exit {code}"));
                run_result = Some(RunResult {
                    args: opts.run_args.clone(),
                    exit_code: code,
                    expected_exit: opts.expect_exit,
                });
            }
            Err(error) => {
                eprintln!("native-build: {error}");
                if let Some(image) = &opts.pack_image {
                    remove_quiet(image);
                }
                return finish(&log_lines, &built.sources, None, None, Some(&error));
            }
        }
        if let Some(run) = &run_result {
            if !run.ok() {
                let error = format!(
                    "run exit {} != expected {}; packaging blocked (red test)",
                    run.exit_code, run.expected_exit
                );
                eprintln!("native-build: {error}");
                if let Some(image) = &opts.pack_image {
                    remove_quiet(image);
                }
                return finish(
                    &log_lines,
                    &built.sources,
                    run_result.as_ref(),
                    None,
                    Some(&error),
                );
            }
        }
    }

    let mut image_result: Option<ImageResult> = None;
    if let Some(image) = &opts.pack_image {
        let manifest_path = opts
            .manifest
            .clone()
            .unwrap_or_else(|| format!("{image}.manifest"));
        // Приложение обязано попасть в образ: под /bin или /lib оно
        // уже внутри, иначе добавляется своим путём от корня.
        let rel = output.trim_start_matches('/');
        let (native_apps, extra_paths) = if output.starts_with("/bin/") {
            (vec![output.clone()], Vec::new())
        } else if output.starts_with("/lib/") {
            (Vec::new(), Vec::new())
        } else {
            (Vec::new(), vec![String::from(rel)])
        };
        // Состав кандидата требует нативное приложение в /bin;
        // приложение вне /bin упаковывается, но честно не называется
        // кандидатом WP16.9.2 — для него есть подкоманда candidate.
        let packed = pack_candidate_image(
            image,
            opts.size_mib,
            &manifest_path,
            if native_apps.is_empty() {
                None
            } else {
                Some(&native_apps)
            },
            &extra_paths,
        );
        match packed {
            Ok(result) => {
                print_candidate(&result);
                image_result = Some(result);
            }
            Err(error) => {
                eprintln!("native-build: {error}");
                return finish(
                    &log_lines,
                    &built.sources,
                    run_result.as_ref(),
                    None,
                    Some(&error),
                );
            }
        }
    }
    finish(
        &log_lines,
        &built.sources,
        run_result.as_ref(),
        image_result.as_ref(),
        None,
    )
}

fn cmd_candidate(args: &Args) -> i32 {
    let mut apps: Vec<String> = Vec::new();
    let mut output: Option<String> = None;
    let mut size_mib = DEFAULT_SIZE_MIB;
    let mut manifest: Option<String> = None;
    let mut report: Option<String> = None;
    let mut i = 2;
    while i < args.count() {
        match args.get(i) {
            Some("--app") => {
                let Some(path) = args.get(i + 1) else {
                    return usage();
                };
                apps.push(String::from(path));
                i += 2;
            }
            Some("-o") => {
                output = args.get(i + 1).map(String::from);
                i += 2;
            }
            Some("--size-mib") => {
                match args.get(i + 1).and_then(|s| s.parse::<u32>().ok()) {
                    Some(n) => size_mib = n,
                    None => return usage(),
                }
                i += 2;
            }
            Some("--manifest") => {
                manifest = args.get(i + 1).map(String::from);
                i += 2;
            }
            Some("--report") => {
                report = args.get(i + 1).map(String::from);
                i += 2;
            }
            _ => return usage(),
        }
    }
    let Some(output) = output else {
        return usage();
    };
    if apps.is_empty() {
        eprintln!("native-build: candidate needs at least one --app /bin/<app.elf>");
        return usage();
    }
    // Нативные приложения: в /bin и настоящие ELF ET_EXEC, иначе
    // кандидат заявил бы состав, которого нет.
    let mut sources: Vec<SourceDigest> = Vec::new();
    for app in &apps {
        if !app.starts_with("/bin/") {
            eprintln!("native-build: native app {app} is not under /bin/");
            remove_quiet(&output);
            return 1;
        }
        match read_input(app) {
            Ok(data) => {
                if !nativebuild::is_elf_exec(&data) {
                    eprintln!("native-build: native app {app} is not an ELF64 ET_EXEC");
                    remove_quiet(&output);
                    return 1;
                }
                sources.push(SourceDigest {
                    path: app.clone(),
                    size: data.len() as u64,
                    digest: sha256(&data).expect("bounded app hashes"),
                });
            }
            Err(error) => {
                eprintln!("native-build: {error}");
                remove_quiet(&output);
                return 1;
            }
        }
    }
    let manifest_path = manifest.unwrap_or_else(|| format!("{output}.manifest"));
    match pack_candidate_image(&output, size_mib, &manifest_path, Some(&apps), &[]) {
        Ok(image) => {
            print_candidate(&image);
            if let Some(path) = &report {
                let text = nativebuild::report_text(
                    "candidate-image",
                    &sources,
                    &output,
                    u64::from(size_mib) * 1024 * 1024,
                    &image.digest,
                    None,
                    Some(&image),
                    None,
                );
                if let Err(error) = write_text(path, &text) {
                    eprintln!("native-build: {error}");
                    return 1;
                }
            }
            0
        }
        Err(error) => {
            eprintln!("native-build: {error}");
            if let Some(path) = &report {
                let text = nativebuild::report_text(
                    "candidate-image",
                    &sources,
                    &output,
                    0,
                    &[0u8; 32],
                    None,
                    None,
                    Some(&error),
                );
                let _ = write_text(path, &text);
            }
            1
        }
    }
}

fn cmd_verify(args: &Args) -> i32 {
    let mut image: Option<String> = None;
    let mut manifest: Option<String> = None;
    let mut expect: Option<String> = None;
    let mut i = 2;
    while i < args.count() {
        match args.get(i) {
            Some("--manifest") => {
                manifest = args.get(i + 1).map(String::from);
                i += 2;
            }
            Some("--expect-sha256") => {
                expect = args.get(i + 1).map(String::from);
                i += 2;
            }
            Some(path) if !path.starts_with('-') && image.is_none() => {
                image = Some(String::from(path));
                i += 1;
            }
            _ => return usage(),
        }
    }
    let Some(image) = image else {
        return usage();
    };
    if manifest.is_none() && expect.is_none() {
        eprintln!("native-build: verify needs --manifest and/or --expect-sha256");
        return usage();
    }
    if !spawnable(&image) {
        eprintln!("native-build: path {image:?} cannot be passed to mkimage (spaces)");
        return 1;
    }
    if let Some(manifest_path) = &manifest {
        if !spawnable(manifest_path) {
            eprintln!(
                "native-build: path {manifest_path:?} cannot be passed to mkimage (spaces)"
            );
            return 1;
        }
        match spawn_tool(
            MKIMAGE,
            &format!("check {image} --manifest {manifest_path}"),
        ) {
            Ok(0) => {}
            Ok(code) => {
                eprintln!(
                    "native-build: BLOCKED manifest mismatch for {image} (mkimage check exit {code})"
                );
                return 1;
            }
            Err(error) => {
                eprintln!("native-build: {error}");
                return 1;
            }
        }
    }
    let (_, digest) = match file_digest(&image) {
        Ok(pair) => pair,
        Err(error) => {
            eprintln!("native-build: {error}");
            return 1;
        }
    };
    if let Some(expected_text) = &expect {
        match imgtool::parse_digest(expected_text) {
            Ok(expected) if expected == digest => {}
            Ok(_) => {
                eprintln!(
                    "native-build: BLOCKED sha256 mismatch for {image}: {} != expected {}",
                    imgtool::hex(&digest),
                    expected_text
                );
                return 1;
            }
            Err(error) => {
                eprintln!("native-build: {error}");
                return usage();
            }
        }
    }
    println!(
        "native-build: verify ok {image} sha256 {}",
        imgtool::hex(&digest)
    );
    0
}

fn main(args: Args) -> i32 {
    match args.get(1) {
        Some("build") => cmd_build(&args),
        Some("candidate") => cmd_candidate(&args),
        Some("verify") => cmd_verify(&args),
        Some("--help" | "-h" | "help") => help(),
        _ => usage(),
    }
}
