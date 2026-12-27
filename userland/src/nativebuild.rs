//! WP16.9.1/16.9.2: нативная сборка внутри QAH (ring 3), ядро логики.
//!
//! `native-build` собирает приложение из исходников на диске цепочкой
//! WP11.7: `qcc` (язык) → `qasm -c` (объекты QOBJ) → `qasld`
//! (линковка ELF), запускает результат как проверку и упаковывает
//! кандидат-образ инструментами `mkimage` (WP11.7.4). Здесь — чистая
//! логика без syscall: классификация исходников, сборка в памяти с
//! логом по шагам и ошибками по строкам, отчёт кандидата, проверка
//! состава образа-кандидата по манифесту и сверка манифестов.
//! Гостевой бинарь (`userland/src/bin/native-build.rs`) подставляет
//! файлы, запуск и `mkimage`; тот же код проверяют хост-тесты
//! (`tools/wp169_nativebuild_test.rs`).
//!
//! Границы честно: подписи выпуска здесь нет и не будет — ключ
//! выпуска в госте не хранится, кандидат неподписан, подписание
//! внешнее (как WP16.2/WP16.8). В работающую систему ничего не
//! устанавливается: только кандидат-артефакт и отчёт; установка —
//! существующими механизмами WP16.3/WP16.4 (неактивный слот, пробные
//! старты, откат) после независимой подписи и подтверждения
//! владельца. Ядро в образе-кандидате собрано внешне: Rust-тулчейна
//! внутри QAH нет (см. декомпозицию WP11.7/WP16.9), формулировка
//! WP16.9 «без внешней сборочной машины» для ядра недостижима и
//! требует решения владельца о переформулировке карточки.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use abi::crypto::{sha256, Digest};

use crate::imgtool::{hex, ManifestEntry};
use crate::{qasm, qcc, qobj};

/// Предел числа входных файлов одной сборки.
pub const MAX_INPUTS: usize = 64;
/// Предел исходного текста (`.qc`/`.s`), как у бинарей qcc/qasm.
pub const MAX_SOURCE_TEXT: usize = 512 * 1024;
/// Предел объектного файла/архива (`.qo`/`.qa`), как у `qasld`.
pub const MAX_OBJECT: usize = 8 * 1024 * 1024;

/// Вид входного файла по расширению.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceKind {
    /// Язык qcc: компилируется в `.s`, затем в объект.
    Qcc,
    /// Ассемблер qasm: собирается в объект.
    Asm,
    /// Готовый объект QOBJ: сразу в линкер.
    Object,
    /// Архив QARC: сразу в линкер (подтягиваются нужные члены).
    Archive,
}

/// Классифицирует путь по расширению; `None` — не исходник цепочки.
pub fn classify(path: &str) -> Option<SourceKind> {
    if path.ends_with(".qc") {
        Some(SourceKind::Qcc)
    } else if path.ends_with(".s") {
        Some(SourceKind::Asm)
    } else if path.ends_with(".qo") {
        Some(SourceKind::Object)
    } else if path.ends_with(".qa") {
        Some(SourceKind::Archive)
    } else {
        None
    }
}

/// Один вход сборки: путь (для лога и ошибок) и содержимое целиком.
#[derive(Clone, Debug)]
pub struct SourceInput {
    pub path: String,
    pub data: Vec<u8>,
}

/// Хэш и размер одного входа — строка отчёта кандидата.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceDigest {
    pub path: String,
    pub size: u64,
    pub digest: Digest,
}

/// Успешная сборка: ELF целиком в памяти, лог по шагам, хэши входов.
/// Запись на диск — только после успеха целиком (как qcc/qasm/qasld):
/// битый исходник не создаёт ни ELF, ни пакет/образ.
#[derive(Clone, Debug)]
pub struct BuildOutput {
    pub elf: Vec<u8>,
    pub log: Vec<String>,
    pub sources: Vec<SourceDigest>,
}

/// Ошибка сборки: лог выполненных шагов и причина. Ошибки qcc/qasm
/// несут номер строки исходника; ошибки линкера — имена символов.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BuildError {
    pub log: Vec<String>,
    pub message: String,
}

fn stem(path: &str) -> &str {
    let base = path.rsplit('/').next().unwrap_or(path);
    match base.rfind('.') {
        Some(dot) if dot > 0 => &base[..dot],
        _ => base,
    }
}

fn digest_of(data: &[u8]) -> Digest {
    // Входы ограничены MAX_OBJECT, предел sha256 недостижим.
    sha256(data).expect("bounded input hashes")
}

/// Собирает приложение цепочкой qcc → qasm -c → qasld в памяти.
///
/// Каждый `.qc` компилируется в текст `.s` (проверяемый промежуточный
/// результат, в лог — его размер), каждый `.s` (исходный или из qcc)
/// собирается в объект QOBJ, `.qo`/`.qa` идут в линкер как есть.
/// Ограничение qcc честно: программа на языке — одна единица
/// трансляции с runtime в каждом `.s`; вызвать функцию из соседнего
/// `.s` нельзя (объявленная, но не определённая функция — ошибка
/// компиляции), соседние объекты линкуются рядом, а два `.qc` дадут
/// дубли символов runtime от линкера с именами.
pub fn build_app(inputs: &[SourceInput], output_name: &str) -> Result<BuildOutput, BuildError> {
    let mut log: Vec<String> = Vec::new();
    let fail = |log: Vec<String>, message: String| BuildError { log, message };
    if inputs.is_empty() {
        return Err(fail(log, String::from("no input sources")));
    }
    if inputs.len() > MAX_INPUTS {
        return Err(fail(
            log,
            format!("too many inputs (limit {MAX_INPUTS})"),
        ));
    }
    let mut sources: Vec<SourceDigest> = Vec::new();
    let mut objects: Vec<(String, Vec<u8>)> = Vec::new();
    for input in inputs {
        if sources.iter().any(|seen| seen.path == input.path) {
            return Err(fail(log, format!("duplicate input {}", input.path)));
        }
        let Some(kind) = classify(&input.path) else {
            return Err(fail(
                log,
                format!(
                    "{}: unknown source kind (want .qc, .s, .qo or .qa)",
                    input.path
                ),
            ));
        };
        sources.push(SourceDigest {
            path: input.path.clone(),
            size: input.data.len() as u64,
            digest: digest_of(&input.data),
        });
        match kind {
            SourceKind::Object | SourceKind::Archive => {
                if input.data.len() > MAX_OBJECT {
                    return Err(fail(
                        log,
                        format!("{}: object larger than {MAX_OBJECT} bytes", input.path),
                    ));
                }
                objects.push((input.path.clone(), input.data.clone()));
            }
            SourceKind::Qcc | SourceKind::Asm => {
                if input.data.len() > MAX_SOURCE_TEXT {
                    return Err(fail(
                        log,
                        format!(
                            "{}: source larger than {MAX_SOURCE_TEXT} bytes",
                            input.path
                        ),
                    ));
                }
                let Ok(text) = core::str::from_utf8(&input.data) else {
                    return Err(fail(log, format!("{}: source is not UTF-8", input.path)));
                };
                let asm_text;
                let asm_name;
                let asm_source: &str = if kind == SourceKind::Qcc {
                    match qcc::compile(text) {
                        Ok(compiled) => {
                            asm_name = format!("{}.s", stem(&input.path));
                            log.push(format!(
                                "native-build: qcc {} -> {} ({} bytes)",
                                input.path,
                                asm_name,
                                compiled.len()
                            ));
                            asm_text = compiled;
                            &asm_text
                        }
                        Err(error) => {
                            return Err(fail(
                                log,
                                format!("{}: line {}: {}", input.path, error.line, error.message),
                            ));
                        }
                    }
                } else {
                    asm_name = input.path.clone();
                    text
                };
                let parts = match qasm::assemble_object_parts(asm_source) {
                    Ok(parts) => parts,
                    Err(error) => {
                        // Для .qc строка относится к сгенерированному .s:
                        // имя в ошибке обязано это показывать честно.
                        let where_ = if kind == SourceKind::Qcc {
                            format!("{} (generated {})", input.path, asm_name)
                        } else {
                            input.path.clone()
                        };
                        return Err(fail(
                            log,
                            format!("{where_}: line {}: {}", error.line, error.message),
                        ));
                    }
                };
                let object = match qobj::write_object(&parts) {
                    Ok(object) => object,
                    Err(error) => {
                        return Err(fail(log, format!("{}: {}", input.path, error.message)));
                    }
                };
                log.push(format!(
                    "native-build: qasm -c {} -> {}.qo ({} bytes)",
                    asm_name,
                    stem(&input.path),
                    object.len()
                ));
                objects.push((format!("{}.qo", stem(&input.path)), object));
            }
        }
    }
    let names: Vec<&str> = objects.iter().map(|(name, _)| name.as_str()).collect();
    let elf = match qobj::link(&objects) {
        Ok(elf) => elf,
        Err(error) => {
            return Err(fail(log, format!("qasld: {}", error.message)));
        }
    };
    log.push(format!(
        "native-build: qasld {} -> {} ({} bytes)",
        names.join(" "),
        output_name,
        elf.len()
    ));
    Ok(BuildOutput { elf, log, sources })
}

/// ELF64 `ET_EXEC` x86-64 — форма приложения цепочки и `/bin/*.elf`.
/// Проверка кандидата: нативно собранное приложение обязано быть
/// исполняемым ELF, а не любым файлом с нужным именем.
pub fn is_elf_exec(bytes: &[u8]) -> bool {
    bytes.len() >= 20
        && &bytes[..4] == b"\x7fELF"
        && bytes[4] == 2 // ELFCLASS64
        && bytes[5] == 1 // little-endian
        && u16::from_le_bytes([bytes[16], bytes[17]]) == 2 // ET_EXEC
        && u16::from_le_bytes([bytes[18], bytes[19]]) == 62 // x86-64
}

/// Обязательные компоненты образа-кандидата WP16.9.2 по манифесту:
/// внешне собранное ядро, загрузчик и хотя бы одно нативно собранное
/// приложение из `/bin`. Возвращает список недостающего/лишнего
/// требования; пустой результат — состав целый. Красный состав
/// блокирует кандидат так же, как красный тест или хэш.
pub fn validate_candidate_components(
    manifest: &[ManifestEntry],
    native_apps: &[String],
) -> Result<(), Vec<String>> {
    let mut problems: Vec<String> = Vec::new();
    let has = |path: &str| manifest.iter().any(|entry| entry.path == path);
    if !has("/kernel.elf") {
        problems.push(String::from("missing /kernel.elf (externally built kernel)"));
    }
    if !has("/EFI/BOOT/BOOTX64.EFI") {
        problems.push(String::from("missing /EFI/BOOT/BOOTX64.EFI (loader)"));
    }
    if native_apps.is_empty() {
        problems.push(String::from("no natively built application declared"));
    }
    for app in native_apps {
        if !app.starts_with("/bin/") {
            problems.push(format!("native app {app} is not under /bin/"));
        } else if !has(app) {
            problems.push(format!("native app {app} is not in the image manifest"));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

/// Сверка двух манифестов образа (ожидаемый против фактического):
/// список расхождений с путями, пустой — совпадение целиком.
/// Несоответствие хэша/размера/состава блокирует установку.
pub fn compare_manifests(expected: &[ManifestEntry], actual: &[ManifestEntry]) -> Vec<String> {
    let mut problems: Vec<String> = Vec::new();
    for want in expected {
        match actual.iter().find(|entry| entry.path == want.path) {
            None => problems.push(format!("missing {}", want.path)),
            Some(got) => {
                if got.size != want.size {
                    problems.push(format!(
                        "{}: size {} != manifest {}",
                        want.path, got.size, want.size
                    ));
                }
                if got.digest != want.digest {
                    problems.push(format!(
                        "{}: sha256 {} != manifest {}",
                        want.path,
                        hex(&got.digest),
                        hex(&want.digest)
                    ));
                }
            }
        }
    }
    for got in actual {
        if !expected.iter().any(|entry| entry.path == got.path) {
            problems.push(format!("unexpected {}", got.path));
        }
    }
    problems
}

/// Итог запуска собранного приложения как проверки перед упаковкой.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RunResult {
    pub args: String,
    pub exit_code: i32,
    pub expected_exit: i32,
}

impl RunResult {
    pub fn ok(&self) -> bool {
        self.exit_code == self.expected_exit
    }
}

/// Упакованный кандидат-образ в отчёте.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImageResult {
    pub path: String,
    pub size_mib: u32,
    pub digest: Digest,
    pub manifest_path: String,
    pub files: usize,
}

/// Текстовый отчёт кандидата (`# qah-native-build-report v1`):
/// входы с хэшами, результат, запуск, образ и честные границы —
/// неподписан, не установлен, ядро собрано внешне. `blocked` —
/// причина блокировки упаковки/кандидата, если она была.
#[allow(clippy::too_many_arguments)]
pub fn report_text(
    kind: &str,
    sources: &[SourceDigest],
    output_path: &str,
    output_size: u64,
    output_digest: &Digest,
    run: Option<&RunResult>,
    image: Option<&ImageResult>,
    blocked: Option<&str>,
) -> String {
    let mut out = String::from("# qah-native-build-report v1\n");
    out.push_str(&format!("kind: {kind}\n"));
    for source in sources {
        out.push_str(&format!(
            "source: {} {} {}\n",
            hex(&source.digest),
            source.size,
            source.path
        ));
    }
    out.push_str(&format!(
        "output: {} {} {}\n",
        hex(output_digest),
        output_size,
        output_path
    ));
    if let Some(run) = run {
        out.push_str(&format!(
            "run: exit {} (expected {}) args {:?}\n",
            run.exit_code, run.expected_exit, run.args
        ));
    }
    if let Some(image) = image {
        out.push_str(&format!(
            "image: {} {} MiB {} files manifest {}\n",
            hex(&image.digest),
            image.size_mib,
            image.files,
            image.manifest_path
        ));
        out.push_str(&format!("image-path: {}\n", image.path));
    }
    out.push_str("unsigned: yes (no release key in guest; signing is external)\n");
    out.push_str(
        "installed: no (candidate artifact only; install via WP16.3/WP16.4 \
         after independent signing and owner confirmation)\n",
    );
    out.push_str(
        "kernel: built externally (no Rust toolchain in QAH; WP16.9 wording \
         needs an owner decision)\n",
    );
    match blocked {
        Some(reason) => out.push_str(&format!("result: blocked: {reason}\n")),
        None => out.push_str("result: ok\n"),
    }
    out
}
