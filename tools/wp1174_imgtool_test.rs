//! WP11.7.4 host tests for the image-tools core
//! (`userland/src/imgtool.rs`): reproducible FAT16/FAT32 image build
//! from a component tree, read-back sha256 manifest, corruption and
//! geometry negatives, and the unsigned WP16.2 package header
//! (byte-identical manifest to tools/release_sign.py; the zero
//! signature slot is rejected by abi::release verification — signing
//! stays external, no release key in the guest). Booting a built
//! image in QEMU is tools/wp1174_boot_check.py (targeted, not unit).
extern crate alloc;

#[path = "../userland/src/imgtool.rs"]
mod imgtool;

use std::collections::BTreeMap;

use fat::{FatFs, FatType};
use imgtool::{ImageError, PackMeta, Source, SourceEntry};

/// Образ в памяти, заполненный мусором: сборка обязана занулить
/// устройство целиком, иначе воспроизводимость зависит от прошлого
/// содержимого файла.
fn garbage_device(mib: u32) -> imgtool::RamDevice {
    imgtool::RamDevice::from_bytes(vec![0xA5; mib as usize * 1024 * 1024])
}

struct MapSource(BTreeMap<String, Vec<u8>>);

impl Source for MapSource {
    fn read_chunks(
        &mut self,
        path: &str,
        sink: &mut dyn FnMut(&[u8]) -> Result<(), ImageError>,
    ) -> Result<u64, ImageError> {
        let data = self
            .0
            .get(path)
            .ok_or_else(|| ImageError { message: format!("no source {path}") })?;
        // Odd chunk size on purpose: streaming must not assume alignment.
        for chunk in data.chunks(7001) {
            sink(chunk)?;
        }
        Ok(data.len() as u64)
    }
}

fn pattern(seed: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| (i as u32 * 31 + u32::from(seed)) as u8).collect()
}

fn tree() -> (Vec<SourceEntry>, MapSource) {
    let files: Vec<(&str, Vec<u8>)> = vec![
        ("/kernel.elf", pattern(1, 300_000)),
        ("/EFI/BOOT/BOOTX64.EFI", pattern(2, 29_184)),
        ("/bin/hello.elf", pattern(3, 38_216)),
        ("/bin/mkimage.elf", pattern(4, 120_000)),
        ("/lib/libdemo.so", pattern(5, 9_999)),
        ("/lib/modules/hello.ko", pattern(6, 4_096)),
        ("/docs/a long file name example.txt", b"lfn\n".to_vec()),
        ("/empty.txt", Vec::new()),
    ];
    let mut entries: Vec<SourceEntry> = files
        .iter()
        .map(|(path, data)| SourceEntry {
            path: path.to_string(),
            is_dir: false,
            size: data.len() as u64,
        })
        .collect();
    entries.push(SourceEntry { path: "/lib/modules".into(), is_dir: true, size: 0 });
    entries.push(SourceEntry { path: "/emptydir".into(), is_dir: true, size: 0 });
    let source = MapSource(
        files.into_iter().map(|(p, d)| (p.to_string(), d)).collect(),
    );
    (entries, source)
}

fn sha(data: &[u8]) -> [u8; 32] {
    abi::crypto::sha256(data).expect("hash")
}

#[test]
fn fat16_image_builds_verifies_and_is_reproducible() {
    let (entries, mut source) = tree();
    let mut dev = garbage_device(16);
    let report = imgtool::build_image(&mut dev, 16, &entries, &mut source).expect("build");
    assert_eq!(report.fat_type, FatType::Fat16);
    assert_eq!(report.files.len(), 8);
    assert!(report.dirs.contains(&"/EFI/BOOT".to_string()));
    assert!(report.dirs.contains(&"/emptydir".to_string()));
    // Manifest hashes are the source hashes, sorted by path.
    let kernel = report.files.iter().find(|f| f.path == "/kernel.elf").unwrap();
    assert_eq!(kernel.digest, sha(&pattern(1, 300_000)));
    let paths: Vec<&str> = report.files.iter().map(|f| f.path.as_str()).collect();
    let mut sorted = paths.clone();
    sorted.sort();
    assert_eq!(paths, sorted);
    // Fixed WP16.1 identity: serial "QAH1", label COSDISK, FAT16.
    assert_eq!(&dev.as_bytes()[39..43], &0x5141_4831u32.to_le_bytes());
    assert_eq!(&dev.as_bytes()[43..54], b"COSDISK    ");
    assert_eq!(&dev.as_bytes()[54..62], b"FAT16   ");
    // fsck of the produced image is clean.
    let mut fs = FatFs::mount(imgtool::RamDevice::from_bytes(dev.as_bytes().to_vec())).expect("mount");
    assert_eq!(fs.fsck_report().expect("fsck"), fat::FsckReport::default());
    assert!(!fs.is_dirty().expect("dirty bit"));
    // Reproducible: reversed entry order over garbage gives same bytes.
    let (mut entries2, mut source2) = tree();
    entries2.reverse();
    let mut dev2 = garbage_device(16);
    let report2 = imgtool::build_image(&mut dev2, 16, &entries2, &mut source2).expect("rebuild");
    assert_eq!(dev.as_bytes(), dev2.as_bytes());
    assert_eq!(report.files, report2.files);
    // Manifest text round-trips.
    let text = imgtool::manifest_text(&report.files);
    assert_eq!(imgtool::parse_manifest(&text).expect("parse"), report.files);
}

#[test]
fn fat32_image_builds_verifies_and_is_reproducible() {
    let (entries, mut source) = tree();
    let mut dev = garbage_device(34);
    let report = imgtool::build_image(&mut dev, 34, &entries, &mut source).expect("build");
    assert_eq!(report.fat_type, FatType::Fat32);
    assert_eq!(&dev.as_bytes()[67..71], &0x5141_4831u32.to_le_bytes());
    assert_eq!(&dev.as_bytes()[71..82], b"COSDISK    ");
    assert_eq!(&dev.as_bytes()[82..90], b"FAT32   ");
    // FSInfo signatures and backup boot sector mirror the primary.
    assert_eq!(&dev.as_bytes()[512..516], &0x4161_5252u32.to_le_bytes());
    assert_eq!(&dev.as_bytes()[..512], &dev.as_bytes()[6 * 512..7 * 512]);
    let mut fs = FatFs::mount(imgtool::RamDevice::from_bytes(dev.as_bytes().to_vec())).expect("mount");
    assert_eq!(fs.fsck_report().expect("fsck"), fat::FsckReport::default());
    assert!(!fs.is_dirty().expect("dirty bit"));
    let (entries2, mut source2) = tree();
    let mut dev2 = imgtool::RamDevice::new(34);
    imgtool::build_image(&mut dev2, 34, &entries2, &mut source2).expect("rebuild");
    assert_eq!(dev.as_bytes(), dev2.as_bytes());
}

/// Аудит 2026-12-29 (P0): расчёт размера FAT32 итерацией до неподвижной
/// точки вечно ходил по 2-циклу при 64/129/194 МиБ (неподвижной точки
/// нет), 65 МиБ сходился. Сборка всех четырёх размеров обязана
/// завершаться, размер FAT в BPB — минимальный вмещающий все кластеры,
/// а формула — сходиться на всём диапазоне FAT32.
#[test]
fn fat32_audit_sizes_build_without_fat_size_cycle() {
    for (mib, want_fat_size) in [(64, 1009), (65, 1024), (129, 2033), (194, 3057)] {
        let (entries, mut source) = tree();
        let mut dev = garbage_device(mib);
        let report = imgtool::build_image(&mut dev, mib, &entries, &mut source)
            .unwrap_or_else(|e| panic!("{mib} MiB build: {}", e.message));
        assert_eq!(report.fat_type, FatType::Fat32);
        let fat_size = u32::from_le_bytes(dev.as_bytes()[36..40].try_into().unwrap());
        assert_eq!(fat_size, want_fat_size, "{mib} MiB BPB fat_size");
        let mut fs = FatFs::mount(imgtool::RamDevice::from_bytes(dev.as_bytes().to_vec()))
            .expect("mount");
        assert_eq!(fs.fsck_report().expect("fsck"), fat::FsckReport::default());
    }
    // Весь диапазон FAT32: формула минимальна и вмещает все кластеры.
    for mib in imgtool::MIN_FAT32_MIB..=imgtool::MAX_IMAGE_MIB {
        let total = mib * 2048;
        let fat_size = fat::fat_size_sectors(total, 32, 2, 4);
        let clusters = total - 32 - 2 * fat_size;
        assert!(clusters >= 65525, "{mib} MiB: {clusters} clusters");
        assert!(
            u64::from(fat_size) * 512 >= (u64::from(clusters) + 2) * 4,
            "{mib} MiB: FAT {fat_size} too small for {clusters} clusters"
        );
        let clusters_prev = total - 32 - 2 * (fat_size - 1);
        assert!(
            u64::from(fat_size - 1) * 512 < (u64::from(clusters_prev) + 2) * 4,
            "{mib} MiB: FAT {fat_size} not minimal"
        );
    }
}

#[test]
fn geometry_gap_and_limits_are_rejected() {
    for mib in [0, 3, 32, 33, 257] {
        assert!(imgtool::geometry(mib).is_err(), "{mib} MiB must be rejected");
    }
    assert_eq!(imgtool::geometry(31).unwrap().0, FatType::Fat16);
    assert_eq!(imgtool::geometry(34).unwrap().0, FatType::Fat32);
}

#[test]
fn bad_trees_are_rejected_before_writing() {
    let (mut entries, mut source) = tree();
    entries.push(SourceEntry { path: "/KERNEL.ELF".into(), is_dir: false, size: 0 });
    let mut dev = garbage_device(16);
    let err = imgtool::build_image(&mut dev, 16, &entries, &mut source).unwrap_err();
    assert!(err.message.contains("duplicate"), "{err}");

    let entries = vec![
        SourceEntry { path: "/bin".into(), is_dir: false, size: 1 },
        SourceEntry { path: "/bin/hello.elf".into(), is_dir: false, size: 1 },
    ];
    let mut source = MapSource(BTreeMap::new());
    let err = imgtool::build_image(&mut dev, 16, &entries, &mut source).unwrap_err();
    assert!(err.message.contains("has children"), "{err}");

    for path in ["relative", "/a//b", "/a/../b", "/", "/a/"] {
        let entries = vec![SourceEntry { path: path.into(), is_dir: false, size: 0 }];
        let err = imgtool::build_image(&mut dev, 16, &entries, &mut source).unwrap_err();
        assert!(err.message.contains("bad image path"), "{path}: {err}");
    }
}

#[test]
fn source_size_mismatch_is_rejected() {
    let (mut entries, mut source) = tree();
    entries[0].size += 1;
    let mut dev = garbage_device(16);
    let err = imgtool::build_image(&mut dev, 16, &entries, &mut source).unwrap_err();
    assert!(err.message.contains("source gave"), "{err}");
}

#[test]
fn verify_detects_corruption_and_garbage() {
    let (entries, mut source) = tree();
    let mut dev = garbage_device(16);
    let report = imgtool::build_image(&mut dev, 16, &entries, &mut source).expect("build");
    // Flip one byte inside kernel.elf data: manifest must change.
    let needle = pattern(1, 64);
    let at = dev
        .as_bytes()
        .windows(64)
        .position(|w| w == needle.as_slice())
        .expect("kernel data in image");
    let mut corrupted = dev.as_bytes().to_vec();
    corrupted[at + 10] ^= 0xFF;
    let mut dev = imgtool::RamDevice::from_bytes(corrupted);
    let after = imgtool::verify_image(&mut dev).expect("verify corrupted");
    assert_ne!(after.files, report.files);
    // Garbage is not an image.
    let mut junk = imgtool::RamDevice::from_bytes(vec![0x5A; 4 * 1024 * 1024]);
    assert!(imgtool::verify_image(&mut junk).is_err());
    // Manifest parse negatives.
    assert!(imgtool::parse_manifest("nope\n").is_err());
    assert!(imgtool::parse_manifest("# qah-image-manifest v1\nzz 1 /x\n").is_err());
    assert!(imgtool::parse_manifest("# qah-image-manifest v1\n").unwrap().is_empty());
}

#[test]
fn unsigned_package_manifest_matches_release_signer() {
    // Same inputs as tools/release_sign.py fixtures; expected manifest
    // bytes generated by that signer (TEST ONLY fixture values).
    let meta = PackMeta {
        key_id: 1,
        sequence: 42,
        version: [0, 16, 2],
        source_revision: imgtool::parse_digest(
            "c19d7cb000000000000000000000000000000000000000000000000000000000",
        )
        .unwrap()[..20]
            .try_into()
            .unwrap(),
        abi_digest: imgtool::parse_digest(
            "c562434025c5c9a3f29291f3082d9c85e3f6a0f4595e68493459c6f1afaffd3b",
        )
        .unwrap(),
        base_digest: imgtool::parse_digest(
            "e5bbc983c38678c0d81a8aa96489d9b78aad3504303f0add152924040b2ffeb7",
        )
        .unwrap(),
        deps: vec![(7, 4), (19, 9)],
    };
    let components = [
        (29, imgtool::parse_digest("bf2f9e5505c0e0f1271410143dcf98542d91da955cd2d497b57c3cd7b938d926").unwrap()),
        (310, imgtool::parse_digest("b9cf3222b71cbb5e145dabccf3da63a2e0e2fcf3e1f1aca8792aa68272f4e58d").unwrap()),
        (4350, imgtool::parse_digest("4af2d75a753384b80a0e7f96a3430f7d01ed470e1b2789819df20ca1c5270495").unwrap()),
    ];
    let (header, manifest_digest) =
        imgtool::unsigned_package_header(&meta, &components).expect("header");
    let expected_manifest = concat!(
        "5141484d4630303201000000010000002a000000000000000000100002000000",
        "c19d7cb000000000000000000000000000000000c562434025c5c9a3f29291f3",
        "082d9c85e3f6a0f4595e68493459c6f1afaffd3be5bbc983c38678c0d81a8aa9",
        "6489d9b78aad3504303f0add152924040b2ffeb7020307000000040000000000",
        "0000130000000900000000000000011d000000bf2f9e5505c0e0f1271410143d",
        "cf98542d91da955cd2d497b57c3cd7b938d9260236010000b9cf3222b71cbb5e",
        "145dabccf3da63a2e0e2fcf3e1f1aca8792aa68272f4e58d03fe1000004af2d7",
        "5a753384b80a0e7f96a3430f7d01ed470e1b2789819df20ca1c5270495",
    );
    let manifest_len = u32::from_le_bytes(header[8..12].try_into().unwrap()) as usize;
    assert_eq!(&header[..8], b"QAHREL02");
    assert_eq!(imgtool::hex(&sha(&header[12..12 + manifest_len])), imgtool::hex(&manifest_digest));
    let manifest_hex: String = header[12..12 + manifest_len]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(manifest_hex, expected_manifest);
    // Zero signature slot: verification inside QAH must reject it.
    assert!(header[12 + manifest_len..].iter().all(|&b| b == 0));
    let mut package = header.clone();
    package.extend_from_slice(b"test bytes; not an EFI image\n");
    package.extend((0..310).map(|i| ((i * 13 + 19) % 256) as u8));
    package.extend((0..4350).map(|i| ((i * 71 + i / 17) % 256) as u8));
    let policy = abi::release::Policy::new(
        abi::release::PLATFORM_X64_UEFI,
        41,
        meta.abi_digest,
        meta.base_digest,
        &[(7, 4), (19, 10)],
        &[abi::release::TrustedKey {
            id: 1,
            status: abi::release::KeyStatus::Active,
            public_key: [
                0xaf, 0xfa, 0xe3, 0x8f, 0xd4, 0x2a, 0x05, 0x14, 0x21, 0x3d, 0x14, 0x02, 0x04, 0x38,
                0x78, 0x61, 0xc5, 0xd7, 0xba, 0xa1, 0x00, 0x06, 0x51, 0xdb, 0x27, 0xe1, 0xb8, 0x00,
                0x12, 0x76, 0x8c, 0xb7,
            ],
        }],
    )
    .expect("policy");
    assert_eq!(
        abi::release::verify_package(&mut &package[..], &policy).unwrap_err(),
        abi::release::Reject::Signature
    );
    // Pack negatives mirror the verifier's rules.
    let mut bad = meta.clone();
    bad.sequence = 0;
    assert!(imgtool::unsigned_package_header(&bad, &components).is_err());
    let oversized = [(5 << 20, components[0].1), components[1], components[2]];
    assert!(imgtool::unsigned_package_header(&meta, &oversized).is_err());
}
