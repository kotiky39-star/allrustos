//! WP9.7.2: хост-тесты плана перехода kexec (`make unit`): разрезание
//! дескрипторов, пометка `LoaderData`, непересечение биткарты фреймов
//! нового ядра со staging, HHDM/фреймбуфер вне RAM, трамплин.

use super::*;
use crate::boot::efi_memory_type as mt;
use std::vec::Vec;

const MIB: u64 = 1024 * 1024;

fn desc(ty: u32, start: u64, pages: u64) -> EfiMemoryDescriptor {
    EfiMemoryDescriptor {
        ty,
        pad: 0,
        physical_start: start,
        virtual_start: 0,
        number_of_pages: pages,
        attribute: 0xF, // EFI_MEMORY_WB и прочие биты прошивки
    }
}

/// Карта-образец: 256 МиБ, как QEMU в `make test`, с LoaderData
/// действующего ядра и дырой MMIO вверху.
fn sample_map() -> Vec<EfiMemoryDescriptor> {
    std::vec![
        desc(mt::CONVENTIONAL, 0, 0x9F),                    // ниже 1 МиБ
        desc(mt::RESERVED, 0x9F000, 0x61),
        desc(mt::CONVENTIONAL, MIB, 0x8000),                // 1..129 МиБ
        desc(mt::LOADER_DATA, 129 * MIB, 0x800),            // действующее ядро
        desc(mt::CONVENTIONAL, 137 * MIB, 0x7700),          // 137..256 МиБ
        desc(mt::MMIO, 0xFEC0_0000, 0x10),
    ]
}

fn synth(map: &[EfiMemoryDescriptor], staged: &[PhysRange]) -> Vec<EfiMemoryDescriptor> {
    let mut out = std::vec![EfiMemoryDescriptor::default(); map.len() + 2 * staged.len() + 4];
    let n = synthesize_map(map, staged, &mut out).expect("synthesize");
    out.truncate(n);
    out
}

fn pieces(map: &[EfiMemoryDescriptor]) -> Vec<(u32, u64, u64)> {
    map.iter().map(|d| (d.ty, d.physical_start, d.number_of_pages)).collect()
}

#[test]
fn carve_middle_of_conventional() {
    let map = sample_map();
    let staged = [PhysRange { start: 64 * MIB, pages: 16 }];
    let out = synth(&map, &staged);
    assert_eq!(
        pieces(&out),
        std::vec![
            (mt::CONVENTIONAL, 0, 0x9F),
            (mt::RESERVED, 0x9F000, 0x61),
            (mt::CONVENTIONAL, MIB, (63 * MIB) / PAGE_SIZE),
            (mt::LOADER_DATA, 64 * MIB, 16),
            (mt::CONVENTIONAL, 64 * MIB + 16 * PAGE_SIZE, (129 * MIB - 64 * MIB) / PAGE_SIZE - 16),
            (mt::LOADER_DATA, 129 * MIB, 0x800),
            (mt::CONVENTIONAL, 137 * MIB, 0x7700),
            (mt::MMIO, 0xFEC0_0000, 0x10),
        ]
    );
    // Суммарный объём карты не изменился: разрезание, а не изобретение.
    let total: u64 = out.iter().map(|d| d.number_of_pages).sum();
    let before: u64 = map.iter().map(|d| d.number_of_pages).sum();
    assert_eq!(total, before);
}

#[test]
fn carve_at_edges_and_whole_descriptor() {
    let map = sample_map();
    // Впритык к началу Conventional-региона.
    let out = synth(&map, &[PhysRange { start: MIB, pages: 4 }]);
    assert_eq!(pieces(&out)[2], (mt::LOADER_DATA, MIB, 4));
    assert_eq!(pieces(&out)[3].0, mt::CONVENTIONAL);
    assert_eq!(pieces(&out)[3].1, MIB + 4 * PAGE_SIZE);
    // Впритык к концу.
    let out = synth(&map, &[PhysRange { start: 129 * MIB - 4 * PAGE_SIZE, pages: 4 }]);
    let at = pieces(&out).iter().position(|p| p.0 == mt::LOADER_DATA).unwrap();
    assert_eq!(pieces(&out)[at], (mt::LOADER_DATA, 129 * MIB - 4 * PAGE_SIZE, 4));
    assert_eq!(pieces(&out)[at + 1], (mt::LOADER_DATA, 129 * MIB, 0x800));
    // Целиком один дескриптор: тип перевернулся, соседей не прибавилось.
    let small = std::vec![desc(mt::CONVENTIONAL, MIB, 8), desc(mt::CONVENTIONAL, 2 * MIB, 8)];
    let out = synth(&small, &[PhysRange { start: MIB, pages: 8 }]);
    assert_eq!(pieces(&out), std::vec![(mt::LOADER_DATA, MIB, 8), (mt::CONVENTIONAL, 2 * MIB, 8)]);
}

#[test]
fn carve_spanning_adjacent_usable_descriptors() {
    // Непрерывный блок аллокатора может пересечь границу
    // BootServices -> Conventional: оба куска помечаются LoaderData.
    let map = std::vec![
        desc(mt::BOOT_SERVICES_DATA, MIB, 0x100),
        desc(mt::CONVENTIONAL, MIB + 0x100 * PAGE_SIZE, 0x100),
    ];
    let staged = [PhysRange { start: MIB + 0xF0 * PAGE_SIZE, pages: 0x20 }];
    let out = synth(&map, &staged);
    assert_eq!(
        pieces(&out),
        std::vec![
            (mt::BOOT_SERVICES_DATA, MIB, 0xF0),
            (mt::LOADER_DATA, MIB + 0xF0 * PAGE_SIZE, 0x10),
            (mt::LOADER_DATA, MIB + 0x100 * PAGE_SIZE, 0x10),
            (mt::CONVENTIONAL, MIB + 0x110 * PAGE_SIZE, 0xF0),
        ]
    );
}

#[test]
fn carve_refuses_non_usable_and_holes() {
    let map = sample_map();
    // Поверх действующего ядра (LoaderData) вырезать нельзя.
    let err = synthesize_map(&map, &[PhysRange { start: 129 * MIB, pages: 1 }], &mut [desc(0, 0, 0); 32]);
    assert_eq!(err, Err(PlanError::RangeOutsideUsable { start: 129 * MIB }));
    // Частично поверх Reserved.
    let err = synthesize_map(&map, &[PhysRange { start: 0x9E000, pages: 2 }], &mut [desc(0, 0, 0); 32]);
    assert!(matches!(err, Err(PlanError::RangeOutsideUsable { .. })));
    // Дыра в карте (нет дескриптора).
    let err = synthesize_map(&map, &[PhysRange { start: 512 * MIB, pages: 1 }], &mut [desc(0, 0, 0); 32]);
    assert!(matches!(err, Err(PlanError::RangeOutsideUsable { .. })));
    // MMIO.
    let err = synthesize_map(&map, &[PhysRange { start: 0xFEC0_0000, pages: 1 }], &mut [desc(0, 0, 0); 32]);
    assert!(matches!(err, Err(PlanError::RangeOutsideUsable { .. })));
}

#[test]
fn carve_refuses_bad_ranges_and_small_output() {
    let map = sample_map();
    let mut buf = [desc(0, 0, 0); 32];
    assert_eq!(
        synthesize_map(&map, &[PhysRange { start: MIB, pages: 0 }], &mut buf),
        Err(PlanError::EmptyRange { start: MIB })
    );
    assert_eq!(
        synthesize_map(&map, &[PhysRange { start: MIB + 1, pages: 1 }], &mut buf),
        Err(PlanError::UnalignedRange { start: MIB + 1 })
    );
    // Пересечение и обратный порядок.
    let overlap = [PhysRange { start: 64 * MIB, pages: 8 }, PhysRange { start: 64 * MIB + PAGE_SIZE, pages: 8 }];
    assert_eq!(synthesize_map(&map, &overlap, &mut buf), Err(PlanError::OverlappingRanges));
    let reversed = [PhysRange { start: 80 * MIB, pages: 8 }, PhysRange { start: 64 * MIB, pages: 8 }];
    assert_eq!(synthesize_map(&map, &reversed, &mut buf), Err(PlanError::OverlappingRanges));
    // Касание границ — не пересечение.
    let touching = [PhysRange { start: 64 * MIB, pages: 8 }, PhysRange { start: 64 * MIB + 8 * PAGE_SIZE, pages: 8 }];
    assert!(synthesize_map(&map, &touching, &mut buf).is_ok());
    // Малый выходной буфер: честное needed, без частичной записи.
    let mut tiny = [desc(0, 0, 0); 2];
    let err = synthesize_map(&map, &[PhysRange { start: 64 * MIB, pages: 8 }], &mut tiny);
    assert_eq!(err, Err(PlanError::OutputTooSmall { needed: 8 }));
    // Битый входной дескриптор.
    let bad = std::vec![desc(mt::CONVENTIONAL, MIB + 1, 8)];
    assert!(matches!(
        synthesize_map(&bad, &[], &mut buf),
        Err(PlanError::BadDescriptor { .. })
    ));
}

#[test]
fn runtime_attribute_cleared_on_loader_data_pieces() {
    let mut map = sample_map();
    map[2].attribute |= EFI_MEMORY_RUNTIME;
    let out = synth(&map, &[PhysRange { start: 64 * MIB, pages: 4 }]);
    let carved = out.iter().find(|d| d.ty == mt::LOADER_DATA && d.physical_start == 64 * MIB).unwrap();
    assert_eq!(carved.attribute & EFI_MEMORY_RUNTIME, 0);
    let head = out.iter().find(|d| d.physical_start == MIB).unwrap();
    assert_eq!(head.attribute & EFI_MEMORY_RUNTIME, EFI_MEMORY_RUNTIME);
}

#[test]
fn bitmap_never_lands_on_staging() {
    let map = sample_map();
    // Биткарта 256 МиБ: 65536 фреймов -> 2 страницы в начале первого
    // Conventional-региона >= 1 МиБ.
    assert_eq!(bitmap_region(&map), Some(PhysRange { start: MIB, pages: 2 }));
    let cases: &[&[PhysRange]] = &[
        // Staging в самом начале первого Conventional-региона.
        &[PhysRange { start: MIB, pages: 0x100 }],
        // Staging оставляет голову меньше биткарты: биткарта уезжает
        // в кусок после staging, а не на него.
        &[PhysRange { start: MIB + PAGE_SIZE, pages: 0x100 }],
        // Staging съедает первый Conventional-регион целиком.
        &[PhysRange { start: MIB, pages: 0x8000 }],
        // Несколько диапазонов, как настоящий staging.
        &[
            PhysRange { start: 32 * MIB, pages: 0x555 },
            PhysRange { start: 64 * MIB, pages: 17 },
            PhysRange { start: 96 * MIB, pages: 1 },
            PhysRange { start: 100 * MIB, pages: 1 },
            PhysRange { start: 104 * MIB, pages: 1 },
        ],
    ];
    for staged in cases {
        let out = synth(&map, staged);
        let bitmap = verify_plan(&out, staged, 4 * GIB, 0).expect("verify");
        assert!(staged.iter().all(|r| !r.overlaps(bitmap)), "bitmap {bitmap:?} vs {staged:?}");
        // Биткарта лежит в Conventional-куске синтезированной карты.
        assert!(covered_by(&out, bitmap.start, bitmap.end(), |ty| ty == mt::CONVENTIONAL));
    }
}

#[test]
fn verify_refuses_unmarked_staging_and_no_bitmap() {
    let map = sample_map();
    let staged = [PhysRange { start: 64 * MIB, pages: 4 }];
    // Карта без синтеза: staging остался Conventional — отказ.
    assert_eq!(
        verify_plan(&map, &staged, 4 * GIB, 0),
        Err(PlanError::StagedNotLoaderData { start: 64 * MIB })
    );
    // Вся Conventional-память вырезана: биткарте негде жить.
    let all = [
        PhysRange { start: MIB, pages: 0x8000 },
        PhysRange { start: 137 * MIB, pages: 0x7700 },
    ];
    let out = synth(&map, &all);
    assert_eq!(verify_plan(&out, &all, 4 * GIB, 0), Err(PlanError::NoBitmapRegion));
}

#[test]
fn hhdm_covers_framebuffer_outside_ram() {
    let map = sample_map();
    // RAM 256 МиБ, минимум загрузчика — 4 ГиБ.
    assert_eq!(hhdm_size_for(&map, 0), 4 * GIB);
    // Фреймбуфер вне RAM (типичный GOP у 0x8000_0000+) расширяет HHDM.
    assert_eq!(hhdm_size_for(&map, 0x1_4000_0000), 5 * GIB);
    // Зарезервированная дыра у 1 ТиБ HHDM не раздувает.
    let mut with_hole = sample_map();
    with_hole.push(desc(mt::RESERVED, 1024 * GIB, 0x100));
    assert_eq!(hhdm_size_for(&with_hole, 0), 4 * GIB);
    // verify_plan: HHDM меньше фреймбуфера — отказ, в размер — ок.
    let staged = [PhysRange { start: 64 * MIB, pages: 4 }];
    let out = synth(&map, &staged);
    assert!(matches!(
        verify_plan(&out, &staged, 4 * GIB, 0x1_4000_0000),
        Err(PlanError::BadHhdmSize { .. })
    ));
    assert!(verify_plan(&out, &staged, 5 * GIB, 0x1_4000_0000).is_ok());
    // Не кратен 1 ГиБ — отказ.
    assert!(matches!(
        verify_plan(&out, &staged, 4 * GIB + MIB, 0),
        Err(PlanError::BadHhdmSize { .. })
    ));
}

#[test]
fn table_pages_bound_covers_loader_shape() {
    // 4 ГиБ HHDM, образ 1365 страниц: PML4 + 2*(PDPT+4 PD) +
    // (PDPT+PD+3 PT) = 16; оценка с запасом на границу 2 МиБ — 17.
    assert_eq!(table_pages(4 * GIB, 1365), 17);
    assert_eq!(table_pages(4 * GIB, 1), 15);
    // Рост HHDM добавляет PD на каждый ГиБ в обоих отображениях.
    assert_eq!(table_pages(8 * GIB, 1365), 25);
}

#[test]
fn trampoline_encoding() {
    let mut buf = [0u8; 64];
    let n = encode_trampoline(0x1234_5000, 0x2345_6000, 0xFFFF_FFFF_8000_0000, &mut buf).unwrap();
    assert_eq!(n, TRAMPOLINE_LEN);
    assert_eq!(buf[0], 0xFA); // cli
    assert_eq!(buf[1], 0xFC); // cld
    assert_eq!(&buf[2..4], &[0x48, 0xB8]); // mov rax, imm64
    assert_eq!(u64::from_le_bytes(buf[4..12].try_into().unwrap()), 0x1234_5000);
    assert_eq!(&buf[12..16], &[0x48, 0x0F, 0x22, 0xD8]); // mov cr3, rax
    assert_eq!(&buf[16..18], &[0x48, 0xBF]); // mov rdi, imm64
    assert_eq!(u64::from_le_bytes(buf[18..26].try_into().unwrap()), 0x2345_6000);
    assert_eq!(&buf[26..28], &[0x48, 0xB8]); // mov rax, imm64
    assert_eq!(u64::from_le_bytes(buf[28..36].try_into().unwrap()), 0xFFFF_FFFF_8000_0000);
    assert_eq!(&buf[36..38], &[0xFF, 0xE0]); // jmp rax
    assert_eq!(&buf[38..41], &[0xF4, 0xEB, 0xFD]); // hlt; jmp $-3
    // Малый буфер — отказ, а не обрезанный трамплин.
    let mut tiny = [0u8; 8];
    assert_eq!(
        encode_trampoline(0, 0, 0, &mut tiny),
        Err(PlanError::TrampolineBufferTooSmall)
    );
}
