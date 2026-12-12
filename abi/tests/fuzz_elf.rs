//! WP4.4: фаззинг парсера ELF64 на хосте (`make fuzz ITER=N`).
//! Мутационный генератор без внешних крейтов: берёт валидный ET_EXEC/ET_DYN,
//! применяет случайные мутации и требует, чтобы разбор не паниковал.

use abi::elf::{Elf64Header, Elf64ProgramHeader, ElfFile, ELF_MAGIC, ELFCLASS64, ELFDATA2LSB, EV_CURRENT, EM_X86_64, ET_EXEC, ET_DYN, PT_LOAD, PF_R};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0 >> 11
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

const EHDR: usize = core::mem::size_of::<Elf64Header>();
const PHDR: usize = core::mem::size_of::<Elf64ProgramHeader>();

fn valid_elf(e_type: u16) -> Vec<u8> {
    let h = Elf64Header {
        ident: [ELF_MAGIC[0], ELF_MAGIC[1], ELF_MAGIC[2], ELF_MAGIC[3], ELFCLASS64, ELFDATA2LSB, EV_CURRENT, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        e_type,
        e_machine: EM_X86_64,
        e_version: 1,
        e_entry: 0x40_1000,
        e_phoff: EHDR as u64,
        e_shoff: 0,
        e_flags: 0,
        e_ehsize: EHDR as u16,
        e_phentsize: PHDR as u16,
        e_phnum: 1,
        e_shentsize: 0,
        e_shnum: 0,
        e_shstrndx: 0,
    };
    let ph = Elf64ProgramHeader {
        p_type: PT_LOAD,
        p_flags: PF_R,
        p_offset: (EHDR + PHDR) as u64,
        p_vaddr: 0x40_0000,
        p_paddr: 0x40_0000,
        p_filesz: 0x10,
        p_memsz: 0x20,
        p_align: 0x1000,
    };
    let mut out = vec![0u8; EHDR + PHDR + 0x10];
    // SAFETY: буфер вмещает заголовок и таблицу программ; структуры — POD
    // (любой битовый шаблон допустим), write_unaligned не требует выравнивания.
    unsafe {
        core::ptr::write_unaligned(out.as_mut_ptr() as *mut Elf64Header, h);
        core::ptr::write_unaligned(out.as_mut_ptr().add(EHDR) as *mut Elf64ProgramHeader, ph);
    }
    out
}

fn mutate(seed: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut out = seed.to_vec();
    if out.is_empty() {
        out.push(0);
    }
    let n = 1 + rng.below(6);
    for _ in 0..n {
        if out.is_empty() {
            out.push(0);
        }
        match rng.below(5) {
            0 => {
                let i = rng.below(out.len());
                out[i] ^= 1 << rng.below(8);
            }
            1 => {
                let i = rng.below(out.len());
                out[i] = rng.next() as u8;
            }
            2 => {
                let len = rng.below(out.len());
                out.truncate(len);
            }
            3 => {
                let pos = rng.below(out.len() + 1);
                for _ in 0..rng.below(16) {
                    out.insert(pos, rng.next() as u8);
                }
            }
            _ => {
                let a = rng.below(out.len());
                let b = rng.below(out.len());
                out.swap(a, b);
            }
        }
    }
    out
}

#[test]
fn fuzz_elf_no_panic() {
    let seeds = [valid_elf(ET_EXEC), valid_elf(ET_DYN)];
    let iters = std::env::var("ITER")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(10_000);
    let mut rng = Rng(0xC0FFEE_1234_5678);
    let mut panics = 0u64;
    for i in 0..iters {
        let seed = &seeds[rng.below(2)];
        let data = mutate(seed, &mut rng);
        let result = std::panic::catch_unwind(|| {
            let _ = ElfFile::parse(&data);
            let _ = ElfFile::parse_shared(&data);
        });
        if result.is_err() {
            panics += 1;
            eprintln!("fuzz_elf: PANIC at iter {} (len={})", i, data.len());
        }
    }
    assert_eq!(panics, 0, "fuzz_elf: {} panics over {} iterations", panics, iters);
}
