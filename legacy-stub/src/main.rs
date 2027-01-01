//! Legacy BIOS-загрузчик QAH (15.5, реестр строка 1 «Загрузка»).
//!
//! MBR (`boot/mbr.S`) грузит этот stage2 по физическому адресу `0x10000`
//! и прыгает в его первый байт. Дальше:
//!
//! 1. real mode (asm ниже): COM1 + текст BIOS, проверка long mode и A20,
//!    карта памяти E820, VBE LFB 1024x768x32 (или лучший ≤1280x1024),
//!    чтение `\kernel.elf` с FAT32-раздела MBR через int 13h AH=42h
//!    (LFN учитывается, маркер `\QAH-LIVE` даёт Live/RAM) в staging
//!    `0x1000000`, переход в long mode с временной identity-картой 4 ГиБ;
//! 2. long mode (Rust, `stage3_main`): тот же контракт, что у UEFI stub —
//!    ELF PT_LOAD + RELATIVE-релокации (`abi::kaslr`, случайный slide
//!    WP10.3.4), таблицы
//!    identity+HHDM+ядро, BootInfo с картой E820, синтезированной в
//!    EFI-дескрипторы, RSDP из EBDA/0xE0000, прыжок в `_start` ядра
//!    (`rdi` = физический адрес BootInfo, флаг `BOOT_FLAG_LEGACY_BIOS`).
//!
//! Неподдерживаемая конфигурация (нет long mode/A20/int13 ext/FAT32/
//! kernel.elf, мало RAM) — понятный `FATAL: ...` в COM1 и на экран,
//! остановка, а не тройной сбой. Отсутствие VBE LFB не фатально: ядро
//! честно работает только по serial, рабочего стола нет.
#![no_std]
#![no_main]

use core::arch::global_asm;

use abi::boot::{
    BOOT_FLAG_LEGACY_BIOS, BOOT_FLAG_LIVE_RAM, BOOT_INFO_MAGIC, BootInfo, EfiMemoryDescriptor,
    FramebufferInfo, HHDM_BASE, KERNEL_VIRT_BASE, MemoryMapInfo, efi_memory_type,
};
use abi::elf::ElfFile;

/// Магия пакета asm -> Rust (`legacy_info.magic`).
const LEGACY_INFO_MAGIC: u32 = 0x5141_484C; // "QAHL"
/// Куда real-mode часть положила файл kernel.elf и его предел.
const KERNEL_FILE_STAGING: u64 = 0x100_0000;
const KERNEL_FILE_MAX: u64 = 0x100_0000;
const PAGE_SIZE: u64 = 4096;
const GIB: u64 = 1 << 30;
const MAX_E820: usize = 128;

/// Одна запись E820 (24 байта, как отдаёт BIOS).
#[repr(C)]
#[derive(Clone, Copy)]
struct E820Entry {
    base: u64,
    len: u64,
    ty: u32,
    acpi: u32,
}

/// Пакет, который real-mode asm заполняет для Rust-части.
/// Раскладка зафиксирована смещениями в asm ниже, не менять по отдельности.
#[repr(C)]
pub struct LegacyInfo {
    boot_drive: u32,       // +0
    partition_lba: u32,    // +4
    kernel_file_size: u32, // +8
    flags: u32,            // +12: бит0 Live/RAM, бит1 есть VBE LFB
    e820_count: u32,       // +16
    fb_width: u32,         // +20
    fb_height: u32,        // +24
    fb_stride_px: u32,     // +28
    fb_format: u32,        // +32: PIXEL_FORMAT_*
    vbe_mode: u32,         // +36
    fb_base: u64,          // +40
    fb_size: u64,          // +48
    magic: u32,            // +56
    reserved: u32,         // +60
    e820: [E820Entry; MAX_E820], // +64
}

const _: () = assert!(core::mem::offset_of!(LegacyInfo, e820) == 64);
const _: () = assert!(core::mem::size_of::<LegacyInfo>() == 64 + MAX_E820 * 24);

// ---------------------------------------------------------------------------
// Real-mode часть. Соглашения: DS=ES=0x1000 (сегмент stage2), данные boot16
// адресуются disp16 как [label - 0x10000]; стек SS=0x6000:SP=0xF000
// (линейно 0x6F000); bounce-буфер диска 0x60000 (32 КиБ), кэш FAT 0x68000.
// После каждого BIOS-вызова DS/ES восстанавливаются: прошивка вправе их
// испортить, а unreal-дескрипторы после неё не переживают.
// ---------------------------------------------------------------------------
global_asm!(
    r#"
    .section .text.boot16, "ax"
    .code16
    .globl _start16
_start16:
    cli
    xor ax, ax
    mov ss, ax
    mov sp, 0x7C00
    mov ax, 0x1000
    mov ds, ax
    mov es, ax
    mov bl, dl
    /* Стек повыше: bounce-буфер займёт 0x60000..0x68000. */
    mov ax, 0x6000
    mov ss, ax
    mov sp, 0xF000
    cld
    /* Обнулить boot16 BSS (legacy_info, переменные, буферы имён). */
    lea di, [boot16_bss_start - 0x10000]
    lea cx, [boot16_bss_end - 0x10000]
    sub cx, di
    xor al, al
    rep stosb
    mov byte ptr [drive - 0x10000], bl
    mov dword ptr [fat_cached - 0x10000], 0xFFFFFFFF
    sti
    call serial_init
    lea esi, [msg_banner - 0x10000]
    call puts
    /* --- CPU: нужен long mode --- */
    pushfd
    pop eax
    mov ecx, eax
    xor eax, 0x200000
    push eax
    popfd
    pushfd
    pop eax
    xor eax, ecx
    jz fatal_no_cpuid
    mov eax, 0x80000000
    cpuid
    cmp eax, 0x80000001
    jb fatal_no_longmode
    mov eax, 0x80000001
    cpuid
    test edx, 0x20000000
    jz fatal_no_longmode
    /* --- A20 --- */
    mov ax, 0x2401
    int 0x15
    in al, 0x92
    or al, 2
    and al, 0xFE
    out 0x92, al
    cli
    xor ax, ax
    mov fs, ax
    mov ax, 0xFFFF
    mov gs, ax
    mov al, byte ptr fs:[0]
    mov ah, byte ptr gs:[0x10]
    mov byte ptr fs:[0], 0xA5
    cmp byte ptr gs:[0x10], 0xA5
    mov byte ptr fs:[0], al
    sti
    je fatal_no_a20
    mov ax, 0x1000
    mov ds, ax
    mov es, ax
    /* --- E820 --- */
    xor ebx, ebx
    mov dword ptr [e820_n - 0x10000], 0
e820_loop:
    lea di, [legacy_info - 0x10000 + 64]
    mov eax, dword ptr [e820_n - 0x10000]
    imul eax, eax, 24
    add di, ax
    mov eax, 0xE820
    mov edx, 0x534D4150
    mov ecx, 24
    int 0x15
    jc e820_carry
    cmp eax, 0x534D4150
    jne e820_bad
    mov ax, 0x1000
    mov ds, ax
    mov es, ax
    jmp e820_entry_ok
e820_carry:
    mov ax, 0x1000
    mov ds, ax
    mov es, ax
    jmp e820_done
e820_bad:
    mov ax, 0x1000
    mov ds, ax
    mov es, ax
    jmp fatal_e820
e820_entry_ok:
    cmp ecx, 24
    jae e820_counted
    lea di, [legacy_info - 0x10000 + 64 + 20]
    mov eax, dword ptr [e820_n - 0x10000]
    imul eax, eax, 24
    add di, ax
    mov dword ptr [di], 1
e820_counted:
    inc dword ptr [e820_n - 0x10000]
    test ebx, ebx
    jz e820_done
    cmp dword ptr [e820_n - 0x10000], 128
    jb e820_loop
e820_done:
    cmp dword ptr [e820_n - 0x10000], 0
    je fatal_e820
    lea esi, [msg_e820 - 0x10000]
    call puts
    mov eax, dword ptr [e820_n - 0x10000]
    call putdec
    lea esi, [msg_entries - 0x10000]
    call puts
    lea esi, [msg_drive - 0x10000]
    call puts
    movzx eax, byte ptr [drive - 0x10000]
    call putdec
    lea esi, [msg_crlf - 0x10000]
    call puts
    /* --- Диск: int13 extensions --- */
    mov ah, 0x41
    mov bx, 0x55AA
    mov dl, byte ptr [drive - 0x10000]
    int 0x13
    mov ax, 0x1000
    mov ds, ax
    mov es, ax
    jc fatal_no_ext
    cmp bx, 0xAA55
    jne fatal_no_ext
    test cx, 1
    jz fatal_no_ext
    /* --- MBR: активный (или первый) раздел --- */
    xor eax, eax
    mov ecx, 1
    mov edi, 0x60000
    call read_sectors
    mov ax, 0x6000
    mov es, ax
    mov si, 446
    mov ecx, 4
    mov dword ptr [part_lba - 0x10000], 0
part_scan:
    cmp byte ptr es:[si + 4], 0
    je part_next
    cmp dword ptr [part_lba - 0x10000], 0
    jne part_check_active
    mov eax, dword ptr es:[si + 8]
    mov dword ptr [part_lba - 0x10000], eax
    mov eax, dword ptr es:[si + 12]
    mov dword ptr [part_sectors - 0x10000], eax
part_check_active:
    cmp byte ptr es:[si], 0x80
    jne part_next
    mov eax, dword ptr es:[si + 8]
    mov dword ptr [part_lba - 0x10000], eax
    mov eax, dword ptr es:[si + 12]
    mov dword ptr [part_sectors - 0x10000], eax
    jmp part_found
part_next:
    add si, 16
    dec ecx
    jnz part_scan
part_found:
    mov ax, 0x1000
    mov es, ax
    cmp dword ptr [part_lba - 0x10000], 0
    je fatal_no_part
    cmp dword ptr [part_sectors - 0x10000], 0
    je fatal_no_part
    lea esi, [msg_part - 0x10000]
    call puts
    mov eax, dword ptr [part_lba - 0x10000]
    call putdec
    lea esi, [msg_crlf - 0x10000]
    call puts
    /* --- BPB: только FAT32, сектор 512 --- */
    mov eax, dword ptr [part_lba - 0x10000]
    mov ecx, 1
    mov edi, 0x60000
    call read_sectors
    mov ax, 0x6000
    mov es, ax
    cmp word ptr es:[510], 0xAA55
    jne fatal_not_fat32
    cmp word ptr es:[11], 512
    jne fatal_not_fat32
    cmp word ptr es:[17], 0
    jne fatal_not_fat32
    cmp word ptr es:[22], 0
    jne fatal_not_fat32
    cmp dword ptr es:[36], 0
    je fatal_not_fat32
    movzx eax, byte ptr es:[13]
    test eax, eax
    jz fatal_not_fat32
    cmp eax, 128
    ja fatal_not_fat32
    mov dword ptr [spc - 0x10000], eax
    movzx eax, word ptr es:[14]
    add eax, dword ptr [part_lba - 0x10000]
    mov dword ptr [fat_start - 0x10000], eax
    movzx ecx, byte ptr es:[16]
    mov eax, dword ptr es:[36]
    mul ecx
    add eax, dword ptr [fat_start - 0x10000]
    mov dword ptr [data_start - 0x10000], eax
    mov eax, dword ptr es:[44]
    mov dword ptr [root_cluster - 0x10000], eax
    mov ax, 0x1000
    mov es, ax
    /* --- Корневой каталог: kernel.elf (+ маркер QAH-LIVE) --- */
    mov dword ptr [kern_cluster - 0x10000], 0
    mov dword ptr [live_flag - 0x10000], 0
    mov byte ptr [lfn_valid - 0x10000], 0
    mov eax, dword ptr [root_cluster - 0x10000]
    mov dword ptr [cur_cluster - 0x10000], eax
root_cluster_loop:
    cmp dword ptr [cur_cluster - 0x10000], 0x0FFFFFF8
    jae root_done
    cmp dword ptr [cur_cluster - 0x10000], 2
    jb root_done
    mov dword ptr [sector_off - 0x10000], 0
root_chunk_loop:
    mov eax, dword ptr [spc - 0x10000]
    sub eax, dword ptr [sector_off - 0x10000]
    jz root_next_cluster
    cmp eax, 64
    jbe root_chunk_ok
    mov eax, 64
root_chunk_ok:
    mov dword ptr [chunk_sectors - 0x10000], eax
    mov eax, dword ptr [cur_cluster - 0x10000]
    call cluster_lba
    add eax, dword ptr [sector_off - 0x10000]
    mov ecx, dword ptr [chunk_sectors - 0x10000]
    mov edi, 0x60000
    call read_sectors
    mov eax, dword ptr [chunk_sectors - 0x10000]
    shl eax, 4
    mov dword ptr [entries_left - 0x10000], eax
    mov dword ptr [entry_off - 0x10000], 0
root_entry_loop:
    cmp dword ptr [entries_left - 0x10000], 0
    je root_chunk_next
    dec dword ptr [entries_left - 0x10000]
    mov ax, 0x6000
    mov es, ax
    mov si, word ptr [entry_off - 0x10000]
    mov al, byte ptr es:[si]
    test al, al
    jz root_done_es
    cmp al, 0xE5
    je root_entry_next
    mov al, byte ptr es:[si + 11]
    cmp al, 0x0F
    je root_lfn
    test al, 0x18
    jnz root_entry_next_clear
    /* Обычная запись: имя из LFN или 8.3. */
    cmp byte ptr [lfn_valid - 0x10000], 0
    jne root_have_name
    call build_short_name
root_have_name:
    lea esi, [name_buf - 0x10000]
    lea edi, [str_kernel - 0x10000]
    call name_eq
    test eax, eax
    jnz root_kernel_found
    lea esi, [name_buf - 0x10000]
    lea edi, [str_live - 0x10000]
    call name_eq
    test eax, eax
    jz root_entry_next_clear
    mov dword ptr [live_flag - 0x10000], 1
    jmp root_entry_next_clear
root_kernel_found:
    mov ax, 0x6000
    mov es, ax
    mov si, word ptr [entry_off - 0x10000]
    movzx eax, word ptr es:[si + 20]
    shl eax, 16
    movzx ecx, word ptr es:[si + 26]
    or eax, ecx
    mov dword ptr [kern_cluster - 0x10000], eax
    mov eax, dword ptr es:[si + 28]
    mov dword ptr [kern_size - 0x10000], eax
    jmp root_entry_next_clear
root_lfn:
    call collect_lfn
    jmp root_entry_next
root_entry_next_clear:
    mov byte ptr [lfn_valid - 0x10000], 0
root_entry_next:
    mov ax, 0x1000
    mov es, ax
    add dword ptr [entry_off - 0x10000], 32
    jmp root_entry_loop
root_chunk_next:
    mov eax, dword ptr [chunk_sectors - 0x10000]
    add dword ptr [sector_off - 0x10000], eax
    jmp root_chunk_loop
root_next_cluster:
    mov eax, dword ptr [cur_cluster - 0x10000]
    call fat_next
    mov dword ptr [cur_cluster - 0x10000], eax
    jmp root_cluster_loop
root_done_es:
    mov ax, 0x1000
    mov es, ax
root_done:
    cmp dword ptr [kern_cluster - 0x10000], 2
    jb fatal_no_kernel
    cmp dword ptr [kern_size - 0x10000], 0
    je fatal_no_kernel
    cmp dword ptr [kern_size - 0x10000], 0x1000000
    ja fatal_kernel_big
    lea esi, [msg_kernel - 0x10000]
    call puts
    mov eax, dword ptr [kern_size - 0x10000]
    call putdec
    lea esi, [msg_bytes - 0x10000]
    call puts
    /* --- Загрузка файла цепочкой кластеров, непрерывные пробеги одним
       int13 в bounce, оттуда unreal-копия в staging 0x1000000. --- */
    mov eax, dword ptr [kern_cluster - 0x10000]
    mov dword ptr [cur_cluster - 0x10000], eax
    mov eax, dword ptr [kern_size - 0x10000]
    mov dword ptr [bytes_left - 0x10000], eax
    mov dword ptr [staging - 0x10000], 0x1000000
load_loop:
    cmp dword ptr [bytes_left - 0x10000], 0
    je load_done
    cmp dword ptr [cur_cluster - 0x10000], 2
    jb fatal_truncated
    cmp dword ptr [cur_cluster - 0x10000], 0x0FFFFFF8
    jae fatal_truncated
    mov dword ptr [run_clusters - 0x10000], 1
load_run_grow:
    mov eax, dword ptr [run_clusters - 0x10000]
    inc eax
    mul dword ptr [spc - 0x10000]
    cmp eax, 64
    ja load_run_ready
    shl eax, 9
    cmp eax, dword ptr [bytes_left - 0x10000]
    jae load_run_ready
    mov eax, dword ptr [cur_cluster - 0x10000]
    add eax, dword ptr [run_clusters - 0x10000]
    dec eax
    call fat_next
    mov ecx, dword ptr [cur_cluster - 0x10000]
    add ecx, dword ptr [run_clusters - 0x10000]
    cmp eax, ecx
    jne load_run_ready
    inc dword ptr [run_clusters - 0x10000]
    jmp load_run_grow
load_run_ready:
    mov eax, dword ptr [run_clusters - 0x10000]
    mul dword ptr [spc - 0x10000]
    mov dword ptr [run_sectors - 0x10000], eax
    mov eax, dword ptr [cur_cluster - 0x10000]
    call cluster_lba
    mov ecx, dword ptr [run_sectors - 0x10000]
    mov edi, 0x60000
    call read_sectors
    mov ecx, dword ptr [run_sectors - 0x10000]
    shl ecx, 9
    cmp ecx, dword ptr [bytes_left - 0x10000]
    jbe load_copy
    mov ecx, dword ptr [bytes_left - 0x10000]
load_copy:
    mov dword ptr [copy_len - 0x10000], ecx
    mov esi, 0x60000
    mov edi, dword ptr [staging - 0x10000]
    call unreal_copy
    mov eax, dword ptr [copy_len - 0x10000]
    add dword ptr [staging - 0x10000], eax
    sub dword ptr [bytes_left - 0x10000], eax
    cmp dword ptr [bytes_left - 0x10000], 0
    je load_done
    mov eax, dword ptr [cur_cluster - 0x10000]
    add eax, dword ptr [run_clusters - 0x10000]
    dec eax
    call fat_next
    mov dword ptr [cur_cluster - 0x10000], eax
    jmp load_loop
load_done:
    lea esi, [msg_loaded - 0x10000]
    call puts
    /* --- VBE: 1024x768x32 LFB предпочтительно --- */
    call vbe_setup
    /* --- Пакет для Rust --- */
    movzx eax, byte ptr [drive - 0x10000]
    mov dword ptr [legacy_info - 0x10000 + 0], eax
    mov eax, dword ptr [part_lba - 0x10000]
    mov dword ptr [legacy_info - 0x10000 + 4], eax
    mov eax, dword ptr [kern_size - 0x10000]
    mov dword ptr [legacy_info - 0x10000 + 8], eax
    mov eax, dword ptr [live_flag - 0x10000]
    or eax, dword ptr [fb_flag - 0x10000]
    mov dword ptr [legacy_info - 0x10000 + 12], eax
    mov eax, dword ptr [e820_n - 0x10000]
    mov dword ptr [legacy_info - 0x10000 + 16], eax
    mov dword ptr [legacy_info - 0x10000 + 56], 0x5141484C
    /* --- BSS Rust-части обнулить (legacy_info вне __bss_start) --- */
    mov edi, offset __bss_start
    mov ecx, offset __bss_end
    sub ecx, edi
    call unreal_zero
    /* --- Временные таблицы: identity 4 ГиБ по 2 МиБ, PML4 на 0x70000 --- */
    mov edi, 0x70000
    mov ecx, 0x6000
    call unreal_zero
    cli
    lgdt [gdtptr - 0x10000]
    mov eax, cr0
    or al, 1
    mov cr0, eax
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov eax, cr0
    and al, 0xFE
    mov cr0, eax
    /* DS/ES: плоские дескрипторы в кэше (base 0, limit 4 ГиБ). */
    mov edi, 0x70000
    mov dword ptr [edi], 0x71003
    mov dword ptr [edi + 4], 0
    mov edi, 0x71000
    mov eax, 0x72003
    mov ecx, 4
tmp_pdpt:
    mov dword ptr [edi], eax
    mov dword ptr [edi + 4], 0
    add eax, 0x1000
    add edi, 8
    dec ecx
    jnz tmp_pdpt
    mov edi, 0x72000
    mov eax, 0x83
    mov ecx, 2048
tmp_pd:
    mov dword ptr [edi], eax
    mov dword ptr [edi + 4], 0
    add eax, 0x200000
    add edi, 8
    dec ecx
    jnz tmp_pd
    mov eax, cr4
    or eax, 0x20
    mov cr4, eax
    mov eax, 0x70000
    mov cr3, eax
    mov ecx, 0xC0000080
    rdmsr
    or eax, 0x900
    wrmsr
    mov eax, cr0
    or eax, 0x80000003
    and eax, 0xFFFFFFF3
    mov cr0, eax
    .byte 0x66, 0xEA
    .long boot64
    .word 0x08

    .code64
boot64:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    xor ax, ax
    mov fs, ax
    mov gs, ax
    mov rsp, 0x6F000
    mov edi, offset legacy_info
    call stage3_main
boot64_hang:
    cli
    hlt
    jmp boot64_hang

    .code16
/* --- Подпрограммы real mode --- */
serial_init:
    push eax
    push edx
    mov dx, 0x3F9
    xor al, al
    out dx, al
    mov dx, 0x3FB
    mov al, 0x80
    out dx, al
    mov dx, 0x3F8
    mov al, 1
    out dx, al
    mov dx, 0x3F9
    xor al, al
    out dx, al
    mov dx, 0x3FB
    mov al, 3
    out dx, al
    mov dx, 0x3FC
    mov al, 0x0B
    out dx, al
    pop edx
    pop eax
    ret

/* al = символ; COM1 всегда, BIOS teletype пока текстовый режим. */
putc:
    push eax
    push ebx
    push ecx
    push edx
    mov bl, al
putc_wait:
    mov dx, 0x3FD
    in al, dx
    test al, 0x20
    jz putc_wait
    mov dx, 0x3F8
    mov al, bl
    out dx, al
    cmp byte ptr [text_off - 0x10000], 0
    jne putc_done
    mov al, bl
    mov ah, 0x0E
    mov bx, 0x0007
    int 0x10
    mov ax, 0x1000
    mov ds, ax
    mov es, ax
putc_done:
    pop edx
    pop ecx
    pop ebx
    pop eax
    ret

/* esi = offset строки в сегменте stage2. */
puts:
    push eax
    push esi
puts_loop:
    mov al, byte ptr [esi]
    test al, al
    jz puts_done
    call putc
    inc esi
    jmp puts_loop
puts_done:
    pop esi
    pop eax
    ret

/* eax = число, десятичная печать. */
putdec:
    push eax
    push ecx
    push edx
    push esi
    lea esi, [num_buf_end - 0x10000]
    mov byte ptr [esi], 0
    mov ecx, 10
putdec_loop:
    xor edx, edx
    div ecx
    add dl, 0x30
    dec esi
    mov byte ptr [esi], dl
    test eax, eax
    jnz putdec_loop
    call puts
    pop esi
    pop edx
    pop ecx
    pop eax
    ret

fatal_no_cpuid:
    lea esi, [msg_no_cpuid - 0x10000]
    jmp fatal
fatal_no_longmode:
    lea esi, [msg_no_longmode - 0x10000]
    jmp fatal
fatal_no_a20:
    lea esi, [msg_no_a20 - 0x10000]
    jmp fatal
fatal_e820:
    lea esi, [msg_e820_fail - 0x10000]
    jmp fatal
fatal_no_ext:
    lea esi, [msg_no_ext - 0x10000]
    jmp fatal
fatal_no_part:
    lea esi, [msg_no_part - 0x10000]
    jmp fatal
fatal_not_fat32:
    lea esi, [msg_not_fat32 - 0x10000]
    jmp fatal
fatal_no_kernel:
    lea esi, [msg_no_kernel - 0x10000]
    jmp fatal
fatal_kernel_big:
    lea esi, [msg_kernel_big - 0x10000]
    jmp fatal
fatal_truncated:
    lea esi, [msg_truncated - 0x10000]
    jmp fatal
fatal_disk:
    lea esi, [msg_disk - 0x10000]
    jmp fatal
/* esi = причина. Понятный отказ и остановка, без перезагрузки. */
fatal:
    push esi
    lea esi, [msg_fatal - 0x10000]
    call puts
    pop esi
    call puts
    lea esi, [msg_halted - 0x10000]
    call puts
    cli
fatal_hang:
    hlt
    jmp fatal_hang

/* eax=LBA, ecx=секторов (<=64), edi=линейный буфер <1 МиБ, 16-выровнен.
   Портит eax, ecx, edx, esi. Ошибка чтения фатальна. */
read_sectors:
    lea esi, [dap - 0x10000]
    mov byte ptr [esi], 16
    mov byte ptr [esi + 1], 0
    mov word ptr [esi + 2], cx
    mov word ptr [esi + 4], 0
    mov edx, edi
    shr edx, 4
    mov word ptr [esi + 6], dx
    mov dword ptr [esi + 8], eax
    mov dword ptr [esi + 12], 0
    mov ah, 0x42
    mov dl, byte ptr [drive - 0x10000]
    int 0x13
    mov ax, 0x1000
    mov ds, ax
    mov es, ax
    jc fatal_disk
    ret

/* eax=кластер -> eax=LBA первого сектора. Портит edx. */
cluster_lba:
    sub eax, 2
    mul dword ptr [spc - 0x10000]
    add eax, dword ptr [data_start - 0x10000]
    ret

/* eax=кластер -> eax=следующий. Сохраняет ecx, edx, esi, edi. */
fat_next:
    push ecx
    push edx
    push esi
    shl eax, 2
    mov ecx, eax
    shr eax, 9
    add eax, dword ptr [fat_start - 0x10000]
    cmp eax, dword ptr [fat_cached - 0x10000]
    je fat_next_hit
    mov dword ptr [fat_cached - 0x10000], eax
    push ecx
    mov ecx, 1
    mov edi, 0x68000
    call read_sectors
    pop ecx
fat_next_hit:
    and ecx, 511
    mov ax, 0x6800
    mov es, ax
    mov eax, dword ptr es:[ecx]
    and eax, 0x0FFFFFFF
    push eax
    mov ax, 0x1000
    mov es, ax
    pop eax
    pop esi
    pop edx
    pop ecx
    ret

/* LFN-запись в bounce по entry_off: собрать имя в name_buf.
   Части приходят в обратном порядке, seq в младших 5 битах. */
collect_lfn:
    push eax
    push ecx
    push edx
    push esi
    push edi
    mov ax, 0x6000
    mov es, ax
    mov si, word ptr [entry_off - 0x10000]
    movzx eax, byte ptr es:[si]
    test al, 0x40
    jz collect_lfn_part
    lea edi, [name_buf - 0x10000]
    mov ecx, 256
    xor al, al
    push es
    mov ax, 0x1000
    mov es, ax
    rep stosb
    pop es
    mov byte ptr [lfn_valid - 0x10000], 1
    mov si, word ptr [entry_off - 0x10000]
    movzx eax, byte ptr es:[si]
collect_lfn_part:
    and eax, 0x1F
    test eax, eax
    jz collect_lfn_done
    cmp eax, 20
    ja collect_lfn_done
    dec eax
    imul eax, eax, 13
    lea edi, [name_buf - 0x10000]
    add edi, eax
    mov ecx, 5
    lea esi, [entry_off - 0x10000]
    mov si, word ptr [esi]
    add si, 1
    call lfn_copy_chars
    mov si, word ptr [entry_off - 0x10000]
    add si, 14
    mov ecx, 6
    call lfn_copy_chars
    mov si, word ptr [entry_off - 0x10000]
    add si, 28
    mov ecx, 2
    call lfn_copy_chars
collect_lfn_done:
    mov ax, 0x1000
    mov es, ax
    pop edi
    pop esi
    pop edx
    pop ecx
    pop eax
    ret
/* es:si = UTF-16 символы, edi = куда (DS), ecx = сколько. Только ASCII. */
lfn_copy_chars:
    push eax
lfn_copy_loop:
    mov al, byte ptr es:[si]
    mov byte ptr [edi], al
    add si, 2
    inc edi
    dec ecx
    jnz lfn_copy_loop
    pop eax
    ret

/* 8.3 имя записи в bounce по entry_off -> name_buf (с точкой, без пробелов). */
build_short_name:
    push eax
    push ecx
    push esi
    push edi
    mov ax, 0x6000
    mov es, ax
    mov si, word ptr [entry_off - 0x10000]
    lea edi, [name_buf - 0x10000]
    mov ecx, 8
build_short_main:
    mov al, byte ptr es:[si]
    cmp al, 0x20
    je build_short_ext_start
    mov byte ptr [edi], al
    inc edi
    inc si
    dec ecx
    jnz build_short_main
build_short_ext_start:
    mov si, word ptr [entry_off - 0x10000]
    add si, 8
    cmp byte ptr es:[si], 0x20
    je build_short_done
    mov byte ptr [edi], 0x2E
    inc edi
    mov ecx, 3
build_short_ext:
    mov al, byte ptr es:[si]
    cmp al, 0x20
    je build_short_done
    mov byte ptr [edi], al
    inc edi
    inc si
    dec ecx
    jnz build_short_ext
build_short_done:
    mov byte ptr [edi], 0
    mov ax, 0x1000
    mov es, ax
    pop edi
    pop esi
    pop ecx
    pop eax
    ret

/* esi, edi = offset-ы строк; eax=1 если равны без учёта регистра ASCII. */
name_eq:
    push ecx
    push esi
    push edi
name_eq_loop:
    mov al, byte ptr [esi]
    mov ah, byte ptr [edi]
    cmp al, 0x41
    jb name_eq_cmp
    cmp al, 0x5A
    ja name_eq_cmp
    add al, 0x20
name_eq_cmp:
    cmp al, ah
    jne name_eq_no
    test al, al
    jz name_eq_yes
    inc esi
    inc edi
    jmp name_eq_loop
name_eq_yes:
    mov eax, 1
    jmp name_eq_out
name_eq_no:
    xor eax, eax
name_eq_out:
    pop edi
    pop esi
    pop ecx
    ret

/* esi=src linear, edi=dst linear, ecx=len. Unreal-копия через плоские
   дескрипторы; DS/ES восстанавливаются в сегмент stage2. Портит eax. */
unreal_copy:
    push esi
    push edi
    push ecx
    cli
    lgdt [gdtptr - 0x10000]
    mov eax, cr0
    or al, 1
    mov cr0, eax
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov eax, cr0
    and al, 0xFE
    mov cr0, eax
    cld
    .byte 0x67
    rep movsb
    mov ax, 0x1000
    mov ds, ax
    mov es, ax
    sti
    pop ecx
    pop edi
    pop esi
    ret

/* edi=dst linear, ecx=len: обнуление через unreal ES. Портит eax. */
unreal_zero:
    push edi
    push ecx
    cli
    lgdt [gdtptr - 0x10000]
    mov eax, cr0
    or al, 1
    mov cr0, eax
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov eax, cr0
    and al, 0xFE
    mov cr0, eax
    xor al, al
    cld
    .byte 0x67
    rep stosb
    mov ax, 0x1000
    mov ds, ax
    mov es, ax
    sti
    pop ecx
    pop edi
    ret

/* VBE: выбрать и установить LFB-режим. Нет режима — предупреждение,
   fb_flag=0, ядро уйдёт в serial-only. */
vbe_setup:
    mov dword ptr [fb_flag - 0x10000], 0
    mov dword ptr [vbe_best_mode - 0x10000], 0
    mov dword ptr [vbe_best_score - 0x10000], 0
    lea di, [vbeinfo - 0x10000]
    mov dword ptr [di], 0x32454256
    mov ax, 0x4F00
    int 0x10
    mov bx, 0x1000
    mov ds, bx
    mov es, bx
    cmp ax, 0x004F
    jne vbe_none
    lea di, [vbeinfo - 0x10000]
    cmp dword ptr [di], 0x41534556
    jne vbe_none
    movzx eax, word ptr [di + 16]
    shl eax, 4
    movzx ecx, word ptr [di + 14]
    add eax, ecx
    mov dword ptr [vbe_list - 0x10000], eax
vbe_mode_loop:
    mov eax, dword ptr [vbe_list - 0x10000]
    mov ecx, eax
    shr ecx, 4
    mov fs, cx
    and eax, 0xF
    mov si, ax
    mov cx, word ptr fs:[si]
    cmp cx, 0xFFFF
    je vbe_pick_done
    add dword ptr [vbe_list - 0x10000], 2
    mov word ptr [vbe_cur_mode - 0x10000], cx
    lea di, [modeinfo - 0x10000]
    mov ax, 0x4F01
    int 0x10
    mov bx, 0x1000
    mov ds, bx
    mov es, bx
    cmp ax, 0x004F
    jne vbe_mode_loop
    lea di, [modeinfo - 0x10000]
    mov ax, word ptr [di]
    and ax, 0x81
    cmp ax, 0x81
    jne vbe_mode_loop
    cmp byte ptr [di + 25], 32
    jne vbe_mode_loop
    cmp byte ptr [di + 27], 6
    jne vbe_mode_loop
    cmp dword ptr [di + 40], 0
    je vbe_mode_loop
    cmp byte ptr [di + 32], 16
    je vbe_format_ok
    cmp byte ptr [di + 32], 0
    jne vbe_mode_loop
vbe_format_ok:
    movzx eax, word ptr [di + 18]
    movzx ecx, word ptr [di + 20]
    cmp eax, 640
    jb vbe_mode_loop
    cmp ecx, 480
    jb vbe_mode_loop
    cmp eax, 1024
    jne vbe_score
    cmp ecx, 768
    jne vbe_score
    mov dword ptr [vbe_best_score - 0x10000], 0xFFFFFFFF
    call vbe_record
    jmp vbe_pick_done
vbe_score:
    cmp eax, 1280
    ja vbe_mode_loop
    cmp ecx, 1024
    ja vbe_mode_loop
    mul ecx
    cmp eax, dword ptr [vbe_best_score - 0x10000]
    jbe vbe_mode_loop
    mov dword ptr [vbe_best_score - 0x10000], eax
    call vbe_record
    jmp vbe_mode_loop
vbe_pick_done:
    cmp dword ptr [vbe_best_mode - 0x10000], 0
    je vbe_none
    lea esi, [msg_vbe - 0x10000]
    call puts
    mov eax, dword ptr [legacy_info - 0x10000 + 20]
    call putdec
    mov al, 0x78
    call putc
    mov eax, dword ptr [legacy_info - 0x10000 + 24]
    call putdec
    lea esi, [msg_crlf - 0x10000]
    call puts
    mov byte ptr [text_off - 0x10000], 1
    mov bx, word ptr [vbe_best_mode - 0x10000]
    or bx, 0x4000
    mov ax, 0x4F02
    int 0x10
    mov bx, 0x1000
    mov ds, bx
    mov es, bx
    cmp ax, 0x004F
    jne vbe_set_failed
    mov dword ptr [fb_flag - 0x10000], 2
    ret
vbe_set_failed:
    lea esi, [msg_vbe_fail - 0x10000]
    call puts
    ret
vbe_none:
    lea esi, [msg_vbe_none - 0x10000]
    call puts
    ret

/* Записать текущий modeinfo в legacy_info как выбранный режим. */
vbe_record:
    push eax
    push ecx
    lea di, [modeinfo - 0x10000]
    movzx eax, word ptr [vbe_cur_mode - 0x10000]
    mov dword ptr [vbe_best_mode - 0x10000], eax
    mov dword ptr [legacy_info - 0x10000 + 36], eax
    movzx eax, word ptr [di + 18]
    mov dword ptr [legacy_info - 0x10000 + 20], eax
    movzx eax, word ptr [di + 20]
    mov dword ptr [legacy_info - 0x10000 + 24], eax
    movzx eax, word ptr [di + 16]
    shr eax, 2
    mov dword ptr [legacy_info - 0x10000 + 28], eax
    xor eax, eax
    cmp byte ptr [di + 32], 16
    jne vbe_record_format
    mov eax, 1
vbe_record_format:
    mov dword ptr [legacy_info - 0x10000 + 32], eax
    mov eax, dword ptr [di + 40]
    mov dword ptr [legacy_info - 0x10000 + 40], eax
    mov dword ptr [legacy_info - 0x10000 + 44], 0
    movzx eax, word ptr [di + 16]
    movzx ecx, word ptr [di + 20]
    mul ecx
    mov dword ptr [legacy_info - 0x10000 + 48], eax
    mov dword ptr [legacy_info - 0x10000 + 52], 0
    pop ecx
    pop eax
    ret

    .section .rodata.boot16, "a"
msg_banner: .asciz "QAH legacy BIOS loader (MBR+stage2)\r\n"
msg_e820: .asciz "  e820: "
msg_drive: .asciz "  boot drive: "
msg_entries: .asciz " entries\r\n"
msg_part: .asciz "  partition LBA "
msg_kernel: .asciz "  kernel.elf: "
msg_bytes: .asciz " bytes, loading"
msg_loaded: .asciz " done\r\n"
msg_vbe: .asciz "  vbe lfb: "
msg_vbe_none: .asciz "  vbe: no 32bpp linear framebuffer mode, serial console only\r\n"
msg_vbe_fail: .asciz "  vbe: mode set failed, serial console only\r\n"
msg_crlf: .asciz "\r\n"
msg_fatal: .asciz "QAH legacy loader: FATAL: "
msg_halted: .asciz "\r\nSystem halted. Fix the boot disk and reset.\r\n"
msg_no_cpuid: .asciz "CPU has no CPUID (x86-64 required)"
msg_no_longmode: .asciz "CPU has no long mode (x86-64 required)"
msg_no_a20: .asciz "A20 gate could not be enabled"
msg_e820_fail: .asciz "BIOS E820 memory map unavailable"
msg_no_ext: .asciz "BIOS int13 extensions unavailable (need LBA disk access)"
msg_no_part: .asciz "no MBR partition on boot disk"
msg_not_fat32: .asciz "boot partition is not FAT32 with 512-byte sectors"
msg_no_kernel: .asciz "kernel.elf not found in FAT32 root directory"
msg_kernel_big: .asciz "kernel.elf larger than 16 MiB staging limit"
msg_truncated: .asciz "kernel.elf cluster chain ends early (truncated file)"
msg_disk: .asciz "disk read failed (int13 AH=42h)"
str_kernel: .asciz "kernel.elf"
str_live: .asciz "qah-live"
    .align 8
gdt:
    .quad 0
    .quad 0x00AF9A000000FFFF
    .quad 0x00CF92000000FFFF
    .quad 0x00CF9A000000FFFF
gdt_end:
gdtptr:
    .word gdt_end - gdt - 1
    .long gdt

    .section .bss.boot16, "aw", @nobits
    .align 16
boot16_bss_start:
    .globl legacy_info
legacy_info: .skip 64 + 128 * 24
drive: .skip 4
part_lba: .skip 4
part_sectors: .skip 4
spc: .skip 4
fat_start: .skip 4
data_start: .skip 4
root_cluster: .skip 4
cur_cluster: .skip 4
sector_off: .skip 4
chunk_sectors: .skip 4
entries_left: .skip 4
entry_off: .skip 4
kern_cluster: .skip 4
kern_size: .skip 4
live_flag: .skip 4
fb_flag: .skip 4
fat_cached: .skip 4
bytes_left: .skip 4
staging: .skip 4
run_clusters: .skip 4
run_sectors: .skip 4
copy_len: .skip 4
e820_n: .skip 4
vbe_list: .skip 4
vbe_best_mode: .skip 4
vbe_best_score: .skip 4
vbe_cur_mode: .skip 4
text_off: .skip 1
lfn_valid: .skip 1
    .align 16
dap: .skip 16
name_buf: .skip 256
num_buf: .skip 16
num_buf_end: .skip 1
    .align 16
vbeinfo: .skip 512
modeinfo: .skip 256
boot16_bss_end:
    "#
);

// ---------------------------------------------------------------------------
// Rust-часть (long mode, identity map 4 ГиБ от временной карты asm).
// ---------------------------------------------------------------------------

/// Печать в COM1 (asm уже инициализировал порт; экран уже в VBE-режиме).
fn serial_write(bytes: &[u8]) {
    for &b in bytes {
        // SAFETY: COM1 — стандартный порт PC; ждём THR empty, пишем байт.
        unsafe {
            while (inb(0x3FD) & 0x20) == 0 {}
            outb(0x3F8, b);
        }
    }
}

fn serial_str(s: &str) {
    serial_write(s.as_bytes());
}

fn serial_dec(mut value: u64) {
    let mut buf = [0u8; 20];
    let mut pos = buf.len();
    loop {
        pos -= 1;
        buf[pos] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    serial_write(&buf[pos..]);
}

fn serial_hex(value: u64) {
    serial_str("0x");
    let mut shift = 60;
    loop {
        let digit = ((value >> shift) & 0xF) as u8;
        serial_write(&[if digit < 10 { b'0' + digit } else { b'a' + digit - 10 }]);
        if shift == 0 {
            break;
        }
        shift -= 4;
    }
}

/// Понятный отказ в long mode: причина в COM1 и остановка.
fn fatal(what: &str) -> ! {
    serial_str("QAH legacy loader: FATAL: ");
    serial_str(what);
    serial_str("\r\nSystem halted. Fix the boot disk and reset.\r\n");
    loop {
        // SAFETY: остановка процессора; прерывания выключены с real mode.
        unsafe { core::arch::asm!("cli; hlt", options(nomem, nostack)) };
    }
}

/// # Safety
/// Порт должен быть портом ввода-вывода PC, доступ к которому допустим.
unsafe fn inb(port: u16) -> u8 {
    let value: u8;
    // SAFETY: инвариант вызывающей стороны.
    unsafe {
        core::arch::asm!("in al, dx", in("dx") port, out("al") value, options(nomem, nostack, preserves_flags));
    }
    value
}

/// # Safety
/// Порт должен быть портом ввода-вывода PC, запись в который допустима.
unsafe fn outb(port: u16, value: u8) {
    // SAFETY: инвариант вызывающей стороны.
    unsafe {
        core::arch::asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack, preserves_flags));
    }
}

const fn align_up(value: u64, align: u64) -> u64 {
    (value + align - 1) & !(align - 1)
}

/// Пул страниц под таблицы/BootInfo/карту: линейный аллокатор в вырезанном
/// из usable-памяти диапазоне (он целиком помечается LoaderData).
struct Pool {
    next: u64,
    end: u64,
}

impl Pool {
    fn alloc_page(&mut self) -> u64 {
        if self.next + PAGE_SIZE > self.end {
            fatal("page table pool exhausted (internal layout error)");
        }
        let page = self.next;
        self.next += PAGE_SIZE;
        // SAFETY: страница пула принадлежит загрузчику и identity-отображена.
        unsafe { core::ptr::write_bytes(page as *mut u8, 0, PAGE_SIZE as usize) };
        page
    }
}

const PRESENT: u64 = 1 << 0;
const WRITABLE: u64 = 1 << 1;
const HUGE: u64 = 1 << 7;
const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// Таблицы как у UEFI stub: identity + HHDM по 2 МиБ, ядро по 4 КиБ.
struct Tables {
    pool: Pool,
    pml4: u64,
    count: usize,
}

impl Tables {
    fn new(pool: Pool) -> Self {
        let mut tables = Tables { pool, pml4: 0, count: 0 };
        tables.pml4 = tables.alloc_table();
        tables
    }

    fn alloc_table(&mut self) -> u64 {
        self.count += 1;
        self.pool.alloc_page()
    }

    fn next_table(&mut self, table: u64, index: usize) -> u64 {
        let entry_ptr = (table as *mut u64).wrapping_add(index);
        // SAFETY: table — страница этого построителя, index < 512.
        let entry = unsafe { entry_ptr.read() };
        if entry & PRESENT != 0 {
            return entry & ADDR_MASK;
        }
        let new = self.alloc_table();
        // SAFETY: см. выше.
        unsafe { entry_ptr.write(new | PRESENT | WRITABLE) };
        new
    }

    fn map_2m(&mut self, virt: u64, phys: u64) {
        let pdpt = self.next_table(self.pml4, ((virt >> 39) & 0x1FF) as usize);
        let pd = self.next_table(pdpt, ((virt >> 30) & 0x1FF) as usize);
        let entry_ptr = (pd as *mut u64).wrapping_add(((virt >> 21) & 0x1FF) as usize);
        // SAFETY: pd — таблица этого построителя, индекс < 512.
        unsafe { entry_ptr.write((phys & ADDR_MASK) | PRESENT | WRITABLE | HUGE) };
    }

    fn map_4k(&mut self, virt: u64, phys: u64) {
        let pdpt = self.next_table(self.pml4, ((virt >> 39) & 0x1FF) as usize);
        let pd = self.next_table(pdpt, ((virt >> 30) & 0x1FF) as usize);
        let pt = self.next_table(pd, ((virt >> 21) & 0x1FF) as usize);
        let entry_ptr = (pt as *mut u64).wrapping_add(((virt >> 12) & 0x1FF) as usize);
        // SAFETY: pt — таблица этого построителя, индекс < 512.
        unsafe { entry_ptr.write((phys & ADDR_MASK) | PRESENT | WRITABLE) };
    }

    fn map_range_2m(&mut self, virt: u64, phys: u64, size: u64) {
        let mut offset = 0;
        while offset < size {
            self.map_2m(virt + offset, phys + offset);
            offset += 0x20_0000;
        }
    }
}

/// Ищет ACPI RSDP: EBDA (указатель 0x40E), затем 0xE0000..0x100000.
/// Предпочитает ревизию >= 2 (XSDT), как UEFI stub предпочитает ACPI 2.0.
fn find_rsdp() -> u64 {
    // SAFETY: identity map покрывает первый мегабайт; читаем только.
    let ebda = unsafe { (0x40E as *const u16).read() } as u64 * 16;
    let mut fallback = 0u64;
    for (start, len) in [(ebda, 1024u64), (0xE0000, 0x20000)] {
        if start == 0 {
            continue;
        }
        let mut addr = start;
        while addr + 20 <= start + len {
            // SAFETY: addr внутри identity-отображённого первого мегабайта.
            let sig = unsafe { core::ptr::read(addr as *const [u8; 8]) };
            if sig == *b"RSD PTR " {
                // SAFETY: подпись совпала; контрольная сумма первых 20 байт.
                let sum: u8 = (0..20).fold(0u8, |acc, i| {
                    acc.wrapping_add(unsafe { ((addr + i) as *const u8).read() })
                });
                if sum == 0 {
                    // SAFETY: ревизия — байт 15 валидного RSDP.
                    let revision = unsafe { ((addr + 15) as *const u8).read() };
                    if revision >= 2 {
                        return addr;
                    }
                    if fallback == 0 {
                        fallback = addr;
                    }
                }
            }
            addr += 16;
        }
    }
    fallback
}

/// Точка входа Rust-части; asm прыгает сюда из boot64 с rdi = &legacy_info.
///
/// # Safety
/// Вызывается один раз из boot64: long mode, identity map 4 ГиБ, стек
/// 0x6F000, прерывания выключены, файл ядра в staging.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stage3_main(info_ptr: *const LegacyInfo) -> ! {
    // SAFETY: пакет заполнен real-mode частью и лежит в identity-памяти.
    let info = unsafe { &*info_ptr };
    if info.magic != LEGACY_INFO_MAGIC {
        fatal("stage2 handoff packet is corrupt");
    }
    let file_size = u64::from(info.kernel_file_size);
    if file_size == 0 || file_size > KERNEL_FILE_MAX {
        fatal("kernel.elf size out of staging range");
    }
    serial_str("  stage3: long mode, building BootInfo\r\n");

    // Карта E820: верх RAM и проверка, что staging целиком в usable.
    let e820 = &info.e820[..(info.e820_count as usize).min(MAX_E820)];
    let mut ram_top = 0u64;
    let mut usable_bytes = 0u64;
    let mut staging_ok = false;
    for entry in e820 {
        if entry.ty == 1 && entry.len > 0 {
            ram_top = ram_top.max(entry.base + entry.len);
            usable_bytes += entry.len;
            if entry.base <= KERNEL_FILE_STAGING
                && KERNEL_FILE_STAGING + file_size <= entry.base + entry.len
            {
                staging_ok = true;
            }
        }
    }
    if !staging_ok {
        fatal("not enough usable RAM above 16 MiB for kernel.elf staging");
    }

    // ELF ядра: тот же разбор и план базы, что у UEFI stub.
    // SAFETY: файл целиком загружен asm-частью в staging и проверен выше.
    let file = unsafe {
        core::slice::from_raw_parts(KERNEL_FILE_STAGING as *const u8, file_size as usize)
    };
    let elf = match ElfFile::parse_kernel(file) {
        Ok(elf) => elf,
        Err(e) => {
            serial_str("  ELF error: ");
            serial_str(e.as_str());
            serial_str("\r\n");
            fatal("kernel.elf is not a valid x86_64 ELF executable");
        }
    };
    let Some((vmin, vmax)) = elf.load_span() else {
        fatal("kernel.elf has no loadable segments");
    };
    if vmin < KERNEL_VIRT_BASE || vmin % PAGE_SIZE != 0 {
        fatal("kernel.elf is not linked at KERNEL_VIRT_BASE");
    }
    let entry = elf.entry();
    if entry < vmin || entry >= vmax {
        fatal("kernel entry point outside of loaded image");
    }
    // WP10.3.5: принудительный slide — только build-time переменная
    // сборки stub, как UEFI stub; битая спецификация — громкий отказ.
    let (slide, kaslr_source, kaslr_forced) =
        if let Some(spec) = option_env!("QAH_KASLR_FORCED_SLIDE") {
            if elf.header().e_type != abi::elf::ET_DYN {
                fatal("QAH_KASLR_FORCED_SLIDE set but kernel.elf is not relocatable ET_DYN");
            }
            let Some(slide) = abi::kaslr::forced_slide(spec, vmax - vmin) else {
                fatal("QAH_KASLR_FORCED_SLIDE is not 0/max/tlb/slot index in plan");
            };
            (slide, abi::kaslr::EntropySource::None, true)
        } else {
            // WP10.3.4: случайный slide из энтропии CPU, как UEFI stub;
            // без энтропии или у ET_EXEC slide 0 (ядро скажет в журнале).
            let entropy = if elf.header().e_type == abi::elf::ET_DYN {
                abi::kaslr::hardware_entropy()
            } else {
                None
            };
            let (slide, source) = abi::kaslr::slide_from_entropy(entropy, vmax - vmin);
            (slide, source, false)
        };
    let Some(plan) = abi::kaslr::plan_load_base(vmin, vmax, entry, slide) else {
        fatal("kernel.elf is outside the KASLR load plan");
    };
    let kernel_size = align_up(vmax - vmin, PAGE_SIZE);

    let framebuffer = if info.flags & 2 != 0 {
        FramebufferInfo {
            base: info.fb_base,
            size: info.fb_size,
            width: info.fb_width,
            height: info.fb_height,
            stride: info.fb_stride_px,
            pixel_format: info.fb_format,
        }
    } else {
        FramebufferInfo { base: 0, size: 0, width: 0, height: 0, stride: 0, pixel_format: 0 }
    };
    let hhdm_size =
        align_up(ram_top.max(4 * GIB).max(framebuffer.base + framebuffer.size), GIB);

    // Раскладка: образ ядра сразу за staging файла, затем пул под таблицы,
    // BootInfo и карту. Диапазон [kernel_phys, pool_end) вырезается из
    // usable в LoaderData, иначе аллокатор фреймов ядра отдал бы эти
    // страницы под чужие нужды (как EfiLoaderData у UEFI stub).
    let kernel_phys = align_up(KERNEL_FILE_STAGING + file_size, PAGE_SIZE);
    let table_pages = 16 + (hhdm_size / GIB) * 2 + kernel_size / 0x20_0000 + 16;
    let pool_start = kernel_phys + kernel_size;
    let pool_end = pool_start + table_pages * PAGE_SIZE;
    let layout_ok = e820.iter().any(|e| {
        e.ty == 1 && e.base <= KERNEL_FILE_STAGING && pool_end <= e.base + e.len
    });
    if !layout_ok {
        fatal("not enough usable RAM for kernel image and page tables");
    }

    // Копирование сегментов и релокации — как load_kernel у UEFI stub.
    // SAFETY: [kernel_phys, kernel_phys+kernel_size) в usable RAM, не
    // пересекается со staging, identity-отображён.
    unsafe { core::ptr::write_bytes(kernel_phys as *mut u8, 0, kernel_size as usize) };
    for ph in elf.load_segments() {
        let Ok(bytes) = elf.segment_data(&ph) else {
            fatal("bad kernel segment");
        };
        let offset = ph.p_vaddr - vmin;
        // SAFETY: parse проверил границы; offset+len <= kernel_size.
        unsafe {
            core::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                (kernel_phys + offset) as *mut u8,
                bytes.len(),
            );
        }
    }
    // SAFETY: образ ядра собран выше и принадлежит загрузчику.
    let image =
        unsafe { core::slice::from_raw_parts_mut(kernel_phys as *mut u8, kernel_size as usize) };
    let relocations = match abi::kaslr::apply_kernel_relocations(file, &elf, image, plan.slide) {
        Ok(n) => n,
        Err(e) => {
            serial_str("  relocation error: ");
            serial_str(e.as_str());
            serial_str("\r\n");
            fatal("kernel.elf relocations are not a valid RELATIVE table");
        }
    };

    // Синтез EFI-карты из E820 с вырезом [kernel_phys, pool_end).
    let mut descriptors = [EfiMemoryDescriptor::default(); 160];
    let mut desc_count = 0usize;
    let mut push_desc = |ty: u32, start: u64, end: u64, count: &mut usize| {
        if end > start && *count < descriptors.len() {
            descriptors[*count] = EfiMemoryDescriptor {
                ty,
                pad: 0,
                physical_start: start,
                virtual_start: 0,
                number_of_pages: (end - start) / PAGE_SIZE,
                attribute: 0xF,
            };
            *count += 1;
        }
    };
    for entry in e820 {
        if entry.len == 0 {
            continue;
        }
        let (start, end) = (entry.base, entry.base + entry.len);
        match entry.ty {
            1 => {
                // Usable: выравниваем внутрь, режем вырез загрузчика.
                let lo = align_up(start, PAGE_SIZE);
                let hi = end & !(PAGE_SIZE - 1);
                if lo < kernel_phys {
                    push_desc(efi_memory_type::CONVENTIONAL, lo, hi.min(kernel_phys), &mut desc_count);
                }
                if hi > pool_end {
                    push_desc(efi_memory_type::CONVENTIONAL, lo.max(pool_end), hi, &mut desc_count);
                }
            }
            3 => push_desc(
                efi_memory_type::ACPI_RECLAIM,
                start & !(PAGE_SIZE - 1),
                align_up(end, PAGE_SIZE),
                &mut desc_count,
            ),
            4 => push_desc(
                efi_memory_type::ACPI_NVS,
                start & !(PAGE_SIZE - 1),
                align_up(end, PAGE_SIZE),
                &mut desc_count,
            ),
            5 => push_desc(
                efi_memory_type::UNUSABLE,
                start & !(PAGE_SIZE - 1),
                align_up(end, PAGE_SIZE),
                &mut desc_count,
            ),
            _ => push_desc(
                efi_memory_type::RESERVED,
                start & !(PAGE_SIZE - 1),
                align_up(end, PAGE_SIZE),
                &mut desc_count,
            ),
        }
    }
    push_desc(efi_memory_type::LOADER_DATA, kernel_phys, pool_end, &mut desc_count);
    // Сортировка по адресу (вставками, дескрипторов мало).
    for i in 1..desc_count {
        let mut j = i;
        while j > 0 && descriptors[j - 1].physical_start > descriptors[j].physical_start {
            descriptors.swap(j - 1, j);
            j -= 1;
        }
    }

    // Таблицы страниц и BootInfo в пуле.
    let mut tables = Tables::new(Pool { next: pool_start, end: pool_end });
    tables.map_range_2m(0, 0, hhdm_size);
    tables.map_range_2m(HHDM_BASE, 0, hhdm_size);
    let mut offset = 0;
    while offset < kernel_size {
        tables.map_4k(plan.base + offset, kernel_phys + offset);
        offset += PAGE_SIZE;
    }
    let boot_info_phys = tables.pool.alloc_page();
    let map_phys = tables.pool.alloc_page();
    let map_pages = (desc_count * core::mem::size_of::<EfiMemoryDescriptor>()).div_ceil(4096);
    for _ in 1..map_pages {
        tables.pool.alloc_page();
    }
    // SAFETY: страницы карты выделены из пула подряд и identity-отображены.
    unsafe {
        core::ptr::copy_nonoverlapping(
            descriptors.as_ptr(),
            map_phys as *mut EfiMemoryDescriptor,
            desc_count,
        );
    }

    let rsdp = find_rsdp();
    let mut flags = BOOT_FLAG_LEGACY_BIOS | kaslr_source.flags_bits();
    if kaslr_forced {
        flags |= abi::boot::BOOT_FLAG_KASLR_FORCED;
    }
    if info.flags & 1 != 0 {
        flags |= BOOT_FLAG_LIVE_RAM;
        serial_str("  live/ram: ON (\\QAH-LIVE marker) - kernel will not write to any disk\r\n");
    }
    let boot_info = BootInfo {
        magic: BOOT_INFO_MAGIC,
        framebuffer,
        memory_map: MemoryMapInfo {
            buffer: map_phys,
            size: (desc_count * core::mem::size_of::<EfiMemoryDescriptor>()) as u64,
            descriptor_size: core::mem::size_of::<EfiMemoryDescriptor>() as u64,
            descriptor_version: 1,
            reserved: 0,
        },
        kernel_phys_base: kernel_phys,
        kernel_virt_base: plan.base,
        kernel_size,
        hhdm_base: HHDM_BASE,
        hhdm_size,
        rsdp_addr: rsdp,
        efi_system_table: 0,
        loader_pml4: tables.pml4,
        flags,
    };
    // SAFETY: страница BootInfo выделена из пула и identity-отображена.
    unsafe { core::ptr::write(boot_info_phys as *mut BootInfo, boot_info) };

    serial_str("  kernel.elf: ");
    serial_dec(file_size);
    serial_str(" bytes -> phys ");
    serial_hex(kernel_phys);
    serial_str(", image ");
    serial_dec(kernel_size);
    serial_str(" bytes, relocations ");
    serial_dec(relocations as u64);
    serial_str("\r\n  memory map: ");
    serial_dec(desc_count as u64);
    serial_str(" descriptors (E820->EFI), ");
    serial_dec(usable_bytes / (1024 * 1024));
    serial_str(" MiB usable, top ");
    serial_hex(ram_top);
    serial_str("\r\n  page tables: PML4 ");
    serial_hex(tables.pml4);
    serial_str(", ");
    serial_dec(tables.count as u64);
    serial_str(" tables, identity+HHDM ");
    serial_dec(hhdm_size / GIB);
    serial_str(" GiB\r\n  ACPI RSDP: ");
    serial_hex(rsdp);
    serial_str("\r\n  jumping to the kernel...\r\n");

    // SAFETY: таблицы отображают текущий код (identity), ядро и HHDM;
    // BootInfo заполнена; прерывания выключены.
    unsafe {
        core::arch::asm!(
            "cli",
            "mov cr3, {pml4}",
            "jmp {entry}",
            pml4 = in(reg) tables.pml4,
            entry = in(reg) plan.entry,
            in("rdi") boot_info_phys,
            options(noreturn, nostack)
        )
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    serial_str("QAH legacy loader: panic: ");
    if let Some(location) = info.location() {
        serial_str(location.file());
        serial_str(":");
        serial_dec(u64::from(location.line()));
    }
    serial_str("\r\nSystem halted.\r\n");
    loop {
        // SAFETY: остановка процессора после паники загрузчика.
        unsafe { core::arch::asm!("cli; hlt", options(nomem, nostack)) };
    }
}
