/* Stage2 Legacy BIOS: MBR грузит бинарь по физическому 0x10000 и прыгает
   в первый байт (16-битный вход). Секции boot16 обязаны целиком лежать в
   первых 64 КиБ: real-mode код адресует их через DS=0x1000 и disp16
   (label - 0x10000). Rust-часть работает уже в long mode с identity map,
   поэтому её VMA равен физическому адресу. */
ENTRY(_start16)
SECTIONS {
    . = 0x10000;
    .text.boot16 : {
        KEEP(*(.text.boot16))
    }
    .rodata.boot16 : {
        KEEP(*(.rodata.boot16))
    }
    .data.boot16 : {
        KEEP(*(.data.boot16))
    }
    .bss.boot16 (NOLOAD) : {
        KEEP(*(.bss.boot16))
    }
    /* Всё, что выше, real-mode код видит через disp16; проверяем границу. */
    ASSERT(. <= 0x20000, "boot16 sections exceed first 64 KiB of stage2")
    .text : {
        *(.text .text.*)
    }
    .rodata : {
        *(.rodata .rodata.*)
    }
    .data : {
        *(.data .data.*)
    }
    __bss_start = .;
    .bss (NOLOAD) : {
        *(.bss .bss.*)
        *(COMMON)
    }
    __bss_end = .;
    /DISCARD/ : {
        *(.eh_frame .eh_frame_hdr .note .note.* .comment)
    }
}
