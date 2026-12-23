/* Скрипт линковки ядра COS: верхние 2 ГиБ, секции выровнены на страницу,
 * чтобы ядро могло отобразить .text как RX, .rodata как R, .data/.bss как RW+NX. */
OUTPUT_FORMAT(elf64-x86-64)
ENTRY(_start)

KERNEL_VIRT_BASE = 0xFFFFFFFF80000000;

PHDRS
{
    text   PT_LOAD FLAGS(5);  /* R + X */
    rodata PT_LOAD FLAGS(4);  /* R     */
    data   PT_LOAD FLAGS(6);  /* R + W */
}

SECTIONS
{
    . = KERNEL_VIRT_BASE;
    __kernel_start = .;

    .text : ALIGN(4K)
    {
        __text_start = .;
        *(.text.boot)
        *(.text .text.*)
        . = ALIGN(4K);
        __text_end = .;
    } :text

    /* Keep immutable payloads separate from .got/.data.rel.ro section flags. */
    .rodata.wp116_boot_pair : ALIGN(4K)
    {
        KEEP(*(.rodata.wp116_boot_init_elf .rodata.wp116_boot_statusd_elf))
        . = ALIGN(4K);
    } :rodata

    .rodata : ALIGN(4K)
    {
        __rodata_start = . - SIZEOF(.rodata.wp116_boot_pair);
        *(.rodata .rodata.*)
        *(.data.rel.ro .data.rel.ro.*)
        *(.got .got.*)
        . = ALIGN(4K);
        __rodata_end = .;
    } :rodata

    .data : ALIGN(4K)
    {
        __data_start = .;
        *(.data .data.*)
    } :data

    .bss : ALIGN(4K)
    {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(4K);
        __bss_end = .;
    } :data

    __kernel_end = .;

    /DISCARD/ :
    {
        *(.eh_frame .eh_frame_hdr)
        *(.note .note.*)
        *(.comment)
    }
}
