/* Скрипт линковки ядра COS: верхние 2 ГиБ, секции выровнены на страницу,
 * чтобы ядро могло отобразить .text как RX, .rodata как R, .data/.bss как RW+NX.
 *
 * WP10.3.2: ядро — перемещаемый образ (PIC + code-model=kernel, линковка
 * rust-lld -pie): ET_DYN, PT_DYNAMIC и .rela.dyn только из
 * R_X86_64_RELATIVE. Метаданные динамической компоновки лежат явно в
 * R-сегменте между .text и .rodata (ядро отображает весь диапазон
 * __text_end..__rodata_end как R+NX), а слоты релокаций (.data.rel.ro,
 * .got, __patchable_function_entries) загрузчик правит по физическому
 * блоку до включения W^X ядра. Link-time база — KERNEL_VIRT_BASE,
 * фактическая = база + slide (slide выбирает загрузчик, пока 0). */
OUTPUT_FORMAT(elf64-x86-64)
ENTRY(_start)

KERNEL_VIRT_BASE = 0xFFFFFFFF80000000;

PHDRS
{
    text    PT_LOAD FLAGS(5);  /* R + X */
    rodata  PT_LOAD FLAGS(4);  /* R     */
    data    PT_LOAD FLAGS(6);  /* R + W */
    dynamic PT_DYNAMIC FLAGS(4);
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

    /* WP10.3.2: динамические метаданные ET_DYN-образа. Ядро их не читает
     * (кроме проверки .rela.dyn по символам ниже); загрузчик читает
     * PT_DYNAMIC из файла, поэтому значения DT_* в загруженном образе
     * остаются link-time и при slide != 0 не используются. */
    .dynsym : ALIGN(4K)
    {
        *(.dynsym)
    } :rodata

    .gnu.hash :
    {
        *(.gnu.hash)
    } :rodata

    .hash :
    {
        *(.hash)
    } :rodata

    .dynstr :
    {
        *(.dynstr)
    } :rodata

    .rela.dyn :
    {
        __rela_dyn_start = .;
        *(.rela.dyn)
        __rela_dyn_end = .;
    } :rodata

    .dynamic : ALIGN(4K)
    {
        *(.dynamic)
    } :rodata :dynamic

    .rodata.wp116_boot_pair : ALIGN(4K)
    {
        KEEP(*(.rodata.wp116_boot_init_elf .rodata.wp116_boot_statusd_elf))
        . = ALIGN(4K);
    } :rodata

    .rodata : ALIGN(4K)
    {
        __rodata_start = .;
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

    /* WP9.1/WP10.3.2: адреса входов функций; в PIC-образе слоты нулевые
     * в файле и заполняются RELATIVE-релокациями загрузчика. */
    __patchable_function_entries :
    {
        *(__patchable_function_entries)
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
