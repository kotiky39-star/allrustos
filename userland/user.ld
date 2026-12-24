/* Пользовательские программы COS: статический ELF, загрузка с 0x400000,
 * сегменты выровнены на страницу (R+X / R / R+W). */
ENTRY(_start)

PHDRS
{
    text   PT_LOAD FLAGS(5);
    rodata PT_LOAD FLAGS(4);
    data   PT_LOAD FLAGS(6);
    /* WP11.1.3: шаблон TLS главного образа внутри data PT_LOAD. */
    tls    PT_TLS FLAGS(4);
}

SECTIONS
{
    . = 0x400000;
    .text : ALIGN(4K) { *(.text._start) *(.text .text.*) } :text
    .rodata : ALIGN(4K) { *(.rodata .rodata.*) *(.data.rel.ro .data.rel.ro.*) *(.got .got.*) } :rodata
    .data : ALIGN(4K) { *(.data .data.*) } :data
    /* WP11.1.3: .tdata — шаблон в файле, .tbss — нули блока потока;
       PT_TLS покрывает обе, PT_LOAD data — весь диапазон. */
    .tdata : { *(.tdata .tdata.*) } :data :tls
    .tbss : { *(.tbss .tbss.*) } :data :tls
    .bss : ALIGN(4K) { *(.bss .bss.*) *(COMMON) } :data
    /DISCARD/ : { *(.eh_frame .eh_frame_hdr) *(.comment) *(.note .note.*) }
}
