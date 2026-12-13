/* YamOS User-Space Static ELF64 Linker Script (with PT_TLS & .init_array) */
OUTPUT_FORMAT("elf64-x86-64")
OUTPUT_ARCH(i386:x86-64)
ENTRY(_start)

PHDRS {
    text PT_LOAD FLAGS(5);  /* PF_R | PF_X */
    data PT_LOAD FLAGS(6);  /* PF_R | PF_W */
    tls  PT_TLS  FLAGS(4);  /* PF_R */
}

SECTIONS {
    . = 0x400000;

    .text : {
        *(.text .text.*)
    } :text

    .rodata : {
        *(.rodata .rodata.*)
    } :text

    .eh_frame_hdr : { *(.eh_frame_hdr) } :text
    .eh_frame : { KEEP(*(.eh_frame)) } :text
    .gcc_except_table : { *(.gcc_except_table .gcc_except_table.*) } :text

    . = ALIGN(4096);

    .init_array : {
        PROVIDE_HIDDEN(__init_array_start = .);
        KEEP(*(SORT_BY_INIT_PRIORITY(.init_array.*)))
        KEEP(*(.init_array*))
        PROVIDE_HIDDEN(__init_array_end = .);
    } :data

    .fini_array : {
        PROVIDE_HIDDEN(__fini_array_start = .);
        KEEP(*(SORT_BY_INIT_PRIORITY(.fini_array.*)))
        KEEP(*(.fini_array*))
        PROVIDE_HIDDEN(__fini_array_end = .);
    } :data

    .data : {
        *(.data .data.*)
    } :data

    .tdata : ALIGN(64) {
        PROVIDE_HIDDEN(__yam_tdata_start = .);
        *(.tdata .tdata.*)
        PROVIDE_HIDDEN(__yam_tdata_end = .);
    } :data :tls

    .tbss : ALIGN(64) {
        *(.tbss .tbss.* .tcommon)
        PROVIDE_HIDDEN(__yam_tbss_end = .);
    } :data :tls

    .bss : {
        *(.bss .bss.*)
        *(COMMON)
    } :data

    /DISCARD/ : {
        *(.comment)
        *(.note.*)
    }
}
