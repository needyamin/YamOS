/* YamOS AArch64 QEMU virt kernel linker script */
ENTRY(_start)

PHDRS {
    text PT_LOAD FLAGS(5);   /* R | X */
    data PT_LOAD FLAGS(6);   /* R | W */
}

SECTIONS {
    . = 0x40080000;

    .text : {
        KEEP(*(.text.boot))
        *(.text .text.*)
    } :text

    .rodata : ALIGN(16) {
        *(.rodata .rodata.*)
    } :text

    .data : ALIGN(16) {
        *(.data .data.*)
    } :data

    .bss (NOLOAD) : ALIGN(16) {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(16);
        . = . + 0x10000;          /* 64 KiB BSP kernel stack */
        __stack_top = .;
        __bss_end = .;
        . = ALIGN(4096);
        __kernel_end = .;
        __image_size = __kernel_end - 0x40080000;
    } :data

    /DISCARD/ : {
        *(.comment)
        *(.note*)
        *(.eh_frame*)
    }
}
