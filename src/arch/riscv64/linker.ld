/* YamOS RISC-V 64 QEMU virt kernel linker script */
OUTPUT_ARCH(riscv)
ENTRY(_start)

PHDRS {
    text PT_LOAD FLAGS(5);   /* R | X */
    data PT_LOAD FLAGS(6);   /* R | W */
}

SECTIONS {
    . = 0x80200000;

    .text : {
        KEEP(*(.text.boot))
        *(.text .text.*)
    } :text

    .rodata : ALIGN(16) {
        *(.rodata .rodata.*)
        *(.srodata .srodata.*)
    } :text

    .data : ALIGN(4096) {
        *(.data .data.*)
        *(.sdata .sdata.*)
    } :data

    .bss (NOLOAD) : ALIGN(16) {
        __bss_start = .;
        *(.sbss .sbss.*)
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(16);
        . = . + 0x10000;          /* 64 KiB BSP kernel stack */
        __stack_top = .;
        __bss_end = .;
        . = ALIGN(4096);
        __kernel_end = .;
    } :data

    /DISCARD/ : {
        *(.comment)
        *(.note*)
        *(.eh_frame*)
    }
}
