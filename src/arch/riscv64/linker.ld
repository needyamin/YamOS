/* YamOS RISC-V 64 QEMU virt bootstrap kernel linker script (Phase 10 t5)
 *
 * With QEMU's default OpenSBI firmware, the boot payload is entered in S-mode
 * at 0x80200000 with a0 = hart id and a1 = physical address of the device tree.
 */
OUTPUT_ARCH(riscv)
ENTRY(_start)

SECTIONS {
    . = 0x80200000;

    .text : {
        KEEP(*(.text.boot))
        *(.text .text.*)
    }

    .rodata : ALIGN(16) {
        *(.rodata .rodata.*)
        *(.srodata .srodata.*)
    }

    .data : ALIGN(16) {
        *(.data .data.*)
        *(.sdata .sdata.*)
    }

    .bss (NOLOAD) : ALIGN(16) {
        __bss_start = .;
        *(.sbss .sbss.*)
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(16);
        . = . + 0x10000;          /* 64 KiB kernel stack */
        __stack_top = .;
        __bss_end = .;
    }

    /DISCARD/ : {
        *(.comment)
        *(.note*)
        *(.eh_frame*)
    }
}
