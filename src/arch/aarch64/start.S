/* YamOS AArch64 QEMU virt bootstrap entry (Phase 10 t5)
 *
 * The image starts with the 64-byte arm64 Linux Image header so that QEMU's
 * `-kernel` loader treats it as a Linux-style payload: it loads the image at
 * RAM base + text_offset (0x40080000), generates a device tree blob, places
 * it in RAM and enters the entry point at EL1 with x0 = physical DTB address,
 * MMU off, caches off and interrupts masked.
 *
 * Only the boot CPU (affinity 0) proceeds; secondary harts park in WFE until
 * the kernel grows PSCI CPU_ON support.
 */
    .section .text.boot, "ax"

    /* --- arm64 Image header (Documentation/arch/arm64/booting.rst) ------- */
    b       _start                  /* code0: branch to real entry           */
    .word   0                       /* code1                                  */
    .quad   0x80000                 /* text_offset                            */
    .quad   __image_size            /* image_size (filled by linker script)   */
    .quad   0x1                     /* flags: little-endian, 4 KiB pages      */
    .quad   0                       /* res2                                   */
    .quad   0                       /* res3                                   */
    .quad   0                       /* res4                                   */
    .word   0x644d5241              /* magic: "ARM\x64"                       */
    .word   0                       /* res5                                   */

    .global _start
_start:
    mrs     x19, mpidr_el1
    and     x19, x19, #0xff
    cbnz    x19, .Lsecondary

    mov     x20, x0                 /* preserve DTB pointer across BSS clear */
    msr     daifset, #0xf           /* mask all interrupts while bootstrapping */

    ldr     x0, =__stack_top
    mov     sp, x0

    ldr     x0, =__bss_start
    ldr     x1, =__bss_end
.Lbss_loop:
    cmp     x0, x1
    b.hs    .Lbss_done
    str     xzr, [x0], #8
    b       .Lbss_loop
.Lbss_done:
    mov     x0, x20                 /* dtb */
    bl      aarch64_boot

.Lhang:
    wfe
    b       .Lhang

.Lsecondary:
    wfe
    b       .Lsecondary
