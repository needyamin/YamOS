/* YamOS RISC-V 64 QEMU virt bootstrap entry (Phase 10 t5)
 *
 * QEMU's default OpenSBI firmware jumps to the payload in S-mode at
 * 0x80200000 with a0 = hart id, a1 = physical address of the device tree.
 * Only the boot hart proceeds; OpenSBI parks secondary harts until HSM
 * start is requested.
 */
    .section .text.boot, "ax"
    .global _start
_start:
    mv      s0, a0                  /* hart id */
    mv      s1, a1                  /* DTB pointer */

    la      sp, __stack_top

    /* Clear .bss (includes the 64 KiB kernel stack). */
    la      t0, __bss_start
    la      t1, __bss_end
.Lbss_loop:
    bgeu    t0, t1, .Lbss_done
    sd      zero, 0(t0)
    addi    t0, t0, 8
    j       .Lbss_loop
.Lbss_done:

    mv      a0, s0
    mv      a1, s1
    call    riscv64_boot

.Lhang:
    wfi
    j       .Lhang
