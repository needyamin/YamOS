/* YamOS RISC-V 64 QEMU virt entry (OpenSBI S-mode + HSM AP + U-mode entry) */
    .section .text.boot, "ax"
    .global _start
_start:
    mv      s0, a0                  /* boot hart id */
    mv      s1, a1                  /* DTB pointer */
    csrw    sscratch, zero          /* 0 = executing in S-mode */

    la      sp, __stack_top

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

    /* SBI HSM HART_START target: a0 = hartid, a1 = opaque (logical cpu_idx) */
    .global riscv64_secondary_entry
    .balign 4
riscv64_secondary_entry:
    csrw    sscratch, zero
    la      t0, g_rv_ap_stacks
    slli    t1, a1, 3
    add     t0, t0, t1
    ld      sp, 0(t0)
    call    riscv64_ap_main
.Lap_hang:
    wfi
    j       .Lap_hang

    /* Enter U-mode cleanly and allow SYS_EXIT to return here.
     * a0 = entry, a1 = user_sp, a2 = kernel_trap_sp */
    .global riscv64_enter_umode
    .balign 4
riscv64_enter_umode:
    addi    sp, sp, -112
    sd      ra,   0(sp)
    sd      s0,   8(sp)
    sd      s1,  16(sp)
    sd      s2,  24(sp)
    sd      s3,  32(sp)
    sd      s4,  40(sp)
    sd      s5,  48(sp)
    sd      s6,  56(sp)
    sd      s7,  64(sp)
    sd      s8,  72(sp)
    sd      s9,  80(sp)
    sd      s10, 88(sp)
    sd      s11, 96(sp)
    la      t0, g_rv_s_ret_sp
    sd      sp, 0(t0)

    /* Set sscratch = kernel trap stack top for U->S trap switch */
    csrw    sscratch, a2
    csrw    sepc, a0
    /* Clear SPP (bit 8 -> U-mode), clear SUM (bit 18), set SPIE (bit 5) */
    li      t1, (1 << 8) | (1 << 18)
    csrc    sstatus, t1
    li      t2, (1 << 5)
    csrs    sstatus, t2
    mv      sp, a1
    sret

    .global riscv64_umode_exit_trampoline
    .balign 4
riscv64_umode_exit_trampoline:
    csrw    sscratch, zero
    la      t0, g_rv_s_ret_sp
    ld      sp, 0(t0)
    ld      ra,   0(sp)
    ld      s0,   8(sp)
    ld      s1,  16(sp)
    ld      s2,  24(sp)
    ld      s3,  32(sp)
    ld      s4,  40(sp)
    ld      s5,  48(sp)
    ld      s6,  56(sp)
    ld      s7,  64(sp)
    ld      s8,  72(sp)
    ld      s9,  80(sp)
    ld      s10, 88(sp)
    ld      s11, 96(sp)
    addi    sp, sp, 112
    ret
