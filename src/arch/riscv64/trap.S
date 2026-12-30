/* YamOS RISC-V 64 S-mode & U-mode trap entry (with sscratch stack swap) */
    .section .text, "ax"
    .balign 4
    .global riscv64_trap_entry
riscv64_trap_entry:
    /* If sscratch == 0, trap came from S-mode; otherwise from U-mode. */
    csrrw   sp, sscratch, sp
    bnez    sp, .Lfrom_user
    csrrw   sp, sscratch, sp        /* restore S-mode sp; sscratch stays 0 */
.Lfrom_user:
    addi    sp, sp, -272
    sd      ra,    0(sp)
    sd      gp,    8(sp)
    sd      tp,   16(sp)
    sd      t0,   24(sp)
    sd      t1,   32(sp)
    sd      t2,   40(sp)
    sd      s0,   48(sp)
    sd      s1,   56(sp)
    sd      a0,   64(sp)
    sd      a1,   72(sp)
    sd      a2,   80(sp)
    sd      a3,   88(sp)
    sd      a4,   96(sp)
    sd      a5,  104(sp)
    sd      a6,  112(sp)
    sd      a7,  120(sp)
    sd      s2,  128(sp)
    sd      s3,  136(sp)
    sd      s4,  144(sp)
    sd      s5,  152(sp)
    sd      s6,  160(sp)
    sd      s7,  168(sp)
    sd      s8,  176(sp)
    sd      s9,  184(sp)
    sd      s10, 192(sp)
    sd      s11, 200(sp)
    sd      t3,  208(sp)
    sd      t4,  216(sp)
    sd      t5,  224(sp)
    sd      t6,  232(sp)

    /* Save user sp (from sscratch when non-zero) or pre-trap S-mode sp (sp+272). */
    csrr    t0, sscratch
    bnez    t0, .Lhave_prev_sp
    addi    t0, sp, 272
.Lhave_prev_sp:
    sd      t0,  240(sp)
    csrr    t1, sepc
    sd      t1,  248(sp)
    csrr    t2, sstatus
    sd      t2,  256(sp)
    /* Mark sscratch = 0 while executing inside S-mode handler */
    csrw    sscratch, zero

    csrr    a0, scause
    mv      a1, t1                  /* sepc */
    csrr    a2, stval
    mv      a3, sp                  /* frame ptr */
    call    riscv64_trap_handler

    bnez    a0, .Lumode_exit

    /* Restore sepc and sstatus */
    ld      t1,  248(sp)
    csrw    sepc, t1
    ld      t2,  256(sp)
    csrw    sstatus, t2

    /* Check SPP (bit 8): if returning to U-mode, stash kstack top in sscratch */
    andi    t3, t2, (1 << 8)
    bnez    t3, .Lret_smode
    addi    t0, sp, 272
    csrw    sscratch, t0
    j       .Lrestore_regs
.Lret_smode:
    csrw    sscratch, zero
.Lrestore_regs:
    ld      ra,    0(sp)
    ld      gp,    8(sp)
    ld      tp,   16(sp)
    ld      t0,   24(sp)
    ld      t1,   32(sp)
    ld      t2,   40(sp)
    ld      s0,   48(sp)
    ld      s1,   56(sp)
    ld      a0,   64(sp)
    ld      a1,   72(sp)
    ld      a2,   80(sp)
    ld      a3,   88(sp)
    ld      a4,   96(sp)
    ld      a5,  104(sp)
    ld      a6,  112(sp)
    ld      a7,  120(sp)
    ld      s2,  128(sp)
    ld      s3,  136(sp)
    ld      s4,  144(sp)
    ld      s5,  152(sp)
    ld      s6,  160(sp)
    ld      s7,  168(sp)
    ld      s8,  176(sp)
    ld      s9,  184(sp)
    ld      s10, 192(sp)
    ld      s11, 200(sp)
    ld      t3,  208(sp)
    ld      t4,  216(sp)
    ld      t5,  224(sp)
    ld      t6,  232(sp)
    /* Restore saved sp from frame[30] (offset 240) */
    ld      sp,  240(sp)
    sret

.Lumode_exit:
    j       riscv64_umode_exit_trampoline
