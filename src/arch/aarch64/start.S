/* YamOS AArch64 QEMU virt entry (arm64 Image header + PSCI CPU_ON AP entry) */
    .section .text.boot, "ax"

    /* --- arm64 Image header (Documentation/arch/arm64/booting.rst) ------- */
    b       _start                  /* code0: branch to real entry           */
    .word   0                       /* code1                                 */
    .quad   0x80000                 /* text_offset                           */
    .quad   __image_size            /* image_size (filled by linker script)  */
    .quad   0x1                     /* flags: little-endian, 4 KiB pages     */
    .quad   0                       /* res2                                  */
    .quad   0                       /* res3                                  */
    .quad   0                       /* res4                                  */
    .word   0x644d5241              /* magic: "ARM\x64"                      */
    .word   0                       /* res5                                  */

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

    /* PSCI CPU_ON target: x0 = context_id (logical cpu_idx) */
    .global aarch64_secondary_entry
    .balign 4
aarch64_secondary_entry:
    msr     daifset, #0xf
    mov     x19, x0                 /* logical cpu_idx */
    ldr     x1, =g_a64_ap_stacks
    ldr     x2, [x1, x19, lsl #3]
    mov     sp, x2
    mov     x0, x19
    bl      aarch64_ap_main
.Lap_hang:
    wfe
    b       .Lap_hang

    /* Enter EL0 user mode cleanly and allow SYS_EXIT to return here.
     * x0 = entry, x1 = user_sp */
    .global aarch64_enter_el0
    .balign 4
aarch64_enter_el0:
    sub     sp, sp, #96
    stp     x19, x20, [sp, #0]
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     x27, x28, [sp, #64]
    stp     x29, x30, [sp, #80]
    ldr     x9, =g_a64_el1_ret_sp
    mov     x10, sp
    str     x10, [x9]

    msr     sp_el0, x1
    msr     elr_el1, x0
    msr     spsr_el1, xzr           /* EL0t, DAIF unmasked */
    isb
    eret

    .global aarch64_el0_exit_trampoline
    .balign 4
aarch64_el0_exit_trampoline:
    ldr     x9, =g_a64_el1_ret_sp
    ldr     x10, [x9]
    mov     sp, x10
    ldp     x19, x20, [sp, #0]
    ldp     x21, x22, [sp, #16]
    ldp     x23, x24, [sp, #32]
    ldp     x25, x26, [sp, #48]
    ldp     x27, x28, [sp, #64]
    ldp     x29, x30, [sp, #80]
    add     sp, sp, #96
    ret
