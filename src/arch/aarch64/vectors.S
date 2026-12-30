/* YamOS AArch64 exception vector table (EL1 + EL0 SVC/IRQ/CoW abort) */
    .section .text.vectors, "ax"

.macro SAVE_CONTEXT
    sub     sp, sp, #288
    stp     x0,  x1,  [sp, #0]
    stp     x2,  x3,  [sp, #16]
    stp     x4,  x5,  [sp, #32]
    stp     x6,  x7,  [sp, #48]
    stp     x8,  x9,  [sp, #64]
    stp     x10, x11, [sp, #80]
    stp     x12, x13, [sp, #96]
    stp     x14, x15, [sp, #112]
    stp     x16, x17, [sp, #128]
    stp     x18, x19, [sp, #144]
    stp     x20, x21, [sp, #160]
    stp     x22, x23, [sp, #176]
    stp     x24, x25, [sp, #192]
    stp     x26, x27, [sp, #208]
    stp     x28, x29, [sp, #224]
    str     x30,      [sp, #240]
    mrs     x0, elr_el1
    mrs     x1, spsr_el1
    stp     x0, x1,   [sp, #248]
    mrs     x0, sp_el0
    str     x0,       [sp, #264]
.endm

.macro RESTORE_CONTEXT
    ldr     x0,       [sp, #264]
    msr     sp_el0, x0
    ldp     x0, x1,   [sp, #248]
    msr     elr_el1, x0
    msr     spsr_el1, x1
    ldr     x30,      [sp, #240]
    ldp     x28, x29, [sp, #224]
    ldp     x26, x27, [sp, #208]
    ldp     x24, x25, [sp, #192]
    ldp     x22, x23, [sp, #176]
    ldp     x20, x21, [sp, #160]
    ldp     x18, x19, [sp, #144]
    ldp     x16, x17, [sp, #128]
    ldp     x14, x15, [sp, #112]
    ldp     x12, x13, [sp, #96]
    ldp     x10, x11, [sp, #80]
    ldp     x8,  x9,  [sp, #64]
    ldp     x6,  x7,  [sp, #48]
    ldp     x4,  x5,  [sp, #32]
    ldp     x2,  x3,  [sp, #16]
    ldp     x0,  x1,  [sp, #0]
    add     sp, sp, #288
.endm

    .balign 2048
    .global aarch64_vectors
aarch64_vectors:
    /* Current EL with SP0 */
    .balign 0x80
    b       exc_sync
    .balign 0x80
    b       exc_irq
    .balign 0x80
    b       exc_unhandled
    .balign 0x80
    b       exc_unhandled
    /* Current EL with SPx */
    .balign 0x80
    b       exc_sync
    .balign 0x80
    b       exc_irq
    .balign 0x80
    b       exc_unhandled
    .balign 0x80
    b       exc_unhandled
    /* Lower EL using AArch64 (EL0 Ring-3!) */
    .balign 0x80
    b       el0_sync
    .balign 0x80
    b       el0_irq
    .balign 0x80
    b       exc_unhandled
    .balign 0x80
    b       exc_unhandled
    /* Lower EL using AArch32 */
    .balign 0x80
    b       exc_unhandled
    .balign 0x80
    b       exc_unhandled
    .balign 0x80
    b       exc_unhandled
    .balign 0x80
    b       exc_unhandled

exc_irq:
    SAVE_CONTEXT
    bl      aarch64_irq_handler
    RESTORE_CONTEXT
    eret

exc_sync:
    SAVE_CONTEXT
    mrs     x0, esr_el1
    mrs     x1, elr_el1
    mrs     x2, far_el1
    mov     x3, sp
    bl      aarch64_sync_handler
    RESTORE_CONTEXT
    eret

el0_sync:
    SAVE_CONTEXT
    mrs     x0, esr_el1
    mrs     x1, elr_el1
    mrs     x2, far_el1
    mov     x3, sp
    bl      aarch64_el0_sync_handler
    cbnz    x0, .Lel0_exit
    RESTORE_CONTEXT
    eret
.Lel0_exit:
    b       aarch64_el0_exit_trampoline

el0_irq:
    SAVE_CONTEXT
    bl      aarch64_irq_handler
    RESTORE_CONTEXT
    eret

exc_unhandled:
    SAVE_CONTEXT
    bl      aarch64_unhandled_handler
    RESTORE_CONTEXT
    eret
