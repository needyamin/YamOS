/* YamOS AArch64 dynamic executable CRT1 entry (_start) */
    .text
    .global _start
    .extern main
    .extern exit
    .balign 4
_start:
    mov     x29, #0
    mov     x30, #0
    ldr     x0, [sp]            /* argc */
    add     x1, sp, #8          /* argv */
    add     x2, x1, x0, lsl #3
    add     x2, x2, #8          /* envp */
    bl      main
    bl      exit
    brk     #0
