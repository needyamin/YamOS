/* YamOS RISC-V 64 dynamic executable CRT1 entry (_start) */
    .text
    .global _start
    .extern main
    .extern exit
    .balign 4
_start:
    li      fp, 0
    li      ra, 0
    ld      a0, 0(sp)           /* argc */
    addi    a1, sp, 8           /* argv */
    slli    t0, a0, 3
    add     a2, a1, t0
    addi    a2, a2, 8           /* envp */
    call    main
    call    exit
    ebreak
