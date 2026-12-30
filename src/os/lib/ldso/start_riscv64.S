/* YamOS RISC-V 64 dynamic linker entry (_dl_start_asm) */
    .text
    .global _dl_start_asm
    .extern _dl_start
    .balign 4
_dl_start_asm:
    mv      s1, sp              /* preserve original initial stack pointer */
    mv      a0, sp              /* arg0: pointer to argc/argv/envp/auxv */
    andi    sp, sp, -16
    call    _dl_start           /* returns main _start in a0 */
    mv      sp, s1              /* restore original stack for _start */
    mv      t0, a0
    li      a0, 0
    jr      t0
