/* YamOS AArch64 dynamic linker entry (_dl_start_asm) */
    .text
    .global _dl_start_asm
    .extern _dl_start
    .balign 4
_dl_start_asm:
    mov     x19, sp             /* preserve original initial stack pointer */
    mov     x0, sp              /* arg0: pointer to argc/argv/envp/auxv */
    and     x1, x0, #-16
    mov     sp, x1
    bl      _dl_start           /* returns main _start in x0 */
    mov     sp, x19             /* restore original stack for _start */
    mov     x1, #0
    br      x0
