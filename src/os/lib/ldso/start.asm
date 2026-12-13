bits 64
global _dl_start_asm
extern _dl_start

section .text
_dl_start_asm:
    mov rbx, rsp            ; Save original SysV stack pointer (argc slot, RSP % 16 == 0)
    mov rdi, rsp            ; Arg0: pointer to initial stack frame
    and rsp, -16            ; Ensure 16-byte stack alignment prior to call
    call _dl_start          ; Returns main _start entry address in RAX
    mov rsp, rbx            ; Restore original stack for main executable _start
    xor rdx, rdx            ; No rtld_fini register callback (exit invokes __yam_ldso_run_fini)
    jmp rax

section .note.GNU-stack noalloc noexec nowrite progbits
