bits 64
global _start
extern main
extern exit

section .text
_start:
    xor rbp, rbp
    mov rdi, [rsp]              ; argc
    lea rsi, [rsp + 8]          ; argv
    lea rdx, [rsi + rdi*8 + 8]  ; envp = &argv[argc + 1]
    call main wrt ..plt
    mov edi, eax
    call exit wrt ..plt
    ud2

section .note.GNU-stack noalloc noexec nowrite progbits
