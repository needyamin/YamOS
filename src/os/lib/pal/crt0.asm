bits 64
global _start
extern main
extern _exit
extern __yam_pal_init

section .init_array
__yam_init_array_marker_dummy:

section .text
_start:
    xor rbp, rbp
    ; YamOS static ELF handoff passes (argc, argv, envp) in (rdi, rsi, rdx)
    and rsp, -16
    sub rsp, 8
    push rdx
    push rsi
    push rdi
    call __yam_pal_init
    pop rdi
    pop rsi
    pop rdx
    add rsp, 8
    call main
    mov edi, eax
    call _exit
    ud2

section .note.GNU-stack noalloc noexec nowrite progbits
