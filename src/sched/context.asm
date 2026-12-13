; YamKernel — kernel-thread context switch
; void context_switch(u64 *old_rsp, u64 new_rsp)
;   rdi = &old->rsp     rsi = new->rsp
; Saves callee-saved regs onto current stack, swaps RSP, restores new context.

bits 64
section .text
global context_switch

context_switch:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    pushfq

    mov  [rdi], rsp        ; save old RSP
    mov  rsp, rsi          ; load new RSP

    popfq
    pop  r15
    pop  r14
    pop  r13
    pop  r12
    pop  rbx
    pop  rbp
    ret

; Trampoline for first run of a task. Initial stack (from low to high):
;   [rflags][r15..rbp][trampoline_RIP][arg][entry]
; context_switch's popfq+6 pops+ret lands here. Stack may not be 16-aligned
; for `call rax`, so we force-align it.
extern task_exit
extern sched_finish_switch
global task_trampoline
task_trampoline:
    pop  rbx               ; arg (callee-saved across sched_finish_switch)
    pop  r12               ; entry (callee-saved across sched_finish_switch)
    and  rsp, -16          ; align stack for SysV ABI (rsp % 16 == 0 before call)
    call sched_finish_switch
    mov  rdi, rbx
    mov  rax, r12
    sti
    call rax
    call task_exit         ; If task returns, exit properly instead of hlt
.dead:
    cli
    hlt
    jmp  .dead

global context_switch_user_thread_stub
context_switch_user_thread_stub:
    pop  r12               ; arg; RSP now points directly at IRETQ frame
    mov  rbx, rsp          ; preserve exact IRETQ frame pointer
    and  rsp, -16          ; align for C call
    call sched_finish_switch
    mov  rsp, rbx          ; restore exact IRETQ frame
    mov  rdi, r12
    swapgs                 ; Kernel -> User GS_BASE
    xor  rax, rax
    xor  rbx, rbx
    xor  rcx, rcx
    xor  rdx, rdx
    xor  rsi, rsi
    xor  rbp, rbp
    xor  r8,  r8
    xor  r9,  r9
    xor  r10, r10
    xor  r11, r11
    xor  r12, r12
    xor  r13, r13
    xor  r14, r14
    xor  r15, r15
    iretq

; ---- Pure-integer Ring-0 wrappers for Ring-3 FPU/SSE/AVX XSAVE state ----
; Keeping these in NASM ensures Ring-0 C code stays compiled with -mno-sse.
; void fpu_xsave64(void *buf, u32 lo, u32 hi)
global fpu_xsave64
fpu_xsave64:
    mov  eax, esi
    xsave64 [rdi]
    ret

; void fpu_xsaveopt64(void *buf, u32 lo, u32 hi)
global fpu_xsaveopt64
fpu_xsaveopt64:
    mov  eax, esi
    xsaveopt64 [rdi]
    ret

; void fpu_xrstor64(const void *buf, u32 lo, u32 hi)
global fpu_xrstor64
fpu_xrstor64:
    mov  eax, esi
    xrstor64 [rdi]
    ret

; void fpu_fxsave64(void *buf)
global fpu_fxsave64
fpu_fxsave64:
    fxsave64 [rdi]
    ret

; void fpu_fxrstor64(const void *buf)
global fpu_fxrstor64
fpu_fxrstor64:
    fxrstor64 [rdi]
    ret

section .note.GNU-stack noalloc noexec nowrite progbits
