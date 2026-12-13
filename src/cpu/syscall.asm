; YamKernel — SYSCALL entry stub
;
; CPU-set on entry:
;   RCX = user RIP        R11 = user RFLAGS
;   CS  = kernel code     SS  = kernel data
;   RSP = STILL user RSP — we must swap to kernel stack ourselves
;   GS_BASE = user — SWAPGS to get percpu
;
; YamKernel syscall ABI (caller side):
;   RAX = nr       RDI = a1   RSI = a2   RDX = a3   R10 = a4   R8 = a5
;   (R10 instead of RCX since CPU clobbers RCX with the user RIP.)
;
; C dispatcher signature (SysV AMD64):
;   i64 syscall_dispatch(u64 nr, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5);
;     -> RDI=nr, RSI=a1, RDX=a2, RCX=a3, R8=a4, R9=a5

bits 64
section .text
extern syscall_dispatch_frame
extern sched_finish_switch
global syscall_entry

syscall_entry:
    swapgs                          ; GS_BASE = kernel percpu
    mov   [gs:32], rsp              ; transient user RSP save while IRQs are masked
    mov   rsp, [gs:40]              ; percpu.kernel_rsp

    push  qword [gs:32]             ; +120 user_rsp
    push  rcx                       ; +112 rcx (user RIP)
    push  r11                       ; +104 r11 (user RFLAGS)
    push  rax                       ; +96  rax (syscall nr -> return val)
    push  rbx                       ; +88
    push  rbp                       ; +80
    push  r12                       ; +72
    push  r13                       ; +64
    push  r14                       ; +56
    push  r15                       ; +48
    push  rdi                       ; +40
    push  rsi                       ; +32
    push  rdx                       ; +24
    push  r8                        ; +16
    push  r9                        ; +8
    push  r10                       ; +0   (16 qwords = 128 bytes -> 16B aligned)

    mov   rdi, rsp                  ; arg1 = syscall_frame_t *frame
    sti
    call  syscall_dispatch_frame
syscall_exit_from_dispatch:
    cli
    pop   r10
    pop   r9
    pop   r8
    pop   rdx
    pop   rsi
    pop   rdi
    pop   r15
    pop   r14
    pop   r13
    pop   r12
    pop   rbp
    pop   rbx
    pop   rax                       ; return value / sigreturn rax / fork child 0
    pop   r11                       ; user RFLAGS
    pop   rcx                       ; user RIP
    pop   qword [gs:32]             ; user RSP for this syscall frame

    mov   rsp, [gs:32]              ; restore user RSP
    swapgs                          ; GS_BASE = user
    o64 sysret

; Fork child: context_switch ret jumps here with [rsp] holding child's syscall_frame_t *.
; Finish outgoing task handoff first (IRQs still masked), then restore child's frame.
global fork_child_trampoline
fork_child_trampoline:
    pop   rbx                       ; rbx = child syscall_frame_t *; rsp now 16B aligned
    call  sched_finish_switch
    mov   rsp, rbx
    jmp   syscall_exit_from_dispatch

section .note.GNU-stack noalloc noexec nowrite progbits
