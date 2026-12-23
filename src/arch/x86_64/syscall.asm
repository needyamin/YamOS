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

; i64 uaccess_copy_safe(void *dst, const void *src, u64 len, u64 *fixup_slot, int use_smap)
; Returns 0 on success or -14 (-EFAULT) if #PF triggers on bad user address.
global uaccess_copy_safe
uaccess_copy_safe:
    lea   rax, [rel .Lfault]
    mov   [rcx], rax
    test  r8d, r8d
    jz    .Lno_stac
    stac
.Lno_stac:
    mov   r9, rcx
    mov   rcx, rdx
    cld
    rep movsb
    test  r8d, r8d
    jz    .Lno_clac
    clac
.Lno_clac:
    mov   qword [r9], 0
    xor   eax, eax
    ret
.Lfault:
    ; page_fault handler already cleared RFLAGS.AC and uaccess_fixup_rip
    mov   rax, -14
    ret

; i64 uaccess_probe_smap_read(u64 user_addr, u64 *fixup_slot)
; Attempts a supervisor read of a present Ring-3 page without STAC.
; Returns -14 (-EFAULT) when SMAP catches it via #PF; 0 if read succeeded.
global uaccess_probe_smap_read
uaccess_probe_smap_read:
    lea   rax, [rel .Lsmap_fault]
    mov   [rsi], rax
    mov   rax, [rdi]
    mov   qword [rsi], 0
    xor   eax, eax
    ret
.Lsmap_fault:
    mov   rax, -14
    ret

; i64 uaccess_probe_smep_exec(u64 user_code_addr, u64 *fixup_slot)
; Attempts a supervisor instruction fetch from a present Ring-3 page.
; Returns -14 (-EFAULT) when SMEP catches it via #PF; 0 if executed ret.
global uaccess_probe_smep_exec
uaccess_probe_smep_exec:
    push  rbx
    mov   rbx, rsp
    lea   rax, [rel .Lsmep_fault]
    mov   [rsi], rax
    call  rdi
    mov   qword [rsi], 0
    pop   rbx
    xor   eax, eax
    ret
.Lsmep_fault:
    mov   rsp, rbx
    pop   rbx
    mov   rax, -14
    ret

section .note.GNU-stack noalloc noexec nowrite progbits
