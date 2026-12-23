/* ============================================================================
 * YamKernel — Interrupt Descriptor Table
 * ============================================================================ */

#ifndef _CPU_IDT_H
#define _CPU_IDT_H

#include <nexus/types.h>

/* IDT entry (gate descriptor) for x86_64 */
typedef struct PACKED {
    u16 offset_low;     /* Offset bits 0-15 */
    u16 selector;       /* Code segment selector */
    u8  ist;            /* Interrupt Stack Table offset (bits 0-2) */
    u8  type_attr;      /* Type and attributes */
    u16 offset_mid;     /* Offset bits 16-31 */
    u32 offset_high;    /* Offset bits 32-63 */
    u32 reserved;
} idt_entry_t;

/* IDT pointer */
typedef struct PACKED {
    u16 limit;
    u64 base;
} idt_ptr_t;

/* Interrupt frame pushed by CPU + our ISR stub */
typedef struct interrupt_frame {
    /* Pushed by our stub */
    u64 r15, r14, r13, r12, r11, r10, r9, r8;
    u64 rbp, rdi, rsi, rdx, rcx, rbx, rax;
    u64 int_no, error_code;
    /* Pushed by CPU */
    u64 rip, cs, rflags, rsp, ss;
} PACKED interrupt_frame_t;

/* Initialize the IDT */
void idt_init(void);

/* Register an interrupt handler */
typedef void (*isr_handler_t)(interrupt_frame_t *frame);
void idt_register_handler(u8 vector, isr_handler_t handler);

/* Load the IDT on the current CPU (used by APs) */
void idt_load(void);

/* Phase 4 t2: user-task crash diagnostics, exposed via /proc/services. */
typedef struct {
    u64 total;
    u64 per_vector[32];
    u64 mem_faults;      /* #PF (vector 14) */
    u64 cpu_faults;      /* all other CPU exceptions */
    u64 syscall_faults;  /* fault at the syscall instruction (rip == syscall_rip) */
    u64 last_pid;
    u64 last_vector;
    u64 last_error_code;
    u64 last_rip;
    u64 last_cr2;
    u64 last_syscall_nr;
    char last_task[24];
} idt_fault_stats_t;

void idt_get_fault_stats(idt_fault_stats_t *out);

#endif /* _CPU_IDT_H */
