/* ============================================================================
 * YamKernel — Interrupt Descriptor Table Implementation
 * ============================================================================ */

#include "idt.h"
#include "apic.h"
#include "msr.h"
#include "percpu.h"
#include "ras.h"
#include "../../drivers/video/framebuffer.h"
#include "../../lib/kprintf.h"
#include "../../lib/string.h"
#include "../../lib/klog.h"
#include <nexus/panic.h>
#include "../../sched/sched.h"

#define IDT_ENTRIES 256

static idt_entry_t idt[IDT_ENTRIES] ALIGNED(16);
static idt_ptr_t   idt_ptr;
static isr_handler_t handlers[IDT_ENTRIES];

/* Exception names for debugging */
static const char *exception_names[] = {
    "Division By Zero",           /* 0 */
    "Debug",                      /* 1 */
    "Non-Maskable Interrupt",     /* 2 */
    "Breakpoint",                 /* 3 */
    "Overflow",                   /* 4 */
    "Bound Range Exceeded",       /* 5 */
    "Invalid Opcode",             /* 6 */
    "Device Not Available",       /* 7 */
    "Double Fault",               /* 8 */
    "Coprocessor Segment Overrun",/* 9 */
    "Invalid TSS",                /* 10 */
    "Segment Not Present",        /* 11 */
    "Stack-Segment Fault",        /* 12 */
    "General Protection Fault",   /* 13 */
    "Page Fault",                 /* 14 */
    "Reserved",                   /* 15 */
    "x87 FP Exception",           /* 16 */
    "Alignment Check",            /* 17 */
    "Machine Check",              /* 18 */
    "SIMD FP Exception",          /* 19 */
    "Virtualization Exception",   /* 20 */
    "Control Protection",         /* 21 */
};

/* Phase 4 t2: per-subsystem user-task crash counters. */
static idt_fault_stats_t g_fault_stats;

void idt_get_fault_stats(idt_fault_stats_t *out) {
    if (!out) return;
    memcpy(out, &g_fault_stats, sizeof(*out));
}

/* External ISR stubs defined in isr.asm */
extern void isr_stub_0(void);
extern void isr_stub_1(void);
extern void isr_stub_2(void);
extern void isr_stub_3(void);
extern void isr_stub_4(void);
extern void isr_stub_5(void);
extern void isr_stub_6(void);
extern void isr_stub_7(void);
extern void isr_stub_8(void);
extern void isr_stub_9(void);
extern void isr_stub_10(void);
extern void isr_stub_11(void);
extern void isr_stub_12(void);
extern void isr_stub_13(void);
extern void isr_stub_14(void);
extern void isr_stub_15(void);
extern void isr_stub_16(void);
extern void isr_stub_17(void);
extern void isr_stub_18(void);
extern void isr_stub_19(void);
extern void isr_stub_20(void);
extern void isr_stub_21(void);
extern void isr_stub_22(void);
extern void isr_stub_23(void);
extern void isr_stub_24(void);
extern void isr_stub_25(void);
extern void isr_stub_26(void);
extern void isr_stub_27(void);
extern void isr_stub_28(void);
extern void isr_stub_29(void);
extern void isr_stub_30(void);
extern void isr_stub_31(void);

/* PIC IRQs (32-47) */
extern void isr_stub_32(void);
extern void isr_stub_33(void);
extern void isr_stub_34(void);
extern void isr_stub_35(void);
extern void isr_stub_36(void);
extern void isr_stub_37(void);
extern void isr_stub_38(void);
extern void isr_stub_39(void);
extern void isr_stub_40(void);
extern void isr_stub_41(void);
extern void isr_stub_42(void);
extern void isr_stub_43(void);
extern void isr_stub_44(void);
extern void isr_stub_45(void);
extern void isr_stub_46(void);
extern void isr_stub_47(void);
extern void isr_stub_240(void);
extern void isr_stub_241(void);

static void idt_set_gate(u8 vector, void (*handler)(void), u8 ist, u8 type_attr) {
    u64 addr = (u64)handler;
    idt[vector].offset_low  = (u16)(addr & 0xFFFF);
    idt[vector].selector    = 0x08; /* Kernel code segment */
    idt[vector].ist         = ist;
    idt[vector].type_attr   = type_attr;
    idt[vector].offset_mid  = (u16)((addr >> 16) & 0xFFFF);
    idt[vector].offset_high = (u32)(addr >> 32);
    idt[vector].reserved    = 0;
}

/* PIC (8259) initialization — remap IRQs to vectors 32-47 */
static void pic_remap(void) {
    /* Start initialization (ICW1) */
    outb(0x20, 0x11); io_wait();
    outb(0xA0, 0x11); io_wait();

    /* ICW2: Vector offsets */
    outb(0x21, 0x20); io_wait();  /* Master: IRQ 0-7 → vectors 32-39 */
    outb(0xA1, 0x28); io_wait();  /* Slave:  IRQ 8-15 → vectors 40-47 */

    /* ICW3: Cascade */
    outb(0x21, 0x04); io_wait();
    outb(0xA1, 0x02); io_wait();

    /* ICW4: 8086 mode */
    outb(0x21, 0x01); io_wait();
    outb(0xA1, 0x01); io_wait();

    /* Set IRQ masks:
     * Master (0x21): Enable IRQ0(PIT), IRQ1(keyboard), IRQ2(cascade to slave)
     *   Mask = ~(bit0 | bit1 | bit2) = ~0x07 = 0xF8
     * Slave (0xA1): Enable IRQ12 (mouse)
     *   Mask = ~(bit4) = ~0x10 = 0xEF
     *   IRQ12 = slave IRQ 4, so unmask bit 4
     */
    outb(0x21, 0xF8);  /* Master: allow IRQ0(PIT) + IRQ1(KB) + IRQ2(cascade) */
    outb(0xA1, 0xEF);  /* Slave:  allow IRQ12(mouse) */
}

/* Send End of Interrupt */
static void pic_eoi(u8 irq) {
    if (irq >= 8) outb(0xA0, 0x20);
    outb(0x20, 0x20);
}

#include "../../mem/vmm.h"
#include "../../kernel/metrics.h"
#include "tsc.h"

/* Default exception handler */
static void default_exception_handler(interrupt_frame_t *frame) {
    if (frame->int_no == 18) {
        ras_handle_mce(frame);
        return;
    }
    const char *name = "Unknown";
    if (frame->int_no < 22)
        name = exception_names[frame->int_no];

    u64 cr2 = 0;
    if (frame->int_no == 14) {
        __asm__ volatile ("mov %%cr2, %0" : "=r"(cr2));

        /* A supervisor-mode #PF on a canonical user address with SMAP enabled
         * and RFLAGS.AC == 0 is a SMAP violation, not a CoW/demand fault.
         * Skip vmm_handle_page_fault() so an already-writable user PTE cannot
         * return true and trap the CPU in an infinite #PF retry loop. */
        bool is_smap_violation = ((frame->cs & 0x3u) == 0) &&
                                 ((read_cr4() & CR4_SMAP) != 0) &&
                                 ((frame->rflags & (1ULL << 18)) == 0) &&
                                 (cr2 < 0x0000800000000000ULL);
        if (!is_smap_violation) {
            /* Attempt demand paging before panicking */
            u64 t0_ns = clock_monotonic_ns();
            bool pf_ok = vmm_handle_page_fault(cr2, frame->error_code);
            metrics_record_vm(clock_monotonic_ns() - t0_ns);
            if (pf_ok) {
                metrics_trace(2, (u32)frame->error_code, cr2);
                return;  /* Page fault resolved — resume execution */
            }
        }

        /* Recover cleanly from #PF inside guarded copy_from_user / exploit probe */
        if ((frame->cs & 0x3u) == 0 && percpu_is_ready() &&
            this_cpu()->uaccess_fixup_rip != 0) {
            frame->rip = this_cpu()->uaccess_fixup_rip;
            this_cpu()->uaccess_fixup_rip = 0;
            frame->rflags &= ~(1ULL << 18); /* Clear RFLAGS.AC (SMAP) */
            return;
        }
    }

    /* User-mode faults should kill the offending task, not panic the kernel. */
    if ((frame->cs & 0x3u) == 0x3u) {
        task_t *cur = sched_current();
        if (cur) {
            kprintf_color(0xFFFFAA33,
                "[EXC] user task '%s' (pid=%lu) killed by exception #%lu err=0x%lx rip=0x%lx\n",
                cur->name, cur->id, frame->int_no, frame->error_code, frame->rip);
            /* Phase 4 t2: structured crash diagnostics to syslog + per-subsystem
             * error counters readable from /proc/services. */
            klog_event("[EXC-DIAG]",
                       "task=%s pid=%lu vec=%lu err=0x%lx cr2=0x%lx rip=0x%lx syscall_nr=%u syscall_rip=0x%lx",
                       cur->name, cur->id, frame->int_no, frame->error_code, cr2,
                       frame->rip, (unsigned)cur->syscall_nr, cur->syscall_rip);
            __atomic_fetch_add(&g_fault_stats.total, 1, __ATOMIC_RELAXED);
            if (frame->int_no < 32)
                __atomic_fetch_add(&g_fault_stats.per_vector[frame->int_no], 1, __ATOMIC_RELAXED);
            if (frame->int_no == 14)
                __atomic_fetch_add(&g_fault_stats.mem_faults, 1, __ATOMIC_RELAXED);
            else
                __atomic_fetch_add(&g_fault_stats.cpu_faults, 1, __ATOMIC_RELAXED);
            if (cur->syscall_rip && frame->rip == cur->syscall_rip)
                __atomic_fetch_add(&g_fault_stats.syscall_faults, 1, __ATOMIC_RELAXED);
            g_fault_stats.last_pid = cur->id;
            g_fault_stats.last_vector = frame->int_no;
            g_fault_stats.last_error_code = frame->error_code;
            g_fault_stats.last_rip = frame->rip;
            g_fault_stats.last_cr2 = cr2;
            g_fault_stats.last_syscall_nr = cur->syscall_nr;
            strncpy(g_fault_stats.last_task, cur->name, sizeof(g_fault_stats.last_task) - 1);
            g_fault_stats.last_task[sizeof(g_fault_stats.last_task) - 1] = 0;
            /* Pass 128 + vector as exit code; sched_waitpid shifts exit_code << 8. */
            sched_exit_current((i32)(128u + (u32)frame->int_no));
            /*
             * Never iret back into a faulting user frame (can recurse into
             * #DF/triple-fault if the task keeps faulting). Park this dead task
             * in kernel and keep yielding until another runnable task is picked.
             */
            for (;;) {
                sched_yield();
                __asm__ volatile("hlt");
            }
        }
    }

    lockdep_set_enabled(false);
    kprintf_panic_unlock();
    fb_clear(FB_COLOR_DARK_BG);
    kprintf_color(0xFFFF3333,
        "\n!!! YamKernel EXCEPTION !!!\n"
        "  Exception: %s (#%lu)\n"
        "  Error Code: 0x%lx   CR2: 0x%lx\n"
        "  RIP: 0x%lx  CS: 0x%lx\n"
        "  RSP: 0x%lx  SS: 0x%lx\n"
        "  RFLAGS: 0x%lx\n"
        "  RAX: 0x%lx  RBX: 0x%lx\n"
        "  RCX: 0x%lx  RDX: 0x%lx\n"
        "  RSI: 0x%lx  RDI: 0x%lx\n"
        "  R8 : 0x%lx  R9 : 0x%lx\n",
        name, frame->int_no, frame->error_code, cr2,
        frame->rip, frame->cs,
        frame->rsp, frame->ss,
        frame->rflags,
        frame->rax, frame->rbx,
        frame->rcx, frame->rdx,
        frame->rsi, frame->rdi,
        frame->r8,  frame->r9
    );

    /* Halt on unrecoverable kernel exceptions */
    if (frame->int_no < 32) {
        kpanic_with_frame(frame, "Unrecoverable CPU exception #%lu", frame->int_no);
    }
}

/* C-level interrupt dispatcher (called from assembly stub) */
void isr_dispatch(interrupt_frame_t *frame) {
    u8 vector = (u8)frame->int_no;

    if (handlers[vector]) {
        handlers[vector](frame);
    } else if (vector < 32) {
        default_exception_handler(frame);
    } else {
        /* A hardware interrupt with no registered handler used to be dropped
         * silently, which makes a misrouted IRQ indistinguishable from one that
         * never arrived. Report each vector once. */
        static bool reported[256];
        if (!reported[vector]) {
            reported[vector] = true;
            kprintf_color(0xFFFFAA00,
                          "[IDT] unhandled hardware vector 0x%x (no handler registered)\n",
                          (u64)vector);
        }
    }

    /* EOI policy:
     *   APIC mode: timer vector (0x20) EOIs itself in the handler before
     *   context-switching, so skip auto-EOI for it. All others auto-EOI.
     *   Legacy PIC mode: as before. */
    if (apic_active()) {
        if (vector >= 32 && vector != 0x20) apic_eoi();
    } else if (vector >= 32 && vector < 48) {
        pic_eoi(vector - 32);
    }

    if ((frame->cs & 0x3u) == 0x3u &&
        (vector == APIC_VEC_TIMER || vector == APIC_VEC_RESCHED)) {
        task_t *cur = sched_current();
        if (cur && (__atomic_load_n(&cur->pending_kill, __ATOMIC_ACQUIRE) ||
                    (__atomic_load_n(&cur->signal_pending, __ATOMIC_ACQUIRE) & (1u << SIGKILL)))) {
            sched_exit_current(128 + SIGKILL);
            for (;;) {
                sched_yield();
                __asm__ volatile ("sti; hlt");
            }
        }
        sched_maybe_preempt();
    }
}

void idt_register_handler(u8 vector, isr_handler_t handler) {
    handlers[vector] = handler;
}

/* Placeholder for IRQ vectors no driver has claimed yet. */
static void default_irq_handler(interrupt_frame_t *frame) {
    (void)frame;
}

void idt_init(void) {
    /* Zero everything */
    for (int i = 0; i < IDT_ENTRIES; i++) {
        handlers[i] = NULL;
    }

    /* Remap PIC */
    pic_remap();

    /* Set up ISR gates for exceptions (0-31) */
    /* Type: 0x8E = Present | DPL0 | 64-bit Interrupt Gate */
    void (*isr_stubs[])(void) = {
        isr_stub_0,  isr_stub_1,  isr_stub_2,  isr_stub_3,
        isr_stub_4,  isr_stub_5,  isr_stub_6,  isr_stub_7,
        isr_stub_8,  isr_stub_9,  isr_stub_10, isr_stub_11,
        isr_stub_12, isr_stub_13, isr_stub_14, isr_stub_15,
        isr_stub_16, isr_stub_17, isr_stub_18, isr_stub_19,
        isr_stub_20, isr_stub_21, isr_stub_22, isr_stub_23,
        isr_stub_24, isr_stub_25, isr_stub_26, isr_stub_27,
        isr_stub_28, isr_stub_29, isr_stub_30, isr_stub_31,
        isr_stub_32, isr_stub_33, isr_stub_34, isr_stub_35,
        isr_stub_36, isr_stub_37, isr_stub_38, isr_stub_39,
        isr_stub_40, isr_stub_41, isr_stub_42, isr_stub_43,
        isr_stub_44, isr_stub_45, isr_stub_46, isr_stub_47,
    };

    for (int i = 0; i < 48; i++) {
        u8 ist = (i == 8 || i == 14 || i == 18) ? 1 : 0;  /* IST for #DF, #PF, #MC */
        idt_set_gate(i, isr_stubs[i], ist, 0x8E);
    }

    extern u64 isr_msi_stub_table[80];
    for (int i = 0; i < 80; i++) {
        idt_set_gate((u8)(48 + i), (void (*)(void))(usize)isr_msi_stub_table[i], 0, 0x8E);
    }

    idt_set_gate(APIC_VEC_TLB, isr_stub_240, 0, 0x8E);
    idt_register_handler(APIC_VEC_TLB, (isr_handler_t)apic_handle_tlb_shootdown);
    idt_set_gate(APIC_VEC_RESCHED, isr_stub_241, 0, 0x8E);
    idt_register_handler(APIC_VEC_RESCHED, (isr_handler_t)apic_handle_resched);

    /* Default handlers for the IRQ range. sti() below lets the reset-state PIT
     * raise IRQ0 before any driver is up; without a handler that interrupt is
     * dropped and, since isr_dispatch reports unhandled vectors, shows up as a
     * scary boot line for something entirely expected. Real drivers overwrite
     * these slots. EOI is still sent by isr_dispatch. */
    for (int i = 32; i < 48; i++) {
        if (!handlers[i]) idt_register_handler((u8)i, default_irq_handler);
    }

    /* Load IDT */
    idt_ptr.limit = sizeof(idt) - 1;
    idt_ptr.base  = (u64)&idt;
    __asm__ volatile ("lidt %0" :: "m"(idt_ptr));

    /* Enable interrupts */
    sti();

    kprintf_color(0xFF00FF88, "[IDT] Loaded: 48 vectors (32 exceptions + 16 IRQs)\n");
}

void idt_load(void) {
    __asm__ volatile ("lidt %0" :: "m"(idt_ptr));
}
