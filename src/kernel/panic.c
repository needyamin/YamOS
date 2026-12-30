/* ============================================================================
 * YamKernel - Kernel Panic Implementation (with ELF Symbolicated Backtrace)
 * ============================================================================ */

#include <nexus/panic.h>
#include "kdump.h"
#include "ksyms.h"
#include "../cpu/idt.h"
#include "../drivers/video/framebuffer.h"
#include "../lib/kprintf.h"
#include "../sched/sched.h"
#include "../mem/vmm.h"
#include <stdarg.h>

static void panic_banner(void) {
    kprintf_color(0xFFFF3333,
        "\n"
        "  +--------------------------------------------------+\n"
        "  |              !!! YAMKERNEL PANIC !!!             |\n"
        "  +--------------------------------------------------+\n"
        "\n  ");
}

static bool panic_addr_readable(u64 *pml4, u64 addr) {
    if (!pml4) return false;
    if (addr < 0xFFFF800000000000ULL) return false;
    if ((addr & 7ULL) != 0) return false;
    if (vmm_virt_to_phys(pml4, addr) == 0) return false;
    if (vmm_virt_to_phys(pml4, addr + 8ULL) == 0) return false;
    return true;
}

static void panic_print_sym_line(u32 idx, u64 addr) {
    u64 off = 0;
    const char *sym = ksyms_resolve(addr, &off);
    if (sym) {
        kprintf_color(0xFFFFDD66, "    #%2u  0x%016lx  <%s+0x%lx>\n",
                      idx, (unsigned long)addr, sym, (unsigned long)off);
    } else {
        kprintf_color(0xFFFFDD66, "    #%2u  0x%016lx  <unknown>\n",
                      idx, (unsigned long)addr);
    }
}

static void panic_print_backtrace(u64 rip, u64 rbp) {
    u64 cr3 = 0;
    __asm__ volatile ("mov %%cr3, %0" : "=r"(cr3));
    u64 *pml4 = vmm_get_kernel_pml4();
    if (!pml4 && cr3) {
        pml4 = (u64 *)vmm_phys_to_virt(cr3 & 0x000FFFFFFFFFF000ULL);
    }

    kprintf_color(0xFFFF8833, "\n  Backtrace:\n");
    if (rip) {
        panic_print_sym_line(0, rip);
    }

    u64 cur_rbp = rbp;
    for (u32 frame = 1; frame < 16; frame++) {
        if (!panic_addr_readable(pml4, cur_rbp)) break;
        const u64 *fp = (const u64 *)(uintptr_t)cur_rbp;
        u64 next_rbp = fp[0];
        u64 ret_rip  = fp[1];
        if (ret_rip < 0xFFFFFFFF80000000ULL) break;
        panic_print_sym_line(frame, ret_rip);
        if (next_rbp <= cur_rbp || (next_rbp - cur_rbp) > 0x100000ULL) break;
        cur_rbp = next_rbp;
    }
}

static void panic_print_frame(const interrupt_frame_t *f) {
    if (!f) return;
    u64 cr3 = 0, cr2 = 0;
    __asm__ volatile ("mov %%cr3, %0" : "=r"(cr3));
    __asm__ volatile ("mov %%cr2, %0" : "=r"(cr2));
    kprintf_color(0xFFFF8833,
        "\n  Register dump:\n"
        "    RIP=0x%016lx CS=0x%lx RFLAGS=0x%lx CR3=0x%lx CR2=0x%016lx\n"
        "    RSP=0x%016lx SS=0x%lx INT=%lu ERR=0x%lx\n"
        "    RAX=0x%016lx RBX=0x%016lx RCX=0x%016lx RDX=0x%016lx\n",
        f->rip, f->cs, f->rflags, cr3, cr2,
        f->rsp, f->ss, f->int_no, f->error_code,
        f->rax, f->rbx, f->rcx, f->rdx);
    kprintf_color(0xFFFF8833,
        "    RSI=0x%016lx RDI=0x%016lx RBP=0x%016lx\n"
        "    R8 =0x%016lx R9 =0x%016lx R10=0x%016lx R11=0x%016lx\n"
        "    R12=0x%016lx R13=0x%016lx R14=0x%016lx R15=0x%016lx\n",
        f->rsi, f->rdi, f->rbp,
        f->r8, f->r9, f->r10, f->r11,
        f->r12, f->r13, f->r14, f->r15);

    task_t *cur = sched_current();
    kprintf_color(0xFFFF8833, "    task=%s\n",
                  (cur && cur->name[0]) ? cur->name : "?");

    u64 *pml4 = (u64 *)vmm_phys_to_virt(cr3 & 0x000FFFFFFFFFF000ULL);
    u64 lapic_idx = (0xFFFFD000FEE00000ULL >> 39) & 0x1FF;
    if (pml4)
        kprintf_color(0xFFFF8833,
                      "    pml4[%lu]=0x%lx (LAPIC window entry)\n",
                      (unsigned long)lapic_idx, pml4[lapic_idx]);

    panic_print_backtrace(f->rip, f->rbp);
}

NORETURN void kpanic(const char *fmt, ...) {
    cli();
    lockdep_set_enabled(false);
    lockdep_reset_cpu();
    kprintf_panic_unlock();
    fb_clear(FB_COLOR_DARK_BG);
    fb_enable_text(true);
    panic_banner();

    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    kvsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);

    kprintf_color(0xFFFF3333, "%s\n", buf);

    u64 rbp = 0;
    __asm__ volatile ("mov %%rbp, %0" : "=r"(rbp));
    u64 ret_rip = (u64)(uintptr_t)__builtin_return_address(0);
    panic_print_backtrace(ret_rip, rbp);
    kdump_capture(NULL, buf, ret_rip, rbp);

    kprintf_color(0xFFFF8833, "\n  System halted. Please restart your machine.\n");

    for (;;) {
        __asm__ volatile ("cli; hlt");
    }
}

NORETURN void kpanic_with_frame(const interrupt_frame_t *frame, const char *fmt, ...) {
    cli();
    lockdep_set_enabled(false);
    lockdep_reset_cpu();
    kprintf_panic_unlock();
    fb_clear(FB_COLOR_DARK_BG);
    fb_enable_text(true);
    panic_banner();

    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    kvsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);

    kprintf_color(0xFFFF3333, "%s\n", buf);
    panic_print_frame(frame);
    kdump_capture(frame, buf, frame ? frame->rip : 0, frame ? frame->rbp : 0);
    kprintf_color(0xFFFF8833, "\n  System halted. Please restart your machine.\n");

    for (;;) {
        __asm__ volatile ("cli; hlt");
    }
}
