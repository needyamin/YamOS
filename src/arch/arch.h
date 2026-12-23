/* ============================================================================
 * YamOS Architecture HAL (Phase 10 t5)
 *
 * Every architecture implements one `arch_hal_t` vtable describing the
 * platform-specific CPU, MMU, interrupt-controller, timer and console
 * primitives the portable kernel core is allowed to depend on:
 *
 *   src/arch/x86_64/arch_x86_64.c   - x86_64 (GDT/IDT, LAPIC/IOAPIC, TSC/HPET)
 *   src/arch/aarch64/arch_aarch64.c - AArch64 QEMU virt (GICv3, generic timer,
 *                                     4-level MMU, PL011, PSCI)
 *   src/arch/riscv64/arch_riscv64.c - RISC-V 64 QEMU virt (SBI, PLIC, Sv39,
 *                                     ns16550a)
 *
 * Portable code selects the active vtable through `arch_hal()` and must not
 * include arch-private headers directly.
 * ============================================================================ */
#ifndef YAM_ARCH_H
#define YAM_ARCH_H

#include <nexus/types.h>

typedef struct arch_hal {
    const char *name;          /* "x86_64", "aarch64", "riscv64"          */
    u32         page_size;     /* base MMU page size in bytes             */
    u32         page_shift;    /* log2(page_size)                         */
    u32         phys_bits;     /* physical address width                  */
    u32         virt_bits;     /* virtual address width                   */

    /* Boot / CPU bring-up */
    bool (*early_init)(void);  /* console + trap vectors                  */
    void (*cpu_init)(void);    /* per-CPU state, interrupt controller     */
    void (*mmu_init)(void);    /* identity/kernel page tables             */
    void (*irq_init)(void);    /* GIC / PLIC / IOAPIC routing             */
    void (*timer_init)(u32 hz);/* periodic tick at `hz`                   */
    u64  (*timer_ticks)(void); /* monotonic tick counter                  */
    void (*irq_enable)(void);
    void (*irq_disable)(void);
    bool (*irq_save)(void);    /* returns previous IRQ state              */
    void (*irq_restore)(bool state);
    void (*halt)(void);        /* idle until next interrupt               */
    void (*poweroff)(void);    /* platform power off (may return)         */
    void (*reboot)(void);      /* platform reset (may return)             */
    void (*serial_putc)(char c);
    u32  (*cpu_id)(void);
    u32  (*cpu_count)(void);
} arch_hal_t;

#if defined(__x86_64__)
const arch_hal_t *arch_x86_64_hal(void);
#define YAM_ARCH_HAL arch_x86_64_hal()
#define YAM_ARCH_NAME "x86_64"
#elif defined(__aarch64__)
const arch_hal_t *arch_aarch64_hal(void);
#define YAM_ARCH_HAL arch_aarch64_hal()
#define YAM_ARCH_NAME "aarch64"
#elif defined(__riscv)
const arch_hal_t *arch_riscv64_hal(void);
#define YAM_ARCH_HAL arch_riscv64_hal()
#define YAM_ARCH_NAME "riscv64"
#else
#error "YamOS: unsupported architecture (need x86_64, aarch64 or riscv64)"
#endif

static inline const arch_hal_t *arch_hal(void) { return YAM_ARCH_HAL; }

#endif /* YAM_ARCH_H */
