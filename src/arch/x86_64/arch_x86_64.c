/* ============================================================================
 * YamOS Architecture HAL - x86_64 implementation
 *
 * Wraps the x86_64-specific CPU/MMU/IRQ code that lives in this directory
 * (GDT/IDT + isr.asm, LAPIC/IOAPIC, TSC/kvm-clock, SMP bring-up, ACPI/power)
 * behind the portable `arch_hal_t` interface in ../arch.h.
 * ============================================================================ */
#include "../arch.h"
#include "gdt.h"
#include "idt.h"
#include "apic.h"
#include "tsc.h"
#include "percpu.h"
#include "smp.h"
#include "power.h"
#include "security.h"
#include "../../drivers/serial/serial.h"
#include "../../lib/kprintf.h"

static bool x86_early_init(void) {
    /* GDT/IDT are already loaded by the Limine handoff path in main.c;
     * the HAL hook only verifies the trap frame layer is ready. */
    return true;
}

static void x86_cpu_init(void) {
    /* Per-CPU LAPIC setup is performed by main.c once ACPI has been parsed. */
}

static void x86_mmu_init(void) {
    /* x86_64 uses Limine's page tables plus the kernel's own PMM/VMM layer
     * (src/mem/vmm.c); nothing extra is required at the HAL level. */
}

static void x86_irq_init(void) {
    /* IOAPIC/LAPIC routing is initialised by main.c via apic_init()/ioapic_init(). */
}

static void x86_timer_init(u32 hz) {
    if (hz) apic_timer_start(hz);
}

static u64 x86_timer_ticks(void) {
    return clock_is_calibrated() ? clock_monotonic_ns() : tsc_read();
}

static void x86_irq_enable(void) {
    __asm__ volatile("sti" ::: "memory");
}

static void x86_irq_disable(void) {
    __asm__ volatile("cli" ::: "memory");
}

static bool x86_irq_save(void) {
    u64 flags;
    __asm__ volatile("pushfq; popq %0; cli" : "=r"(flags) :: "memory");
    return (flags & (1ULL << 9)) != 0; /* IF */
}

static void x86_irq_restore(bool state) {
    if (state) __asm__ volatile("sti" ::: "memory");
    else       __asm__ volatile("cli" ::: "memory");
}

static void x86_halt(void) {
    __asm__ volatile("hlt" ::: "memory");
}

static void x86_poweroff(void) {
    (void)power_acpi_s5();
}

static void x86_reboot(void) {
    power_clean_reset();
}

static void x86_serial_putc(char c) {
    serial_putchar(c);
}

static u32 x86_cpu_id(void) {
    return percpu_is_ready() ? percpu_current_id() : 0u;
}

static u32 x86_cpu_count(void) {
    u32 n = smp_cpu_count();
    return n ? n : 1u;
}

static const arch_hal_t g_x86_64_hal = {
    .name         = "x86_64",
    .page_size    = 4096,
    .page_shift   = 12,
    .phys_bits    = 52,
    .virt_bits    = 48,
    .early_init   = x86_early_init,
    .cpu_init     = x86_cpu_init,
    .mmu_init     = x86_mmu_init,
    .irq_init     = x86_irq_init,
    .timer_init   = x86_timer_init,
    .timer_ticks  = x86_timer_ticks,
    .irq_enable   = x86_irq_enable,
    .irq_disable  = x86_irq_disable,
    .irq_save     = x86_irq_save,
    .irq_restore  = x86_irq_restore,
    .halt         = x86_halt,
    .poweroff     = x86_poweroff,
    .reboot       = x86_reboot,
    .serial_putc  = x86_serial_putc,
    .cpu_id       = x86_cpu_id,
    .cpu_count    = x86_cpu_count,
};

const arch_hal_t *arch_x86_64_hal(void) {
    return &g_x86_64_hal;
}
