/* ============================================================================
 * YamKernel — system tick source
 * Provides the tick counter, uptime, and millisecond sleep.
 *
 * The tick is delivered by the LAPIC timer (vector 0x20, APIC_VEC_TIMER) and
 * counted by pit_tick_advance(), which the timer ISR calls. The PIT is still
 * programmed here — channel 0 at the same rate, channel 2 as the calibration
 * reference the LAPIC timer is measured against — but IRQ0 is deliberately not
 * routed: one tick source is easier to reason about than two.
 *
 * History worth keeping: this comment used to claim IRQ0 was "never delivered"
 * and blamed the IO-APIC. That was wrong. The kernel was programming IO-APIC
 * pin 0 while the MADT's Interrupt Source Override says the PIT lives on GSI 2.
 * With the override honoured, `irq test` delivers 10 interrupts per 100 ms on
 * the PIT — see docs/known-issues.md. IRQ0 is unrouted here by choice, not
 * because the hardware refuses.
 * ============================================================================ */

#include "pit.h"
#include "../../cpu/idt.h"
#include "../../cpu/apic.h"
#include "../../cpu/tsc.h"
#include "../../lib/kprintf.h"

/* PIT I/O ports */
#define PIT_CHANNEL_0   0x40
#define PIT_CHANNEL_2   0x42
#define PIT_CMD         0x43

/* PIT base oscillator frequency */
#define PIT_BASE_FREQ   1193182

/* State */
static volatile u64 g_ticks = 0;
static u32 g_pit_hz = 100;

/* Called from the LAPIC timer ISR once per tick. */
void pit_tick_advance(void) {
    __atomic_fetch_add(&g_ticks, 1ULL, __ATOMIC_RELAXED);
}

void pit_sync_ticks_at_least(u64 target_ticks) {
    u64 cur = __atomic_load_n(&g_ticks, __ATOMIC_ACQUIRE);
    while (target_ticks > cur) {
        if (__atomic_compare_exchange_n(&g_ticks, &cur, target_ticks, false,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            break;
        }
    }
}

void pit_init(u32 frequency_hz) {
    g_pit_hz = frequency_hz;
    g_ticks = 0;

    /* Calculate the divisor */
    u32 divisor = PIT_BASE_FREQ / frequency_hz;
    if (divisor > 65535) divisor = 65535;
    if (divisor < 1) divisor = 1;

    /* Command: Channel 0, lo/hi byte, rate generator (mode 2), binary */
    outb(PIT_CMD, 0x34);

    /* Send divisor (low byte first, then high byte) */
    outb(PIT_CHANNEL_0, (u8)(divisor & 0xFF));
    outb(PIT_CHANNEL_0, (u8)((divisor >> 8) & 0xFF));

    kprintf_color(0xFF00FF88, "[PIT] channel 0 at %u Hz (divisor=%u); tick comes from LAPIC vec=0x%x\n",
                  frequency_hz, divisor, APIC_VEC_TIMER);
}

/* Is the PIT actually counting? Latches channel 0 twice and compares. Without
 * this, "IRQ0 never arrives" cannot be separated from "the PIT never ran", and
 * the two need opposite fixes. Reading channel 0 does not disturb the count. */
bool pit_counter_running(void) {
    outb(PIT_CMD, 0x00);                        /* latch channel 0 */
    u16 a = (u16)(inb(PIT_CHANNEL_0) | (inb(PIT_CHANNEL_0) << 8));

    for (volatile int i = 0; i < 20000; i++) __asm__ volatile ("pause");

    outb(PIT_CMD, 0x00);
    u16 b = (u16)(inb(PIT_CHANNEL_0) | (inb(PIT_CHANNEL_0) << 8));

    return a != b;
}

u64 pit_get_ticks(void) {
    return g_ticks;
}

u64 pit_uptime_seconds(void) {
    if (clock_is_calibrated()) {
        return clock_monotonic_ns() / 1000000000ULL;
    }
    return g_ticks / g_pit_hz;
}

u64 pit_uptime_ms(void) {
    if (clock_is_calibrated()) {
        return clock_monotonic_ns() / 1000000ULL;
    }
    return (g_ticks * 1000) / g_pit_hz;
}

void pit_sleep_ms(u32 ms) {
    u64 target = g_ticks + ((u64)ms * g_pit_hz) / 1000;
    while (g_ticks < target) {
        __asm__ volatile ("sti; hlt");
    }
}

u32 pit_get_frequency(void) {
    return g_pit_hz;
}
