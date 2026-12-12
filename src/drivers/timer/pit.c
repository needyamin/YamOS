/* ============================================================================
 * YamKernel — system tick source
 * Provides the tick counter, uptime, and millisecond sleep.
 *
 * The tick is delivered by the LAPIC timer (vector 0x20, APIC_VEC_TIMER) and
 * counted by pit_tick_advance(), which the timer ISR calls. The PIT is still
 * programmed here — channel 0 at the same rate, channel 2 as the calibration
 * reference the LAPIC timer is measured against — but its IRQ0 is NOT the tick:
 * the IO-APIC redirection entry for IRQ0 programs correctly (vector 0x22,
 * fixed delivery, edge, unmasked, dest LAPIC 0, verified by read-back) and the
 * PIT counter demonstrably runs, yet the interrupt is never delivered. The same
 * route carries the PS/2 keyboard (IRQ1 -> vector 33), so this is a general
 * IO-APIC delivery problem, not a PIT one. Timekeeping therefore runs on the
 * one timer that provably fires. The LAPIC rate comes from a calibration
 * against PIT channel 2; the probe checks reported uptime against wall clock.
 * ============================================================================ */

#include "pit.h"
#include "../../cpu/idt.h"
#include "../../cpu/apic.h"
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
    g_ticks++;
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

u64 pit_get_ticks(void) {
    return g_ticks;
}

u64 pit_uptime_seconds(void) {
    return g_ticks / g_pit_hz;
}

u64 pit_uptime_ms(void) {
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
