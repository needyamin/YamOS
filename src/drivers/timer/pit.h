/* ============================================================================
 * YamKernel — PIT (Programmable Interval Timer) Driver
 * Channel 0 at configurable frequency, IRQ 0 → vector 32
 * ============================================================================ */

#ifndef _DRIVERS_PIT_H
#define _DRIVERS_PIT_H

#include <nexus/types.h>

/* Vector the PIT's IRQ0 is delivered on. The LAPIC timer owns 0x20 (it took
 * over from the legacy PIT route), so IRQ0 is routed through the IO-APIC to
 * its own vector — the same scheme the keyboard (0x21) and mouse (0x2C) use.
 * The PIT is the timekeeping source: its rate is set by the divider we
 * program, not by a calibration measurement. */
#define PIT_IRQ_VECTOR 0x22

/* Initialize the PIT at the given frequency (Hz), register the IRQ0 handler
 * and route IRQ0 through the IO-APIC */
void pit_init(u32 frequency_hz);

/* Advance the tick counter by one. Called by the PIT IRQ0 handler. */
void pit_tick(void);

/* Get the number of ticks since boot */
u64 pit_get_ticks(void);

/* Get uptime in seconds */
u64 pit_uptime_seconds(void);

/* Get uptime in milliseconds */
u64 pit_uptime_ms(void);

/* Blocking sleep for the given number of milliseconds */
void pit_sleep_ms(u32 ms);

/* Get configured frequency */
u32 pit_get_frequency(void);

#endif /* _DRIVERS_PIT_H */
