/* ============================================================================
 * YamKernel — system tick source
 * Tick counter, uptime and sleep, driven by the LAPIC timer.
 * ============================================================================ */

#ifndef _DRIVERS_PIT_H
#define _DRIVERS_PIT_H

#include <nexus/types.h>

/* Program PIT channel 0 at the given frequency (Hz). The PIT is kept
 * programmed as the reference the LAPIC timer is calibrated against; it is not
 * the tick source (see pit.c for why IRQ0 is not usable). */
void pit_init(u32 frequency_hz);

/* Advance the tick counter by one. Called from the LAPIC timer ISR. */
void pit_tick_advance(void);

/* Advance the tick counter monotonically up to `target_ticks` (used after NO_HZ idle). */
void pit_sync_ticks_at_least(u64 target_ticks);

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

/* True if PIT channel 0's counter is advancing. Separates "the timer never ran"
 * from "the timer ran but the interrupt was not delivered". */
bool pit_counter_running(void);

#endif /* _DRIVERS_PIT_H */
