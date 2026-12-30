/* ============================================================================
 * YamKernel — Hardware Watchdog Subsystem
 * Backends: Intel i6300esb, IPMI WDT, Intel iTCO_wdt, AMD SP5100/FCH WDT
 * ============================================================================ */
#ifndef YAM_DRIVERS_WATCHDOG_WDT_H
#define YAM_DRIVERS_WATCHDOG_WDT_H

#include <nexus/types.h>

typedef struct {
    bool present;
    bool armed;
    char backend[24];
    u32  timeout_sec;
    u64  pets;
} wdt_info_t;

void wdt_init(void);
bool wdt_is_ready(void);
int  wdt_arm(u32 timeout_sec);
int  wdt_pet(void);
int  wdt_disarm(void);
bool wdt_autopet_enabled(void);
void wdt_set_autopet(bool on);
void wdt_get_info(wdt_info_t *out);

#endif /* YAM_DRIVERS_WATCHDOG_WDT_H */
