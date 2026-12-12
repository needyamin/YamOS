/* ============================================================================
 * YamKernel — PID 1 service manager interface
 *
 * The autostart table lives in src/os/bin/init.c. The console shell drives it
 * through this small API so `service list/status/start/stop/restart` operate on
 * the real table instead of a copy.
 * ============================================================================ */
#pragma once

#include <nexus/types.h>

#define YAM_SERVICE_NAME_MAX 24

typedef struct {
    char name[YAM_SERVICE_NAME_MAX];
    bool autostart;   /* default policy from the compiled table */
    bool running;     /* set by the service trampoline, cleared when it returns */
    bool enabled;     /* persisted policy from /etc/yamos/services.conf */
} yam_service_info_t;

int  yam_service_count(void);
bool yam_service_get(int index, yam_service_info_t *out);
int  yam_service_find(const char *name);   /* index or -1 */

/* Return codes: 0 ok, -1 unknown service, -2 already running, -3 not running,
 * -4 refused (the console cannot stop itself), -5 spawn failed. */
int  yam_service_start(const char *name);
int  yam_service_stop(const char *name);
int  yam_service_restart(const char *name);
