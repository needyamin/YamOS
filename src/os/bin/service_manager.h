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

/* Phase 4 t2: machine-readable service health snapshot for /proc/services. */
typedef struct {
    char name[YAM_SERVICE_NAME_MAX];
    char state[16];          /* running | restarting | failed | stopped | skipped | quarantined */
    char policy[12];         /* never | on-failure | always */
    char readiness[8];       /* ready | pending | n/a */
    char skipped_reason[16]; /* - | disabled | quarantined */
    u64  pid;                /* live service process (daemon child or service task) */
    bool autostart;
    bool enabled;
    bool critical;
    u32  restarts;           /* automatic supervisor restarts */
    i32  last_exit_code;     /* wait status exit code of the last exit */
    i32  last_signal;        /* terminating signal derived from exit code, 0 if none */
} yam_service_status_t;

int  yam_service_count(void);
bool yam_service_get(int index, yam_service_info_t *out);
bool yam_service_status(int index, yam_service_status_t *out);
int  yam_service_find(const char *name);   /* index or -1 */

/* Phase 4 t4: stop supervised services in reverse dependency order, flush
 * filesystems/buffer cache/syslog. Returns number of services stopped. */
int  yam_service_shutdown_all(void);

/* Return codes: 0 ok, -1 unknown service, -2 already running, -3 not running,
 * -4 refused (the console cannot stop itself), -5 spawn failed. */
int  yam_service_start(const char *name);
int  yam_service_stop(const char *name);
/* Phase N0: send a signal to the service's daemon/child (SIGTERM/SIGKILL). */
int  yam_service_signal(const char *name, int sig);
int  yam_service_restart(const char *name);
int  yam_service_set_enabled(const char *name, bool enabled);
