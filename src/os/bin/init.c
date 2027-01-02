/* ============================================================================
 * YamKernel — PID 1 Init Process
 * Spawns services, mounts filesystems, manages runlevel transitions.
 * ============================================================================ */
#include "../../sched/sched.h"
#include "../../sched/wait.h"
#include "../../lib/kprintf.h"
#include "../../lib/klog.h"
#include "../../lib/string.h"
#include "../../fs/vfs.h"
#include "../../fs/elf.h"
#include "../../fs/initrd.h"
#include "../../fs/bcache.h"
#include "../../drivers/block/block.h"
#include "../../mem/reclaim.h"
#include "../../mem/swap.h"
#include "../../drivers/timer/pit.h"
#include "../../net/net.h"
#include "../services/installer/installer.h"
#include "../../kernel/shell.h"
#include "service_manager.h"
#include "../services/telnetd/telnetd.h"
#include "../services/httpd/httpd.h"
#include "../services/config/yamos_config.h"
#include "../services/config/ab_boot.h"
#include "../../security/audit.h"
#include "../../security/feature_policy.h"
#include "../../drivers/vmware/backdoor.h"
#include "../../drivers/video/splash.h"
#include "../../lib/qr.h"
#include "../../nexus/graph.h"
#include <yamos_version.h>

extern void dhcp_start(void);
extern void vtty_init(void);
extern void devfs_init(void);
extern void devfs_rng_bytes(u8 *out, usize len);
extern bool admin_net_pending_tick(void);
extern void admin_exec_async_tick(void);

/* per-boot identifier used by the safe network apply watcher to
 * detect a reboot during a pending window (stale pending -> revert). */
static char g_boot_id[40];

static void init_boot_id_setup(void) {
    u8 rnd[16];
    devfs_rng_bytes(rnd, sizeof(rnd));
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 16; i++) {
        g_boot_id[i * 2]     = hx[(rnd[i] >> 4) & 0xF];
        g_boot_id[i * 2 + 1] = hx[rnd[i] & 0xF];
    }
    g_boot_id[32] = 0;
    /* /tmp is a volatile ramfs: a fresh id is generated on every boot and is
     * readable by the Ring-0 net safe-apply watcher. */
    int fd = sys_open("/tmp/yamos-boot.id", 1u | 0x0040u | 0x0200u);
    if (fd >= 0) {
        (void)sys_write(fd, g_boot_id, 32);
        (void)sys_write(fd, "\n", 1);
        (void)sys_close(fd);
    }
    /* A net-pending.json left by a previous boot (unconfirmed change) is
     * reverted here; net.conf was never updated while pending. */
    (void)admin_net_pending_tick();
}
extern void vtty_write(int id, const char *s, usize len);
extern int  g_active_vtty;

extern void *g_orphan_test_module;
extern usize g_orphan_test_module_size;
extern void *g_rename_test_module;
extern usize g_rename_test_module_size;
extern void *g_clock_test_module;
extern usize g_clock_test_module_size;
extern void *g_hello_module;
extern usize g_hello_module_size;

typedef struct {
    char  initrd_path[128];
    void *addr;
    usize size;
} boot_initrd_mod_t;
extern boot_initrd_mod_t g_extra_boot_mods[];
extern usize g_extra_boot_mod_count;

/* Must match EXEC_TEST_FORK_EXEC_LOOPS in src/os/apps/exec_test.c */
#define EXEC_TEST_FORK_EXEC_REL_LOOPS 6

/* ---- Service table ---- */
typedef struct {
    const char *name;
    void      (*fn)(void *);
    bool       autostart;
    bool       running;
} service_t;

/* Forward declarations for services */
static void init_authd_task(void *arg);
static void init_net_task(void *arg);
static void init_yamntpd_task(void *arg);
static void init_telnetd_task(void *arg);
static void init_yamssh_task(void *arg);
static void init_mtls_admin_task(void *arg);
static void init_ysbased_task(void *arg);
static void init_yamd_task(void *arg);
static void init_yamstackd_task(void *arg);
static void init_yamweb_app_task(void *arg);
static void init_yamweb_task(void *arg);
static void init_yammail_task(void *arg);
static void init_httpd_task(void *arg);
static void init_dhcpd_task(void *arg);
static void init_yamguestd_task(void *arg);
static void init_first_boot_banner_task(void *arg);
static bool init_write_file(const char *path, const void *data, usize size);
static bool init_file_exists(const char *path);
static void init_syslog_task(void *arg);
static void init_cron_task(void *arg);
static void init_shell_task(void *arg);
static void init_process_abi_probe_task(void *arg);
static void init_orphan_cleanup_probe_task(void *arg);
static void init_rename_probe_task(void *arg);
static void init_clock_probe_task(void *arg);
static void init_boot_probes_task(void *arg);

static service_t g_services[] = {
#define YAM_SERVICE(name, fn, autostart) { name, fn, autostart, false },
#include "services_manifest.def"
#undef YAM_SERVICE
};

#define SERVICE_COUNT (sizeof(g_services)/sizeof(g_services[0]))
static u64 g_service_task_id[SERVICE_COUNT];

typedef struct {
    const char *name;
    const char *requires_csv;
    const char *after_csv;
    const char *wants_csv;
} service_dep_t;

static const service_dep_t g_service_deps[] = {
#define YAM_SERVICES_DEP_ONLY 1
#define YAM_SERVICE_DEP(name, req, after, wants) { name, req, after, wants },
#include "services_manifest.def"
#undef YAM_SERVICE_DEP
#undef YAM_SERVICES_DEP_ONLY
};
#define SERVICE_DEP_COUNT (sizeof(g_service_deps)/sizeof(g_service_deps[0]))

static usize g_dag_order[SERVICE_COUNT];
static usize g_dag_count = 0;
static int   g_dag_edges = 0;

/* ---- t1/t2: supervision metadata, restart policy, readiness ----
 * The manifest keeps its 3-argument YAM_SERVICE(name, fn, autostart) form for
 * the contract checker; restart/critical/readiness policy lives in this table
 * keyed by service name. */
#define SERVICE_RESTART_NEVER      0
#define SERVICE_RESTART_ON_FAILURE 1
#define SERVICE_RESTART_ALWAYS     2

#define SERVICE_BACKOFF_BASE_MS    100u
#define SERVICE_BACKOFF_MAX_MS     2000u
#define SERVICE_QUARANTINE_AFTER   5u
#define SERVICE_STABLE_MS          10000u

/* Syslog destination . */
#define SYSLOG_PATH        "/var/log/messages"
#define SYSLOG_DIR         "/var/log"
#define SYSLOG_ROTATE_AT   (32u * 1024u)
#define SYSLOG_INTERVAL_MS 2000u

typedef struct {
    const char *name;
    u8   restart_policy;
    bool critical;
    u16  ready_port;   /* 0 = process/IPC readiness probe */
    bool daemon;       /* wrapper spawns a user ELF child */
} service_policy_t;

static const service_policy_t g_service_policy[] = {
    { "authd",       SERVICE_RESTART_ALWAYS,     true,  0,    true  },
    { "net-init",    SERVICE_RESTART_NEVER,      false, 0,    false },
    { "dhcpd",       SERVICE_RESTART_NEVER,      false, 0,    false },
    { "yamntpd",     SERVICE_RESTART_ON_FAILURE, false, 0,    true  },
    { "yamguestd",   SERVICE_RESTART_ON_FAILURE, false, 0,    true  },
    { "syslog",      SERVICE_RESTART_ALWAYS,     true,  0,    false },
    { "cron",        SERVICE_RESTART_ALWAYS,     false, 0,    false },
    { "httpd",       SERVICE_RESTART_ALWAYS,     true,  80,   false },
    { "telnetd",     SERVICE_RESTART_ON_FAILURE, false, 2324, false },
    { "yamssh",      SERVICE_RESTART_ALWAYS,     true,  22,   true  },
    { "mtls-admin",  SERVICE_RESTART_ALWAYS,     true,  8443, true  },
    { "ysbased",     SERVICE_RESTART_ALWAYS,     true,  5432, true  },
    { "yamd",        SERVICE_RESTART_ON_FAILURE, false, 0,    true  },
    { "yamstackd",   SERVICE_RESTART_ON_FAILURE, false, 0,    true  },
    { "yamweb-app",  SERVICE_RESTART_ON_FAILURE, false, 0,    true  },
    { "yamweb",      SERVICE_RESTART_ON_FAILURE, false, 443,  true  },
    { "yammail",     SERVICE_RESTART_ON_FAILURE, false, 25,   true  },
    { "shell",       SERVICE_RESTART_NEVER,      true,  0,    false },
    { "boot-probes", SERVICE_RESTART_NEVER,      false, 0,    false },
};

static bool g_service_desired[SERVICE_COUNT];
static bool g_service_enabled[SERVICE_COUNT];
static bool g_service_skipped[SERVICE_COUNT];
static bool g_service_quarantined[SERVICE_COUNT];
static u64  g_service_child_pid[SERVICE_COUNT];
static u64  g_service_start_ms[SERVICE_COUNT];
static u64  g_service_next_restart_ms[SERVICE_COUNT];
static u32  g_service_restarts[SERVICE_COUNT];
static u32  g_service_fail_count[SERVICE_COUNT];
static i32  g_service_last_exit[SERVICE_COUNT];
static i32  g_service_last_signal[SERVICE_COUNT];

static const service_policy_t *service_policy_for(usize idx) {
    static const service_policy_t fallback = {
        "", SERVICE_RESTART_ON_FAILURE, false, 0, false
    };
    const char *name = g_services[idx].name;
    for (usize i = 0; i < sizeof(g_service_policy) / sizeof(g_service_policy[0]); i++) {
        if (strcmp(g_service_policy[i].name, name) == 0) return &g_service_policy[i];
    }
    return &fallback;
}

static void service_trampoline(void *arg);
static void init_publish_services_json(void);

static int service_spawn_slot(usize idx) {
    task_t *t = sched_spawn(g_services[idx].name, service_trampoline,
                            (void *)idx, 1);
    if (!t) {
        klog_event("[ WARN ]", "service %s: spawn failed", g_services[idx].name);
        return -5;
    }
    g_services[idx].running = true;
    g_service_task_id[idx] = t->id;
    g_service_start_ms[idx] = pit_uptime_ms();
    return 0;
}

/* Distinguish "process spawned" from "service actually ready": port probes for
 * network daemons, the auth_channel graph node for authd, child PID for other
 * user daemons, and task liveness for kernel services. */
static const char *service_readiness(usize idx) {
    const service_policy_t *pol = service_policy_for(idx);
    if (!g_services[idx].running) return "n/a";
    if (strcmp(g_services[idx].name, "authd") == 0) {
        return yamgraph_find_node_by_name("auth_channel") != 0 ? "ready" : "pending";
    }
    if (pol->ready_port) {
        net_sock_info_t snaps[16];
        int n = net_tcp_snapshot(snaps, 16);
        for (int i = 0; i < n; i++) {
            if (snaps[i].listening && snaps[i].local_port == pol->ready_port)
                return "ready";
        }
        return "pending";
    }
    if (pol->daemon)
        return g_service_child_pid[idx] != 0 ? "ready" : "pending";
    return "ready";
}

/* Called from the PID-1 idle loop: restart dead supervised services with
 * exponential backoff and quarantine crash loops. */
static void service_supervise_tick(void) {
    u64 now = pit_uptime_ms();
    bool changed = false;
    for (usize i = 0; i < SERVICE_COUNT; i++) {
        const service_policy_t *pol = service_policy_for(i);
        if (g_services[i].running) {
            if (g_service_fail_count[i] > 0 && g_service_start_ms[i] &&
                now >= g_service_start_ms[i] &&
                now - g_service_start_ms[i] >= SERVICE_STABLE_MS) {
                g_service_fail_count[i] = 0;
            }
            continue;
        }
        if (!g_service_desired[i] || g_service_quarantined[i]) continue;
        if (pol->restart_policy == SERVICE_RESTART_NEVER) {
            g_service_desired[i] = false;
            continue;
        }
        bool failed = (g_service_last_exit[i] != 0) || (g_service_last_signal[i] != 0);
        if (pol->restart_policy == SERVICE_RESTART_ON_FAILURE && !failed) {
            g_service_desired[i] = false;
            continue;
        }
        if (now < g_service_next_restart_ms[i]) continue;

        if (g_service_fail_count[i] >= SERVICE_QUARANTINE_AFTER) {
            g_service_quarantined[i] = true;
            changed = true;
            klog_event("[ WARN ]", "service %s quarantined after %u restarts%s",
                       g_services[i].name, (unsigned)g_service_fail_count[i],
                       pol->critical ? " (critical service)" : "");
            if (pol->critical) {
                char emsg[128];
                ksnprintf(emsg, sizeof(emsg), "critical service %s quarantined after %u failures",
                          g_services[i].name, (unsigned)g_service_fail_count[i]);
                audit_log("SERVICE_ESCALATE", g_service_task_id[i], 0, emsg);
            }
            continue;
        }

        g_service_fail_count[i]++;
        u32 shift = g_service_fail_count[i] - 1;
        if (shift > 5) shift = 5;
        u64 backoff = (u64)SERVICE_BACKOFF_BASE_MS << shift;
        if (backoff > SERVICE_BACKOFF_MAX_MS) backoff = SERVICE_BACKOFF_MAX_MS;
        g_service_next_restart_ms[i] = now + backoff;

        g_service_restarts[i]++;
        if (service_spawn_slot(i) == 0) {
            changed = true;
            klog_event("[ INFO ]", "service %s restarted (attempt %u, pid %lu, backoff %lums)",
                       g_services[i].name, (unsigned)g_service_fail_count[i],
                       (unsigned long)g_service_task_id[i], (unsigned long)backoff);
        } else {
            g_service_fail_count[i]++;
        }
    }
    if (changed) init_publish_services_json();
}

/* Services run through this trampoline so `running` reflects reality: the flag
 * clears when the task returns instead of staying stale forever. */
static void service_trampoline(void *arg) {
    usize idx = (usize)arg;
    task_t *self = sched_current();
    u64 my_tid = self ? self->id : 0;
    g_services[idx].fn((void *)idx);
    const service_policy_t *pol = service_policy_for(idx);
    if (!pol->daemon && g_service_task_id[idx] == my_tid) {
        /* Kernel services that return exited cleanly (code 0). */
        g_service_last_exit[idx] = 0;
        g_service_last_signal[idx] = 0;
    }
    /* Only clear the slot when this trampoline is still the registered one;
     * a killed instance finishing after `service restart` must not wipe the
     * replacement's running/task state (that caused duplicate daemon spawns). */
    if (g_service_task_id[idx] == my_tid) {
        g_services[idx].running = false;
        g_service_task_id[idx] = 0;
    }
    task_exit();
}

/* ---- Service manager API (used by the console `service` command) ---- */

int yam_service_count(void) { return (int)SERVICE_COUNT; }

bool yam_service_get(int index, yam_service_info_t *out) {
    if (!out || index < 0 || index >= (int)SERVICE_COUNT) return false;
    out->autostart = g_services[index].autostart;
    out->running   = g_services[index].running;
    out->enabled   = g_service_enabled[index];
    usize n = strlen(g_services[index].name);
    if (n >= YAM_SERVICE_NAME_MAX) n = YAM_SERVICE_NAME_MAX - 1;
    memcpy(out->name, g_services[index].name, n);
    out->name[n] = 0;
    return true;
}

/* machine-readable status for /proc/services. Must not touch the
 * VFS (procfs reads run under the VFS lock), so enabled state comes from the
 * cached g_service_enabled[] snapshot. */
bool yam_service_status(int index, yam_service_status_t *out) {
    if (!out || index < 0 || index >= (int)SERVICE_COUNT) return false;
    memset(out, 0, sizeof(*out));
    const service_policy_t *pol = service_policy_for((usize)index);

    usize n = strlen(g_services[index].name);
    if (n >= YAM_SERVICE_NAME_MAX) n = YAM_SERVICE_NAME_MAX - 1;
    memcpy(out->name, g_services[index].name, n);
    out->name[n] = 0;

    out->autostart = g_services[index].autostart;
    out->enabled   = g_service_enabled[index];
    out->critical  = pol->critical;
    out->restarts  = g_service_restarts[index];
    out->last_exit_code = g_service_last_exit[index];
    out->last_signal    = g_service_last_signal[index];
    out->pid = g_service_child_pid[index] ? g_service_child_pid[index]
                                          : g_service_task_id[index];

    const char *policy = pol->restart_policy == SERVICE_RESTART_ALWAYS ? "always" :
                         pol->restart_policy == SERVICE_RESTART_ON_FAILURE ? "on-failure" :
                         "never";
    strncpy(out->policy, policy, sizeof(out->policy) - 1);
    strncpy(out->readiness, service_readiness((usize)index), sizeof(out->readiness) - 1);

    const char *state = "stopped";
    const char *skipped = "-";
    if (g_service_quarantined[index]) {
        state = "quarantined";
        skipped = "quarantined";
    } else if (g_services[index].running) {
        state = "running";
    } else if (g_service_skipped[index]) {
        state = "skipped";
        skipped = "disabled";
    } else if (g_service_desired[index]) {
        bool failed = (g_service_last_exit[index] != 0) ||
                      (g_service_last_signal[index] != 0);
        if (failed || pol->restart_policy == SERVICE_RESTART_ALWAYS)
            state = "failed";
        else
            state = "stopped";
    }
    strncpy(out->state, state, sizeof(out->state) - 1);
    strncpy(out->skipped_reason, skipped, sizeof(out->skipped_reason) - 1);
    return true;
}

int yam_service_find(const char *name) {
    if (!name) return -1;
    for (int i = 0; i < (int)SERVICE_COUNT; i++)
        if (strcmp(g_services[i].name, name) == 0) return i;
    return -1;
}

int yam_service_start(const char *name) {
    int idx = yam_service_find(name);
    if (idx < 0) return -1;
    if (g_services[idx].running) return -2;

    g_service_quarantined[idx] = false;
    g_service_fail_count[idx] = 0;
    g_service_last_exit[idx] = 0;
    g_service_last_signal[idx] = 0;
    g_service_next_restart_ms[idx] = 0;

    if (service_spawn_slot((usize)idx) < 0) return -5;
    g_service_desired[idx] = true;
    g_service_skipped[idx] = false;
    g_service_enabled[idx] = true;
    yam_service_cfg_set(g_services[idx].name, true);
    klog_event("[  OK  ]", "service %s started (pid %lu)", g_services[idx].name,
               (unsigned long)g_service_task_id[idx]);
    init_publish_services_json();
    return 0;
}

/* Phase N0: bounded graceful stop — SIGTERM first, poll for exit up to 1500ms
 * (yielding so the service can run its shutdown path), SIGKILL only on
 * timeout. Never touches the boot-enabled policy. */
static void service_graceful_stop(usize idx) {
    u64 cpid = g_service_child_pid[idx];
    u64 tid = g_service_task_id[idx];
    if (cpid) sched_send_signal(cpid, SIGTERM);
    else if (tid) sched_send_signal(tid, SIGTERM);
    u64 deadline = pit_uptime_ms() + 1500;
    while (pit_uptime_ms() < deadline) {
        if (!g_services[idx].running && g_service_child_pid[idx] == 0) break;
        net_poll();
        sched_yield();
        task_sleep_ms(5);
    }
    cpid = g_service_child_pid[idx];
    if (cpid) {
        sched_kill_task(cpid);
        g_service_child_pid[idx] = 0;
    }
    tid = g_service_task_id[idx];
    if (tid) {
        sched_kill_task(tid);
        g_service_task_id[idx] = 0;
    }
    g_services[idx].running = false;
    /* Let dying sibling threads of multi-threaded daemons close shared fds
     * and release listening TCP ports before an immediate restart. */
    for (int w = 0; w < 10; w++) {
        net_poll();
        sched_yield();
        task_sleep_ms(5);
    }
}

int yam_service_signal(const char *name, int sig) {
    int idx = yam_service_find(name);
    if (idx < 0) return -1;
    if (strcmp(g_services[idx].name, "shell") == 0) return -4;
    u64 cpid = g_service_child_pid[idx];
    u64 tid = g_service_task_id[idx];
    if (cpid) sched_send_signal(cpid, (u32)sig);
    else if (tid) sched_send_signal(tid, (u32)sig);
    return (cpid || tid) ? 0 : -3;
}

int yam_service_stop(const char *name) {
    int idx = yam_service_find(name);
    if (idx < 0) return -1;
    /* The console cannot stop the console. */
    if (strcmp(g_services[idx].name, "shell") == 0) return -4;
    g_service_desired[idx] = false;
    /* Phase N0: Stop != Disable. Boot policy (g_service_enabled + on-disk
     * service config) is only changed by yam_service_set_enabled. */
    if (!g_services[idx].running) {
        klog_event("[ INFO ]", "service %s already stopped", g_services[idx].name);
        return -3;
    }
    service_graceful_stop((usize)idx);
    klog_event("[ INFO ]", "service %s stopped", g_services[idx].name);
    init_publish_services_json();
    /* Kernel services are cooperative: clear slot state immediately so
     * status polls reflect the stop without stale running flags. */
    return 0;
}

int yam_service_set_enabled(const char *name, bool enabled) {
    int idx = yam_service_find(name);
    if (idx < 0) return -1;
    if (!yam_service_cfg_set(g_services[idx].name, enabled)) return -1;
    g_service_enabled[idx] = enabled;
    g_service_skipped[idx] = !enabled && !g_services[idx].running;
    return 0;
}

int yam_service_restart(const char *name) {
    int idx = yam_service_find(name);
    if (idx < 0) return -1;
    if (strcmp(g_services[idx].name, "shell") == 0) return -4;
    klog_event("[ INFO ]", "service %s restarting", g_services[idx].name);
    if (g_services[idx].running) {
        u64 cpid = g_service_child_pid[idx];
        if (cpid) sched_kill_task(cpid);
        u64 id = g_service_task_id[idx];
        if (id) sched_kill_task(id);
        g_services[idx].running = false;
        g_service_task_id[idx] = 0;
    }
    g_service_quarantined[idx] = false;
    g_service_fail_count[idx] = 0;
    return yam_service_start(name);
}

/* ordered graceful shutdown.
 *
 * 1. Disarm the supervisor so nothing restarts during teardown.
 * 2. Stop supervised services in reverse manifest (dependency) order:
 *    SIGTERM first, bounded wait, then SIGKILL. The console ("shell") is
 *    skipped because the caller is executing inside it.
 * 3. Flush syslog + audit, sync YamFS/VFS and the unified buffer cache, then
 *    flush every block driver. A second sync persists the final log flush.
 * 4. Emit a machine-readable [SHUTDOWN] marker with the remaining dirty count.
 *
 * Returns the number of services stopped. The caller performs the actual
 * ACPI S5 poweroff or clean reset. */
int yam_service_shutdown_all(void) {
    int stopped = 0;
    for (usize i = 0; i < SERVICE_COUNT; i++) g_service_desired[i] = false;

    for (int i = (int)SERVICE_COUNT - 1; i >= 0; i--) {
        if (strcmp(g_services[i].name, "shell") == 0) continue;
        u64 cpid = g_service_child_pid[i];
        u64 tid = g_service_task_id[i];
        if (!g_services[i].running && !cpid && !tid) continue;

        if (cpid) sched_send_signal(cpid, SIGTERM);
        if (tid) sched_send_signal(tid, SIGTERM);
        for (int w = 0; w < 8; w++) {
            if (!g_services[i].running && g_service_child_pid[i] == 0) break;
            task_sleep_ms(10);
        }
        cpid = g_service_child_pid[i];
        if (cpid) sched_kill_task(cpid);
        tid = g_service_task_id[i];
        if (tid) sched_kill_task(tid);
        g_service_child_pid[i] = 0;
        g_service_task_id[i] = 0;
        g_services[i].running = false;
        stopped++;
    }

    /* First pass: flush filesystems and write back all dirty pages. */
    int sync_rc = vfs_sync_all();
    int bc_rc = bcache_sync_all();

    /* Persist the final syslog/audit entries, then sync again so the log
     * writes themselves are on disk before power is cut. */
    (void)klog_flush_file(SYSLOG_PATH, SYSLOG_ROTATE_AT);
    (void)audit_flush();
    (void)vfs_sync_all();
    (void)bcache_sync_all();

    pagecache_stats_t pcs;
    memset(&pcs, 0, sizeof(pcs));
    pagecache_get_stats(&pcs);
    klog_event("[SHUTDOWN]",
               "ordered stop complete: services=%d sync=%d bcache=%d dirty_pages=%lu",
               stopped, sync_rc, bc_rc, (unsigned long)pcs.dirty_pages);
    return stopped;
}

/* ---- Service implementations ---- */

/* Brings the interface up and reports it. Address acquisition belongs to the
 * dhcpd service so that `service restart dhcpd` is a real renew. */
/* Stage B of the remote-access plan: read-only status over plain HTTP. Runs as
 * a service so `service stop httpd` really takes the port down. */
static void init_httpd_task(void *arg) {
    (void)arg;
    httpd_run(NULL);
}

/* Stage A: the remote console. Shares the single console session, so it stays
 * behind an explicit service that the operator can stop. The child PID is
 * tracked in the service slot so stop/shutdown can terminate the real daemon
 * and the supervisor can observe its exit status. */
static u32 init_seccomp_profile_for(const char *path) {
    if (!path) return 0;
    if (strstr(path, "authd"))      return YAM_SECCOMP_PROFILE_AUTHD;
    if (strstr(path, "yamssh"))     return YAM_SECCOMP_PROFILE_YAMSSH;
    if (strstr(path, "spid3rwebd")) return YAM_SECCOMP_PROFILE_UPDATER;
    if (strstr(path, "yamweb"))     return YAM_SECCOMP_PROFILE_YAMWEB;
    if (strstr(path, "yammail"))    return YAM_SECCOMP_PROFILE_MAILPROXY;
    if (strstr(path, "mtls-admin")) return YAM_SECCOMP_PROFILE_MTLS_ADMIN;
    if (strstr(path, "yamguestd"))  return YAM_SECCOMP_PROFILE_GUEST;
    if (strstr(path, "yamtunnel"))  return YAM_SECCOMP_PROFILE_TUNNEL;
    if (strstr(path, "yamstackd"))  return YAM_SECCOMP_PROFILE_ORCHESTRATOR;
    if (strstr(path, "yamntpd"))    return YAM_SECCOMP_PROFILE_NTPD;
    if (strstr(path, "yamd"))       return YAM_SECCOMP_PROFILE_NONE; /* supervisor: spawn/cgroup/socket surface */
    return 0;
}

static void init_spawn_daemon_argv(const char *path, const char *const *extra_argv, usize idx) {
    const char *argv[24];
    int n = 0;
    argv[n++] = path;
    if (extra_argv) {
        for (int i = 0; extra_argv[i] && n < 23; i++) argv[n++] = extra_argv[i];
    }
    argv[n] = NULL;
    const char *envp[] = { "PATH=/bin:/usr/local/bin:/sbin", NULL };
    /* Confine the service image: the one-shot profile is applied to the
     * child task inside sched_spawn before it can execute a syscall. */
    task_t *self = sched_current();
    u64 my_tid = self ? self->id : 0;
    if (self) self->spawn_seccomp_profile = init_seccomp_profile_for(path);
    i64 pid = elf_spawn_resolved_argv_envp(path, n, argv, envp);
    if (self) self->spawn_seccomp_profile = 0;
    if (pid < 0) {
        klog_event("[ WARN ]", "service daemon spawn failed: %s", path);
        if (idx < SERVICE_COUNT && g_service_task_id[idx] == my_tid) {
            g_service_last_exit[idx] = 127;
            g_service_last_signal[idx] = 0;
        }
        return;
    }
    if (idx < SERVICE_COUNT && g_service_task_id[idx] == my_tid) g_service_child_pid[idx] = (u64)pid;
    i32 st = 0;
    i64 reaped = sched_waitpid(pid, &st, 0);
    /* A restart may already have replaced this slot with a newer trampoline;
     * never let the previous instance clobber the new instance's bookkeeping. */
    if (idx < SERVICE_COUNT && g_service_task_id[idx] == my_tid) {
        g_service_child_pid[idx] = 0;
        if (reaped == pid) {
            int code = (st >> 8) & 0xFF;
            g_service_last_exit[idx] = code;
            g_service_last_signal[idx] =
                (code >= 128 && code < 160) ? (code - 128) : 0;
        }
    }
}

static void init_spawn_daemon(const char *path, usize idx) {
    init_spawn_daemon_argv(path, NULL, idx);
}

static void init_authd_task(void *arg) {
    init_spawn_daemon("/bin/authd", (usize)arg);
}

static void init_yamntpd_task(void *arg) {
    static const char *const ntpd_argv[] = { "--daemon", "--config", "/etc/yamos/ntp.conf", NULL };
    init_spawn_daemon_argv("/bin/yamntpd", ntpd_argv, (usize)arg);
}

static void init_yamssh_task(void *arg) {
    init_spawn_daemon("/bin/yamssh", (usize)arg);
}

/* VMware guest agent . It has no network listener and only talks to
 * the kernel's bounded backdoor bridge; on non-VMware machines the backdoor
 * probe fails and the agent stays idle. */
static void init_yamguestd_task(void *arg) {
    if (!vmware_backdoor_present()) {
        kprintf_color(0xFF888888, "[ INFO ] yamguestd: no VMware backdoor (agent idle)\n");
        return;
    }
    init_spawn_daemon("/bin/yamguestd", (usize)arg);
}

static void init_mtls_admin_task(void *arg) {
    init_spawn_daemon("/bin/mtls-admin", (usize)arg);
}

/* Sole native YamOS database engine: YSBASE (pgwire v3 :5432 + RESP :6379). */
static void init_ysbased_task(void *arg) {
    (void)sys_mkdir("/var", 0755);
    (void)sys_mkdir("/var/lib", 0755);
    (void)sys_mkdir("/var/lib/ysbase", 0755);
    static const char *const ysbased_argv[] = {
        "serve",
        "--listen", "127.0.0.1:5432",
        "--resp-listen", "127.0.0.1:6379",
        "--data-dir", "/var/lib/ysbase",
        "--allow-plaintext-loopback",
        "--workers", "0",
        NULL
    };
    init_spawn_daemon_argv("/bin/ysbased", ysbased_argv, (usize)arg);
}

/* Phase N1: persistent Ring-3 unit supervisor (yamd run, foreground so PID-1
 * supervises it directly and its control socket /run/yamos/yamd.sock is live
 * from boot). Seccomp profile stays NONE (full base surface) because yamd must
 * spawn children, create cgroups, signals and bind AF_UNIX sockets. */
static void init_yamd_task(void *arg) {
    static const char *const yamd_argv[] = { "run", NULL };
    init_spawn_daemon_argv("/sbin/yamd", yamd_argv, (usize)arg);
}

static void init_yamweb_app_task(void *arg) {
    init_spawn_daemon("/bin/yamweb-app", (usize)arg);
}

/* Ring-3 lifecycle orchestrator (yamstackd). */
static void init_yamstackd_task(void *arg) {
    const char *argv[] = { "run", NULL };
    init_spawn_daemon_argv("/bin/yamstackd", argv, (usize)arg);
}

static void init_yamweb_task(void *arg) {
    init_spawn_daemon("/bin/yamweb", (usize)arg);
}

static void init_yammail_task(void *arg) {
    init_spawn_daemon("/bin/yammail", (usize)arg);
}

static void init_telnetd_task(void *arg) {
    (void)arg;
    telnetd_run(NULL);
}

static void init_net_task(void *arg) {
    (void)arg;
    kprintf_color(0xFF00DDFF, "[INIT] Starting network...\n");

    if (!g_net_iface.send) {
        kprintf_color(0xFFFF3333, "[ FAIL ] eth0: no NIC driver bound\n");
        return;
    }
    g_net_iface.is_up = true;
    bool link = g_net_iface.link_up ? g_net_iface.link_up() : false;
    kprintf_color(0xFF00FF88, "[  OK  ] eth0: %s (%s), MAC %02x:%02x:%02x:%02x:%02x:%02x\n",
                  link ? "link up" : "no carrier",
                  g_net_iface.name ? g_net_iface.name : "unknown",
                  g_net_iface.mac_addr[0], g_net_iface.mac_addr[1],
                  g_net_iface.mac_addr[2], g_net_iface.mac_addr[3],
                  g_net_iface.mac_addr[4], g_net_iface.mac_addr[5]);
    kprintf_color(0xFF888888,
                  "[INIT] Skipping installer auto-probe during boot (responsiveness mode)\n");
    /* Task exits after setup */
}

/* DHCP client as a managed service. A static net.conf short-circuits it, which
 * is what makes `ip addr set` survive a reboot. */
static void init_dhcpd_task(void *arg) {
    (void)arg;
    yam_net_cfg_t cfg;
    bool have_cfg = yam_net_cfg_load(&cfg);

    if (have_cfg && cfg.mode == YAM_NET_STATIC) {
        g_net_iface.ip_addr    = cfg.ip;
        g_net_iface.netmask    = net_mask_from_prefix(cfg.prefix);
        g_net_iface.gateway    = cfg.gateway;
        g_net_iface.dns_server = cfg.dns;
        g_net_iface.dhcp_done  = false;
        kprintf_color(0xFF00FF88,
                      "[  OK  ] dhcpd: static %u.%u.%u.%u/%u gw=%u.%u.%u.%u (%s)\n",
                      (cfg.ip >> 24) & 0xFF, (cfg.ip >> 16) & 0xFF,
                      (cfg.ip >> 8) & 0xFF, cfg.ip & 0xFF, (unsigned)cfg.prefix,
                      (cfg.gateway >> 24) & 0xFF, (cfg.gateway >> 16) & 0xFF,
                      (cfg.gateway >> 8) & 0xFF, cfg.gateway & 0xFF,
                      YAM_CFG_NET);
        return;
    }

    if (!have_cfg) {
        /* First boot: write a DHCP config so `ip addr`/net.conf agree. */
        yam_net_cfg_t def;
        def.mode = YAM_NET_DHCP;
        def.ip = 0;
        def.prefix = 24;
        def.gateway = 0;
        def.dns = 0;
        if (yam_net_cfg_save(&def))
            kprintf_color(0xFF888888, "[ INFO ] dhcpd: wrote default %s (mode=dhcp)\n",
                          YAM_CFG_NET);
    }

    kprintf_color(0xFF00DDFF, "[dhcpd] Requesting a lease...\n");
    dhcp_start();
    if (g_net_iface.dhcp_done) {
        kprintf_color(0xFF00FF88, "[  OK  ] dhcpd: leased %u.%u.%u.%u/%u gw=%u.%u.%u.%u\n",
                      (g_net_iface.ip_addr >> 24) & 0xFF,
                      (g_net_iface.ip_addr >> 16) & 0xFF,
                      (g_net_iface.ip_addr >> 8) & 0xFF,
                      g_net_iface.ip_addr & 0xFF,
                      (unsigned)net_prefix_from_mask(g_net_iface.netmask),
                      (g_net_iface.gateway >> 24) & 0xFF,
                      (g_net_iface.gateway >> 16) & 0xFF,
                      (g_net_iface.gateway >> 8) & 0xFF,
                      g_net_iface.gateway & 0xFF);
        return;
    }
    kprintf_color(0xFFFFAA44, "[ WARN ] dhcpd: no lease yet; retrying in background\n");
    for (int retry = 0; retry < 12; retry++) {
        if (g_net_iface.ip_addr != 0) break;
        task_sleep_ms(10000);
        if (g_net_iface.ip_addr != 0) break;
        yam_net_cfg_t cur_cfg;
        if (yam_net_cfg_load(&cur_cfg) && cur_cfg.mode == YAM_NET_STATIC) break;
        dhcp_start();
        if (g_net_iface.dhcp_done) {
            kprintf_color(0xFF00FF88, "[  OK  ] dhcpd: leased %u.%u.%u.%u/%u gw=%u.%u.%u.%u\n",
                          (g_net_iface.ip_addr >> 24) & 0xFF,
                          (g_net_iface.ip_addr >> 16) & 0xFF,
                          (g_net_iface.ip_addr >> 8) & 0xFF,
                          g_net_iface.ip_addr & 0xFF,
                          (unsigned)net_prefix_from_mask(g_net_iface.netmask),
                          (g_net_iface.gateway >> 24) & 0xFF,
                          (g_net_iface.gateway >> 16) & 0xFF,
                          (g_net_iface.gateway >> 8) & 0xFF,
                          g_net_iface.gateway & 0xFF);
            return;
        }
    }
    if (g_net_iface.ip_addr == 0) {
        kprintf_color(0xFFFF3333, "[ FAIL ] dhcpd: no lease (check the link or use a static address)\n");
    }
    /* Task exits; the lease stays in g_net_iface. */
}

/* Syslog: drains the kernel ring into /var/log/messages.
 *
 * The ring is captured implicitly by kprintf, so it already holds the whole
 * boot story by the time this task starts. The flusher is append-only and
 * rotates by size, which keeps the FAT32 write cost proportional to what has
 * actually been logged since the last drain. */
static void init_syslog_task(void *arg) {
    (void)arg;

    if (sys_mkdir(SYSLOG_DIR, 0755) != 0)
        klog_event("[ WARN ]", "syslog: cannot create %s", SYSLOG_DIR);

    klog_event("[  OK  ]", "syslog: logging to %s (rotate at %lu bytes)",
               SYSLOG_PATH, (unsigned long)SYSLOG_ROTATE_AT);

    /* First drain: everything logged since power-on. A full volume is reported
     * once and retried on the next tick; the flusher never blocks callers. */
    bool warned = false;
    int n = klog_flush_file(SYSLOG_PATH, SYSLOG_ROTATE_AT);
    if (n < 0) {
        warned = true;
        klog_event("[ WARN ]", "syslog: cannot write %s (errno=%d), will retry",
                   SYSLOG_PATH, -n);
    } else {
        klog_event("[ INFO ]", "syslog: flushed %d bytes to %s", n, SYSLOG_PATH);
    }
    (void)audit_flush();

    for (;;) {
        task_sleep_ms(SYSLOG_INTERVAL_MS);
        /* Rate-limit failure reporting to once per episode so a full or
         * read-only volume does not spam the ring it is supposed to drain. */
        int r = klog_flush_file(SYSLOG_PATH, SYSLOG_ROTATE_AT);
        if (r < 0) {
            if (!warned) {
                warned = true;
                klog_event("[ WARN ]", "syslog: flush to %s failed (errno=%d), will retry",
                           SYSLOG_PATH, -r);
            }
        } else {
            warned = false;
        }
        (void)audit_flush();
    }
}

/* ---- cron-lite -------------------------------------------------------------
 *
 * /etc/yamos/crontab is a line-oriented table:
 *
 *   # interval_seconds  program
 *   3600                /usr/local/bin/yamtool
 *
 * Entries run a *program*, not a shell line: re-entering the REPL from a timer
 * would fight the console for input, and the kernel has no shell parser that is
 * safe to call concurrently. `service stop cron` disables the whole table;
 * `service restart cron` re-reads it, so editing crontab needs no reboot.
 * ------------------------------------------------------------------------- */
#define CRON_PATH      "/etc/yamos/crontab"
#define CRON_MAX       8
#define CRON_TICK_MS   1000u

typedef struct {
    char path[128];
    u32  interval_s;
    u64  last_run_ms;
} cron_entry_t;

/* Strict program-path validation: absolute, bounded, no traversal, no
 * whitespace/control characters. */
static bool cron_valid_path(const char *p) {
    if (!p || p[0] != '/') return false;
    usize len = strlen(p);
    if (len < 2 || len >= 128) return false;
    if (strstr(p, "/../") || (len >= 3 && strcmp(p + len - 3, "/..") == 0))
        return false;
    for (usize i = 0; i < len; i++) {
        u8 c = (u8)p[i];
        if (c < 0x20 || c == 0x7F || c == ' ' || c == '\t') return false;
    }
    return true;
}

static int cron_load(cron_entry_t *out, int max) {
    int fd = sys_open(CRON_PATH, 0);
    if (fd < 0) return -1;

    char buf[1024];
    isize n = sys_read(fd, buf, sizeof(buf) - 1);
    sys_close(fd);
    if (n <= 0) return 0;
    buf[n] = 0;

    int count = 0;
    char *p = buf;
    while (*p && count < max) {
        char *nl = p;
        while (*nl && *nl != '\n') nl++;
        char saved = *nl;
        *nl = 0;

        char *line = p;
        while (*line == ' ' || *line == '\t') line++;
        usize ll = strlen(line);
        while (ll > 0 && (line[ll - 1] == '\r' || line[ll - 1] == ' '))
            line[--ll] = 0;

        if (*line && *line != '#') {
            char *sp = line;
            while (*sp && *sp != ' ' && *sp != '\t') sp++;
            if (!*sp) {
                klog_event("[ WARN ]", "cron: rejected malformed entry: %s", line);
            } else {
                *sp++ = 0;
                while (*sp == ' ' || *sp == '\t') sp++;
                bool digits_ok = (line[0] != 0);
                u64 interval = 0;
                for (char *d = line; *d; d++) {
                    if (*d < '0' || *d > '9') { digits_ok = false; break; }
                    interval = interval * 10 + (u64)(*d - '0');
                    if (interval > 86400) { digits_ok = false; break; }
                }
                if (!digits_ok || interval == 0) {
                    klog_event("[ WARN ]", "cron: rejected invalid interval '%s'", line);
                } else if (!cron_valid_path(sp)) {
                    klog_event("[ WARN ]", "cron: rejected invalid program path '%s'", sp);
                } else {
                    bool dup = false;
                    for (int j = 0; j < count; j++) {
                        if (out[j].interval_s == (u32)interval &&
                            strcmp(out[j].path, sp) == 0) {
                            dup = true;
                            break;
                        }
                    }
                    if (dup) {
                        klog_event("[ INFO ]", "cron: duplicate job %s skipped", sp);
                    } else {
                        usize i = 0;
                        for (; i + 1 < sizeof(out[count].path) && sp[i]; i++)
                            out[count].path[i] = sp[i];
                        out[count].path[i] = 0;
                        out[count].interval_s = (u32)interval;
                        out[count].last_run_ms = 0;
                        count++;
                    }
                }
            }
        }

        *nl = saved;
        if (!saved) break;
        p = nl + 1;
    }
    return count;
}

static void init_cron_task(void *arg) {
    (void)arg;

    static cron_entry_t entries[CRON_MAX];
    int n = cron_load(entries, CRON_MAX);

    if (n <= 0) {
        klog_event("[ INFO ]", "cron: no %s entries (table idle)", CRON_PATH);
    } else {
        klog_event("[  OK  ]", "cron: %d job(s) loaded from %s", n, CRON_PATH);
    }

    for (;;) {
        task_sleep_ms(CRON_TICK_MS);
        if (n <= 0) continue;

        /* Jobs are serialized: this loop runs one program at a time and waits
         * for it to exit before considering the next due entry. */
        u64 now = pit_uptime_ms();
        for (int i = 0; i < n; i++) {
            if (entries[i].last_run_ms != 0 &&
                now - entries[i].last_run_ms < (u64)entries[i].interval_s * 1000u)
                continue;
            entries[i].last_run_ms = now;

            const char *argv[] = { entries[i].path, NULL };
            const char *envp[] = {
                "PATH=/bin:/usr/local/bin:/opt/yamos/packages",
                NULL,
            };
            klog_event("[ INFO ]", "cron: running %s (every %us)",
                       entries[i].path, entries[i].interval_s);
            char audit_msg[160];
            ksnprintf(audit_msg, sizeof(audit_msg), "exec %s interval=%us",
                      entries[i].path, (unsigned)entries[i].interval_s);
            audit_log("CRON", 1, 0, audit_msg);
            i64 pid = elf_spawn_resolved_argv_envp(entries[i].path, 1, argv, envp);
            if (pid < 0) {
                klog_event("[ WARN ]", "cron: cannot exec %s", entries[i].path);
                audit_log("CRON", 1, 0, "exec failed: cannot spawn");
                continue;
            }
            i32 status = 0;
            sched_waitpid(pid, &status, 0);
            klog_event("[ INFO ]", "cron: %s exited status=0x%x",
                       entries[i].path, status);
            ksnprintf(audit_msg, sizeof(audit_msg), "exit %s status=0x%x",
                      entries[i].path, (unsigned)status);
            audit_log("CRON", 1, 0, audit_msg);
        }
    }
}

extern bool g_boot_installer_mode;

static void init_shell_task(void *arg) {
    (void)arg;
    /* Keep interactive serial/VTTY0 console on CPU 0 (COM1 IRQ4 target) so AP
     * vCPUs remain in tickless NO_HZ C-states while idle. */
    sched_set_affinity(sched_current(), 1ULL);
    task_sleep_ms(10);

    if (g_boot_installer_mode && init_file_exists("/bin/yaminstall")) {
        /* Ensure the interactive installer is immediately visible on the framebuffer. */
        splash_finish();
        /* Wait briefly for authd IPC channel so account provisioning works. */
        for (u32 w = 0; w < 400; w++) {
            if (yamgraph_find_node_by_name("auth_channel") != 0) break;
            task_sleep_ms(10);
        }
        kprintf_color(0xFF00DDFF, "[INIT] Launching interactive installer (/bin/yaminstall --full)...\n");
        const char *argv[] = { "/bin/yaminstall", "--full", NULL };
        const char *envp[] = { "PATH=/bin:/usr/local/bin:/sbin", NULL };
        i64 pid = elf_spawn_resolved_argv_envp("/bin/yaminstall", 2, argv, envp);
        if (pid >= 0) {
            i32 st = 0;
            (void)sched_waitpid(pid, &st, 0);
        } else {
            kprintf_color(0xFFFF3333, "[INIT] Failed to spawn /bin/yaminstall (rc=%ld)\n", (long)pid);
        }
    }

    /* Wait for the boot splash to dismiss before printing the console banner
     * and prompt so splash_finish() does not wipe them off the framebuffer. */
    for (int w = 0; w < 250 && splash_active(); w++) {
        splash_poll();
        task_sleep_ms(20);
    }
    if (splash_active()) {
        splash_finish();
    }

    /* Wait briefly for the post-boot network/admin banner so the shell prompt
     * renders cleanly underneath it instead of interleaving. */
    {
        extern volatile bool g_boot_banner_done;
        for (int w = 0; w < 150 && !__atomic_load_n(&g_boot_banner_done, __ATOMIC_ACQUIRE); w++) {
            task_sleep_ms(20);
        }
    }

    /* VTTY 0 is the server console. The interactive kernel REPL below owns
     * this terminal; kprintf mirrors every byte to COM1, so the same session
     * is reachable over `-serial stdio` (serial is the alternate console). */
    const char *banner =
        "\033[1;32mYamOS\033[0m v" YAMOS_VERSION " — Virtual Console\n"
        "Type 'help' for available commands.\n";
    vtty_write(0, banner, strlen(banner));
    if (!init_file_exists("/etc/yamos/install.conf")) {
        const char *live_tip =
            "Live ISO: run 'install-os' to launch the interactive disk installer.\n\n";
        vtty_write(0, live_tip, strlen(live_tip));
    } else {
        vtty_write(0, "\n", 1);
    }

    /* Never returns: this task is the console. */
    shell_start();
}

static void init_process_abi_probe_task(void *arg) {
    (void)arg;
    sched_info_t before, after;

    if (!g_hello_module) {
        kprintf_bg_color(0xFFFFAA44,
                         "[INIT] Process ABI probe SKIP (no hello boot module)\n");
        return;
    }

    const char *argv[] = { "/bin/exec-test", NULL };
    const char *envp[] = {
        "PATH=/bin:/usr/local/bin:/opt/yamos/packages:/home/root/bin",
        NULL
    };

    sched_get_info(&before);

    kprintf_bg_color(0xFF00DDFF,
                     "[INIT] Running process ABI probe (exec + fork/exec loop): /bin/exec-test\n");
    i64 pid = elf_spawn_resolved_argv_envp("/bin/exec-test", 1, argv, envp);
    if (pid < 0) {
        kprintf_bg_color(0xFFFF3333,
                         "[INIT] Process ABI probe spawn failed: /bin/exec-test\n");
        return;
    }

    i32 status = 0;
    i64 reaped = sched_waitpid(pid, &status, 0);
    int exit_code = (status >> 8) & 0xFF;

    sched_get_info(&after);

    u64 d_fork = after.lifetime_processes_forked - before.lifetime_processes_forked;
    u64 d_created = after.lifetime_tasks_created - before.lifetime_tasks_created;
    u64 d_reaped = after.lifetime_tasks_reaped - before.lifetime_tasks_reaped;

    const int need_fe = EXEC_TEST_FORK_EXEC_REL_LOOPS;
    bool fe_fork_ok =
        (need_fe == 0) || (d_fork >= (u64)need_fe);
    bool fe_created_ok = (d_created >= 1 + (u64)need_fe);
    bool fe_reaped_ok = (d_reaped >= 1 + (u64)need_fe);

    if (reaped == pid && exit_code == 0 && fe_fork_ok && fe_created_ok &&
        fe_reaped_ok) {
        kprintf_bg_color(0xFF00FF88,
                         "[INIT] Process ABI probe PASS pid=%ld status=0x%x forked+%lu "
                         "created+%lu reaped+%lu\n",
                         pid, status, (u64)d_fork, (u64)d_created, (u64)d_reaped);
    } else {
        kprintf_bg_color(0xFFFF3333,
                         "[INIT] Process ABI probe FAIL pid=%ld reaped=%ld status=0x%x exit=%d "
                         "forked+%lu created+%lu reaped+%lu\n",
                         pid, reaped, status, exit_code, (u64)d_fork, (u64)d_created,
                         (u64)d_reaped);
    }
}

static void init_boot_probes_task(void *arg) {
    init_process_abi_probe_task(arg);
    sched_drain_deferred_reaps();
    init_orphan_cleanup_probe_task(arg);
    init_rename_probe_task(arg);
    init_clock_probe_task(arg);
}

static void init_clock_probe_task(void *arg) {
    (void)arg;

    if (!g_clock_test_module) {
        kprintf_bg_color(0xFFFFAA44,
                         "[INIT] Clock probe SKIP (no clock-test boot module)\n");
        return;
    }

    initrd_register("/bin/clock-test", g_clock_test_module,
                    g_clock_test_module_size, false);
    kprintf_bg_color(0xFF00FF88,
                     "[INIT] Registered /bin/clock-test from boot module (%lu bytes)\n",
                     (u64)g_clock_test_module_size);

    const char *argv[] = { "/bin/clock-test", NULL };
    const char *envp[] = {
        "PATH=/bin:/usr/local/bin:/opt/yamos/packages:/home/root/bin",
        NULL,
    };

    kprintf_bg_color(0xFF00DDFF, "[INIT] Running clock probe: /bin/clock-test\n");
    i64 pid = elf_spawn_resolved_argv_envp("/bin/clock-test", 1, argv, envp);
    if (pid < 0) {
        kprintf_bg_color(0xFFFF3333,
                         "[INIT] Clock probe spawn failed: /bin/clock-test\n");
        return;
    }

    i32 status = 0;
    i64 reaped = sched_waitpid(pid, &status, 0);
    int exit_code = (status >> 8) & 0xFF;

    if (reaped == pid && exit_code == 0) {
        kprintf_bg_color(0xFF00FF88,
                         "[INIT] Clock probe PASS pid=%ld status=0x%x\n",
                         pid, status);
    } else {
        kprintf_bg_color(0xFFFF3333,
                         "[INIT] Clock probe FAIL pid=%ld reaped=%ld status=0x%x exit=%d\n",
                         pid, reaped, status, exit_code);
    }
}

/* SYS_RENAME had no in-tree caller, so the FAT32 branch kept a heap copy that
 * nothing ever exercised. This probe runs it against /home (the persistent
 * volume) and asserts the bytes survive the move. */
static void init_rename_probe_task(void *arg) {
    (void)arg;

    if (!g_rename_test_module) {
        kprintf_bg_color(0xFFFFAA44,
                         "[INIT] Rename probe SKIP (no rename-test boot module)\n");
        return;
    }

    initrd_register("/bin/rename-test", g_rename_test_module,
                    g_rename_test_module_size, false);
    kprintf_bg_color(0xFF00FF88,
                     "[INIT] Registered /bin/rename-test from boot module (%lu bytes)\n",
                     (u64)g_rename_test_module_size);

    const char *argv[] = { "/bin/rename-test", NULL };
    const char *envp[] = {
        "PATH=/bin:/usr/local/bin:/opt/yamos/packages:/home/root/bin",
        NULL,
    };

    kprintf_bg_color(0xFF00DDFF, "[INIT] Running rename probe: /bin/rename-test\n");
    i64 pid = elf_spawn_resolved_argv_envp("/bin/rename-test", 1, argv, envp);
    if (pid < 0) {
        kprintf_bg_color(0xFFFF3333,
                         "[INIT] Rename probe spawn failed: /bin/rename-test\n");
        return;
    }

    i32 status = 0;
    i64 reaped = sched_waitpid(pid, &status, 0);
    int exit_code = (status >> 8) & 0xFF;

    if (reaped == pid && exit_code == 0) {
        kprintf_bg_color(0xFF00FF88,
                         "[INIT] Rename probe PASS pid=%ld status=0x%x\n",
                         pid, status);
    } else {
        kprintf_bg_color(0xFFFF3333,
                         "[INIT] Rename probe FAIL pid=%ld reaped=%ld status=0x%x exit=%d\n",
                         pid, reaped, status, exit_code);
    }
}

static void init_orphan_cleanup_probe_task(void *arg) {
    (void)arg;
    sched_info_t before, after;

    if (!g_orphan_test_module) {
        kprintf_bg_color(0xFFFFAA44,
                         "[INIT] Orphan cleanup probe SKIP (no orphan-test boot module)\n");
        return;
    }

    initrd_register("/bin/orphan-test", g_orphan_test_module,
                    g_orphan_test_module_size, false);
    kprintf_bg_color(0xFF00FF88,
                     "[INIT] Registered /bin/orphan-test from boot module (%lu bytes)\n",
                     (u64)g_orphan_test_module_size);

    const char *argv[] = { "/bin/orphan-test", NULL };
    const char *envp[] = {
        "PATH=/bin:/usr/local/bin:/opt/yamos/packages:/home/root/bin",
        NULL,
    };

    sched_get_info(&before);

    kprintf_bg_color(0xFF00DDFF, "[INIT] Running orphan cleanup probe: /bin/orphan-test\n");
    i64 pid = elf_spawn_resolved_argv_envp("/bin/orphan-test", 1, argv, envp);
    if (pid < 0) {
        kprintf_bg_color(0xFFFF3333,
                         "[INIT] Orphan cleanup probe spawn failed: /bin/orphan-test\n");
        return;
    }

    i32 status = 0;
    i64 reaped = sched_waitpid(pid, &status, 0);
    int exit_code = (status >> 8) & 0xFF;

    sched_get_info(&after);

    u64 d_detach = after.lifetime_orphans_detached - before.lifetime_orphans_detached;
    u64 d_reap = after.lifetime_detached_tasks_reaped - before.lifetime_detached_tasks_reaped;

    if (reaped == pid && exit_code == 0 && d_detach >= 1 && d_reap >= 1) {
        kprintf_bg_color(0xFF00FF88,
                         "[INIT] Orphan cleanup probe PASS pid=%ld status=0x%x "
                         "orphans_detached+%lu detached_reaped+%lu\n",
                         pid, status, (u64)d_detach, (u64)d_reap);
    } else {
        kprintf_bg_color(0xFFFF3333,
                         "[INIT] Orphan cleanup probe FAIL pid=%ld reaped=%ld status=0x%x exit=%d "
                         "orphans_detached+%lu detached_reaped+%lu\n",
                         pid, reaped, status, exit_code, (u64)d_detach, (u64)d_reap);
    }
}

/* ---- first-boot welcome banner ----
 * Styled console welcome with hostname, IP, dashboard URL and a QR code to
 * http://<ip>/admin (matching kernel httpd on TCP port 80). Shows the clean
 * Proxmox/CloudPanel-style address box on boot and prints the QR code once
 * per installation. */
#define FIRSTBOOT_MARKER "/var/lib/yamos/firstboot.done"
volatile bool g_boot_banner_done = false;

static void init_first_boot_banner_task(void *arg) {
    (void)arg;
    while (splash_active()) {
        task_sleep_ms(20);
    }

    for (int i = 0; i < 120; i++) {
        if (g_net_iface.ip_addr != 0) break;
        task_sleep_ms(100);
    }

    char host[64];
    if (!yam_hostname_get(host, sizeof(host))) {
        memset(host, 0, sizeof(host));
        strncpy(host, "yamos", sizeof(host) - 1);
    }

    u32 ip = g_net_iface.ip_addr;
    bool first_boot = !init_file_exists(FIRSTBOOT_MARKER);
    bool usable_admin = yam_has_usable_admin();

    if (ip == 0) {
        kprintf_color(0xFF00DDFF, "\n  ================================================================\n");
        kprintf_color(0xFF00FF88, "    Welcome to " YAMOS_VERSION_LINE "\n");
        kprintf_color(0xFFE8ECF4, "    Hostname : %s\n", host);
        kprintf_color(0xFFFFAA44, "    Network  : No DHCP lease yet (retrying in background)\n");
        kprintf_color(0xFFE8ECF4, "               Run 'ip addr' or 'ip addr set <ip>/<prefix> <gw>'\n");
        if (!usable_admin) {
            kprintf_color(0xFFE8ECF4, "    Admin    : No password set yet\n");
            kprintf_color(0xFFE8ECF4, "    Setup    : 'setup <host> <user> <password>', 'wizard', or 'install-os'\n");
        } else {
            kprintf_color(0xFFE8ECF4, "    Setup    : run 'wizard' or 'login' on this console\n");
        }
        kprintf_color(0xFF00DDFF, "  ================================================================\n\n");
        __atomic_store_n(&g_boot_banner_done, true, __ATOMIC_RELEASE);
        return;
    }

    char url[64];
    ksnprintf(url, sizeof(url), "http://%u.%u.%u.%u/admin",
              (ip >> 24) & 0xFF, (ip >> 16) & 0xFF, (ip >> 8) & 0xFF, ip & 0xFF);
    u32 gw = g_net_iface.gateway;
    const char *mode = g_net_iface.dhcp_done ? "DHCP" : "static";

    kprintf_color(0xFF00DDFF, "\n  ================================================================\n");
    kprintf_color(0xFF00FF88, "    Welcome to " YAMOS_VERSION_LINE "\n");
    kprintf_color(0xFFE8ECF4, "    Hostname : %s\n", host);
    kprintf_color(0xFFE8ECF4, "    Address  : %u.%u.%u.%u (%s)  GW %u.%u.%u.%u\n",
                  (ip >> 24) & 0xFF, (ip >> 16) & 0xFF, (ip >> 8) & 0xFF, ip & 0xFF, mode,
                  (gw >> 24) & 0xFF, (gw >> 16) & 0xFF, (gw >> 8) & 0xFF, gw & 0xFF);
    kprintf_color(0xFF00DDFF, "    Dashboard: %s\n", url);
    if (!usable_admin) {
        kprintf_color(0xFFFFAA44, "    Admin    : No password set yet - open %s to create admin\n", url);
        kprintf_color(0xFFE8ECF4, "    Console  : or run 'setup <host> <user> <password>' / 'wizard'\n");
    } else {
        kprintf_color(0xFFE8ECF4, "    Admin    : Sign in at %s or 'ssh <user>@%u.%u.%u.%u'\n",
                      url, (ip >> 24) & 0xFF, (ip >> 16) & 0xFF, (ip >> 8) & 0xFF, ip & 0xFF);
    }
    kprintf_color(0xFFE8ECF4, "    Setup    : run `wizard` on this console (skippable, resumable)\n");

    if (first_boot) {
        /* Buffer the entire QR block and footer into a single atomic console write
         * so concurrent SMP log lines cannot tear the QR code. */
        static char qr_buf[3200];
        usize bpos = 0;
        const char *hdr = "    Scan to open the admin dashboard:\n\n";
        usize hlen = strlen(hdr);
        if (bpos + hlen < sizeof(qr_buf)) {
            memcpy(qr_buf + bpos, hdr, hlen);
            bpos += hlen;
        }
        qr_code_t q;
        if (qr_encode(url, &q)) {
            const int quiet = 2;
            for (int y = -quiet; y < q.size + quiet; y++) {
                usize row_len = 4 + (usize)(q.size + 2 * quiet) * 2 + 1;
                if (bpos + row_len >= sizeof(qr_buf)) break;
                qr_buf[bpos++] = ' ';
                qr_buf[bpos++] = ' ';
                qr_buf[bpos++] = ' ';
                qr_buf[bpos++] = ' ';
                for (int x = -quiet; x < q.size + quiet; x++) {
                    int dark = (y >= 0 && y < q.size && x >= 0 && x < q.size) ? q.m[y][x] : 0;
                    char ch = dark ? '#' : ' ';
                    qr_buf[bpos++] = ch;
                    qr_buf[bpos++] = ch;
                }
                qr_buf[bpos++] = '\n';
            }
        }
        const char *ftr = "  ================================================================\n\n";
        usize flen = strlen(ftr);
        if (bpos + flen < sizeof(qr_buf)) {
            memcpy(qr_buf + bpos, ftr, flen);
            bpos += flen;
        }
        qr_buf[bpos] = '\0';
        kputs_color_atomic(0xFFE8ECF4, qr_buf);
        kprintf("[BOOT] first-boot banner host=%s url=%s\n", host, url);

        (void)sys_mkdir("/var/lib", 0755);
        (void)sys_mkdir("/var/lib/yamos", 0755);
        (void)init_write_file(FIRSTBOOT_MARKER, "1\n", 2);
    } else {
        kprintf_color(0xFF00DDFF, "  ================================================================\n\n");
        kprintf("[BOOT] console banner host=%s url=%s\n", host, url);
    }
    __atomic_store_n(&g_boot_banner_done, true, __ATOMIC_RELEASE);
}

/* ---- Init Main (runs as PID 1) ---- */

extern void *g_authd_module;
extern usize g_authd_module_size;
extern void *g_exec_test_module;
extern usize g_exec_test_module_size;

static bool init_write_file(const char *path, const void *data, usize size) {
    int fd = sys_open(path, 0x40 | 0x200 | 0x2);
    if (fd < 0) return false;
    isize n = sys_write(fd, data, size);
    sys_close(fd);
    return n == (isize)size;
}

static bool init_file_exists(const char *path) {
    int fd = sys_open(path, 0);
    if (fd < 0) return false;
    sys_close(fd);
    return true;
}

/* ---- TLS console credentials ---- */

/* The build embeds a self-signed pair (see the xxd rules in the Makefile); this
 * is what puts it under /etc/yamos so the path documented for operators is the
 * one actually in use. Written only when absent: a certificate an admin
 * installed themselves must survive the next boot. */
extern unsigned char yamos_cert_pem[];
extern unsigned int  yamos_cert_pem_len;
extern unsigned char yamos_key_pem[];
extern unsigned int  yamos_key_pem_len;
extern unsigned char yamos_admin_ca_pem[];
extern unsigned int  yamos_admin_ca_pem_len;
extern unsigned char yamos_ca_bundle_pem[];
extern unsigned int  yamos_ca_bundle_pem_len;

static void init_seed_tls_credentials(void) {
    if (!init_file_exists("/etc/yamos/server.crt")) {
        if (init_write_file("/etc/yamos/server.crt", yamos_cert_pem, yamos_cert_pem_len))
            kprintf_color(0xFF00FF88, "[  OK  ] tls: seeded /etc/yamos/server.crt (%u bytes)\n",
                          yamos_cert_pem_len);
        else
            kprintf_color(0xFFFF3333, "[ FAIL ] tls: cannot write /etc/yamos/server.crt\n");
    }

    if (!init_file_exists("/etc/yamos/server.key")) {
        if (init_write_file("/etc/yamos/server.key", yamos_key_pem, yamos_key_pem_len))
            kprintf_color(0xFF00FF88, "[  OK  ] tls: seeded /etc/yamos/server.key (%u bytes)\n",
                          yamos_key_pem_len);
        else
            kprintf_color(0xFFFF3333, "[ FAIL ] tls: cannot write /etc/yamos/server.key\n");
    }

    if (!init_file_exists("/etc/yamos/admin-ca.crt")) {
        if (init_write_file("/etc/yamos/admin-ca.crt", yamos_admin_ca_pem, yamos_admin_ca_pem_len))
            kprintf_color(0xFF00FF88, "[  OK  ] mtls: seeded /etc/yamos/admin-ca.crt (%u bytes)\n",
                          yamos_admin_ca_pem_len);
        else
            kprintf_color(0xFFFF3333, "[ FAIL ] mtls: cannot write /etc/yamos/admin-ca.crt\n");
    }

    (void)sys_mkdir("/etc/yamos/certs", 0755);
    if (!init_file_exists("/etc/yamos/certs/ca-bundle.pem")) {
        if (init_write_file("/etc/yamos/certs/ca-bundle.pem", yamos_ca_bundle_pem, yamos_ca_bundle_pem_len))
            kprintf_color(0xFF00FF88, "[  OK  ] tls: seeded /etc/yamos/certs/ca-bundle.pem (%u bytes)\n",
                          yamos_ca_bundle_pem_len);
        else
            kprintf_color(0xFFFF3333, "[ FAIL ] tls: cannot write /etc/yamos/certs/ca-bundle.pem\n");
    }

    (void)sys_mkdir("/etc/yamos/ssh", 0755);
    if (!init_file_exists("/etc/yamos/ssh/known_hosts")) {
        static const char gh_known_host[] =
            "github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n";
        if (init_write_file("/etc/yamos/ssh/known_hosts", gh_known_host, sizeof(gh_known_host) - 1u))
            kprintf_color(0xFF00FF88, "[  OK  ] ssh: seeded /etc/yamos/ssh/known_hosts (GitHub Ed25519)\n");
        else
            kprintf_color(0xFFFF3333, "[ FAIL ] ssh: cannot write /etc/yamos/ssh/known_hosts\n");
    }

    feature_policy_init();
}

static int dag_find_name(const char *const *names, usize n, const char *target, usize tlen) {
    for (usize i = 0; i < n; i++) {
        if (strlen(names[i]) == tlen && strncmp(names[i], target, tlen) == 0)
            return (int)i;
    }
    return -1;
}

static int service_dag_kahn(const char *const *names, const char *const *req_csv,
                            const char *const *after_csv, usize n,
                            usize *order_out, int *edges_out) {
    if (n > 64) return -1;
    u8 adj[64][64];
    int indeg[64];
    memset(adj, 0, sizeof(adj));
    memset(indeg, 0, sizeof(indeg));
    int edges = 0;

    for (usize i = 0; i < n; i++) {
        const char *lists[2] = { req_csv ? req_csv[i] : "", after_csv ? after_csv[i] : "" };
        for (int li = 0; li < 2; li++) {
            const char *p = lists[li];
            if (!p) continue;
            while (*p) {
                while (*p == ' ' || *p == ',' || *p == '\t') p++;
                const char *s = p;
                while (*p && *p != ',' && *p != ' ' && *p != '\t') p++;
                usize len = (usize)(p - s);
                if (len == 0) continue;
                int dep = dag_find_name(names, n, s, len);
                if (dep < 0) return -2; /* unknown dependency */
                if ((usize)dep == i) return -3; /* self-cycle */
                if (!adj[dep][i]) {
                    adj[dep][i] = 1;
                    indeg[i]++;
                    edges++;
                }
            }
        }
    }

    usize q[64];
    usize qh = 0, qt = 0;
    for (usize i = 0; i < n; i++) {
        if (indeg[i] == 0) q[qt++] = i;
    }
    usize placed = 0;
    while (qh < qt) {
        usize u = q[qh++];
        if (order_out) order_out[placed] = u;
        placed++;
        for (usize v = 0; v < n; v++) {
            if (adj[u][v]) {
                adj[u][v] = 0;
                indeg[v]--;
                if (indeg[v] == 0) q[qt++] = v;
            }
        }
    }
    if (edges_out) *edges_out = edges;
    if (placed != n) return -3; /* cycle detected */
    return (int)placed;
}

static bool service_dag_selftest(void) {
    static const char *const cn[2] = { "svcA", "svcB" };
    static const char *const cr[2] = { "svcB", "svcA" };
    static const char *const ca[2] = { "", "" };
    int rc = service_dag_kahn(cn, cr, ca, 2, NULL, NULL);
    bool pass = (rc == -3);
    kprintf_color(pass ? 0xFF00FF88 : 0xFFFF3333,
                  "[INIT] Service DAG cycle-rejection self-test: %s\n",
                  pass ? "PASS" : "FAIL");
    return pass;
}

static int service_dag_resolve(void) {
    const char *names[64];
    const char *reqs[64];
    const char *afters[64];
    for (usize i = 0; i < SERVICE_COUNT; i++) {
        names[i] = g_services[i].name;
        reqs[i] = "";
        afters[i] = "";
        for (usize d = 0; d < SERVICE_DEP_COUNT; d++) {
            if (strcmp(g_service_deps[d].name, g_services[i].name) == 0) {
                reqs[i] = g_service_deps[d].requires_csv;
                afters[i] = g_service_deps[d].after_csv;
                break;
            }
        }
    }
    g_dag_edges = 0;
    int rc = service_dag_kahn(names, reqs, afters, SERVICE_COUNT, g_dag_order, &g_dag_edges);
    if (rc < 0) {
        kprintf_color(0xFFFF3333, "[INIT] Service DAG INVALID (rc=%d), falling back to manifest order\n", rc);
        for (usize i = 0; i < SERVICE_COUNT; i++) g_dag_order[i] = i;
        g_dag_count = SERVICE_COUNT;
        return rc;
    }
    g_dag_count = (usize)rc;
    kprintf_color(0xFF00FF88, "[INIT] Service DAG validated: nodes=%lu edges=%d cycles=0\n",
                  (unsigned long)g_dag_count, g_dag_edges);
    return 0;
}

static void init_publish_services_json(void) {
    (void)sys_mkdir("/run", 0755);
    (void)sys_mkdir("/run/yamos", 0755);
    char buf[3584];
    usize pos = 0;
    pos += (usize)ksnprintf(buf + pos, sizeof(buf) - pos, "{\"dag_order\":[");
    for (usize k = 0; k < g_dag_count && pos + 64 < sizeof(buf); k++) {
        pos += (usize)ksnprintf(buf + pos, sizeof(buf) - pos, "%s\"%s\"",
                                k ? "," : "", g_services[g_dag_order[k]].name);
    }
    pos += (usize)ksnprintf(buf + pos, sizeof(buf) - pos, "],\"services\":[");
    for (usize i = 0; i < SERVICE_COUNT && pos + 192 < sizeof(buf); i++) {
        yam_service_status_t st;
        if (!yam_service_status((int)i, &st)) continue;
        pos += (usize)ksnprintf(buf + pos, sizeof(buf) - pos,
            "%s{\"name\":\"%s\",\"state\":\"%s\",\"readiness\":\"%s\",\"pid\":%lu,\"restarts\":%u,\"critical\":%s,\"quarantined\":%s}",
            i ? "," : "",
            st.name, st.state, st.readiness,
            (unsigned long)st.pid, (unsigned)st.restarts,
            st.critical ? "true" : "false",
            g_service_quarantined[i] ? "true" : "false");
    }
    pos += (usize)ksnprintf(buf + pos, sizeof(buf) - pos, "]}\n");
    const char *tmp = "/run/yamos/init-services.json.tmp";
    const char *dst = "/run/yamos/init-services.json";
    int fd = sys_open(tmp, 0x0001u | 0x0040u | 0x0200u);
    if (fd >= 0) {
        (void)sys_write(fd, buf, pos);
        (void)sys_fsync(fd);
        (void)sys_close(fd);
        (void)sys_rename(tmp, dst);
    }
}

static bool service_deps_ready(usize idx) {
    const char *req = "";
    for (usize d = 0; d < SERVICE_DEP_COUNT; d++) {
        if (strcmp(g_service_deps[d].name, g_services[idx].name) == 0) {
            req = g_service_deps[d].requires_csv;
            break;
        }
    }
    if (!req || !req[0]) return true;
    const char *p = req;
    while (*p) {
        while (*p == ' ' || *p == ',') p++;
        const char *s = p;
        while (*p && *p != ',' && *p != ' ') p++;
        usize len = (usize)(p - s);
        if (len == 0) continue;
        for (usize j = 0; j < SERVICE_COUNT; j++) {
            if (strlen(g_services[j].name) == len && strncmp(g_services[j].name, s, len) == 0) {
                if (strcmp(g_services[j].name, "net-init") == 0) {
                    if (!g_net_iface.is_up && g_service_task_id[j] == 0) return false;
                } else if (strcmp(g_services[j].name, "authd") == 0) {
                    if (yamgraph_find_node_by_name("auth_channel") == 0) return false;
                } else if (g_service_enabled[j] && !g_services[j].running && !g_service_task_id[j]) {
                    return false;
                }
            }
        }
    }
    return true;
}

static void init_apply_cloud_init_task(void *arg) {
    (void)arg;
    if (init_file_exists("/var/lib/cloud-init/status.json")) return;
    if (!init_file_exists("/bin/cloud-init")) return;
    int fd = sys_open("/etc/yamos/cloud-init.conf", 0);
    if (fd < 0) return;
    char buf[256];
    isize n = sys_read(fd, buf, sizeof(buf) - 1);
    sys_close(fd);
    if (n <= 0) return;
    buf[n] = 0;

    char mode[24];
    memset(mode, 0, sizeof(mode));
    char *p = buf;
    while (*p) {
        char *nl = strchr(p, '\n');
        if (nl) *nl = 0;
        char *cr = strchr(p, '\r');
        if (cr) *cr = 0;
        if (strncmp(p, "mode=", 5) == 0) {
            strncpy(mode, p + 5, sizeof(mode) - 1);
        }
        if (!nl) break;
        p = nl + 1;
    }
    if (!mode[0] || strcmp(mode, "off") == 0) return;
    if (strcmp(mode, "auto") == 0) {
        if (init_file_exists("/etc/cloud-init/nocloud/meta-data")) {
            strcpy(mode, "nocloud");
        } else {
            return;
        }
    }
    if (strcmp(mode, "ec2") == 0 || strcmp(mode, "gce") == 0) {
        for (int i = 0; i < 150 && g_net_iface.ip_addr == 0; i++)
            task_sleep_ms(100);
        if (g_net_iface.ip_addr == 0) return;
    }
    if (strcmp(mode, "nocloud") != 0 && strcmp(mode, "ec2") != 0 && strcmp(mode, "gce") != 0)
        return;
    kprintf_color(0xFF00DDFF, "[INIT] Running cloud-init mode=%s\n", mode);
    const char *argv[] = { "/bin/cloud-init", "--mode", mode, NULL };
    const char *envp[] = { "PATH=/bin:/usr/local/bin:/sbin", NULL };
    i64 pid = elf_spawn_resolved_argv_envp("/bin/cloud-init", 3, argv, envp);
    if (pid >= 0) {
        i32 st = 0;
        (void)sched_waitpid(pid, &st, 0);
    }
}

void init_task(void *arg) {
    (void)arg;
    kprintf_color(0xFF00FF88, "[INIT] PID 1 starting...\n");
    splash_stage(SPLASH_STAGE_INIT);

    net_tls_psa_late_init();

    /* Initialize virtual consoles */
    vtty_init();
    devfs_init();
    init_boot_id_setup();
    
    kprintf_color(0xFF888888, "[INIT] authd_module=%p size=%lu\n", g_authd_module, (u64)g_authd_module_size);
    if (g_authd_module) {
        initrd_register("/bin/authd", g_authd_module, g_authd_module_size, false);
        kprintf_color(0xFF00FF88, "[INIT] Registered /bin/authd from boot module (%lu bytes)\n",
                      (u64)g_authd_module_size);
    }
    if (g_hello_module) {
        initrd_register("/bin/hello", g_hello_module, g_hello_module_size, false);
        kprintf_color(0xFF00FF88, "[INIT] Registered /bin/hello from boot module (%lu bytes)\n",
                      (u64)g_hello_module_size);
        if (init_write_file("/usr/local/bin/hello-local", g_hello_module, g_hello_module_size)) {
            kprintf_color(0xFF00FF88,
                          "[INIT] Installed persistent sample app /usr/local/bin/hello-local (%lu bytes)\n",
                          (u64)g_hello_module_size);
        } else {
            kprintf_color(0xFFFF3333,
                          "[INIT] Could not install /usr/local/bin/hello-local\n");
        }
        kprintf_color(0xFF888888,
                      "[INIT] Skipping hello auto-run during boot (userspace stability mode)\n");
    }
    if (g_exec_test_module) {
        initrd_register("/bin/exec-test", g_exec_test_module,
                        g_exec_test_module_size, false);
        kprintf_color(0xFF00FF88,
                      "[INIT] Registered /bin/exec-test from boot module (%lu bytes)\n",
                      (u64)g_exec_test_module_size);
    }
    for (usize i = 0; i < g_extra_boot_mod_count; i++) {
        initrd_register(g_extra_boot_mods[i].initrd_path,
                        g_extra_boot_mods[i].addr,
                        g_extra_boot_mods[i].size, false);
        kprintf_color(0xFF00FF88,
                      "[INIT] Registered %s from boot module (%lu bytes)\n",
                      g_extra_boot_mods[i].initrd_path,
                      (u64)g_extra_boot_mods[i].size);
    }
    /* Mount default filesystems */
    kprintf_color(0xFF00DDFF, "[INIT] Mounting filesystems...\n");
    /* initrd is already mounted by vfs_init(), add more here */

    /* One-way boot gate for VMware mock-host test harness (verify-vmware only). */
    bool allow_vmw_mock =
        init_file_exists("/etc/yamos/vmware-mock.enable") ||
        init_file_exists("/mnt/vd0/vmware-mock.enable") ||
        init_file_exists("/vmware-mock.enable");
    vmware_backdoor_mock_allow_boot(allow_vmw_mock);
    if (allow_vmw_mock) {
        kprintf_color(0xFFFFAA44, "[VMWARE] test-mode mock gate enabled by marker file\n");
    }

    /* ---- Persistent config: hostname, accounts, service policy ---- */
    kprintf_color(0xFF00DDFF, "[INIT] Loading %s ...\n", YAM_CFG_DIR);

    char hostname[64];
    if (yam_hostname_get(hostname, sizeof(hostname))) {
        kprintf_color(0xFF00FF88, "[  OK  ] hostname: %s\n", hostname);
    } else if (yam_hostname_set("yamkernel")) {
        kprintf_color(0xFF888888, "[ INFO ] hostname: default 'yamkernel' written\n");
    } else {
        kprintf_color(0xFFFF3333, "[ FAIL ] hostname: cannot write %s\n", YAM_CFG_HOSTNAME);
    }

    init_seed_tls_credentials();
    yam_ab_boot_init();

    /* Apply persisted memory & zram configuration from /etc/yamos/memory.conf */
    {
        char profile[24];
        memset(profile, 0, sizeof(profile));
        strncpy(profile, "balanced", sizeof(profile) - 1);
        int fd = sys_open("/etc/yamos/memory.conf", 0);
        if (fd >= 0) {
            char mbuf[512];
            isize n = sys_read(fd, mbuf, sizeof(mbuf) - 1);
            sys_close(fd);
            if (n > 0) {
                mbuf[n] = 0;
                char *p = mbuf;
                while (*p) {
                    char *nl = strchr(p, '\n');
                    if (nl) *nl = 0;
                    char *cr = strchr(p, '\r');
                    if (cr) *cr = 0;
                    if (strncmp(p, "zram_mib=", 9) == 0) {
                        const char *v = p + 9;
                        if (strcmp(v, "auto") != 0 && v[0] >= '0' && v[0] <= '9') {
                            u32 z = 0;
                            while (*v >= '0' && *v <= '9') {
                                z = z * 10u + (u32)(*v - '0');
                                v++;
                            }
                            if (z <= 256u) (void)swap_configure_zram_mib(z);
                        }
                    } else if (strncmp(p, "memory_profile=", 15) == 0) {
                        const char *v = p + 15;
                        if (v[0]) {
                            memset(profile, 0, sizeof(profile));
                            strncpy(profile, v, sizeof(profile) - 1);
                        }
                    }
                    if (!nl) break;
                    p = nl + 1;
                }
            }
        }
        swap_stats_t ss;
        swap_get_stats(&ss);
        u32 zram_mib = (u32)((ss.zram_slots_total * 4ULL) / 1024ULL);
        kprintf_color(0xFF00FF88, "[  OK  ] memory: profile=%s zram=%uMiB disk_swap=%s\n",
                      profile, zram_mib, ss.disk_slots_total > 0 ? "on" : "off");
    }

    /* Validate DAG ordering before booting any service. */
    (void)service_dag_resolve();
    (void)service_dag_selftest();

    /* Start autostart services in resolved Kahn topological DAG order */
    /* Cache persisted policy first so /proc/services never has to read the VFS
     * while procfs holds the VFS lock. */
    for (usize i = 0; i < SERVICE_COUNT; i++)
        g_service_enabled[i] = yam_service_cfg_enabled(g_services[i].name,
                                                       g_services[i].autostart);

    int started = 0;
    int skipped = 0;
    int failed = 0;
    for (usize k = 0; k < g_dag_count; k++) {
        usize i = g_dag_order[k];
        splash_poll();
        bool want = g_service_enabled[i];
        if (!want) {
            skipped++;
            g_service_skipped[i] = true;
            g_service_desired[i] = false;
            kprintf_color(0xFF888888, "[ SKIP ] %s (disabled in services.conf)\n",
                          g_services[i].name);
            continue;
        }
        for (u32 dw = 0; dw < 100 && !service_deps_ready(i); dw++) {
            task_sleep_ms(10);
        }
        g_service_desired[i] = true;
        g_service_skipped[i] = false;
        if (service_spawn_slot(i) == 0) {
            started++;
            kprintf_color(0xFF00FF88, "[  OK  ] Started %s\n", g_services[i].name);
            if (strcmp(g_services[i].name, "authd") == 0) {
                for (u32 w = 0; w < 400; w++) {
                    if (yamgraph_find_node_by_name("auth_channel") != 0) break;
                    task_sleep_ms(10);
                }
            }
        } else {
            failed++;
            g_service_desired[i] = false;
            kprintf_color(0xFFFF3333, "[ FAIL ] Failed to start %s\n", g_services[i].name);
        }
    }
    init_publish_services_json();

    if (!yam_accounts_exist()) {
        /* no unconditional default credentials. authd provisions either
         * a locked root, an explicit CI test-seed root, or NoCloud/setup users. */
        kprintf_color(0xFFFFAA44,
                      "[ WARN ] accounts: none provisioned - run `setup <host> <user> <pw>` "
                      "or provision via NoCloud user-data (default password disabled)\n");
    } else {
        yam_account_t acct[8];
        int n = yam_account_list(acct, 8);
        kprintf_color(0xFF00FF88, "[  OK  ] accounts: %d user(s) in %s\n", n, YAM_CFG_PASSWD);
    }

    kprintf_color(0xFF00FF88, "[INIT] Services manifest: started=%d skipped=%d failed=%d total=%lu\n",
                  started, skipped, failed, (u64)SERVICE_COUNT);
    kprintf_color(0xFF00FF88, "[INIT] System ready - %d/%lu services started\n",
                  started, (u64)SERVICE_COUNT);

    /* finish the boot splash and show the first-boot banner once the
     * network has an address (the banner task waits for the DHCP lease). */
    splash_stage(SPLASH_STAGE_SERVICES);
    for (int w = 0; w < 25 && splash_active(); w++) {
        splash_poll();
        task_sleep_ms(10);
    }
    splash_finish();
    sched_spawn("first-boot", init_first_boot_banner_task, NULL, 1);
    sched_spawn("cloud-init-cfg", init_apply_cloud_init_task, NULL, 1);

    /* Idle loop — PID 1 must never exit. Also runs the service supervisor. */
    u32 net_tick = 0;
    for (;;) {
        splash_poll();
        service_supervise_tick();
        if (net_tick > 0 && (net_tick % 1200u) == 0u) init_publish_services_json();
        if ((net_tick % 20u) == 0u) {
            extern bool wdt_autopet_enabled(void);
            extern int wdt_pet(void);
            if (wdt_autopet_enabled()) (void)wdt_pet();
        }
        if ((net_tick++ & 7u) == 0u) (void)admin_net_pending_tick();
        task_sleep_ms(50);
    }
}
