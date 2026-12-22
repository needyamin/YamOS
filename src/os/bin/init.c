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
#include "../../nexus/graph.h"
#include <yamos_version.h>

extern void dhcp_start(void);
extern void vtty_init(void);
extern void devfs_init(void);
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
static void init_telnetd_task(void *arg);
static void init_yamssh_task(void *arg);
static void init_mtls_admin_task(void *arg);
static void init_pg16d_task(void *arg);
static void init_mysqld_task(void *arg);
static void init_yamweb_app_task(void *arg);
static void init_yamweb_task(void *arg);
static void init_httpd_task(void *arg);
static void init_dhcpd_task(void *arg);
static void init_syslog_task(void *arg);
static void init_cron_task(void *arg);
static void init_shell_task(void *arg);
static void init_process_abi_probe_task(void *arg);
static void init_orphan_cleanup_probe_task(void *arg);
static void init_rename_probe_task(void *arg);
static void init_clock_probe_task(void *arg);
static void init_boot_probes_task(void *arg);

static service_t g_services[] = {
    { "authd",       init_authd_task,       true,  false },
    { "net-init",    init_net_task,         true,  false },
    { "dhcpd",       init_dhcpd_task,       true,  false },
    { "syslog",      init_syslog_task,      true,  false },
    { "cron",        init_cron_task,        true,  false },
    { "httpd",       init_httpd_task,       true,  false },
    { "telnetd",     init_telnetd_task,     false, false },
    { "yamssh",      init_yamssh_task,      true,  false },
    { "mtls-admin",  init_mtls_admin_task,  true,  false },
    { "pg16d",       init_pg16d_task,       false, false },
    { "mysqld",      init_mysqld_task,      false, false },
    { "yamweb-app",  init_yamweb_app_task,  false, false },
    { "yamweb",      init_yamweb_task,      false, false },
    { "shell",       init_shell_task,       true,  false },
    { "boot-probes", init_boot_probes_task, true,  false },
};

#define SERVICE_COUNT (sizeof(g_services)/sizeof(g_services[0]))
static u64 g_service_task_id[SERVICE_COUNT];

/* Services run through this trampoline so `running` reflects reality: the flag
 * clears when the task returns instead of staying stale forever. */
static void service_trampoline(void *arg) {
    usize idx = (usize)arg;
    g_services[idx].fn(NULL);
    g_services[idx].running = false;
    g_service_task_id[idx] = 0;
    task_exit();
}

/* ---- Service manager API (used by the console `service` command) ---- */

int yam_service_count(void) { return (int)SERVICE_COUNT; }

bool yam_service_get(int index, yam_service_info_t *out) {
    if (!out || index < 0 || index >= (int)SERVICE_COUNT) return false;
    out->autostart = g_services[index].autostart;
    out->running   = g_services[index].running;
    out->enabled   = yam_service_cfg_enabled(g_services[index].name, g_services[index].autostart);
    usize n = strlen(g_services[index].name);
    if (n >= YAM_SERVICE_NAME_MAX) n = YAM_SERVICE_NAME_MAX - 1;
    memcpy(out->name, g_services[index].name, n);
    out->name[n] = 0;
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

    task_t *t = sched_spawn(g_services[idx].name, service_trampoline,
                            (void *)(usize)idx, 1);
    if (!t) {
        klog_event("[ FAIL ]", "service %s: spawn failed", g_services[idx].name);
        return -5;
    }
    g_services[idx].running = true;
    g_service_task_id[idx] = t->id;
    yam_service_cfg_set(g_services[idx].name, true);
    klog_event("[  OK  ]", "service %s started (pid %lu)", g_services[idx].name,
               (unsigned long)t->id);
    return 0;
}

int yam_service_stop(const char *name) {
    int idx = yam_service_find(name);
    if (idx < 0) return -1;
    /* The console cannot stop the console. */
    if (strcmp(g_services[idx].name, "shell") == 0) return -4;
    if (!g_services[idx].running) {
        yam_service_cfg_set(g_services[idx].name, false);
        klog_event("[ INFO ]", "service %s already stopped", g_services[idx].name);
        return -3;
    }

    u64 id = g_service_task_id[idx];
    if (id) sched_kill_task(id);
    yam_service_cfg_set(g_services[idx].name, false);
    klog_event("[ INFO ]", "service %s stopped", g_services[idx].name);
    /* Kernel services are cooperative: the flag is cleared by the trampoline
     * if the task actually exits, so `service status` never lies. */
    return 0;
}

int yam_service_restart(const char *name) {
    int idx = yam_service_find(name);
    if (idx < 0) return -1;
    if (strcmp(g_services[idx].name, "shell") == 0) return -4;
    klog_event("[ INFO ]", "service %s restarting", g_services[idx].name);
    if (g_services[idx].running) {
        u64 id = g_service_task_id[idx];
        if (id) sched_kill_task(id);
        g_services[idx].running = false;
        g_service_task_id[idx] = 0;
    }
    return yam_service_start(name);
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
 * behind an explicit service that the operator can stop. */
static void init_spawn_daemon(const char *path) {
    const char *argv[] = { path, NULL };
    const char *envp[] = { "PATH=/bin:/usr/local/bin", NULL };
    i64 pid = elf_spawn_resolved_argv_envp(path, 1, argv, envp);
    if (pid < 0) {
        klog_event("[ FAIL ]", "service daemon spawn failed: %s", path);
        return;
    }
    i32 st = 0;
    sched_waitpid(pid, &st, 0);
}

static void init_authd_task(void *arg) {
    (void)arg;
    init_spawn_daemon("/bin/authd");
}

static void init_yamssh_task(void *arg) {
    (void)arg;
    init_spawn_daemon("/bin/yamssh");
}

static void init_mtls_admin_task(void *arg) {
    (void)arg;
    init_spawn_daemon("/bin/mtls-admin");
}

static void init_pg16d_task(void *arg) {
    (void)arg;
    init_spawn_daemon("/bin/pg16d");
}

static void init_mysqld_task(void *arg) {
    (void)arg;
    init_spawn_daemon("/bin/mysqld");
}

static void init_yamweb_app_task(void *arg) {
    (void)arg;
    init_spawn_daemon("/bin/yamweb-app");
}

static void init_yamweb_task(void *arg) {
    (void)arg;
    init_spawn_daemon("/bin/yamweb");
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
    } else {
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
#define SYSLOG_PATH        "/var/log/messages"
#define SYSLOG_DIR         "/var/log"
#define SYSLOG_ROTATE_AT   (32u * 1024u)
#define SYSLOG_INTERVAL_MS 2000u

static void init_syslog_task(void *arg) {
    (void)arg;

    if (sys_mkdir(SYSLOG_DIR, 0755) != 0)
        klog_event("[ WARN ]", "syslog: cannot create %s", SYSLOG_DIR);

    klog_event("[  OK  ]", "syslog: logging to %s (rotate at %lu bytes)",
               SYSLOG_PATH, (unsigned long)SYSLOG_ROTATE_AT);

    /* First drain: everything logged since power-on. */
    int n = klog_flush_file(SYSLOG_PATH, SYSLOG_ROTATE_AT);
    if (n < 0)
        klog_event("[ FAIL ]", "syslog: cannot write %s", SYSLOG_PATH);
    else
        klog_event("[ INFO ]", "syslog: flushed %d bytes to %s", n, SYSLOG_PATH);
    (void)audit_flush();

    for (;;) {
        task_sleep_ms(SYSLOG_INTERVAL_MS);
        /* A failure here (disk gone, read-only volume) is reported once per
         * pass through klog_event only when it actually failed, so a broken
         * volume does not spam the ring it is supposed to be draining. */
        if (klog_flush_file(SYSLOG_PATH, SYSLOG_ROTATE_AT) < 0)
            klog_event("[ FAIL ]", "syslog: flush to %s failed", SYSLOG_PATH);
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
            if (*sp) {
                *sp++ = 0;
                while (*sp == ' ' || *sp == '\t') sp++;
                u32 interval = 0;
                for (char *d = line; *d >= '0' && *d <= '9'; d++)
                    interval = interval * 10 + (u32)(*d - '0');
                if (interval > 0 && *sp) {
                    usize i = 0;
                    for (; i + 1 < sizeof(out[count].path) && sp[i]; i++)
                        out[count].path[i] = sp[i];
                    out[count].path[i] = 0;
                    out[count].interval_s = interval;
                    out[count].last_run_ms = 0;
                    count++;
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
            i64 pid = elf_spawn_resolved_argv_envp(entries[i].path, 1, argv, envp);
            if (pid < 0) {
                klog_event("[ FAIL ]", "cron: cannot exec %s", entries[i].path);
                continue;
            }
            i32 status = 0;
            sched_waitpid(pid, &status, 0);
            klog_event("[ INFO ]", "cron: %s exited status=0x%x",
                       entries[i].path, status);
        }
    }
}

static void init_shell_task(void *arg) {
    (void)arg;
    /* Keep interactive serial/VTTY0 console on CPU 0 (COM1 IRQ4 target) so AP
     * vCPUs remain in tickless NO_HZ C-states while idle. */
    sched_set_affinity(sched_current(), 1ULL);
    task_sleep_ms(10);

    /* VTTY 0 is the server console. The interactive kernel REPL below owns
     * this terminal; kprintf mirrors every byte to COM1, so the same session
     * is reachable over `-serial stdio` (serial is the alternate console). */
    const char *banner =
        "\033[1;32mYamOS\033[0m v" YAMOS_VERSION " — Virtual Console\n"
        "Type 'help' for available commands.\n\n";
    vtty_write(0, banner, strlen(banner));

    /* Never returns: this task is the console. */
    shell_start();
}

static void init_process_abi_probe_task(void *arg) {
    (void)arg;
    sched_info_t before, after;

    if (!g_hello_module) {
        kprintf_color(0xFFFFAA44,
                      "[INIT] Process ABI probe SKIP (no hello boot module)\n");
        return;
    }

    const char *argv[] = { "/bin/exec-test", NULL };
    const char *envp[] = {
        "PATH=/bin:/usr/local/bin:/opt/yamos/packages:/home/root/bin",
        NULL
    };

    sched_get_info(&before);

    kprintf_color(0xFF00DDFF,
                  "[INIT] Running process ABI probe (exec + fork/exec loop): /bin/exec-test\n");
    i64 pid = elf_spawn_resolved_argv_envp("/bin/exec-test", 1, argv, envp);
    if (pid < 0) {
        kprintf_color(0xFFFF3333,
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
        kprintf_color(0xFF00FF88,
                      "[INIT] Process ABI probe PASS pid=%ld status=0x%x forked+%lu "
                      "created+%lu reaped+%lu\n",
                      pid, status, (u64)d_fork, (u64)d_created, (u64)d_reaped);
    } else {
        kprintf_color(0xFFFF3333,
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
        kprintf_color(0xFFFFAA44,
                      "[INIT] Clock probe SKIP (no clock-test boot module)\n");
        return;
    }

    initrd_register("/bin/clock-test", g_clock_test_module,
                    g_clock_test_module_size, false);
    kprintf_color(0xFF00FF88,
                  "[INIT] Registered /bin/clock-test from boot module (%lu bytes)\n",
                  (u64)g_clock_test_module_size);

    const char *argv[] = { "/bin/clock-test", NULL };
    const char *envp[] = {
        "PATH=/bin:/usr/local/bin:/opt/yamos/packages:/home/root/bin",
        NULL,
    };

    kprintf_color(0xFF00DDFF, "[INIT] Running clock probe: /bin/clock-test\n");
    i64 pid = elf_spawn_resolved_argv_envp("/bin/clock-test", 1, argv, envp);
    if (pid < 0) {
        kprintf_color(0xFFFF3333,
                      "[INIT] Clock probe spawn failed: /bin/clock-test\n");
        return;
    }

    i32 status = 0;
    i64 reaped = sched_waitpid(pid, &status, 0);
    int exit_code = (status >> 8) & 0xFF;

    if (reaped == pid && exit_code == 0) {
        kprintf_color(0xFF00FF88,
                      "[INIT] Clock probe PASS pid=%ld status=0x%x\n",
                      pid, status);
    } else {
        kprintf_color(0xFFFF3333,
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
        kprintf_color(0xFFFFAA44,
                      "[INIT] Rename probe SKIP (no rename-test boot module)\n");
        return;
    }

    initrd_register("/bin/rename-test", g_rename_test_module,
                    g_rename_test_module_size, false);
    kprintf_color(0xFF00FF88,
                  "[INIT] Registered /bin/rename-test from boot module (%lu bytes)\n",
                  (u64)g_rename_test_module_size);

    const char *argv[] = { "/bin/rename-test", NULL };
    const char *envp[] = {
        "PATH=/bin:/usr/local/bin:/opt/yamos/packages:/home/root/bin",
        NULL,
    };

    kprintf_color(0xFF00DDFF, "[INIT] Running rename probe: /bin/rename-test\n");
    i64 pid = elf_spawn_resolved_argv_envp("/bin/rename-test", 1, argv, envp);
    if (pid < 0) {
        kprintf_color(0xFFFF3333,
                      "[INIT] Rename probe spawn failed: /bin/rename-test\n");
        return;
    }

    i32 status = 0;
    i64 reaped = sched_waitpid(pid, &status, 0);
    int exit_code = (status >> 8) & 0xFF;

    if (reaped == pid && exit_code == 0) {
        kprintf_color(0xFF00FF88,
                      "[INIT] Rename probe PASS pid=%ld status=0x%x\n",
                      pid, status);
    } else {
        kprintf_color(0xFFFF3333,
                      "[INIT] Rename probe FAIL pid=%ld reaped=%ld status=0x%x exit=%d\n",
                      pid, reaped, status, exit_code);
    }
}

static void init_orphan_cleanup_probe_task(void *arg) {
    (void)arg;
    sched_info_t before, after;

    if (!g_orphan_test_module) {
        kprintf_color(0xFFFFAA44,
                      "[INIT] Orphan cleanup probe SKIP (no orphan-test boot module)\n");
        return;
    }

    initrd_register("/bin/orphan-test", g_orphan_test_module,
                    g_orphan_test_module_size, false);
    kprintf_color(0xFF00FF88,
                  "[INIT] Registered /bin/orphan-test from boot module (%lu bytes)\n",
                  (u64)g_orphan_test_module_size);

    const char *argv[] = { "/bin/orphan-test", NULL };
    const char *envp[] = {
        "PATH=/bin:/usr/local/bin:/opt/yamos/packages:/home/root/bin",
        NULL,
    };

    sched_get_info(&before);

    kprintf_color(0xFF00DDFF, "[INIT] Running orphan cleanup probe: /bin/orphan-test\n");
    i64 pid = elf_spawn_resolved_argv_envp("/bin/orphan-test", 1, argv, envp);
    if (pid < 0) {
        kprintf_color(0xFFFF3333,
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
        kprintf_color(0xFF00FF88,
                      "[INIT] Orphan cleanup probe PASS pid=%ld status=0x%x "
                      "orphans_detached+%lu detached_reaped+%lu\n",
                      pid, status, (u64)d_detach, (u64)d_reap);
    } else {
        kprintf_color(0xFFFF3333,
                      "[INIT] Orphan cleanup probe FAIL pid=%ld reaped=%ld status=0x%x exit=%d "
                      "orphans_detached+%lu detached_reaped+%lu\n",
                      pid, reaped, status, exit_code, (u64)d_detach, (u64)d_reap);
    }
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

/* ---- TLS console credentials (Phase 7 stage C) ---- */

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
}

void init_task(void *arg) {
    (void)arg;
    kprintf_color(0xFF00FF88, "[INIT] PID 1 starting...\n");

    net_tls_psa_late_init();

    /* Initialize virtual consoles */
    vtty_init();
    devfs_init();
    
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

    /* Start autostart services (authd starts first and creates auth_channel + /etc/yamos/shadow) */
    int started = 0;
    for (usize i = 0; i < SERVICE_COUNT; i++) {
        bool want = yam_service_cfg_enabled(g_services[i].name, g_services[i].autostart);
        if (!want) {
            kprintf_color(0xFF888888, "[ SKIP ] %s (disabled in services.conf)\n",
                          g_services[i].name);
            continue;
        }
        task_t *t = sched_spawn(g_services[i].name, service_trampoline, (void *)i, 1);
        if (t) {
            g_services[i].running = true;
            g_service_task_id[i] = t->id;
            started++;
            kprintf_color(0xFF00FF88, "[  OK  ] Started %s\n", g_services[i].name);
            if (strcmp(g_services[i].name, "authd") == 0) {
                for (u32 w = 0; w < 400; w++) {
                    if (yamgraph_find_node_by_name("auth_channel") != 0) break;
                    task_sleep_ms(10);
                }
            }
        } else {
            kprintf_color(0xFFFF3333, "[ FAIL ] Failed to start %s\n", g_services[i].name);
        }
    }

    if (!yam_accounts_exist()) {
        if (yam_account_set("root", "password", true))
            kprintf_color(0xFFFFAA44,
                          "[ WARN ] accounts: seeded root with the DEFAULT password "
                          "'password' - change it with `passwd`\n");
        else
            kprintf_color(0xFFFF3333, "[ FAIL ] accounts: cannot write %s\n", YAM_CFG_PASSWD);
    } else {
        yam_account_t acct[8];
        int n = yam_account_list(acct, 8);
        kprintf_color(0xFF00FF88, "[  OK  ] accounts: %d user(s) in %s\n", n, YAM_CFG_PASSWD);
    }

    kprintf_color(0xFF00FF88, "[INIT] System ready - %d/%lu services started\n",
                  started, (u64)SERVICE_COUNT);

    /* Idle loop — PID 1 must never exit */
    for (;;) {
        task_sleep_ms(50);
    }
}
