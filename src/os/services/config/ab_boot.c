/* ============================================================================
 * YamOS — Atomic YamFS A/B Boot Environments & Health Rollback
 * Persists A/B state in /etc/yamos/ab_boot.conf and uses YamFS CoW snapshots
 * so failed updates roll back cleanly to the last confirmed slot.
 * ============================================================================ */
#include "ab_boot.h"
#include <nexus/errno.h>
#include "../../../fs/vfs.h"
#include "../../../lib/kprintf.h"
#include "../../../lib/klog.h"
#include "../../../lib/string.h"
#include "../../../security/audit.h"

#define AB_STATE_PATH "/etc/yamos/ab_boot.conf"

static yam_boot_arg_t g_boot_state;
static bool g_boot_loaded = false;

static void ab_set_defaults(void) {
    memset(&g_boot_state, 0, sizeof(g_boot_state));
    g_boot_state.active_slot   = 'A';
    g_boot_state.try_slot      = 0;
    g_boot_state.confirmed     = 1;
    g_boot_state.health_fail   = 0;
    g_boot_state.boot_attempts = 0;
    g_boot_state.max_attempts  = 2;
    g_boot_state.rollback_count = 0;
    strncpy(g_boot_state.volume, "/mnt/yamfs", sizeof(g_boot_state.volume) - 1);
    strncpy(g_boot_state.snap_a, "ab_slot_a", sizeof(g_boot_state.snap_a) - 1);
    strncpy(g_boot_state.snap_b, "ab_slot_b", sizeof(g_boot_state.snap_b) - 1);
    strncpy(g_boot_state.version, "1.0.0-A", sizeof(g_boot_state.version) - 1);
    strncpy(g_boot_state.last_event, "boot_ok_A", sizeof(g_boot_state.last_event) - 1);
}

static u32 ab_parse_u32(const char *s, u32 dflt) {
    if (!s || !*s) return dflt;
    u32 v = 0;
    bool any = false;
    while (*s >= '0' && *s <= '9') {
        v = v * 10u + (u32)(*s - '0');
        any = true;
        s++;
    }
    return any ? v : dflt;
}

static void ab_write_path(const char *path, const char *buf, usize len) {
    int fd = sys_open(path, 0x40 | 0x200 | 0x2);
    if (fd >= 0) {
        (void)sys_write(fd, buf, len);
        (void)sys_fsync(fd);
        sys_close(fd);
    }
}

static void ab_save(void) {
    char buf[512];
    ksnprintf(buf, sizeof(buf),
              "active_slot=%c\ntry_slot=%c\nconfirmed=%u\nhealth_fail=%u\n"
              "boot_attempts=%u\nmax_attempts=%u\nrollback_count=%u\n"
              "volume=%s\nsnap_a=%s\nsnap_b=%s\nversion=%s\nlast_event=%s\n",
              g_boot_state.active_slot ? g_boot_state.active_slot : 'A',
              g_boot_state.try_slot ? g_boot_state.try_slot : '-',
              (unsigned)g_boot_state.confirmed,
              (unsigned)g_boot_state.health_fail,
              (unsigned)g_boot_state.boot_attempts,
              (unsigned)g_boot_state.max_attempts,
              (unsigned)g_boot_state.rollback_count,
              g_boot_state.volume,
              g_boot_state.snap_a,
              g_boot_state.snap_b,
              g_boot_state.version,
              g_boot_state.last_event);
    usize blen = strlen(buf);
    ab_write_path(AB_STATE_PATH, buf, blen);

    yam_stat_t yst;
    if (sys_stat("/mnt/yamfs", &yst) == 0) {
        (void)sys_mkdir("/mnt/yamfs/etc", 0755);
        (void)sys_mkdir("/mnt/yamfs/etc/yamos", 0755);
        ab_write_path("/mnt/yamfs/etc/yamos/ab_boot.conf", buf, blen);
    }
}

static void ab_load(void) {
    ab_set_defaults();
    int fd = sys_open(AB_STATE_PATH, 0);
    if (fd < 0) {
        ab_save();
        g_boot_loaded = true;
        return;
    }
    char buf[512];
    isize n = sys_read(fd, buf, sizeof(buf) - 1);
    sys_close(fd);
    if (n <= 0) {
        g_boot_loaded = true;
        return;
    }
    buf[n] = '\0';
    char *p = buf;
    while (*p) {
        char *eol = p;
        while (*eol && *eol != '\n' && *eol != '\r') eol++;
        if (*eol) *eol++ = '\0';
        char *eq = p;
        while (*eq && *eq != '=') eq++;
        if (*eq == '=') {
            *eq++ = '\0';
            if (strcmp(p, "active_slot") == 0 && (*eq == 'A' || *eq == 'B')) g_boot_state.active_slot = *eq;
            else if (strcmp(p, "try_slot") == 0) g_boot_state.try_slot = (*eq == 'A' || *eq == 'B') ? *eq : 0;
            else if (strcmp(p, "confirmed") == 0) g_boot_state.confirmed = (u8)ab_parse_u32(eq, 1);
            else if (strcmp(p, "health_fail") == 0) g_boot_state.health_fail = (u8)ab_parse_u32(eq, 0);
            else if (strcmp(p, "boot_attempts") == 0) g_boot_state.boot_attempts = ab_parse_u32(eq, 0);
            else if (strcmp(p, "max_attempts") == 0) g_boot_state.max_attempts = ab_parse_u32(eq, 2);
            else if (strcmp(p, "rollback_count") == 0) g_boot_state.rollback_count = ab_parse_u32(eq, 0);
            else if (strcmp(p, "volume") == 0 && *eq) strncpy(g_boot_state.volume, eq, sizeof(g_boot_state.volume) - 1);
            else if (strcmp(p, "snap_a") == 0 && *eq) strncpy(g_boot_state.snap_a, eq, sizeof(g_boot_state.snap_a) - 1);
            else if (strcmp(p, "snap_b") == 0 && *eq) strncpy(g_boot_state.snap_b, eq, sizeof(g_boot_state.snap_b) - 1);
            else if (strcmp(p, "version") == 0 && *eq) strncpy(g_boot_state.version, eq, sizeof(g_boot_state.version) - 1);
            else if (strcmp(p, "last_event") == 0 && *eq) strncpy(g_boot_state.last_event, eq, sizeof(g_boot_state.last_event) - 1);
        }
        p = eol;
        while (*p == '\n' || *p == '\r') p++;
    }
    g_boot_loaded = true;
}

static void ab_do_yamfs_rollback(void) {
    char prev_slot = (g_boot_state.active_slot == 'B') ? 'A' : 'B';
    const char *snap = (prev_slot == 'A') ? g_boot_state.snap_a : g_boot_state.snap_b;
    yamfs_ctl_arg_t yctl;
    memset(&yctl, 0, sizeof(yctl));
    strncpy(yctl.volume, g_boot_state.volume[0] ? g_boot_state.volume : "/mnt/yamfs", sizeof(yctl.volume) - 1);
    strncpy(yctl.name, snap, sizeof(yctl.name) - 1);
    i64 rc = sys_yamfs_ctl(YAMFS_CTL_SNAP_ROLLBACK, &yctl, NULL, 0);
    g_boot_state.active_slot = prev_slot;
    g_boot_state.try_slot = 0;
    g_boot_state.confirmed = 1;
    g_boot_state.health_fail = 0;
    g_boot_state.boot_attempts = 0;
    g_boot_state.rollback_count++;
    ksnprintf(g_boot_state.last_event, sizeof(g_boot_state.last_event),
              "rollback_to_%c_rc=%ld", prev_slot, (long)rc);
    ab_save();
    kprintf_color(0xFFFFAA33, "[AB-BOOT] Automated rollback to slot %c (snap=%s rc=%ld)\n",
                  prev_slot, snap, (long)rc);
    audit_log("AB_BOOT_ROLLBACK", 1, 0, g_boot_state.last_event);
}

static void ab_evaluate_boot_health(void) {
    if (!g_boot_loaded) ab_load();
    if (g_boot_state.try_slot && !g_boot_state.confirmed) {
        g_boot_state.boot_attempts++;
        if (g_boot_state.health_fail ||
            g_boot_state.boot_attempts > g_boot_state.max_attempts) {
            ab_do_yamfs_rollback();
        } else {
            ksnprintf(g_boot_state.last_event, sizeof(g_boot_state.last_event),
                      "trial_boot_%c_attempt_%u", g_boot_state.try_slot,
                      (unsigned)g_boot_state.boot_attempts);
            ab_save();
        }
    }
}

void yam_ab_boot_init(void) {
    ab_load();
    ab_evaluate_boot_health();
}

i64 yam_ab_boot_ctl(u32 op, yam_boot_arg_t *arg) {
    if (!g_boot_loaded) ab_load();

    if (op == YAM_BOOT_OP_STATUS) {
        if (arg) *arg = g_boot_state;
        return 0;
    }

    if (op == YAM_BOOT_OP_CHECK_BOOT) {
        ab_evaluate_boot_health();
        if (arg) *arg = g_boot_state;
        return 0;
    }

    if (op == YAM_BOOT_OP_STAGE) {
        char cur_slot = g_boot_state.active_slot ? g_boot_state.active_slot : 'A';
        char nxt_slot = (cur_slot == 'A') ? 'B' : 'A';
        const char *cur_snap = (cur_slot == 'A') ? g_boot_state.snap_a : g_boot_state.snap_b;
        const char *vol = (arg && arg->volume[0]) ? arg->volume :
                          (g_boot_state.volume[0] ? g_boot_state.volume : "/mnt/yamfs");
        strncpy(g_boot_state.volume, vol, sizeof(g_boot_state.volume) - 1);

        yamfs_ctl_arg_t yctl;
        memset(&yctl, 0, sizeof(yctl));
        strncpy(yctl.volume, vol, sizeof(yctl.volume) - 1);
        strncpy(yctl.name, cur_snap, sizeof(yctl.name) - 1);
        /* Refresh clean rollback baseline snapshot on current slot before switching */
        (void)sys_yamfs_ctl(YAMFS_CTL_SNAP_CREATE, &yctl, NULL, 0);

        g_boot_state.active_slot = nxt_slot;
        g_boot_state.try_slot = nxt_slot;
        g_boot_state.confirmed = 0;
        g_boot_state.health_fail = 0;
        g_boot_state.boot_attempts = 0;
        if (arg && arg->version[0]) {
            strncpy(g_boot_state.version, arg->version, sizeof(g_boot_state.version) - 1);
        }
        ksnprintf(g_boot_state.last_event, sizeof(g_boot_state.last_event),
                  "staged_slot_%c", nxt_slot);
        ab_save();
        if (arg) *arg = g_boot_state;
        return 0;
    }

    if (op == YAM_BOOT_OP_CONFIRM) {
        g_boot_state.try_slot = 0;
        g_boot_state.confirmed = 1;
        g_boot_state.health_fail = 0;
        g_boot_state.boot_attempts = 0;
        ksnprintf(g_boot_state.last_event, sizeof(g_boot_state.last_event),
                  "confirmed_%c", g_boot_state.active_slot);
        ab_save();
        if (arg) *arg = g_boot_state;
        return 0;
    }

    if (op == YAM_BOOT_OP_FAIL_NEXT) {
        g_boot_state.health_fail = 1;
        if (!g_boot_state.try_slot) g_boot_state.try_slot = g_boot_state.active_slot;
        g_boot_state.confirmed = 0;
        strncpy(g_boot_state.last_event, "health_fail_armed", sizeof(g_boot_state.last_event) - 1);
        ab_save();
        if (arg) *arg = g_boot_state;
        return 0;
    }

    if (op == YAM_BOOT_OP_ROLLBACK) {
        ab_do_yamfs_rollback();
        if (arg) *arg = g_boot_state;
        return 0;
    }

    return -EOPNOTSUPP;
}
