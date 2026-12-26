/* ============================================================================
 * YamOS 1.1 Phase 3 — first-run onboarding state implementation.
 * Pure integer Ring-0 C11 (compiled with -Werror -DYAM_LOCKDEP).
 * ============================================================================ */
#include "onboarding.h"
#include "../../../lib/string.h"
#include "../../../lib/kprintf.h"
#include "../../../fs/vfs.h"

#define ONB_O_RDONLY 0x0000u
#define ONB_O_WRONLY 0x0001u
#define ONB_O_CREAT  0x0040u
#define ONB_O_TRUNC  0x0200u
#define ONB_BUF      1536

extern void devfs_rng_bytes(u8 *out, usize len);

static bool onb_read(const char *path, char *buf, usize cap, usize *len_out) {
    int fd = sys_open(path, ONB_O_RDONLY);
    if (fd < 0) return false;
    isize n = sys_read(fd, buf, cap - 1);
    sys_close(fd);
    if (n < 0) return false;
    buf[n] = 0;
    if (len_out) *len_out = (usize)n;
    return true;
}

static bool onb_write(const char *path, const char *buf, usize len) {
    (void)sys_mkdir("/etc/yamos", 0755);
    int fd = sys_open(path, ONB_O_CREAT | ONB_O_TRUNC | ONB_O_WRONLY);
    if (fd < 0) return false;
    isize n = sys_write(fd, buf, len);
    sys_close(fd);
    return n == (isize)len;
}

static bool onb_parse_bool(const char *v) {
    return v && (v[0] == '1' || strcmp(v, "true") == 0 || strcmp(v, "yes") == 0);
}

static void onb_copy(char *dst, usize cap, const char *src) {
    if (!dst || cap == 0) return;
    if (!src) src = "";
    usize i = 0;
    for (; i + 1 < cap && src[i]; i++) dst[i] = src[i];
    dst[i] = 0;
}

/* ---- Timezone allowlist ------------------------------------------------- */

typedef struct {
    const char *name;
    int offset_min;
} onb_tz_t;

static const onb_tz_t g_tz[] = {
    { "UTC",               0 },
    { "Europe/London",     0 },
    { "Europe/Berlin",    60 },
    { "America/New_York", -300 },
    { "America/Los_Angeles", -480 },
    { "Asia/Dhaka",       360 },
    { "Asia/Kolkata",     330 },
    { "Asia/Tokyo",       540 },
    { "Australia/Sydney", 600 },
};

const char *yam_onboarding_tz_name(const char *tz, int *offset_min) {
    if (!tz || !*tz) return NULL;
    for (usize i = 0; i < sizeof(g_tz) / sizeof(g_tz[0]); i++) {
        if (strcmp(tz, g_tz[i].name) == 0) {
            if (offset_min) *offset_min = g_tz[i].offset_min;
            return g_tz[i].name;
        }
    }
    return NULL;
}

/* ---- Defaults / load / save -------------------------------------------- */

void yam_onboarding_defaults(yam_onboarding_t *s) {
    memset(s, 0, sizeof(*s));
    s->wizard_step = 0;
    onb_copy(s->timezone, sizeof(s->timezone), "UTC");
}

bool yam_onboarding_load(yam_onboarding_t *s) {
    if (!s) return false;
    yam_onboarding_defaults(s);
    static char buf[ONB_BUF];
    usize len = 0;
    if (!onb_read(YAM_ONBOARD_CONF, buf, sizeof(buf), &len)) return false;

    char line[256];
    usize pos = 0;
    for (usize i = 0; i <= len; i++) {
        char c = (i < len) ? buf[i] : '\n';
        if (c == '\r') continue;
        if (c == '\n' || c == 0) {
            line[pos] = 0;
            pos = 0;
            if (line[0] && line[0] != '#') {
                char *eq = strchr(line, '=');
                if (eq) {
                    *eq = 0;
                    const char *k = line;
                    const char *v = eq + 1;
                    if (strcmp(k, "dismissed") == 0) s->dismissed = onb_parse_bool(v);
                    else if (strcmp(k, "wizard_skipped") == 0) s->wizard_skipped = onb_parse_bool(v);
                    else if (strcmp(k, "wizard_completed") == 0) s->wizard_completed = onb_parse_bool(v);
                    else if (strcmp(k, "wizard_step") == 0) {
                        int n = 0;
                        for (const char *p = v; *p >= '0' && *p <= '9'; p++)
                            n = n * 10 + (*p - '0');
                        if (n < 0) n = 0;
                        if (n >= YAM_WIZARD_STEPS) n = YAM_WIZARD_STEPS - 1;
                        s->wizard_step = n;
                    }
                    else if (strcmp(k, "hostname_done") == 0) s->hostname_done = onb_parse_bool(v);
                    else if (strcmp(k, "password_done") == 0) s->password_done = onb_parse_bool(v);
                    else if (strcmp(k, "totp_done") == 0) s->totp_done = onb_parse_bool(v);
                    else if (strcmp(k, "timezone_done") == 0) s->timezone_done = onb_parse_bool(v);
                    else if (strcmp(k, "spid3rweb_done") == 0) s->spid3rweb_done = onb_parse_bool(v);
                    else if (strcmp(k, "docker_done") == 0) s->docker_done = onb_parse_bool(v);
                    else if (strcmp(k, "tunnel") == 0) s->tunnel_enabled = onb_parse_bool(v);
                    else if (strcmp(k, "timezone") == 0) {
                        if (yam_onboarding_tz_name(v, NULL))
                            onb_copy(s->timezone, sizeof(s->timezone), v);
                    }
                    else if (strcmp(k, "docker_endpoint") == 0)
                        onb_copy(s->docker_endpoint, sizeof(s->docker_endpoint), v);
                }
            }
            continue;
        }
        if (pos + 1 < sizeof(line)) line[pos++] = c;
    }
    if (!yam_onboarding_tz_name(s->timezone, NULL))
        onb_copy(s->timezone, sizeof(s->timezone), "UTC");
    return true;
}

bool yam_onboarding_save(const yam_onboarding_t *s) {
    if (!s) return false;
    static char out[ONB_BUF];
    int n = ksnprintf(out, sizeof(out),
        "# YamOS first-run onboarding state (shared by console wizard and /admin)\n"
        "dismissed=%d\n"
        "wizard_skipped=%d\n"
        "wizard_completed=%d\n"
        "wizard_step=%d\n"
        "hostname_done=%d\n"
        "password_done=%d\n"
        "totp_done=%d\n"
        "timezone_done=%d\n"
        "spid3rweb_done=%d\n"
        "docker_done=%d\n"
        "tunnel=%d\n"
        "timezone=%s\n"
        "docker_endpoint=%s\n",
        s->dismissed ? 1 : 0, s->wizard_skipped ? 1 : 0,
        s->wizard_completed ? 1 : 0, s->wizard_step,
        s->hostname_done ? 1 : 0, s->password_done ? 1 : 0,
        s->totp_done ? 1 : 0, s->timezone_done ? 1 : 0,
        s->spid3rweb_done ? 1 : 0, s->docker_done ? 1 : 0,
        s->tunnel_enabled ? 1 : 0,
        s->timezone, s->docker_endpoint);
    if (n <= 0 || (usize)n >= sizeof(out)) return false;
    return onb_write(YAM_ONBOARD_CONF, out, (usize)n);
}

bool yam_onboarding_write_timezone(const char *tz) {
    int off = 0;
    const char *canon = yam_onboarding_tz_name(tz, &off);
    if (!canon) return false;
    char buf[128];
    int n = ksnprintf(buf, sizeof(buf),
                      "# YamOS timezone preference (UTC offset in minutes)\n"
                      "timezone=%s\noffset_min=%d\n", canon, off);
    if (n <= 0 || (usize)n >= sizeof(buf)) return false;
    return onb_write(YAM_ONBOARD_TZ_FILE, buf, (usize)n);
}

/* ---- Opt-in config writers (config only) ------------------------------- */

static bool onb_file_has_enabled(const char *path) {
    static char buf[512];
    usize len = 0;
    if (!onb_read(path, buf, sizeof(buf), &len)) return false;
    char line[96];
    usize pos = 0;
    for (usize i = 0; i <= len; i++) {
        char c = (i < len) ? buf[i] : '\n';
        if (c == '\r') continue;
        if (c == '\n' || c == 0) {
            line[pos] = 0;
            pos = 0;
            if (strcmp(line, "enabled=1") == 0 || strcmp(line, "enabled=true") == 0)
                return true;
            continue;
        }
        if (pos + 1 < sizeof(line)) line[pos++] = c;
    }
    return false;
}

bool yam_onboarding_spid3rweb_enabled(void) {
    return onb_file_has_enabled(YAM_ONBOARD_SPID3RWEB);
}

bool yam_onboarding_tunnel_enabled(void) {
    return onb_file_has_enabled(YAM_ONBOARD_TUNNEL);
}

bool yam_onboarding_spid3rweb_set(bool enabled) {
    char buf[256];
    int n = ksnprintf(buf, sizeof(buf),
        "# YamOS Spid3rWeb option (config only; Phase 4 service starts when enabled)\n"
        "enabled=%d\nchannel=stable\ninstall_from_source=%d\n",
        enabled ? 1 : 0, enabled ? 1 : 0);
    if (n <= 0 || (usize)n >= sizeof(buf)) return false;
    return onb_write(YAM_ONBOARD_SPID3RWEB, buf, (usize)n);
}

bool yam_onboarding_tunnel_set(bool enabled) {
    char buf[192];
    int n = ksnprintf(buf, sizeof(buf),
        "# YamOS YamTunnel opt-in (default off; no listener unless enabled)\n"
        "enabled=%d\nmode=outbound\n", enabled ? 1 : 0);
    if (n <= 0 || (usize)n >= sizeof(buf)) return false;
    return onb_write(YAM_ONBOARD_TUNNEL, buf, (usize)n);
}

bool yam_onboarding_write_connectors(const char *docker_endpoint) {
    char buf[512];
    int n = ksnprintf(buf, sizeof(buf),
        "# YamOS external connector walkthrough config (services are\n"
        "# disabled by default: listen=0 and nothing is started from this file).\n"
        "docker_endpoint=%s\n"
        "docker_listen=0\n",
        (docker_endpoint && docker_endpoint[0]) ? docker_endpoint : "-");
    if (n <= 0 || (usize)n >= sizeof(buf)) return false;
    return onb_write(YAM_ONBOARD_CONNECTORS, buf, (usize)n);
}

/* ---- CSPRNG hex + base32 ----------------------------------------------- */

void yam_onboarding_random_hex(char *out, usize nbytes) {
    static const char hx[] = "0123456789abcdef";
    u8 raw[32];
    if (nbytes > sizeof(raw)) nbytes = sizeof(raw);
    devfs_rng_bytes(raw, nbytes);
    for (usize i = 0; i < nbytes; i++) {
        out[i * 2] = hx[(raw[i] >> 4) & 0xF];
        out[i * 2 + 1] = hx[raw[i] & 0xF];
    }
    out[nbytes * 2] = 0;
}

static int onb_hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

void yam_onboarding_base32_from_hex(const char *hex, char *out, usize cap) {
    static const char b32[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    if (!out || cap == 0) return;
    out[0] = 0;
    if (!hex) return;
    u8 bytes[32];
    usize nb = 0;
    for (const char *p = hex; p[0] && p[1] && nb < sizeof(bytes); p += 2) {
        int h1 = onb_hexval(p[0]), h2 = onb_hexval(p[1]);
        if (h1 < 0 || h2 < 0) break;
        bytes[nb++] = (u8)((h1 << 4) | h2);
    }
    usize o = 0;
    u32 acc = 0;
    int bits = 0;
    for (usize i = 0; i < nb; i++) {
        acc = (acc << 8) | bytes[i];
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            if (o + 1 < cap) out[o++] = b32[(acc >> bits) & 31u];
        }
    }
    if (bits > 0 && o + 1 < cap) out[o++] = b32[(acc << (5 - bits)) & 31u];
    out[o] = 0;
}

/* ---- Checklist metadata ------------------------------------------------- */

typedef struct {
    const char *id;
    const char *title;
    const char *desc;
    const char *href;
} onb_step_t;

static const onb_step_t g_steps[YAM_ONBOARD_STEPS] = {
    { "hostname",  "Set a hostname",
      "Give this machine a clear name on your network.",
      "/admin/onboarding?step=hostname" },
    { "password",  "Secure the admin account",
      "Replace the installer password with your own (min 8 characters).",
      "/admin/onboarding?step=password" },
    { "totp",      "Enroll two-factor authentication",
      "Add a TOTP authenticator app (RFC 6238) to the admin login.",
      "/admin/onboarding?step=totp" },
    { "timezone",  "Choose a timezone",
      "Set the local timezone preference for logs and schedules.",
      "/admin/onboarding?step=timezone" },
    { "spid3rweb", "Set up Spid3rWeb",
      "One-click opt-in config for Spid3rWeb (no listener until enabled).",
      "/admin/onboarding?step=spid3rweb" },
    { "docker",    "Connect Docker",
      "Walk through the Docker endpoint allowlist; stored disabled until opted in.",
      "/admin/onboarding?step=docker" },
};

static const onb_step_t *onb_find_step(const char *id) {
    if (!id) return NULL;
    for (int i = 0; i < YAM_ONBOARD_STEPS; i++) {
        if (strcmp(g_steps[i].id, id) == 0) return &g_steps[i];
    }
    return NULL;
}

const char *yam_onboarding_step_id(int index) {
    if (index < 0 || index >= YAM_ONBOARD_STEPS) return NULL;
    return g_steps[index].id;
}

const char *yam_onboarding_step_title(const char *id) {
    const onb_step_t *s = onb_find_step(id);
    return s ? s->title : "";
}

const char *yam_onboarding_step_desc(const char *id) {
    const onb_step_t *s = onb_find_step(id);
    return s ? s->desc : "";
}

const char *yam_onboarding_step_href(const char *id) {
    const onb_step_t *s = onb_find_step(id);
    return s ? s->href : "";
}

bool yam_onboarding_step_valid(const char *id) {
    return onb_find_step(id) != NULL;
}

bool yam_onboarding_step_done(const yam_onboarding_t *s, const char *id) {
    if (!s || !id) return false;
    if (strcmp(id, "hostname") == 0) return s->hostname_done;
    if (strcmp(id, "password") == 0) return s->password_done;
    if (strcmp(id, "totp") == 0) return s->totp_done;
    if (strcmp(id, "timezone") == 0) return s->timezone_done;
    if (strcmp(id, "spid3rweb") == 0) return s->spid3rweb_done || yam_onboarding_spid3rweb_enabled();
    if (strcmp(id, "docker") == 0) return s->docker_done;
    return false;
}

const char *yam_onboarding_wizard_id(int index) {
    static const char *wiz[YAM_WIZARD_STEPS] = {
        "hostname", "password", "totp", "timezone", "options"
    };
    if (index < 0 || index >= YAM_WIZARD_STEPS) return NULL;
    return wiz[index];
}
