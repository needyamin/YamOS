/* ============================================================================
 * YamOS — /bin/yaminstall: disk installer (TUI + answer file)
 *
 * Two front-ends over one install engine:
 *   yaminstall --answer <file>   unattended install from a key=value file
 *   yaminstall --tui             full-screen ANSI TUI (keys via /dev/tty0
 *                                through SYS_INSTALLER_CTL TTY_GETC)
 *   yaminstall --print-plan <f>  parse + validate an answer file only
 *   yaminstall --version
 *
 * What an install actually does (all real disk I/O, no simulation):
 *   1. selects a writable block device and validates it is large enough;
 *   2. writes a protective MBR + CRC32-verified GPT with three partitions:
 *        p1 EFI System Partition (FAT32, default 96 MiB)
 *        p2 BIOS Boot Partition (1 MiB, holds the Limine stage-2 halves)
 *        p3 YamFS data volume (rest of disk, optional ChaCha20-Poly1305
 *           volume encryption with a passphrase-derived key);
 *   3. installs the Limine BIOS boot code from the embedded limine-bios-hdd
 *      image (stage 1 boot sector + split stage 2 in p2, partition table and
 *      timestamp preserved) and deploys BOOTX64.EFI + limine.conf to the ESP
 *      for UEFI;
 *   4. formats the ESP with FAT32 (FatFs f_mkfs) and copies the signed boot
 *      payload (kernel, modules, manifest, Limine runtime/config) from the
 *      install media into it;
 *   5. formats p3 as YamFS, writes hostname / network / services.conf /
 *      install.conf, provisions the Argon2id admin account through authd
 *      (SYS_INSTALLER_CTL SET_ACCOUNT) and copies the resulting shadow/passwd
 *      onto the target volume;
 *   6. flushes the device and prints `INSTALL PASS ...`.
 * ============================================================================ */
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdint.h>
#include "../../os/lib/libyam/syscall.h"
#include "../../crypto/ed25519.h"
#include "../../../limine-git/limine-bios-hdd.h"

#define YAMOS_INSTALLER_VERSION "1.1.0"
#define BLK_KIND_RAM            4u
#define ZRAM_AUTO               0xFFFFFFFFu

/* ---- ABI helpers ------------------------------------------------------- */

static i64 inst_ctl(u32 op, yam_installer_ctl_arg_t *a, void *extra, usize len) {
    return (i64)syscall4(SYS_INSTALLER_CTL, (u64)op, (u64)(usize)a,
                         (u64)(usize)extra, (u64)len);
}

static void sleep_ms(u32 ms) { (void)syscall1(SYS_SLEEPMS, (u64)ms); }

static int get_sysinfo(yam_installer_sysinfo_t *out) {
    yam_installer_ctl_arg_t a;
    memset(&a, 0, sizeof(a));
    memset(out, 0, sizeof(*out));
    return (int)inst_ctl(YAM_INSTALLER_OP_SYSINFO, &a, out, sizeof(*out));
}

static int set_admin_sshkey(const char *user, const char *pubkey_hex) {
    yam_installer_ctl_arg_t a;
    memset(&a, 0, sizeof(a));
    strncpy(a.name, user, sizeof(a.name) - 1);
    return (int)inst_ctl(YAM_INSTALLER_OP_SET_SSHKEY, &a, (void *)pubkey_hex,
                         strlen(pubkey_hex));
}

static void installer_reboot(void) {
    yam_installer_ctl_arg_t a;
    memset(&a, 0, sizeof(a));
    (void)inst_ctl(YAM_INSTALLER_OP_REBOOT, &a, NULL, 0);
}

static void installer_poweroff(void) {
    yam_installer_ctl_arg_t a;
    memset(&a, 0, sizeof(a));
    (void)inst_ctl(YAM_INSTALLER_OP_POWEROFF, &a, NULL, 0);
}

static const char *disk_kind_label(u32 kind) {
    switch (kind) {
    case 1: return "NVMe";
    case 2: return "VirtIO";
    case 3: return "SCSI";
    case 4: return "RAM";
    case 5: return "AHCI";
    case 6: return "USB";
    case 7: return "SAS";
    case 8: return "RAID";
    case 9: return "NVMe-TCP";
    default: return "Disk";
    }
}

static int blk_read(const char *dev, u64 lba, u64 count, void *buf) {
    yam_installer_ctl_arg_t a;
    memset(&a, 0, sizeof(a));
    strncpy(a.dev, dev, sizeof(a.dev) - 1);
    a.lba = lba;
    a.count = count;
    return (int)inst_ctl(YAM_INSTALLER_OP_BLK_READ, &a, buf,
                         (usize)count * 512u);
}

static int blk_write(const char *dev, u64 lba, u64 count, const void *buf) {
    yam_installer_ctl_arg_t a;
    memset(&a, 0, sizeof(a));
    strncpy(a.dev, dev, sizeof(a.dev) - 1);
    a.lba = lba;
    a.count = count;
    return (int)inst_ctl(YAM_INSTALLER_OP_BLK_WRITE, &a, (void *)buf,
                         (usize)count * 512u);
}

static int blk_flush(const char *dev) {
    yam_installer_ctl_arg_t a;
    memset(&a, 0, sizeof(a));
    strncpy(a.dev, dev, sizeof(a.dev) - 1);
    return (int)inst_ctl(YAM_INSTALLER_OP_BLK_FLUSH, &a, NULL, 0);
}

static int list_disks(yam_installer_disk_t *out, int max) {
    int n = 0;
    for (int i = 0; i < max; i++) {
        yam_installer_ctl_arg_t a;
        memset(&a, 0, sizeof(a));
        a.index = (u32)i;
        yam_installer_disk_t d;
        memset(&d, 0, sizeof(d));
        if (inst_ctl(YAM_INSTALLER_OP_DISKS, &a, &d, sizeof(d)) != 0)
            break;
        out[n++] = d;
    }
    return n;
}

static int list_install_disks(yam_installer_disk_t *out, int max) {
    yam_installer_disk_t all[32];
    int total = list_disks(all, 32);
    int n = 0;
    for (int i = 0; i < total && n < max; i++) {
        if (all[i].kind == BLK_KIND_RAM) continue;
        out[n++] = all[i];
    }
    return n;
}

static int mkfs_part(const char *dev, u64 lba, u64 sectors, const char *mp,
                     int fat32, int encrypt, const char *pass) {
    yam_installer_ctl_arg_t a;
    memset(&a, 0, sizeof(a));
    strncpy(a.dev, dev, sizeof(a.dev) - 1);
    strncpy(a.name, mp, sizeof(a.name) - 1);
    if (pass) strncpy(a.name2, pass, sizeof(a.name2) - 1);
    a.lba = lba;
    a.count = sectors;
    a.flags = encrypt ? 1u : 0u;
    return (int)inst_ctl(fat32 ? YAM_INSTALLER_OP_FAT32_MKFS
                               : YAM_INSTALLER_OP_YAMFS_MKFS, &a, NULL, 0);
}

static int unmount_mp(const char *mp) {
    yam_installer_ctl_arg_t a;
    memset(&a, 0, sizeof(a));
    strncpy(a.name, mp, sizeof(a.name) - 1);
    return (int)inst_ctl(YAM_INSTALLER_OP_UNMOUNT, &a, NULL, 0);
}

static int set_admin_account(const char *user, const char *pass) {
    yam_installer_ctl_arg_t a;
    memset(&a, 0, sizeof(a));
    strncpy(a.name, user, sizeof(a.name) - 1);
    strncpy(a.name2, pass, sizeof(a.name2) - 1);
    return (int)inst_ctl(YAM_INSTALLER_OP_SET_ACCOUNT, &a, NULL, 0);
}

static int read_secret(const char *path, char *buf, usize cap) {
    yam_installer_ctl_arg_t a;
    memset(&a, 0, sizeof(a));
    strncpy(a.name, path, sizeof(a.name) - 1);
    i64 rc = inst_ctl(YAM_INSTALLER_OP_READ_SECRET, &a, buf, cap);
    if (rc != 0) return -1;
    return (int)a.out1;
}

static int tty_getc_now(void) {
    yam_installer_ctl_arg_t a;
    memset(&a, 0, sizeof(a));
    if (inst_ctl(YAM_INSTALLER_OP_TTY_GETC, &a, NULL, 0) != 0) return -1;
    if (a.out2 == 0) return -1;
    return (int)(a.out1 & 0xFFu);
}

static int tty_getc_wait(u32 timeout_ms) {
    for (u32 waited = 0; waited <= timeout_ms; waited += 5) {
        int c = tty_getc_now();
        if (c >= 0) return c;
        sleep_ms(5);
    }
    return -1;
}

/* ---- Plan -------------------------------------------------------------- */

typedef struct {
    char disk[32];
    char hostname[64];
    char admin_user[32];
    char admin_password[64];
    char net_mode[16];       /* dhcp | static */
    char net_addr[32];       /* a.b.c.d/prefix */
    char net_gw[32];
    char net_dns[32];
    char profiles[64];       /* comma-separated: base,web,db,ops */
    int  encrypt;            /* default ON */
    char vol_pass[64];
    u32  esp_mib;
    u32  swap_mib;           /* optional GPT swap partition in MiB (0 = none) */
    u32  yamfs_mib;          /* optional YamFS size cap in MiB (0 = remaining) */
    u32  zram_mib;           /* ZRAM_AUTO or 0..256 MiB */
    char memory_profile[24]; /* balanced | low-ram | server | database */
    char timezone[40];       /* IANA timezone name */
    int  timezone_explicit;
    int  ssh_enabled;        /* yamssh autostart (default ON) */
    char ssh_pubkey[128];    /* optional 64-hex Ed25519 public key */
    char cloud_init[16];     /* off | auto | nocloud | ec2 | gce */
    int  force;
    int  spid3rweb;          /* opt-in "Install Spid3rWeb", default ON */
    int  remote_tunnel;      /* opt-in "Remote tunnel", default OFF */
    /* zero-touch signed provisioning */
    char fleet_url[128];
    char fleet_org[48];
    char fleet_tenant[48];
    char fleet_region[48];
    int  tpm_enroll;
    int  zero_root_password;
    char answer_sig[160];
} install_plan_t;

typedef struct {
    const char *name;
    int offset_min;
} tz_entry_t;

static const tz_entry_t g_timezones[] = {
    { "UTC",                   0 },
    { "Europe/London",         0 },
    { "Europe/Berlin",        60 },
    { "America/New_York",   -300 },
    { "America/Los_Angeles",-480 },
    { "Asia/Dhaka",          360 },
    { "Asia/Kolkata",        330 },
    { "Asia/Tokyo",          540 },
    { "Australia/Sydney",    600 },
};
#define TZ_COUNT ((int)(sizeof(g_timezones) / sizeof(g_timezones[0])))

static int tz_lookup(const char *tz, int *offset_min) {
    if (!tz || !*tz) return -1;
    for (int i = 0; i < TZ_COUNT; i++) {
        if (strcmp(tz, g_timezones[i].name) == 0) {
            if (offset_min) *offset_min = g_timezones[i].offset_min;
            return i;
        }
    }
    return -1;
}

static const char *g_mem_profiles[] = { "balanced", "low-ram", "server", "database" };
#define MEM_PROFILE_COUNT 4

static u32 mem_profile_swappiness(const char *prof) {
    if (strcmp(prof, "low-ram") == 0) return 80u;
    if (strcmp(prof, "server") == 0) return 30u;
    if (strcmp(prof, "database") == 0) return 10u;
    return 60u;
}

static int valid_mem_profile(const char *prof) {
    for (int i = 0; i < MEM_PROFILE_COUNT; i++)
        if (strcmp(prof, g_mem_profiles[i]) == 0) return 1;
    return 0;
}

static const char *g_cloud_modes[] = { "off", "auto", "nocloud", "ec2", "gce" };
#define CLOUD_MODE_COUNT 5

static int valid_cloud_mode(const char *m) {
    for (int i = 0; i < CLOUD_MODE_COUNT; i++)
        if (strcmp(m, g_cloud_modes[i]) == 0) return 1;
    return 0;
}

static int valid_hex_str(const char *s, usize exact_len) {
    if (!s || strlen(s) != exact_len) return 0;
    for (usize i = 0; i < exact_len; i++) {
        char c = s[i];
        int ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                 (c >= 'A' && c <= 'F');
        if (!ok) return 0;
    }
    return 1;
}

static void plan_defaults(install_plan_t *p) {
    memset(p, 0, sizeof(*p));
    strcpy(p->hostname, "yamos");
    strcpy(p->admin_user, "admin");
    strcpy(p->net_mode, "dhcp");
    strcpy(p->profiles, "base");
    p->esp_mib = 96;
    p->swap_mib = 0;
    p->yamfs_mib = 0;
    p->zram_mib = ZRAM_AUTO;
    strcpy(p->memory_profile, "balanced");
    strcpy(p->timezone, "UTC");
    p->timezone_explicit = 0;
    p->ssh_enabled = 1;
    strcpy(p->cloud_init, "off");
    /* safe defaults: encryption on, Spid3rWeb opt-in on,
     * remote tunnel strictly off (it is the only option that opens a path in). */
    p->encrypt = 1;
    p->spid3rweb = 1;
    p->remote_tunnel = 0;
}

static int parse_yesno(const char *v, int *out) {
    if (strcmp(v, "yes") == 0 || strcmp(v, "1") == 0 || strcmp(v, "true") == 0 ||
        strcmp(v, "on") == 0) {
        *out = 1;
        return 0;
    }
    if (strcmp(v, "no") == 0 || strcmp(v, "0") == 0 || strcmp(v, "false") == 0 ||
        strcmp(v, "off") == 0) {
        *out = 0;
        return 0;
    }
    return -1;
}

static void trim(char *s) {
    usize n = strlen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r' ||
                     s[n - 1] == '\n'))
        s[--n] = 0;
    usize i = 0;
    while (s[i] == ' ' || s[i] == '\t') i++;
    if (i > 0) memmove(s, s + i, strlen(s + i) + 1);
}

static int parse_uint(const char *s, u32 *out) {
    if (!s || !*s) return -1;
    u32 v = 0;
    for (const char *p = s; *p; p++) {
        if (*p < '0' || *p > '9') return -1;
        v = v * 10u + (u32)(*p - '0');
        if (v > 1000000u) return -1;
    }
    *out = v;
    return 0;
}

static int str_valid_token(const char *s, int allow_dot) {
    if (!s || !*s) return 0;
    for (const char *p = s; *p; p++) {
        char c = *p;
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '-' || c == '_' ||
                 (allow_dot && c == '.');
        if (!ok) return 0;
    }
    return 1;
}

static int profile_has(const install_plan_t *p, const char *name) {
    const char *s = p->profiles;
    usize nl = strlen(name);
    while (*s) {
        const char *e = s;
        while (*e && *e != ',') e++;
        if ((usize)(e - s) == nl && memcmp(s, name, nl) == 0) return 1;
        if (!*e) break;
        s = e + 1;
    }
    return 0;
}

/* Parse answer file text (in place). Returns 0 or -1 with err filled. */
static int parse_answer_text(char *text, install_plan_t *p, char *err, usize errcap) {
    plan_defaults(p);
    char *line = text;
    while (line && *line) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = 0;
        char buf[256];
        strncpy(buf, line, sizeof(buf) - 1);
        buf[sizeof(buf) - 1] = 0;
        trim(buf);
        line = nl ? nl + 1 : NULL;
        if (!buf[0] || buf[0] == '#') continue;
        char *eq = strchr(buf, '=');
        if (!eq) {
            snprintf(err, errcap, "bad line: %s", buf);
            return -1;
        }
        *eq = 0;
        char *k = buf;
        char *v = eq + 1;
        trim(k);
        trim(v);
        if (strcmp(k, "disk") == 0) {
            strncpy(p->disk, v, sizeof(p->disk) - 1);
        } else if (strcmp(k, "hostname") == 0) {
            strncpy(p->hostname, v, sizeof(p->hostname) - 1);
        } else if (strcmp(k, "admin_user") == 0) {
            strncpy(p->admin_user, v, sizeof(p->admin_user) - 1);
        } else if (strcmp(k, "admin_password") == 0) {
            strncpy(p->admin_password, v, sizeof(p->admin_password) - 1);
        } else if (strcmp(k, "network") == 0) {
            strncpy(p->net_mode, v, sizeof(p->net_mode) - 1);
        } else if (strcmp(k, "address") == 0) {
            strncpy(p->net_addr, v, sizeof(p->net_addr) - 1);
        } else if (strcmp(k, "gateway") == 0) {
            strncpy(p->net_gw, v, sizeof(p->net_gw) - 1);
        } else if (strcmp(k, "dns") == 0) {
            strncpy(p->net_dns, v, sizeof(p->net_dns) - 1);
        } else if (strcmp(k, "profiles") == 0) {
            strncpy(p->profiles, v, sizeof(p->profiles) - 1);
        } else if (strcmp(k, "encrypt") == 0) {
            if (parse_yesno(v, &p->encrypt) != 0) {
                snprintf(err, errcap, "encrypt must be yes or no");
                return -1;
            }
        } else if (strcmp(k, "volume_passphrase") == 0) {
            strncpy(p->vol_pass, v, sizeof(p->vol_pass) - 1);
        } else if (strcmp(k, "spid3rweb") == 0) {
            if (parse_yesno(v, &p->spid3rweb) != 0) {
                snprintf(err, errcap, "spid3rweb must be yes or no");
                return -1;
            }
        } else if (strcmp(k, "remote_tunnel") == 0) {
            if (parse_yesno(v, &p->remote_tunnel) != 0) {
                snprintf(err, errcap, "remote_tunnel must be yes or no");
                return -1;
            }
        } else if (strcmp(k, "esp_mib") == 0) {
            u32 v32 = 0;
            if (parse_uint(v, &v32) != 0) {
                snprintf(err, errcap, "esp_mib is not a number");
                return -1;
            }
            p->esp_mib = v32;
        } else if (strcmp(k, "swap_mib") == 0) {
            u32 v32 = 0;
            if (parse_uint(v, &v32) != 0) {
                snprintf(err, errcap, "swap_mib is not a number");
                return -1;
            }
            p->swap_mib = v32;
        } else if (strcmp(k, "yamfs_mib") == 0) {
            u32 v32 = 0;
            if (parse_uint(v, &v32) != 0) {
                snprintf(err, errcap, "yamfs_mib is not a number");
                return -1;
            }
            p->yamfs_mib = v32;
        } else if (strcmp(k, "zram_mib") == 0) {
            if (strcmp(v, "auto") == 0) {
                p->zram_mib = ZRAM_AUTO;
            } else {
                u32 v32 = 0;
                if (parse_uint(v, &v32) != 0) {
                    snprintf(err, errcap, "zram_mib must be auto or 0..256");
                    return -1;
                }
                p->zram_mib = v32;
            }
        } else if (strcmp(k, "memory_profile") == 0) {
            strncpy(p->memory_profile, v, sizeof(p->memory_profile) - 1);
        } else if (strcmp(k, "timezone") == 0) {
            strncpy(p->timezone, v, sizeof(p->timezone) - 1);
            p->timezone_explicit = 1;
        } else if (strcmp(k, "ssh_enabled") == 0) {
            if (parse_yesno(v, &p->ssh_enabled) != 0) {
                snprintf(err, errcap, "ssh_enabled must be yes or no");
                return -1;
            }
        } else if (strcmp(k, "ssh_pubkey") == 0) {
            strncpy(p->ssh_pubkey, v, sizeof(p->ssh_pubkey) - 1);
        } else if (strcmp(k, "cloud_init") == 0) {
            strncpy(p->cloud_init, v, sizeof(p->cloud_init) - 1);
        } else if (strcmp(k, "force") == 0) {
            p->force = (strcmp(v, "yes") == 0 || strcmp(v, "1") == 0) ? 1 : 0;
        } else if (strcmp(k, "fleet_url") == 0) {
            strncpy(p->fleet_url, v, sizeof(p->fleet_url) - 1);
        } else if (strcmp(k, "fleet_org") == 0) {
            strncpy(p->fleet_org, v, sizeof(p->fleet_org) - 1);
        } else if (strcmp(k, "fleet_tenant") == 0) {
            strncpy(p->fleet_tenant, v, sizeof(p->fleet_tenant) - 1);
        } else if (strcmp(k, "fleet_region") == 0) {
            strncpy(p->fleet_region, v, sizeof(p->fleet_region) - 1);
        } else if (strcmp(k, "tpm_enroll") == 0) {
            if (parse_yesno(v, &p->tpm_enroll) != 0) { snprintf(err, errcap, "tpm_enroll must be yes/no/1/0"); return -1; }
        } else if (strcmp(k, "zero_root_password") == 0) {
            if (parse_yesno(v, &p->zero_root_password) != 0) { snprintf(err, errcap, "zero_root_password must be yes/no/1/0"); return -1; }
        } else if (strcmp(k, "answer_sig") == 0) {
            strncpy(p->answer_sig, v, sizeof(p->answer_sig) - 1);
        } else {
            snprintf(err, errcap, "unknown key: %s", k);
            return -1;
        }
    }
    return 0;
}

static int validate_plan(const install_plan_t *p, char *err, usize errcap) {
    if (!p->disk[0]) {
        snprintf(err, errcap, "disk is required");
        return -1;
    }
    if (!str_valid_token(p->hostname, 1) || strlen(p->hostname) > 32) {
        snprintf(err, errcap, "invalid hostname");
        return -1;
    }
    if (!str_valid_token(p->admin_user, 0) || strlen(p->admin_user) > 31) {
        snprintf(err, errcap, "invalid admin_user");
        return -1;
    }
    if (!p->zero_root_password && strlen(p->admin_password) < 8) {
        snprintf(err, errcap, "admin_password must be at least 8 characters");
        return -1;
    }
    if (strcmp(p->net_mode, "dhcp") != 0 && strcmp(p->net_mode, "static") != 0) {
        snprintf(err, errcap, "network must be dhcp or static");
        return -1;
    }
    if (strcmp(p->net_mode, "static") == 0 && !p->net_addr[0]) {
        snprintf(err, errcap, "static network requires address=");
        return -1;
    }
    if (p->esp_mib < 64 || p->esp_mib > 512) {
        snprintf(err, errcap, "esp_mib must be 64..512");
        return -1;
    }
    if (p->swap_mib > 4096) {
        snprintf(err, errcap, "swap_mib must be 0..4096");
        return -1;
    }
    if (p->yamfs_mib != 0 && p->yamfs_mib < 32) {
        snprintf(err, errcap, "yamfs_mib must be 0 (auto) or >= 32");
        return -1;
    }
    if (p->zram_mib != ZRAM_AUTO && p->zram_mib > 256) {
        snprintf(err, errcap, "zram_mib must be auto or 0..256");
        return -1;
    }
    if (!valid_mem_profile(p->memory_profile)) {
        snprintf(err, errcap, "memory_profile must be balanced, low-ram, server, or database");
        return -1;
    }
    if (tz_lookup(p->timezone, NULL) < 0) {
        snprintf(err, errcap, "unknown timezone: %s", p->timezone);
        return -1;
    }
    if (!valid_cloud_mode(p->cloud_init)) {
        snprintf(err, errcap, "cloud_init must be off, auto, nocloud, ec2, or gce");
        return -1;
    }
    if (p->ssh_pubkey[0] && !valid_hex_str(p->ssh_pubkey, 64)) {
        snprintf(err, errcap, "ssh_pubkey must be a 64-hex Ed25519 key");
        return -1;
    }
    if (p->encrypt && strlen(p->vol_pass) < 8) {
        snprintf(err, errcap, "encrypt=yes requires volume_passphrase (>= 8 chars)");
        return -1;
    }
    /* profiles: every token must be known */
    const char *s = p->profiles;
    if (!*s) {
        snprintf(err, errcap, "profiles is empty");
        return -1;
    }
    while (*s) {
        const char *e = s;
        while (*e && *e != ',') e++;
        usize n = (usize)(e - s);
        int ok = (n == 4 && memcmp(s, "base", 4) == 0) ||
                 (n == 3 && memcmp(s, "web", 3) == 0) ||
                 (n == 2 && memcmp(s, "db", 2) == 0) ||
                 (n == 3 && memcmp(s, "ops", 3) == 0);
        if (!ok) {
            snprintf(err, errcap, "unknown profile: %.*s", (int)n, s);
            return -1;
        }
        if (!*e) break;
        s = e + 1;
    }
    return 0;
}

static int read_text_file(const char *path, char *buf, usize cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    usize total = 0;
    while (total + 1 < cap) {
        ssize_t n = read(fd, buf + total, cap - 1 - total);
        if (n < 0) { close(fd); return -1; }
        if (n == 0) break;
        total += (usize)n;
    }
    buf[total] = 0;
    close(fd);
    return (int)total;
}

/* ---- Small helpers ----------------------------------------------------- */

static u32 crc32_ieee(const void *data, usize len) {
    const u8 *p = (const u8 *)data;
    u32 crc = 0xFFFFFFFFu;
    for (usize i = 0; i < len; i++) {
        crc ^= p[i];
        for (int b = 0; b < 8; b++)
            crc = (crc >> 1) ^ (0xEDB88320u & (u32)(-(i32)(crc & 1u)));
    }
    return ~crc;
}

static void put16(u8 *p, u16 v) {
    p[0] = (u8)(v & 0xFF);
    p[1] = (u8)(v >> 8);
}

static void put32(u8 *p, u32 v) {
    p[0] = (u8)v;
    p[1] = (u8)(v >> 8);
    p[2] = (u8)(v >> 16);
    p[3] = (u8)(v >> 24);
}

static void put64(u8 *p, u64 v) {
    for (int i = 0; i < 8; i++) p[i] = (u8)(v >> (i * 8));
}

static int write_all(int fd, const void *buf, usize len) {
    const u8 *p = (const u8 *)buf;
    usize done = 0;
    while (done < len) {
        ssize_t n = write(fd, p + done, len - done);
        if (n <= 0) return -1;
        done += (usize)n;
    }
    return 0;
}

static int write_text_file(const char *path, const void *data, usize len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC);
    if (fd < 0) return -1;
    int rc = write_all(fd, data, len);
    close(fd);
    return rc;
}

static int write_str_file(const char *path, const char *text) {
    return write_text_file(path, text, strlen(text));
}

static int mkdir_p(const char *path) {
    char tmp[160];
    strncpy(tmp, path, sizeof(tmp) - 1);
    tmp[sizeof(tmp) - 1] = 0;
    for (usize i = 1; tmp[i]; i++) {
        if (tmp[i] != '/') continue;
        tmp[i] = 0;
        (void)mkdir(tmp, 0755);
        tmp[i] = '/';
    }
    return mkdir(tmp, 0755) == 0 ? 0 : 0; /* EEXIST is fine */
}

/* Copy an initrd file to a VFS destination. Returns bytes copied or -1. */
static long copy_file(const char *src, const char *dst) {
    int in = open(src, O_RDONLY);
    if (in < 0) return -1;
    int out = open(dst, O_WRONLY | O_CREAT | O_TRUNC);
    if (out < 0) { close(in); return -1; }
    static u8 buf[32768];
    long total = 0;
    for (;;) {
        ssize_t n = read(in, buf, sizeof(buf));
        if (n < 0) { close(in); close(out); return -1; }
        if (n == 0) break;
        if (write_all(out, buf, (usize)n) != 0) {
            close(in);
            close(out);
            return -1;
        }
        total += (long)n;
    }
    close(in);
    close(out);
    return total;
}

/* ---- GPT --------------------------------------------------------------- */

static const u8 GUID_ESP[16] = {
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
    0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B
};
static const u8 GUID_BIOS[16] = {
    0x48, 0x61, 0x68, 0x21, 0x49, 0x64, 0x6F, 0x6E,
    0x74, 0x4E, 0x65, 0x65, 0x64, 0x45, 0x46, 0x49
};
static const u8 GUID_YAMFS[16] = {
    0x46, 0x4D, 0x41, 0x59, 0x00, 0x53, 0x00, 0x40,
    0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
};
/* Swap Partition Type GUID: 0657FD6D-A4AB-43C4-84E5-0933C84B4F4F */
static const u8 GUID_SWAP[16] = {
    0x6D, 0xFD, 0x57, 0x06, 0xAB, 0xA4, 0xC4, 0x43,
    0x84, 0xE5, 0x09, 0x33, 0xC8, 0x4B, 0x4F, 0x4F
};

static void make_guid(u8 out[16], const char *seed, u32 salt) {
    u32 h = 2166136261u;
    for (const char *p = seed; p && *p; p++) { h ^= (u8)*p; h *= 16777619u; }
    h ^= salt;
    for (int i = 0; i < 16; i++) {
        h ^= h << 13; h ^= h >> 17; h ^= h << 5;
        out[i] = (u8)(h >> ((i & 3) * 8));
    }
    out[6] = (u8)((out[6] & 0x0F) | 0x40);
    out[8] = (u8)((out[8] & 0x3F) | 0x80);
}

static void gpt_set_part(u8 *entries, int idx, const u8 type[16],
                         const u8 uniq[16], u64 first, u64 last, const char *name) {
    u8 *e = entries + idx * 128;
    memcpy(e, type, 16);
    memcpy(e + 16, uniq, 16);
    put64(e + 32, first);
    put64(e + 40, last);
    put64(e + 48, 0);
    for (usize i = 0; name[i] && i < 35; i++)
        put16(e + 56 + i * 2, (u16)(u8)name[i]);
}

static void gpt_header(u8 *h, u64 cur, u64 bkp, u64 first_usable, u64 last_usable,
                       const u8 disk_guid[16], u64 entry_lba, u32 entry_crc) {
    memset(h, 0, 512);
    memcpy(h, "EFI PART", 8);
    put32(h + 8, 0x00010000u);
    put32(h + 12, 92);
    put32(h + 16, 0);
    put32(h + 20, 0);
    put64(h + 24, cur);
    put64(h + 32, bkp);
    put64(h + 40, first_usable);
    put64(h + 48, last_usable);
    memcpy(h + 56, disk_guid, 16);
    put64(h + 72, entry_lba);
    put32(h + 80, 128);
    put32(h + 84, 128);
    put32(h + 88, entry_crc);
    put32(h + 16, crc32_ieee(h, 92));
}

typedef struct {
    u64 esp_lba, esp_sectors;
    u64 bios_lba, bios_sectors;
    u64 yamfs_lba, yamfs_sectors;
    u64 swap_lba, swap_sectors;
    u64 tag_reserve;
    u64 total_lbas;
} disk_layout_t;

static int write_gpt(const char *dev, const disk_layout_t *L) {
    static u8 entries[128 * 128];
    memset(entries, 0, sizeof(entries));
    u8 g[16];
    make_guid(g, dev, 1); gpt_set_part(entries, 0, GUID_ESP, g, L->esp_lba,
                                       L->esp_lba + L->esp_sectors - 1, "YAMOS-ESP");
    make_guid(g, dev, 2); gpt_set_part(entries, 1, GUID_BIOS, g, L->bios_lba,
                                       L->bios_lba + L->bios_sectors - 1, "YAMOS-BIOS");
    make_guid(g, dev, 3); gpt_set_part(entries, 2, GUID_YAMFS, g, L->yamfs_lba,
                                       L->yamfs_lba + L->yamfs_sectors - 1, "YAMOS-YAMFS");
    if (L->swap_sectors > 0) {
        make_guid(g, dev, 5); gpt_set_part(entries, 3, GUID_SWAP, g, L->swap_lba,
                                           L->swap_lba + L->swap_sectors - 1, "YAMOS-SWAP");
    }
    u32 entry_crc = crc32_ieee(entries, sizeof(entries));
    u8 disk_guid[16];
    make_guid(disk_guid, dev, 4);

    static u8 sector[512];
    memset(sector, 0, sizeof(sector));
    /* Protective MBR: one 0xEE entry covering the disk */
    sector[446] = 0x00; sector[447] = 0x00; sector[448] = 0x02; sector[449] = 0x00;
    sector[450] = 0xEE; sector[451] = 0xFF; sector[452] = 0xFF; sector[453] = 0xFF;
    put32(sector + 454, 1);
    put32(sector + 458, (u32)(L->total_lbas > 0xFFFFFFFFULL ? 0xFFFFFFFFu : L->total_lbas - 1));
    put16(sector + 510, 0xAA55);
    if (blk_write(dev, 0, 1, sector) != 0) return -1;

    gpt_header(sector, 1, L->total_lbas - 1, 34, L->total_lbas - 34,
               disk_guid, 2, entry_crc);
    if (blk_write(dev, 1, 1, sector) != 0) return -1;
    if (blk_write(dev, 2, 32, entries) != 0) return -1;
    if (blk_write(dev, L->total_lbas - 33, 32, entries) != 0) return -1;
    gpt_header(sector, L->total_lbas - 1, 1, 34, L->total_lbas - 34,
               disk_guid, L->total_lbas - 33, entry_crc);
    if (blk_write(dev, L->total_lbas - 1, 1, sector) != 0) return -1;
    return 0;
}

/* ---- Limine BIOS boot code installation -------------------------------- */

/* Port of limine `bios-install <disk> 2`: stage 1 in the MBR (partition table
 * and timestamp preserved), stage 2 split across the BIOS Boot Partition. */
static int write_limine_bios(const char *dev, u64 bios_lba, u64 bios_sectors) {
    const u8 *img = binary_limine_hdd_bin_data;
    usize img_size = sizeof(binary_limine_hdd_bin_data);
    if (img_size <= 512) return -1;
    usize stage2_size = img_size - 512;
    usize stage2_sects = (stage2_size + 511) / 512;
    u64 size_a = (u64)(stage2_sects / 2) * 512 + (stage2_sects % 2 ? 512 : 0);
    u64 size_b = (u64)(stage2_sects / 2) * 512;
    if (size_a + size_b < stage2_size) return -1;
    u64 loc_a = bios_lba * 512ULL;
    u64 loc_b = loc_a + size_a;
    u64 part_bytes = bios_sectors * 512ULL;
    if (size_a + size_b > part_bytes) return -1;

    static u8 orig[512];
    if (blk_read(dev, 0, 1, orig) != 0) return -1;

    static u8 bootsec[512];
    memcpy(bootsec, img, 512);
    memcpy(bootsec + 218, orig + 218, 6);     /* timestamp */
    memcpy(bootsec + 440, orig + 440, 70);    /* partition table + 0x55AA */
    put16(bootsec + 0x1a4 + 0, (u16)size_a);
    put16(bootsec + 0x1a4 + 2, (u16)size_b);
    put64(bootsec + 0x1a4 + 4, loc_a);
    put64(bootsec + 0x1a4 + 12, loc_b);
    if (blk_write(dev, 0, 1, bootsec) != 0) return -1;

    /* Stage 2 halves, padded to whole sectors. */
    static u8 s2[32768];
    if (stage2_sects * 512 > sizeof(s2)) return -1;
    memset(s2, 0, stage2_sects * 512);
    memcpy(s2, img + 512, stage2_size);
    if (blk_write(dev, loc_a / 512, size_a / 512, s2) != 0) return -1;
    if (blk_write(dev, loc_b / 512, size_b / 512, s2 + size_a) != 0) return -1;
    return 0;
}

/* ---- ESP payload ------------------------------------------------------- */

typedef struct {
    const char *src;   /* initrd path on the install media */
    const char *name;  /* file name under /boot on the ESP */
} payload_entry_t;

static const payload_entry_t g_payload_base[] = {
    { "/boot/yamkernel.elf", "yamkernel.elf" },
    { "/bin/authd",          "authd.elf" },
    { "/bin/tls-worker",     "tls-worker.elf" },
    { "/bin/yamntpd",        "yamntpd.elf" },
    { "/bin/hello",          "hello.elf" },
    { "/bin/exec-test",      "exec-test.elf" },
    { "/bin/orphan-test",    "orphan-test.elf" },
    { "/bin/rename-test",    "rename-test.elf" },
    { "/bin/clock-test",     "clock-test.elf" },
    { "/bin/yamssh",         "yamssh.elf" },
    { "/bin/mtls-admin",     "mtls-admin.elf" },
    { "/lib/ld-yamos.so",    "ld-yamos.so" },
    { "/lib/libc.so",        "libc.so" },
    { "/lib/libyamtest.so",  "libyamtest.so" },
    { "/lib/libyamplug.so",  "libyamplug.so" },
};
static const payload_entry_t g_payload_web[] = {
    { "/bin/yamweb",     "yamweb.elf" },
    { "/bin/yamwebctl",  "yamwebctl.elf" },
    { "/bin/yamweb-app", "yamweb-app.elf" },
};
static const payload_entry_t g_payload_db[] = {
    { "/bin/ysbased",       "ysbased.elf" },
    { "/bin/yamdbctl",      "yamdbctl.elf" },
    { "/bin/db-posix-test", "db-posix-test.elf" },
};
static const payload_entry_t g_payload_ops[] = {
    { "/sbin/yamd",        "yamd.elf" },
    { "/bin/yamstackd",    "yamstackd.elf" },
    { "/bin/ypkg3",        "ypkg3.elf" },
    { "/bin/yamctl",       "yamctl.elf" },
    { "/bin/cloud-init",   "cloud-init.elf" },
    { "/bin/yamfsctl",     "yamfsctl.elf" },
    { "/bin/ysh",          "ysh.elf" },
    { "/bin/yamlog",       "yamlog.elf" },
};
/* Extended CLI & platform tools copied when ESP >= 160 MiB. */
static const payload_entry_t g_payload_tools[] = {
    { "/bin/yamgit",      "yamgit.elf" },
    { "/bin/yamssh-cli",  "yamssh-cli.elf" },
    { "/bin/yamcurl",     "yamcurl.elf" },
    { "/bin/yamtar",      "yamtar.elf" },
    { "/bin/yamutils",    "yamutils.elf" },
    { "/bin/yamedit",     "yamedit.elf" },
    { "/bin/yfw",         "yfw.elf" },
    { "/bin/yamguestd",   "yamguestd.elf" },
    { "/bin/spid3rwebd",  "spid3rwebd.elf" },
    { "/bin/yamtunnel",   "yamtunnel.elf" },
};

static int src_exists(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    close(fd);
    return 1;
}

static int copy_payload_list_ex(const payload_entry_t *list, usize n,
                                char *conf, usize conf_cap, usize *conf_len,
                                int *copied, int optional) {
    for (usize i = 0; i < n; i++) {
        if (optional && !src_exists(list[i].src)) continue;
        char dst[160];
        snprintf(dst, sizeof(dst), "/mnt/esp/boot/%s", list[i].name);
        long bytes = copy_file(list[i].src, dst);
        if (bytes < 0) {
            if (optional) continue;
            printf("[INSTALL] copy failed src=%s dst=%s\n", list[i].src, dst);
            return -1;
        }
        if (*conf_len + 64 < conf_cap) {
            *conf_len += (usize)snprintf(conf + *conf_len, conf_cap - *conf_len,
                                         "    module_path: boot():/boot/%s\n",
                                         list[i].name);
        }
        (*copied)++;
    }
    return 0;
}

static int copy_payload_list(const payload_entry_t *list, usize n,
                             char *conf, usize conf_cap, usize *conf_len,
                             int *copied) {
    return copy_payload_list_ex(list, n, conf, conf_cap, conf_len, copied, 0);
}

static int populate_esp(const install_plan_t *p) {
    mkdir_p("/mnt/esp/EFI/BOOT");
    mkdir_p("/mnt/esp/boot/limine");

    static char conf[4096];
    usize clen = 0;
    clen += (usize)snprintf(conf + clen, sizeof(conf) - clen,
        "timeout: 5\n\n/YamOS\n    protocol: limine\n"
        "    kernel_path: boot():/boot/yamkernel.elf\n");
    int copied = 0;
    if (copy_payload_list(g_payload_base,
                          sizeof(g_payload_base) / sizeof(g_payload_base[0]),
                          conf, sizeof(conf), &clen, &copied) != 0)
        return -1;
    if (profile_has(p, "web") &&
        copy_payload_list(g_payload_web,
                          sizeof(g_payload_web) / sizeof(g_payload_web[0]),
                          conf, sizeof(conf), &clen, &copied) != 0)
        return -1;
    if (profile_has(p, "db") &&
        copy_payload_list(g_payload_db,
                          sizeof(g_payload_db) / sizeof(g_payload_db[0]),
                          conf, sizeof(conf), &clen, &copied) != 0)
        return -1;
    if (profile_has(p, "ops") &&
        copy_payload_list(g_payload_ops,
                          sizeof(g_payload_ops) / sizeof(g_payload_ops[0]),
                          conf, sizeof(conf), &clen, &copied) != 0)
        return -1;
    if (p->esp_mib >= 160u) {
        (void)copy_payload_list_ex(g_payload_tools,
                                   sizeof(g_payload_tools) / sizeof(g_payload_tools[0]),
                                   conf, sizeof(conf), &clen, &copied, 1);
    }
    clen += (usize)snprintf(conf + clen, sizeof(conf) - clen,
                            "    module_path: boot():/boot/modules.manifest\n");

    if (write_text_file("/mnt/esp/boot/limine/limine.conf", conf, clen) != 0)
        return -1;

    /* Limine BIOS runtime, manifest, and UEFI bootloader. */
    if (copy_file("/boot/modules.manifest", "/mnt/esp/boot/modules.manifest") < 0)
        return -1;
    if (copy_file("/boot/limine/limine-bios.sys", "/mnt/esp/boot/limine/limine-bios.sys") < 0)
        return -1;
    if (copy_file("/boot/limine/BOOTX64.EFI", "/mnt/esp/EFI/BOOT/BOOTX64.EFI") < 0)
        return -1;
    printf("[INSTALL] esp payload copied modules=%d bytes_conf=%lu\n",
           copied, (unsigned long)clen);
    return 0;
}

/* ---- Target volume config ---------------------------------------------- */

static int populate_target(const install_plan_t *p, const disk_layout_t *L) {
    mkdir_p("/mnt/target/etc/yamos");
    mkdir_p("/mnt/target/home/root");
    mkdir_p("/mnt/target/home/guest");
    mkdir_p("/mnt/target/var/log");
    mkdir_p("/mnt/target/usr/local/bin");

    static char buf[2048];
    snprintf(buf, sizeof(buf), "%s\n", p->hostname);
    if (write_str_file("/mnt/target/etc/yamos/hostname", buf) != 0) return -1;

    if (strcmp(p->net_mode, "static") == 0) {
        snprintf(buf, sizeof(buf), "mode=static\naddress=%s\n", p->net_addr);
        if (p->net_gw[0]) {
            usize l = strlen(buf);
            snprintf(buf + l, sizeof(buf) - l, "gateway=%s\n", p->net_gw);
        }
        if (p->net_dns[0]) {
            usize l = strlen(buf);
            snprintf(buf + l, sizeof(buf) - l, "dns=%s\n", p->net_dns);
        }
    } else {
        snprintf(buf, sizeof(buf), "mode=dhcp\n");
    }
    if (write_str_file("/mnt/target/etc/yamos/net.conf", buf) != 0) return -1;

    /* Opt-in service profiles. Explicitly write every switchable service so
     * the default autostart table is never silently inherited. */
    int web = profile_has(p, "web");
    int db = profile_has(p, "db");
    snprintf(buf, sizeof(buf),
             "telnetd=0\nyamssh=%d\nysbased=%d\nyamweb-app=%d\nyamweb=%d\n",
             p->ssh_enabled ? 1 : 0, db ? 1 : 0, web ? 1 : 0, web ? 1 : 0);
    if (write_str_file("/mnt/target/etc/yamos/services.conf", buf) != 0) return -1;

    char zram_str[16];
    if (p->zram_mib == ZRAM_AUTO) strcpy(zram_str, "auto");
    else snprintf(zram_str, sizeof(zram_str), "%u", p->zram_mib);
    snprintf(buf, sizeof(buf),
             "# YamOS memory & swap configuration (written by yaminstall)\n"
             "memory_profile=%s\n"
             "zram_mib=%s\n"
             "swap_mib=%u\n"
             "swappiness=%u\n",
             p->memory_profile, zram_str, p->swap_mib,
             mem_profile_swappiness(p->memory_profile));
    if (write_str_file("/mnt/target/etc/yamos/memory.conf", buf) != 0) return -1;

    {
        int tz_off = 0;
        if (tz_lookup(p->timezone, &tz_off) >= 0) {
            snprintf(buf, sizeof(buf),
                     "# YamOS timezone preference (UTC offset in minutes)\n"
                     "timezone=%s\noffset_min=%d\n", p->timezone, tz_off);
            if (write_str_file("/mnt/target/etc/yamos/timezone", buf) != 0) return -1;
        }
    }

    if (strcmp(p->cloud_init, "off") != 0) {
        snprintf(buf, sizeof(buf),
                 "# YamOS cloud-init provisioning mode\n"
                 "mode=%s\n", p->cloud_init);
        if (write_str_file("/mnt/target/etc/yamos/cloud-init.conf", buf) != 0) return -1;
    }

    snprintf(buf, sizeof(buf),
             "installer=yaminstall %s\n"
             "disk=%s\n"
             "layout=gpt\n"
             "esp_lba=%lu\n"
             "esp_sectors=%lu\n"
             "bios_lba=%lu\n"
             "bios_sectors=%lu\n"
             "yamfs_lba=%lu\n"
             "yamfs_sectors=%lu\n"
             "swap_lba=%lu\n"
             "swap_sectors=%lu\n"
             "swap_mib=%u\n"
             "zram_mib=%s\n"
             "memory_profile=%s\n"
             "timezone=%s\n"
             "ssh_enabled=%s\n"
             "cloud_init=%s\n"
             "hostname=%s\n"
             "admin_user=%s\n"
             "network=%s\n"
             "profiles=%s\n"
             "encrypt=%s\n"
             "spid3rweb=%s\n"
             "remote_tunnel=%s\n"
             "boot_bios=limine\n"
             "boot_uefi=limine\n",
             YAMOS_INSTALLER_VERSION, p->disk,
             (unsigned long)L->esp_lba, (unsigned long)L->esp_sectors,
             (unsigned long)L->bios_lba, (unsigned long)L->bios_sectors,
             (unsigned long)L->yamfs_lba, (unsigned long)L->yamfs_sectors,
             (unsigned long)L->swap_lba, (unsigned long)L->swap_sectors,
             p->swap_mib, zram_str, p->memory_profile, p->timezone,
             p->ssh_enabled ? "yes" : "no", p->cloud_init,
             p->hostname, p->admin_user, p->net_mode, p->profiles,
             p->encrypt ? "yes" : "no",
             p->spid3rweb ? "yes" : "no",
             p->remote_tunnel ? "yes" : "no");
    if (write_str_file("/mnt/target/etc/yamos/install.conf", buf) != 0) return -1;

    /* p3-2: install-time opt-in switches are persisted as plain config
     * only. They never start a daemon or open a listener here: spid3rwebd
     * and yamtunnel are started explicitly by the admin. */
    snprintf(buf, sizeof(buf),
             "# YamOS Spid3rWeb install option (written by yaminstall)\n"
             "# Service activation happens only when the admin enables it.\n"
             "enabled=%d\n"
             "channel=stable\n"
             "install_from_source=%d\n",
             p->spid3rweb ? 1 : 0, p->spid3rweb ? 1 : 0);
    if (write_str_file("/mnt/target/etc/yamos/spid3rweb.toml", buf) != 0) return -1;

    snprintf(buf, sizeof(buf),
             "# YamOS remote tunnel opt-in (default off; no listener unless enabled)\n"
             "enabled=%d\n"
             "mode=outbound\n",
             p->remote_tunnel ? 1 : 0);
    if (write_str_file("/mnt/target/etc/yamos/yamtunnel.toml", buf) != 0) return -1;
    return 0;
}

/* ---- Install engine ---------------------------------------------------- */

typedef void (*install_progress_fn)(int step, int total, const char *label);

static int g_tui_mode;
static install_progress_fn g_progress_cb;

static void report_progress(int step, int total, const char *label) {
    if (g_progress_cb) g_progress_cb(step, total, label);
}

static int install_run(const install_plan_t *p) {
    char err[128];
    if (validate_plan(p, err, sizeof(err)) != 0) {
        printf("INSTALL FAIL reason=invalid_plan error=\"%s\"\n", err);
        return -1;
    }
    yam_installer_disk_t disks[16];
    int nd = list_disks(disks, 16);
    int di = -1;
    for (int i = 0; i < nd; i++)
        if (strcmp(disks[i].name, p->disk) == 0) di = i;
    if (di < 0) {
        printf("INSTALL FAIL reason=disk_not_found disk=%s\n", p->disk);
        return -1;
    }
    if (disks[di].kind == BLK_KIND_RAM) {
        printf("INSTALL FAIL reason=disk_is_ram disk=%s\n", p->disk);
        return -1;
    }
    if (!disks[di].writable) {
        printf("INSTALL FAIL reason=disk_readonly disk=%s\n", p->disk);
        return -1;
    }
    if (disks[di].sector_size != 512) {
        printf("INSTALL FAIL reason=unsupported_sector_size size=%u\n",
               disks[di].sector_size);
        return -1;
    }
    u64 total = disks[di].sectors;
    if (total < 262144ULL) { /* 128 MiB minimum */
        printf("INSTALL FAIL reason=disk_too_small sectors=%lu\n", (unsigned long)total);
        return -1;
    }

    u8 sec[512];
    if (blk_read(p->disk, 1, 1, sec) != 0) {
        printf("INSTALL FAIL reason=disk_read_error\n");
        return -1;
    }
    if (!p->force && memcmp(sec, "EFI PART", 8) == 0) {
        printf("INSTALL FAIL reason=disk_has_gpt (set force=yes to overwrite)\n");
        return -1;
    }

    disk_layout_t L;
    memset(&L, 0, sizeof(L));
    L.total_lbas = total;
    L.esp_lba = 2048;
    L.esp_sectors = (u64)p->esp_mib * 2048ULL;
    L.bios_lba = L.esp_lba + L.esp_sectors;
    L.bios_sectors = 2048;
    L.yamfs_lba = L.bios_lba + L.bios_sectors;
    L.swap_sectors = (u64)p->swap_mib * 2048ULL;
    L.tag_reserve = 0;
    if (p->encrypt) L.tag_reserve = (total * 16ULL + 527ULL) / 528ULL + 64ULL;
    u64 tail = 34ULL + 2048ULL + L.tag_reserve;
    if (total <= L.yamfs_lba + 8192ULL + L.swap_sectors + tail) {
        printf("INSTALL FAIL reason=disk_too_small_for_layout sectors=%lu\n",
               (unsigned long)total);
        return -1;
    }
    u64 avail_yamfs = total - L.yamfs_lba - L.swap_sectors - tail;
    if (p->yamfs_mib > 0) {
        u64 want = (u64)p->yamfs_mib * 2048ULL;
        if (want > avail_yamfs) {
            printf("INSTALL FAIL reason=yamfs_too_large want_mib=%u avail_mib=%lu\n",
                   p->yamfs_mib, (unsigned long)(avail_yamfs / 2048ULL));
            return -1;
        }
        L.yamfs_sectors = want;
    } else {
        L.yamfs_sectors = avail_yamfs;
    }
    if (L.swap_sectors > 0) {
        L.swap_lba = L.yamfs_lba + L.yamfs_sectors;
    }

    printf("[INSTALL] disk=%s sectors=%lu esp=%lu+%lu bios=%lu+%lu yamfs=%lu+%lu swap=%lu+%lu encrypt=%d\n",
           p->disk, (unsigned long)total, (unsigned long)L.esp_lba,
           (unsigned long)L.esp_sectors, (unsigned long)L.bios_lba,
           (unsigned long)L.bios_sectors, (unsigned long)L.yamfs_lba,
           (unsigned long)L.yamfs_sectors, (unsigned long)L.swap_lba,
           (unsigned long)L.swap_sectors, p->encrypt);

    report_progress(1, 7, "Writing protective MBR and GPT partition table...");
    if (write_gpt(p->disk, &L) != 0) {
        printf("INSTALL FAIL reason=gpt_write_error\n");
        return -1;
    }
    printf("[INSTALL] gpt written (protective MBR + primary/backup headers, CRC32)\n");

    report_progress(2, 7, "Installing Limine BIOS boot stages...");
    if (write_limine_bios(p->disk, L.bios_lba, L.bios_sectors) != 0) {
        printf("INSTALL FAIL reason=limine_bios_install_error\n");
        return -1;
    }
    printf("[INSTALL] limine bios stages installed (stage1 LBA0, stage2 LBA%lu)\n",
           (unsigned long)L.bios_lba);

    report_progress(3, 7, "Formatting FAT32 EFI System Partition...");
    if (mkfs_part(p->disk, L.esp_lba, L.esp_sectors, "/mnt/esp", 1, 0, NULL) != 0) {
        printf("INSTALL FAIL reason=esp_mkfs_error\n");
        return -1;
    }
    printf("[INSTALL] esp fat32 formatted (%lu MiB)\n",
           (unsigned long)(L.esp_sectors / 2048ULL));

    report_progress(4, 7, "Copying signed kernel, modules & UEFI bootloader...");
    if (populate_esp(p) != 0) {
        printf("INSTALL FAIL reason=esp_payload_error\n");
        return -1;
    }
    (void)unmount_mp("/mnt/esp");
    printf("[INSTALL] esp populated (uefi BOOTX64.EFI + limine.conf + payload)\n");

    report_progress(5, 7, "Formatting YamFS root filesystem...");
    if (mkfs_part(p->disk, L.yamfs_lba, L.yamfs_sectors, "/mnt/target", 0,
                  p->encrypt, p->vol_pass) != 0) {
        printf("INSTALL FAIL reason=yamfs_mkfs_error\n");
        return -1;
    }
    printf("[INSTALL] yamfs formatted (%lu sectors, encrypted=%s)\n",
           (unsigned long)L.yamfs_sectors, p->encrypt ? "yes" : "no");

    report_progress(6, 7, "Writing system configs, accounts & SSH keys...");
    if (populate_target(p, &L) != 0) {
        printf("INSTALL FAIL reason=target_config_error\n");
        return -1;
    }

    if (!p->zero_root_password || p->admin_password[0]) {
        int arc = set_admin_account(p->admin_user, p->admin_password);
        if (arc != 0) {
            printf("INSTALL FAIL reason=admin_account_error rc=%d user=%s plen=%u\n",
                   arc, p->admin_user, (unsigned)strlen(p->admin_password));
            return -1;
        }
        if (p->ssh_pubkey[0]) {
            (void)set_admin_sshkey(p->admin_user, p->ssh_pubkey);
        }
        static char secret[2048];
        int n = read_secret("/etc/yamos/shadow", secret, sizeof(secret));
        if (n <= 0 || write_text_file("/mnt/target/etc/yamos/shadow", secret, (usize)n) != 0) {
            printf("INSTALL FAIL reason=shadow_export_error\n");
            return -1;
        }
        n = read_secret("/etc/yamos/passwd", secret, sizeof(secret));
        if (n > 0)
            (void)write_text_file("/mnt/target/etc/yamos/passwd", secret, (usize)n);
        printf("[INSTALL] admin account provisioned (argon2id via authd) user=%s\n",
               p->admin_user);
    } else {
        printf("[INSTALL] zero_root_password enabled (no local password written)\n");
    }

    report_progress(7, 7, "Unmounting and flushing disk cache...");
    (void)unmount_mp("/mnt/target");
    (void)blk_flush(p->disk);

    printf("INSTALL PASS disk=%s hostname=%s admin=%s profiles=%s network=%s "
           "encrypt=%s esp_lba=%lu yamfs_lba=%lu swap_mib=%u spid3rweb=%s remote_tunnel=%s\n",
           p->disk, p->hostname, p->admin_user, p->profiles, p->net_mode,
           p->encrypt ? "yes" : "no", (unsigned long)L.esp_lba,
           (unsigned long)L.yamfs_lba, p->swap_mib,
           p->spid3rweb ? "yes" : "no",
           p->remote_tunnel ? "yes" : "no");
    return 0;
}

/* ---- TUI ---------------------------------------------------------------
 * (p3-1/p3-2/p3-5): a step-based, keyboard-only installer that fits
 * an 80x24 console. Six rail steps: Disk > Network > Admin > Options > Review
 * > Install. Every screen validates live and prints readable errors; the
 * wizard edits the same `install_plan_t` the answer-file front-end parses and
 * the same install engine executes (full parity). */

enum {
    STEP_DISK = 0, STEP_NET, STEP_ADMIN, STEP_OPTIONS, STEP_REVIEW, STEP_COUNT
};
enum {
    F_DISK = 0, F_NETMODE, F_ADDR, F_GW, F_DNS,
    F_HOST, F_USER, F_PASS, F_PASS2,
    F_ENCRYPT, F_VOLPASS, F_VOLPASS2,
    F_PROF_WEB, F_PROF_DB, F_PROF_OPS,
    F_SPID3RWEB, F_TUNNEL,
    F_CONTINUE, F_CANCEL,
    F_COUNT
};

static const char *g_step_names[STEP_COUNT] = {
    "Disk", "Network", "Admin", "Options", "Review"
};

static const int g_step_fields[STEP_COUNT][10] = {
    { F_DISK, F_CONTINUE, -1 },
    { F_NETMODE, F_ADDR, F_GW, F_DNS, F_CONTINUE, -1 },
    { F_HOST, F_USER, F_PASS, F_PASS2, F_CONTINUE, -1 },
    { F_ENCRYPT, F_VOLPASS, F_VOLPASS2, F_PROF_WEB, F_PROF_DB, F_PROF_OPS,
      F_SPID3RWEB, F_TUNNEL, F_CONTINUE, -1 },
    { F_CONTINUE, F_CANCEL, -1 }
};
static const int g_step_field_counts[STEP_COUNT] = { 2, 5, 5, 9, 2 };

typedef struct {
    install_plan_t plan;
    char pass2[64];
    char volpass2[64];
    int prof_web, prof_db, prof_ops;
    yam_installer_disk_t disks[16];
    int ndisks;
    int disk_idx;
    int step;
    int field;
    int running;
    char status[160];
} tui_state_t;

/* Whole-frame buffer: a TUI screen is assembled and written with one write()
 * so concurrent kernel/service log lines can never interleave inside a frame
 * (they may still appear between frames, which the probe filters out). */
static char g_tui_frame[8192];
static usize g_tui_len;

static void tui_emitf(const char *fmt, ...) {
    char tmp[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    usize len = (usize)n;
    if (len >= sizeof(tmp)) len = sizeof(tmp) - 1;
    for (usize i = 0; i < len && g_tui_len + 1 < sizeof(g_tui_frame); i++)
        g_tui_frame[g_tui_len++] = tmp[i];
}

static void tui_flush(void) {
    if (g_tui_len > 0) {
        (void)write(1, g_tui_frame, g_tui_len);
        g_tui_len = 0;
    }
}

static const char *tui_field_label(int f) {
    switch (f) {
    case F_DISK: return "Disk";
    case F_NETMODE: return "Network mode";
    case F_ADDR: return "Address (CIDR)";
    case F_GW: return "Gateway";
    case F_DNS: return "DNS server";
    case F_HOST: return "Hostname";
    case F_USER: return "Admin user";
    case F_PASS: return "Admin password";
    case F_PASS2: return "Confirm password";
    case F_ENCRYPT: return "Encrypt volume";
    case F_VOLPASS: return "Volume passphrase";
    case F_VOLPASS2: return "Confirm passphrase";
    case F_PROF_WEB: return "Profile: web";
    case F_PROF_DB: return "Profile: db";
    case F_PROF_OPS: return "Profile: ops";
    case F_SPID3RWEB: return "Install Spid3rWeb";
    case F_TUNNEL: return "Remote tunnel";
    case F_CONTINUE: return "Continue";
    case F_CANCEL: return "Cancel";
    default: return "?";
    }
}

static int tui_field_is_toggle(int f) {
    return f == F_DISK || f == F_NETMODE || f == F_ENCRYPT ||
           f == F_PROF_WEB || f == F_PROF_DB || f == F_PROF_OPS ||
           f == F_SPID3RWEB || f == F_TUNNEL;
}

static int tui_field_is_text(int f) {
    return f == F_ADDR || f == F_GW || f == F_DNS || f == F_HOST ||
           f == F_USER || f == F_PASS || f == F_PASS2 ||
           f == F_VOLPASS || f == F_VOLPASS2;
}

static int tui_field_active(const tui_state_t *t, int f) {
    if (f == F_ADDR || f == F_GW || f == F_DNS)
        return strcmp(t->plan.net_mode, "static") == 0;
    if (f == F_VOLPASS || f == F_VOLPASS2)
        return t->plan.encrypt != 0;
    return 1;
}

static char *tui_field_buf(tui_state_t *t, int f, usize *cap) {
    *cap = 0;
    switch (f) {
    case F_ADDR: *cap = sizeof(t->plan.net_addr); return t->plan.net_addr;
    case F_GW: *cap = sizeof(t->plan.net_gw); return t->plan.net_gw;
    case F_DNS: *cap = sizeof(t->plan.net_dns); return t->plan.net_dns;
    case F_HOST: *cap = sizeof(t->plan.hostname); return t->plan.hostname;
    case F_USER: *cap = sizeof(t->plan.admin_user); return t->plan.admin_user;
    case F_PASS: *cap = sizeof(t->plan.admin_password); return t->plan.admin_password;
    case F_PASS2: *cap = sizeof(t->pass2); return t->pass2;
    case F_VOLPASS: *cap = sizeof(t->plan.vol_pass); return t->plan.vol_pass;
    case F_VOLPASS2: *cap = sizeof(t->volpass2); return t->volpass2;
    default: return NULL;
    }
}

static int valid_ipv4_str(const char *s) {
    if (!s || !*s) return 0;
    int parts = 0, digits = 0;
    u32 val = 0;
    for (const char *p = s; ; p++) {
        if (*p >= '0' && *p <= '9') {
            if (++digits > 3) return 0;
            val = val * 10u + (u32)(*p - '0');
            if (val > 255u) return 0;
        } else if (*p == '.' || *p == 0) {
            if (digits == 0) return 0;
            parts++;
            val = 0;
            digits = 0;
            if (*p == 0) break;
        } else {
            return 0;
        }
    }
    return parts == 4;
}

static int valid_cidr_str(const char *s) {
    if (!s || !*s) return 0;
    const char *slash = strchr(s, '/');
    if (!slash) return 0;
    char ip[32];
    usize n = (usize)(slash - s);
    if (n == 0 || n >= sizeof(ip)) return 0;
    memcpy(ip, s, n);
    ip[n] = 0;
    if (!valid_ipv4_str(ip)) return 0;
    const char *p = slash + 1;
    if (!*p) return 0;
    u32 pref = 0;
    int d = 0;
    for (; *p; p++) {
        if (*p < '0' || *p > '9') return 0;
        pref = pref * 10u + (u32)(*p - '0');
        if (++d > 2) return 0;
    }
    return pref >= 1 && pref <= 32;
}

static void tui_rebuild_profiles(tui_state_t *t) {
    char buf[64];
    strcpy(buf, "base");
    usize l = strlen(buf);
    if (t->prof_web) {
        snprintf(buf + l, sizeof(buf) - l, ",web");
        l = strlen(buf);
    }
    if (t->prof_db) {
        snprintf(buf + l, sizeof(buf) - l, ",db");
        l = strlen(buf);
    }
    if (t->prof_ops) {
        snprintf(buf + l, sizeof(buf) - l, ",ops");
        l = strlen(buf);
    }
    strncpy(t->plan.profiles, buf, sizeof(t->plan.profiles) - 1);
    t->plan.profiles[sizeof(t->plan.profiles) - 1] = 0;
}

/* Returns 1 when the step is valid; otherwise fills err with a readable
 * sentence the operator can act on. */
static int tui_validate_step(const tui_state_t *t, int step, char *err, usize cap) {
    const install_plan_t *p = &t->plan;
    switch (step) {
    case STEP_DISK:
        if (t->ndisks <= 0) {
            snprintf(err, cap, "No block devices found - attach a disk and reboot.");
            return 0;
        }
        if (!p->disk[0]) {
            snprintf(err, cap, "Select an install disk (Left/Right changes the choice).");
            return 0;
        }
        if (t->disk_idx < 0 || t->disk_idx >= t->ndisks) {
            snprintf(err, cap, "Selected disk is not available.");
            return 0;
        }
        if (!t->disks[t->disk_idx].writable) {
            snprintf(err, cap, "Disk %s is read-only - choose a writable disk.", p->disk);
            return 0;
        }
        if (t->disks[t->disk_idx].sector_size != 512) {
            snprintf(err, cap, "Disk %s uses %u-byte sectors; 512 is required.",
                     p->disk, t->disks[t->disk_idx].sector_size);
            return 0;
        }
        if (t->disks[t->disk_idx].sectors < 262144ULL) {
            snprintf(err, cap, "Disk %s is too small - at least 128 MiB is required.", p->disk);
            return 0;
        }
        return 1;
    case STEP_NET:
        if (strcmp(p->net_mode, "dhcp") == 0) return 1;
        if (!p->net_addr[0]) {
            snprintf(err, cap, "Static network needs an address like 192.168.1.50/24.");
            return 0;
        }
        if (!valid_cidr_str(p->net_addr)) {
            snprintf(err, cap, "Address must be IPv4 with prefix, e.g. 192.168.1.50/24.");
            return 0;
        }
        if (p->net_gw[0] && !valid_ipv4_str(p->net_gw)) {
            snprintf(err, cap, "Gateway must be an IPv4 address, e.g. 192.168.1.1.");
            return 0;
        }
        if (p->net_dns[0] && !valid_ipv4_str(p->net_dns)) {
            snprintf(err, cap, "DNS server must be an IPv4 address, e.g. 1.1.1.1.");
            return 0;
        }
        return 1;
    case STEP_ADMIN:
        if (!str_valid_token(p->hostname, 1) || strlen(p->hostname) > 32) {
            snprintf(err, cap, "Hostname: use letters, digits, '-' or '.' (max 32).");
            return 0;
        }
        if (!str_valid_token(p->admin_user, 0) || strlen(p->admin_user) > 31) {
            snprintf(err, cap, "Admin user: use letters, digits, '-' or '_' (max 31).");
            return 0;
        }
        if (strlen(p->admin_password) < 8) {
            snprintf(err, cap, "Admin password must be at least 8 characters.");
            return 0;
        }
        if (strcmp(p->admin_password, t->pass2) != 0) {
            snprintf(err, cap, "Admin passwords do not match.");
            return 0;
        }
        return 1;
    case STEP_OPTIONS:
        if (p->encrypt) {
            if (strlen(p->vol_pass) < 8) {
                snprintf(err, cap, "Volume passphrase must be at least 8 characters (encryption is on).");
                return 0;
            }
            if (strcmp(p->vol_pass, t->volpass2) != 0) {
                snprintf(err, cap, "Volume passphrases do not match.");
                return 0;
            }
        }
        if (!p->profiles[0]) {
            snprintf(err, cap, "Select at least the base profile.");
            return 0;
        }
        return 1;
    case STEP_REVIEW:
        for (int s = 0; s < STEP_REVIEW; s++) {
            if (!tui_validate_step(t, s, err, cap)) return 0;
        }
        return 1;
    default:
        snprintf(err, cap, "Unknown step.");
        return 0;
    }
}

static int tui_first_bad_step(const tui_state_t *t, char *err, usize cap) {
    for (int s = 0; s < STEP_REVIEW; s++) {
        if (!tui_validate_step(t, s, err, cap)) return s;
    }
    err[0] = 0;
    return -1;
}

static void tui_mask(char *out, usize cap, const char *src) {
    usize n = strlen(src);
    if (n == 0) {
        snprintf(out, cap, "(empty)");
        return;
    }
    if (n + 1 > cap) n = cap - 1;
    for (usize i = 0; i < n; i++) out[i] = '*';
    out[n] = 0;
}

static void tui_field_value(tui_state_t *t, int f, char *out, usize cap) {
    out[0] = 0;
    switch (f) {
    case F_DISK:
        if (t->ndisks > 0 && t->disk_idx >= 0 && t->disk_idx < t->ndisks) {
            const yam_installer_disk_t *d = &t->disks[t->disk_idx];
            snprintf(out, cap, "%s (%lu MiB, %s)  < >", d->name,
                     (unsigned long)(d->sectors / 2048ULL),
                     d->writable ? "writable" : "read-only");
        } else {
            snprintf(out, cap, "(no block devices)");
        }
        break;
    case F_NETMODE:
        snprintf(out, cap, "%s  < >", t->plan.net_mode);
        break;
    case F_ADDR:
        if (!tui_field_active(t, f)) snprintf(out, cap, "(not used in DHCP mode)");
        else if (t->plan.net_addr[0]) snprintf(out, cap, "%s", t->plan.net_addr);
        else snprintf(out, cap, "(required, e.g. 192.168.1.50/24)");
        break;
    case F_GW:
        if (!tui_field_active(t, f)) snprintf(out, cap, "(not used in DHCP mode)");
        else if (t->plan.net_gw[0]) snprintf(out, cap, "%s", t->plan.net_gw);
        else snprintf(out, cap, "(optional, e.g. 192.168.1.1)");
        break;
    case F_DNS:
        if (!tui_field_active(t, f)) snprintf(out, cap, "(not used in DHCP mode)");
        else if (t->plan.net_dns[0]) snprintf(out, cap, "%s", t->plan.net_dns);
        else snprintf(out, cap, "(optional, e.g. 1.1.1.1)");
        break;
    case F_HOST:
        snprintf(out, cap, "%s", t->plan.hostname);
        break;
    case F_USER:
        snprintf(out, cap, "%s", t->plan.admin_user);
        break;
    case F_PASS:
        tui_mask(out, cap, t->plan.admin_password);
        break;
    case F_PASS2:
        tui_mask(out, cap, t->pass2);
        break;
    case F_ENCRYPT:
        snprintf(out, cap, "%s  < >", t->plan.encrypt ? "yes (recommended)" : "NO");
        break;
    case F_VOLPASS:
        if (!tui_field_active(t, f)) snprintf(out, cap, "(disabled - encryption off)");
        else if (t->plan.vol_pass[0]) tui_mask(out, cap, t->plan.vol_pass);
        else snprintf(out, cap, "(required, min 8 characters)");
        break;
    case F_VOLPASS2:
        if (!tui_field_active(t, f)) snprintf(out, cap, "(disabled - encryption off)");
        else if (t->volpass2[0]) tui_mask(out, cap, t->volpass2);
        else snprintf(out, cap, "(repeat the passphrase)");
        break;
    case F_PROF_WEB:
        snprintf(out, cap, "%s  [Space/Enter toggles]", t->prof_web ? "[x]" : "[ ]");
        break;
    case F_PROF_DB:
        snprintf(out, cap, "%s  [Space/Enter toggles]", t->prof_db ? "[x]" : "[ ]");
        break;
    case F_PROF_OPS:
        snprintf(out, cap, "%s  [Space/Enter toggles]", t->prof_ops ? "[x]" : "[ ]");
        break;
    case F_SPID3RWEB:
        snprintf(out, cap, "%s  < >", t->plan.spid3rweb ? "yes (default)" : "no");
        break;
    case F_TUNNEL:
        snprintf(out, cap, "%s  < >", t->plan.remote_tunnel ? "YES - opt-in" : "no (default off)");
        break;
    case F_CONTINUE:
        if (t->step == STEP_REVIEW) snprintf(out, cap, "<Enter to install now>");
        else snprintf(out, cap, "<Enter to continue>");
        break;
    case F_CANCEL:
        snprintf(out, cap, "<Enter to cancel>");
        break;
    default:
        break;
    }
}

static void tui_boxline(const char *text) {
    char line[80];
    usize pos = 0;
    line[pos++] = '|';
    line[pos++] = ' ';
    line[pos++] = ' ';
    for (const char *p = text; *p && pos < 71; p++) line[pos++] = *p;
    while (pos < 71) line[pos++] = ' ';
    line[pos++] = '|';
    line[pos] = 0;
    tui_emitf("%s\n", line);
}

static void tui_render_rail(int step) {
    static const char *names[6] = { "Disk", "Network", "Admin", "Options", "Review", "Install" };
    tui_emitf("  ");
    for (int i = 0; i < 6; i++) {
        char item[20];
        snprintf(item, sizeof(item), "[%d %s]", i + 1, names[i]);
        if (i > 0) tui_emitf(" > ");
        if (i == step) tui_emitf("\x1b[7m%s\x1b[0m", item);
        else tui_emitf("%s", item);
    }
    tui_emitf("\n");
}

static void tui_render_field(tui_state_t *t, int f) {
    char label[28];
    const char *src = tui_field_label(f);
    usize ll = strlen(src);
    if (ll > 18) ll = 18;
    memcpy(label, src, ll);
    while (ll < 18) label[ll++] = ' ';
    label[ll] = 0;

    char value[160];
    tui_field_value(t, f, value, sizeof(value));
    /* Keep each line within 80 columns (4 prefix + 18 label + 1 space + 48 value). */
    if (strlen(value) > 48) value[48] = 0;
    int cur = g_step_fields[t->step][t->field];
    if (f == cur) tui_emitf("\x1b[7m>   %s %s\x1b[0m\n", label, value);
    else tui_emitf("    %s %s\n", label, value);
}

static void tui_review_line(const char *label, const char *value) {
    char pad[20];
    usize l = strlen(label);
    if (l > 14) l = 14;
    memcpy(pad, label, l);
    while (l < 14) pad[l++] = ' ';
    pad[l] = 0;
    tui_emitf("    %s : %s\n", pad, value);
}

static void tui_render_review(tui_state_t *t) {
    char pass[32];
    char diskline[64];
    const install_plan_t *p = &t->plan;
    snprintf(pass, sizeof(pass), "%s", p->encrypt ? "yes (ChaCha20-Poly1305)" : "NO - unencrypted");
    tui_review_line("Hostname", p->hostname);
    tui_review_line("Admin user", p->admin_user);
    tui_review_line("Network", p->net_mode);
    tui_review_line("Profiles", p->profiles);
    if (t->ndisks > 0 && t->disk_idx >= 0 && t->disk_idx < t->ndisks) {
        snprintf(diskline, sizeof(diskline), "%s (%lu MiB)", p->disk,
                 (unsigned long)(t->disks[t->disk_idx].sectors / 2048ULL));
        tui_review_line("Disk", diskline);
    } else {
        tui_review_line("Disk", p->disk);
    }
    tui_review_line("Encryption", pass);
    tui_review_line("Spid3rWeb", p->spid3rweb ? "install (default on)" : "skip");
    tui_review_line("Remote tunnel",
                    p->remote_tunnel ? "ON - opt-in (no listener until enabled)" : "off (default)");
}

static void tui_render(tui_state_t *t) {
    g_tui_len = 0;
    tui_emitf("\x1b[2J\x1b[H");
    tui_emitf("+----------------------------------------------------------------------+\n");
    tui_boxline("YamOS " YAMOS_INSTALLER_VERSION "  -  First-run installer");
    tui_boxline("Keyboard-only setup: disk > network > admin > options > review");
    tui_emitf("+----------------------------------------------------------------------+\n");
    tui_render_rail(t->step);
    tui_emitf("\n");
    if (t->step == STEP_REVIEW) {
        tui_emitf("  Step 5/6 - Review (nothing is written until you confirm)\n");
        tui_emitf("  ----------------------------------------------------------------------\n");
        tui_render_review(t);
    } else {
        tui_emitf("  Step %d/6 - %s\n", t->step + 1, g_step_names[t->step]);
        tui_emitf("  ----------------------------------------------------------------------\n");
        int n = g_step_field_counts[t->step];
        for (int i = 0; i < n; i++) tui_render_field(t, g_step_fields[t->step][i]);
    }
    tui_emitf("\n");
    tui_emitf("  Up/Down field  Left/Right change  Enter select/next  Tab next step\n");
    tui_emitf("  Esc back  Space toggle  Type to edit  (fits 80x24, no mouse needed)\n");
    char err[160];
    if (tui_validate_step(t, t->step, err, sizeof(err)))
        tui_emitf("  OK  This step is valid.\n");
    else
        tui_emitf("  ! %s\n", err);
    if (t->status[0]) tui_emitf("  %s\n", t->status);
    tui_flush();
}

static void tui_set_status(tui_state_t *t, const char *msg) {
    strncpy(t->status, msg, sizeof(t->status) - 1);
    t->status[sizeof(t->status) - 1] = 0;
}

static void tui_edit_text(char *dst, usize cap, int c) {
    usize n = strlen(dst);
    if (c == 0x7f || c == 0x08) {
        if (n > 0) dst[n - 1] = 0;
        return;
    }
    if (c >= 0x20 && c < 0x7f && n + 1 < cap) {
        dst[n] = (char)c;
        dst[n + 1] = 0;
    }
}

static void tui_toggle_field(tui_state_t *t, int f, int dir) {
    switch (f) {
    case F_DISK:
        if (t->ndisks > 0) {
            t->disk_idx = (t->disk_idx + dir + t->ndisks) % t->ndisks;
            strncpy(t->plan.disk, t->disks[t->disk_idx].name,
                    sizeof(t->plan.disk) - 1);
            t->plan.disk[sizeof(t->plan.disk) - 1] = 0;
        }
        break;
    case F_NETMODE:
        strcpy(t->plan.net_mode,
               strcmp(t->plan.net_mode, "dhcp") == 0 ? "static" : "dhcp");
        break;
    case F_ENCRYPT:
        t->plan.encrypt = !t->plan.encrypt;
        break;
    case F_PROF_WEB:
        t->prof_web = !t->prof_web;
        tui_rebuild_profiles(t);
        break;
    case F_PROF_DB:
        t->prof_db = !t->prof_db;
        tui_rebuild_profiles(t);
        break;
    case F_PROF_OPS:
        t->prof_ops = !t->prof_ops;
        tui_rebuild_profiles(t);
        break;
    case F_SPID3RWEB:
        t->plan.spid3rweb = !t->plan.spid3rweb;
        break;
    case F_TUNNEL:
        t->plan.remote_tunnel = !t->plan.remote_tunnel;
        break;
    default:
        break;
    }
}

static int tui_run(install_plan_t *out_plan) {
    static tui_state_t t;
    memset(&t, 0, sizeof(t));
    plan_defaults(&t.plan);
    t.ndisks = list_install_disks(t.disks, 16);
    /* default to the first writable disk */
    for (int i = 0; i < t.ndisks; i++) {
        if (t.disks[i].writable) { t.disk_idx = i; break; }
    }
    if (t.ndisks > 0)
        strncpy(t.plan.disk, t.disks[t.disk_idx].name, sizeof(t.plan.disk) - 1);
    t.step = STEP_DISK;
    t.field = 0;
    t.running = 1;
    tui_set_status(&t, "Welcome. Use the arrow keys and Enter; Esc goes back.");

    while (t.running) {
        tui_render(&t);
        int c = tty_getc_wait(1000);
        if (c < 0) continue;
        int key = c;
        if (c == 0x1b) {
            int c2 = tty_getc_wait(250);
            if (c2 == '[') {
                int c3 = tty_getc_wait(250);
                if (c3 == 'A') key = 'U';
                else if (c3 == 'B') key = 'D';
                else if (c3 == 'C') key = 'R';
                else if (c3 == 'D') key = 'L';
                else key = 'B';
            } else {
                key = 'B';
            }
        }
        int n = g_step_field_counts[t.step];
        int cur_f = g_step_fields[t.step][t.field];
        if (key == 'U') {
            t.field = (t.field + n - 1) % n;
            t.status[0] = 0;
        } else if (key == 'D') {
            t.field = (t.field + 1) % n;
            t.status[0] = 0;
        } else if (key == 'L' || key == 'R') {
            int dir = (key == 'L') ? -1 : 1;
            if (tui_field_is_toggle(cur_f)) {
                tui_toggle_field(&t, cur_f, dir);
                t.status[0] = 0;
            }
        } else if (key == '\t') {
            char err[160];
            if (t.step == STEP_REVIEW) {
                tui_set_status(&t, "Review: press Enter on 'Install now' or Esc to go back.");
            } else if (tui_validate_step(&t, t.step, err, sizeof(err))) {
                t.step++;
                t.field = 0;
                t.status[0] = 0;
            } else {
                tui_set_status(&t, "Not yet - fix the error shown below.");
            }
        } else if (key == 'B') {
            if (t.step > 0) {
                t.step--;
                t.field = 0;
                tui_set_status(&t, "Went back. Nothing has been written yet.");
            } else {
                tui_set_status(&t, "Already at the first step.");
            }
        } else if (key == '\r' || key == '\n') {
            if (cur_f == F_CONTINUE) {
                if (t.step == STEP_REVIEW) {
                    char err[160];
                    int bad = tui_first_bad_step(&t, err, sizeof(err));
                    if (bad >= 0) {
                        t.step = bad;
                        t.field = 0;
                        tui_set_status(&t, "Cannot install yet - fix the error shown below.");
                    } else {
                        printf("\x1b[2J\x1b[H");
                        printf("[TUI] Step 6/6 - Install\n[TUI] starting install\n");
                        int rc = install_run(&t.plan);
                        *out_plan = t.plan;
                        return rc;
                    }
                } else {
                    char err[160];
                    if (tui_validate_step(&t, t.step, err, sizeof(err))) {
                        t.step++;
                        t.field = 0;
                        t.status[0] = 0;
                    } else {
                        tui_set_status(&t, "Not yet - fix the error shown below.");
                    }
                }
            } else if (cur_f == F_CANCEL) {
                printf("\n[TUI] cancelled\n");
                t.running = 0;
                return -2;
            } else if (tui_field_is_toggle(cur_f)) {
                tui_toggle_field(&t, cur_f, 1);
                t.status[0] = 0;
            } else {
                t.field = (t.field + 1) % n;
            }
        } else if (key == ' ') {
            if (tui_field_is_toggle(cur_f)) {
                tui_toggle_field(&t, cur_f, 1);
                t.status[0] = 0;
            } else if (tui_field_is_text(cur_f) && tui_field_active(&t, cur_f)) {
                usize cap = 0;
                char *buf = tui_field_buf(&t, cur_f, &cap);
                if (buf) tui_edit_text(buf, cap, ' ');
            }
        } else if (key == 0x7f || key == 0x08) {
            if (tui_field_is_text(cur_f) && tui_field_active(&t, cur_f)) {
                usize cap = 0;
                char *buf = tui_field_buf(&t, cur_f, &cap);
                if (buf) tui_edit_text(buf, cap, key);
                t.status[0] = 0;
            }
        } else if (key >= 0x20 && key < 0x7f) {
            if (tui_field_is_text(cur_f) && tui_field_active(&t, cur_f)) {
                usize cap = 0;
                char *buf = tui_field_buf(&t, cur_f, &cap);
                if (buf) tui_edit_text(buf, cap, key);
                t.status[0] = 0;
            }
        }
    }
    return -2;
}

/* ---- Full-Face Interactive Installer (--full) --------------------------
 * 8-step Linux-class installer working identically on VGA framebuffer and
 * serial consoles (fits 80x24):
 *   1 System   - live CPU, RAM, firmware, NIC, and disk inventory preflight
 *   2 Storage  - disk picker, GPT overwrite, layout, ESP/Swap/YamFS, encrypt
 *   3 Memory   - physical RAM summary, ZRAM limit, disk swap, workload profile
 *   4 Network  - live NIC status, hostname, DHCP vs static IPv4/GW/DNS
 *   5 Access   - timezone, admin user/password, zero-pw mode, SSH + pubkey
 *   6 Services - web/db/ops profiles, Spid3rWeb, remote tunnel, cloud-init
 *   7 Review   - full summary, save answer file, confirm destructive write
 *   8 Install  - live progress bar, then Reboot / Power Off / Shell
 * ------------------------------------------------------------------------ */

enum {
    FS_SYS = 0, FS_STORAGE, FS_MEM, FS_NET, FS_ACCESS, FS_SVC, FS_REVIEW, FS_RUN, FS_COUNT
};

enum {
    FF_CONTINUE = 0, FF_RESCAN, FF_EXIT,
    FF_DISK, FF_FORCE, FF_LAYOUT, FF_ESP, FF_SWAP, FF_YAMFS, FF_ENCRYPT, FF_VOLPASS, FF_VOLPASS2,
    FF_ZRAM, FF_MEMPROF,
    FF_HOST, FF_NETMODE, FF_ADDR, FF_GW, FF_DNS,
    FF_TZ, FF_USER, FF_PASS, FF_PASS2, FF_ZEROPW, FF_SSH, FF_SSHKEY,
    FF_PROF_WEB, FF_PROF_DB, FF_PROF_OPS, FF_SPID3RWEB, FF_TUNNEL, FF_CLOUDINIT,
    FF_INSTALL, FF_SAVE_ANS, FF_BACK, FF_CANCEL,
    FF_FIELD_COUNT
};

static const char *g_full_step_short[FS_COUNT] = {
    "Sys", "Disk", "Mem", "Net", "Auth", "Svc", "Rev", "Run"
};

static const char *g_full_step_title[FS_COUNT] = {
    "System & Hardware Preflight",
    "Storage & Partitioning",
    "Memory, RAM & Swap Tuning",
    "Network & Hostname",
    "Region, Admin & SSH",
    "Services & Cloud Platform",
    "Review & Confirm",
    "Installing YamOS"
};

static const int g_full_fields[FS_COUNT][12] = {
    { FF_CONTINUE, FF_RESCAN, FF_EXIT, -1 },
    { FF_DISK, FF_FORCE, FF_LAYOUT, FF_ESP, FF_SWAP, FF_YAMFS, FF_ENCRYPT, FF_VOLPASS, FF_VOLPASS2, FF_CONTINUE, -1 },
    { FF_ZRAM, FF_SWAP, FF_MEMPROF, FF_CONTINUE, -1 },
    { FF_HOST, FF_NETMODE, FF_ADDR, FF_GW, FF_DNS, FF_CONTINUE, -1 },
    { FF_TZ, FF_USER, FF_PASS, FF_PASS2, FF_ZEROPW, FF_SSH, FF_SSHKEY, FF_CONTINUE, -1 },
    { FF_PROF_WEB, FF_PROF_DB, FF_PROF_OPS, FF_SPID3RWEB, FF_TUNNEL, FF_CLOUDINIT, FF_CONTINUE, -1 },
    { FF_INSTALL, FF_SAVE_ANS, FF_BACK, FF_CANCEL, -1 },
    { -1 }
};
static const int g_full_field_counts[FS_COUNT] = { 3, 10, 4, 6, 8, 7, 4, 0 };

typedef struct {
    install_plan_t plan;
    yam_installer_sysinfo_t sys;
    yam_installer_disk_t disks[16];
    int disk_has_gpt[16];
    int ndisks;
    int disk_idx;
    int custom_layout;
    char esp_str[16];
    char swap_str[16];
    char yamfs_str[16];
    char pass2[64];
    char volpass2[64];
    int prof_web, prof_db, prof_ops;
    int step;
    int field;
    int running;
    int prog_step;
    int prog_total;
    char prog_label[80];
    char status[128];
} full_state_t;

static full_state_t g_full_state;

static u32 ft_ram_mib(const full_state_t *f) {
    return (u32)(f->sys.ram_total_bytes / (1024ULL * 1024ULL));
}

static u32 ft_disk_mib(const full_state_t *f, int idx) {
    if (idx < 0 || idx >= f->ndisks) return 0;
    return (u32)(f->disks[idx].sectors / 2048ULL);
}

static void ft_probe_gpt(full_state_t *f) {
    u8 sec[512];
    for (int i = 0; i < f->ndisks; i++) {
        f->disk_has_gpt[i] = 0;
        if (blk_read(f->disks[i].name, 1, 1, sec) == 0 &&
            memcmp(sec, "EFI PART", 8) == 0) {
            f->disk_has_gpt[i] = 1;
        }
    }
}

static void ft_sync_num_strings(full_state_t *f) {
    snprintf(f->esp_str, sizeof(f->esp_str), "%u", f->plan.esp_mib);
    snprintf(f->swap_str, sizeof(f->swap_str), "%u", f->plan.swap_mib);
    snprintf(f->yamfs_str, sizeof(f->yamfs_str), "%u", f->plan.yamfs_mib);
}

static void ft_apply_auto_layout(full_state_t *f) {
    u32 dmib = ft_disk_mib(f, f->disk_idx);
    u32 rmib = ft_ram_mib(f);
    f->plan.esp_mib = (dmib >= 512u) ? 160u : 96u;
    if (dmib >= 1024u) {
        u32 sw = rmib > 512u ? 512u : (rmib >= 128u ? rmib : 128u);
        f->plan.swap_mib = sw;
    } else if (dmib >= 512u) {
        f->plan.swap_mib = 128u;
    } else {
        f->plan.swap_mib = 0u;
    }
    f->plan.yamfs_mib = 0u;
    ft_sync_num_strings(f);
}

static void ft_rescan(full_state_t *f) {
    (void)get_sysinfo(&f->sys);
    f->ndisks = list_install_disks(f->disks, 16);
    ft_probe_gpt(f);
    if (f->disk_idx >= f->ndisks) f->disk_idx = 0;
    for (int i = 0; i < f->ndisks; i++) {
        if (f->disks[i].writable && !f->disks[f->disk_idx].writable) {
            f->disk_idx = i;
            break;
        }
    }
    if (f->ndisks > 0) {
        strncpy(f->plan.disk, f->disks[f->disk_idx].name, sizeof(f->plan.disk) - 1);
        f->plan.disk[sizeof(f->plan.disk) - 1] = 0;
        if (!f->custom_layout) ft_apply_auto_layout(f);
    } else {
        f->plan.disk[0] = 0;
    }
}

static void ft_rebuild_profiles(full_state_t *f) {
    char buf[64];
    strcpy(buf, "base");
    if (f->prof_web) { usize l = strlen(buf); snprintf(buf + l, sizeof(buf) - l, ",web"); }
    if (f->prof_db)  { usize l = strlen(buf); snprintf(buf + l, sizeof(buf) - l, ",db"); }
    if (f->prof_ops) { usize l = strlen(buf); snprintf(buf + l, sizeof(buf) - l, ",ops"); }
    strncpy(f->plan.profiles, buf, sizeof(f->plan.profiles) - 1);
    f->plan.profiles[sizeof(f->plan.profiles) - 1] = 0;
}

static void ft_sync_nums_from_strings(full_state_t *f) {
    u32 v = 0;
    if (parse_uint(f->esp_str, &v) == 0) f->plan.esp_mib = v;
    if (parse_uint(f->swap_str, &v) == 0) f->plan.swap_mib = v;
    if (parse_uint(f->yamfs_str, &v) == 0) f->plan.yamfs_mib = v;
}

static void ft_pad_str(char *dst, usize cap, const char *src, usize width) {
    usize n = src ? strlen(src) : 0;
    if (n > width) n = width;
    if (n + 1 > cap) n = cap - 1;
    if (n > 0) memcpy(dst, src, n);
    while (n < width && n + 1 < cap) dst[n++] = ' ';
    dst[n] = 0;
}

static void ft_progress_render(int step, int total, const char *label) {
    full_state_t *f = &g_full_state;
    f->prog_step = step;
    f->prog_total = total > 0 ? total : 7;
    strncpy(f->prog_label, label ? label : "", sizeof(f->prog_label) - 1);
    f->prog_label[sizeof(f->prog_label) - 1] = 0;

    int pct = (f->prog_step * 100) / f->prog_total;
    int bars = (pct * 40) / 100;
    char bar[48];
    for (int i = 0; i < 40; i++) bar[i] = (i < bars) ? '#' : '-';
    bar[40] = 0;

    char dpad[42];
    ft_pad_str(dpad, sizeof(dpad), f->plan.disk, 41);

    g_tui_len = 0;
    tui_emitf("\x1b[2J\x1b[H");
    tui_emitf("+--------------------------------------------------------------------------+\n");
    tui_emitf("|  YamOS " YAMOS_INSTALLER_VERSION "  -  Installing to %s|\n", dpad);
    tui_emitf("+--------------------------------------------------------------------------+\n\n");
    tui_emitf("  Step 8/8 - %s\n\n", g_full_step_title[FS_RUN]);
    tui_emitf("  [%s] %3d%% (%d/%d)\n\n", bar, pct, f->prog_step, f->prog_total);
    tui_emitf("  Current: %s\n\n", f->prog_label);
    tui_emitf("  Please do not power off this machine while writing to disk.\n");
    tui_flush();
}

static int ft_field_is_toggle(int ff) {
    return ff == FF_DISK || ff == FF_FORCE || ff == FF_LAYOUT || ff == FF_ENCRYPT ||
           ff == FF_ZRAM || ff == FF_MEMPROF || ff == FF_NETMODE || ff == FF_TZ ||
           ff == FF_ZEROPW || ff == FF_SSH || ff == FF_PROF_WEB || ff == FF_PROF_DB ||
           ff == FF_PROF_OPS || ff == FF_SPID3RWEB || ff == FF_TUNNEL || ff == FF_CLOUDINIT;
}

static int ft_field_is_text(int ff) {
    return ff == FF_ESP || ff == FF_SWAP || ff == FF_YAMFS || ff == FF_VOLPASS ||
           ff == FF_VOLPASS2 || ff == FF_HOST || ff == FF_ADDR || ff == FF_GW ||
           ff == FF_DNS || ff == FF_USER || ff == FF_PASS || ff == FF_PASS2 ||
           ff == FF_SSHKEY;
}

static int ft_field_active(const full_state_t *f, int ff) {
    if (ff == FF_ESP || ff == FF_SWAP || ff == FF_YAMFS) {
        if (f->step == FS_MEM && ff == FF_SWAP) return 1;
        return f->custom_layout != 0;
    }
    if (ff == FF_VOLPASS || ff == FF_VOLPASS2) return f->plan.encrypt != 0;
    if (ff == FF_ADDR || ff == FF_GW || ff == FF_DNS)
        return strcmp(f->plan.net_mode, "static") == 0;
    if (ff == FF_PASS || ff == FF_PASS2) return !f->plan.zero_root_password;
    return 1;
}

static char *ft_field_buf(full_state_t *f, int ff, usize *cap) {
    *cap = 0;
    switch (ff) {
    case FF_ESP:      *cap = sizeof(f->esp_str); return f->esp_str;
    case FF_SWAP:     *cap = sizeof(f->swap_str); return f->swap_str;
    case FF_YAMFS:    *cap = sizeof(f->yamfs_str); return f->yamfs_str;
    case FF_VOLPASS:  *cap = sizeof(f->plan.vol_pass); return f->plan.vol_pass;
    case FF_VOLPASS2: *cap = sizeof(f->volpass2); return f->volpass2;
    case FF_HOST:     *cap = sizeof(f->plan.hostname); return f->plan.hostname;
    case FF_ADDR:     *cap = sizeof(f->plan.net_addr); return f->plan.net_addr;
    case FF_GW:       *cap = sizeof(f->plan.net_gw); return f->plan.net_gw;
    case FF_DNS:      *cap = sizeof(f->plan.net_dns); return f->plan.net_dns;
    case FF_USER:     *cap = sizeof(f->plan.admin_user); return f->plan.admin_user;
    case FF_PASS:     *cap = sizeof(f->plan.admin_password); return f->plan.admin_password;
    case FF_PASS2:    *cap = sizeof(f->pass2); return f->pass2;
    case FF_SSHKEY:   *cap = sizeof(f->plan.ssh_pubkey); return f->plan.ssh_pubkey;
    default: return NULL;
    }
}

static const char *ft_field_label(int ff) {
    switch (ff) {
    case FF_CONTINUE: return "Continue";
    case FF_RESCAN:   return "Rescan hardware";
    case FF_EXIT:     return "Exit to shell";
    case FF_DISK:     return "Target disk";
    case FF_FORCE:    return "Overwrite GPT";
    case FF_LAYOUT:   return "Partition layout";
    case FF_ESP:      return "ESP size (MiB)";
    case FF_SWAP:     return "Swap size (MiB)";
    case FF_YAMFS:    return "YamFS MiB (0=all)";
    case FF_ENCRYPT:  return "Encrypt volume";
    case FF_VOLPASS:  return "Volume passphrase";
    case FF_VOLPASS2: return "Confirm passphr.";
    case FF_ZRAM:     return "ZRAM compressed";
    case FF_MEMPROF:  return "Memory profile";
    case FF_HOST:     return "Hostname";
    case FF_NETMODE:  return "Network mode";
    case FF_ADDR:     return "IPv4/CIDR";
    case FF_GW:       return "Gateway";
    case FF_DNS:      return "DNS server";
    case FF_TZ:       return "Timezone";
    case FF_USER:     return "Admin user";
    case FF_PASS:     return "Admin password";
    case FF_PASS2:    return "Confirm password";
    case FF_ZEROPW:   return "Zero-pw cloud";
    case FF_SSH:      return "SSH server";
    case FF_SSHKEY:   return "SSH key (64-hex)";
    case FF_PROF_WEB: return "Profile: web";
    case FF_PROF_DB:  return "Profile: db";
    case FF_PROF_OPS: return "Profile: ops";
    case FF_SPID3RWEB:return "Install Spid3rWeb";
    case FF_TUNNEL:   return "Remote tunnel";
    case FF_CLOUDINIT:return "Cloud-init mode";
    case FF_INSTALL:  return "Install Now";
    case FF_SAVE_ANS: return "Save Answer File";
    case FF_BACK:     return "Back to Edit";
    case FF_CANCEL:   return "Cancel";
    default: return "?";
    }
}

static void ft_cycle_zram(full_state_t *f, int dir) {
    static const u32 opts[5] = { ZRAM_AUTO, 0u, 64u, 128u, 256u };
    int idx = 0;
    for (int i = 0; i < 5; i++) if (f->plan.zram_mib == opts[i]) idx = i;
    idx = (idx + dir + 5) % 5;
    f->plan.zram_mib = opts[idx];
}

static void ft_toggle_field(full_state_t *f, int ff, int dir) {
    switch (ff) {
    case FF_DISK:
        if (f->ndisks > 0) {
            f->disk_idx = (f->disk_idx + dir + f->ndisks) % f->ndisks;
            strncpy(f->plan.disk, f->disks[f->disk_idx].name, sizeof(f->plan.disk) - 1);
            f->plan.disk[sizeof(f->plan.disk) - 1] = 0;
            if (!f->custom_layout) ft_apply_auto_layout(f);
        }
        break;
    case FF_FORCE:
        f->plan.force = !f->plan.force;
        break;
    case FF_LAYOUT:
        f->custom_layout = !f->custom_layout;
        if (!f->custom_layout) ft_apply_auto_layout(f);
        break;
    case FF_ENCRYPT:
        f->plan.encrypt = !f->plan.encrypt;
        break;
    case FF_ZRAM:
        ft_cycle_zram(f, dir);
        break;
    case FF_MEMPROF: {
        int idx = 0;
        for (int i = 0; i < MEM_PROFILE_COUNT; i++)
            if (strcmp(f->plan.memory_profile, g_mem_profiles[i]) == 0) idx = i;
        idx = (idx + dir + MEM_PROFILE_COUNT) % MEM_PROFILE_COUNT;
        strcpy(f->plan.memory_profile, g_mem_profiles[idx]);
        break;
    }
    case FF_NETMODE:
        strcpy(f->plan.net_mode, strcmp(f->plan.net_mode, "dhcp") == 0 ? "static" : "dhcp");
        break;
    case FF_TZ: {
        int idx = tz_lookup(f->plan.timezone, NULL);
        if (idx < 0) idx = 0;
        idx = (idx + dir + TZ_COUNT) % TZ_COUNT;
        strcpy(f->plan.timezone, g_timezones[idx].name);
        f->plan.timezone_explicit = 1;
        break;
    }
    case FF_ZEROPW:
        f->plan.zero_root_password = !f->plan.zero_root_password;
        break;
    case FF_SSH:
        f->plan.ssh_enabled = !f->plan.ssh_enabled;
        break;
    case FF_PROF_WEB:
        f->prof_web = !f->prof_web;
        ft_rebuild_profiles(f);
        break;
    case FF_PROF_DB:
        f->prof_db = !f->prof_db;
        ft_rebuild_profiles(f);
        break;
    case FF_PROF_OPS:
        f->prof_ops = !f->prof_ops;
        ft_rebuild_profiles(f);
        break;
    case FF_SPID3RWEB:
        f->plan.spid3rweb = !f->plan.spid3rweb;
        break;
    case FF_TUNNEL:
        f->plan.remote_tunnel = !f->plan.remote_tunnel;
        break;
    case FF_CLOUDINIT: {
        int idx = 0;
        for (int i = 0; i < CLOUD_MODE_COUNT; i++)
            if (strcmp(f->plan.cloud_init, g_cloud_modes[i]) == 0) idx = i;
        idx = (idx + dir + CLOUD_MODE_COUNT) % CLOUD_MODE_COUNT;
        strcpy(f->plan.cloud_init, g_cloud_modes[idx]);
        break;
    }
    default:
        break;
    }
}

static int ft_validate_step(const full_state_t *f, int step, char *err, usize cap) {
    const install_plan_t *p = &f->plan;
    switch (step) {
    case FS_SYS:
        if (f->ndisks <= 0) {
            snprintf(err, cap, "No installable disks found (RAM disks excluded).");
            return 0;
        }
        return 1;
    case FS_STORAGE: {
        if (f->ndisks <= 0 || f->disk_idx < 0 || f->disk_idx >= f->ndisks) {
            snprintf(err, cap, "Select a valid target disk.");
            return 0;
        }
        if (!f->disks[f->disk_idx].writable) {
            snprintf(err, cap, "Disk %s is read-only.", p->disk);
            return 0;
        }
        if (f->disks[f->disk_idx].sectors < 262144ULL) {
            snprintf(err, cap, "Disk %s is too small (min 128 MiB).", p->disk);
            return 0;
        }
        if (f->disk_has_gpt[f->disk_idx] && !p->force) {
            snprintf(err, cap, "Existing GPT on %s - set Overwrite GPT to yes.", p->disk);
            return 0;
        }
        if (p->esp_mib < 64u || p->esp_mib > 512u) {
            snprintf(err, cap, "ESP size must be 64..512 MiB.");
            return 0;
        }
        if (p->swap_mib > 4096u) {
            snprintf(err, cap, "Swap size must be 0..4096 MiB.");
            return 0;
        }
        if (p->yamfs_mib != 0u && p->yamfs_mib < 32u) {
            snprintf(err, cap, "YamFS size must be 0 (rest) or >= 32 MiB.");
            return 0;
        }
        u64 total = f->disks[f->disk_idx].sectors;
        u64 tag_res = p->encrypt ? ((total * 16ULL + 527ULL) / 528ULL + 64ULL) : 0ULL;
        u64 need = 2048ULL + (u64)p->esp_mib * 2048ULL + 2048ULL + 8192ULL +
                   (u64)p->swap_mib * 2048ULL + 34ULL + 2048ULL + tag_res;
        if (total <= need) {
            snprintf(err, cap, "Partitions exceed disk size (%u MiB).", ft_disk_mib(f, f->disk_idx));
            return 0;
        }
        if (p->yamfs_mib > 0u) {
            u64 avail = total - (2048ULL + (u64)p->esp_mib * 2048ULL + 2048ULL +
                                 (u64)p->swap_mib * 2048ULL + 34ULL + 2048ULL + tag_res);
            if ((u64)p->yamfs_mib * 2048ULL > avail) {
                snprintf(err, cap, "YamFS %u MiB exceeds free %lu MiB.",
                         p->yamfs_mib, (unsigned long)(avail / 2048ULL));
                return 0;
            }
        }
        if (p->encrypt) {
            if (strlen(p->vol_pass) < 8) {
                snprintf(err, cap, "Volume passphrase must be >= 8 chars (or turn encrypt off).");
                return 0;
            }
            if (strcmp(p->vol_pass, f->volpass2) != 0) {
                snprintf(err, cap, "Volume passphrases do not match.");
                return 0;
            }
        }
        return 1;
    }
    case FS_MEM:
        if (p->zram_mib != ZRAM_AUTO && p->zram_mib > 256u) {
            snprintf(err, cap, "ZRAM must be auto or 0..256 MiB.");
            return 0;
        }
        if (!valid_mem_profile(p->memory_profile)) {
            snprintf(err, cap, "Invalid memory profile.");
            return 0;
        }
        return 1;
    case FS_NET:
        if (!str_valid_token(p->hostname, 1) || strlen(p->hostname) > 32) {
            snprintf(err, cap, "Hostname: letters, digits, '-' or '.' (max 32).");
            return 0;
        }
        if (strcmp(p->net_mode, "static") == 0) {
            if (!valid_cidr_str(p->net_addr)) {
                snprintf(err, cap, "Static IP must be IPv4/CIDR (e.g. 10.0.2.15/24).");
                return 0;
            }
            if (p->net_gw[0] && !valid_ipv4_str(p->net_gw)) {
                snprintf(err, cap, "Invalid gateway IPv4 address.");
                return 0;
            }
            if (p->net_dns[0] && !valid_ipv4_str(p->net_dns)) {
                snprintf(err, cap, "Invalid DNS IPv4 address.");
                return 0;
            }
        }
        return 1;
    case FS_ACCESS:
        if (tz_lookup(p->timezone, NULL) < 0) {
            snprintf(err, cap, "Select a valid timezone.");
            return 0;
        }
        if (!str_valid_token(p->admin_user, 0) || strlen(p->admin_user) > 31) {
            snprintf(err, cap, "Invalid admin username.");
            return 0;
        }
        if (!p->zero_root_password) {
            if (strlen(p->admin_password) < 8) {
                snprintf(err, cap, "Admin password must be at least 8 characters.");
                return 0;
            }
            if (strcmp(p->admin_password, f->pass2) != 0) {
                snprintf(err, cap, "Admin passwords do not match.");
                return 0;
            }
        }
        if (p->ssh_pubkey[0] && !valid_hex_str(p->ssh_pubkey, 64)) {
            snprintf(err, cap, "SSH key must be empty or 64 hex chars.");
            return 0;
        }
        return 1;
    case FS_SVC:
        if (!p->profiles[0]) {
            snprintf(err, cap, "Select at least base profile.");
            return 0;
        }
        if (!valid_cloud_mode(p->cloud_init)) {
            snprintf(err, cap, "Invalid cloud-init mode.");
            return 0;
        }
        return 1;
    case FS_REVIEW:
        for (int s = 0; s < FS_REVIEW; s++)
            if (!ft_validate_step(f, s, err, cap)) return 0;
        return 1;
    default:
        return 1;
    }
}

static int ft_save_answer_file(const full_state_t *f, const char *path) {
    static char buf[1536];
    const install_plan_t *p = &f->plan;
    char zstr[16];
    if (p->zram_mib == ZRAM_AUTO) strcpy(zstr, "auto");
    else snprintf(zstr, sizeof(zstr), "%u", p->zram_mib);
    int n = snprintf(buf, sizeof(buf),
        "# YamOS installer answer file (generated by yaminstall --full)\n"
        "disk=%s\nforce=%s\nesp_mib=%u\nswap_mib=%u\nyamfs_mib=%u\n"
        "encrypt=%s\nzram_mib=%s\nmemory_profile=%s\n"
        "hostname=%s\nnetwork=%s\naddress=%s\ngateway=%s\ndns=%s\n"
        "timezone=%s\nadmin_user=%s\nzero_root_password=%s\n"
        "ssh_enabled=%s\nprofiles=%s\nspid3rweb=%s\nremote_tunnel=%s\ncloud_init=%s\n",
        p->disk, p->force ? "yes" : "no", p->esp_mib, p->swap_mib, p->yamfs_mib,
        p->encrypt ? "yes" : "no", zstr, p->memory_profile,
        p->hostname, p->net_mode, p->net_addr, p->net_gw, p->net_dns,
        p->timezone, p->admin_user, p->zero_root_password ? "yes" : "no",
        p->ssh_enabled ? "yes" : "no", p->profiles,
        p->spid3rweb ? "yes" : "no", p->remote_tunnel ? "yes" : "no", p->cloud_init);
    if (n <= 0 || (usize)n >= sizeof(buf)) return -1;
    return write_text_file(path, buf, (usize)n);
}

static void ft_field_value(const full_state_t *f, int ff, char *out, usize cap) {
    const install_plan_t *p = &f->plan;
    switch (ff) {
    case FF_CONTINUE: snprintf(out, cap, "<Enter>"); break;
    case FF_RESCAN:   snprintf(out, cap, "<Re-probe CPU/RAM/disks>"); break;
    case FF_EXIT:     snprintf(out, cap, "<Return to shell>"); break;
    case FF_DISK:
        if (f->ndisks > 0) {
            const yam_installer_disk_t *d = &f->disks[f->disk_idx];
            snprintf(out, cap, "%s %uMiB %s%s <>", d->name, ft_disk_mib(f, f->disk_idx),
                     disk_kind_label(d->kind), f->disk_has_gpt[f->disk_idx] ? " [GPT]" : "");
        } else snprintf(out, cap, "(none found)");
        break;
    case FF_FORCE:
        snprintf(out, cap, "%s  < >", p->force ? "yes (overwrite!)" : "no (protect GPT)");
        break;
    case FF_LAYOUT:
        snprintf(out, cap, "%s  < >", f->custom_layout ? "Custom sizes" : "Auto recommended");
        break;
    case FF_ESP:      snprintf(out, cap, "%s%s", f->esp_str, f->custom_layout ? "" : " (auto)"); break;
    case FF_SWAP:     snprintf(out, cap, "%s%s", f->swap_str,
                               (f->step == FS_MEM || f->custom_layout) ? "" : " (auto)"); break;
    case FF_YAMFS:    snprintf(out, cap, "%s%s", f->yamfs_str, f->custom_layout ? "" : " (rest)"); break;
    case FF_ENCRYPT:  snprintf(out, cap, "%s  < >", p->encrypt ? "yes (ChaCha20-Poly1305)" : "NO (plaintext)"); break;
    case FF_VOLPASS:
        if (!p->encrypt) snprintf(out, cap, "(encryption off)");
        else tui_mask(out, cap, p->vol_pass);
        break;
    case FF_VOLPASS2:
        if (!p->encrypt) snprintf(out, cap, "(encryption off)");
        else tui_mask(out, cap, f->volpass2);
        break;
    case FF_ZRAM:
        if (p->zram_mib == ZRAM_AUTO) snprintf(out, cap, "auto (%u MiB)  < >",
                                               ft_ram_mib(f) / 2u > 256u ? 256u : ft_ram_mib(f) / 2u);
        else if (p->zram_mib == 0u) snprintf(out, cap, "0 (disabled)  < >");
        else snprintf(out, cap, "%u MiB  < >", p->zram_mib);
        break;
    case FF_MEMPROF:
        snprintf(out, cap, "%s (swap=%u)  < >", p->memory_profile, mem_profile_swappiness(p->memory_profile));
        break;
    case FF_HOST:     snprintf(out, cap, "%s", p->hostname); break;
    case FF_NETMODE:  snprintf(out, cap, "%s  < >", p->net_mode); break;
    case FF_ADDR:     snprintf(out, cap, "%s", strcmp(p->net_mode, "static") == 0 ? (p->net_addr[0] ? p->net_addr : "(required)") : "(dhcp)"); break;
    case FF_GW:       snprintf(out, cap, "%s", strcmp(p->net_mode, "static") == 0 ? (p->net_gw[0] ? p->net_gw : "(optional)") : "(dhcp)"); break;
    case FF_DNS:      snprintf(out, cap, "%s", strcmp(p->net_mode, "static") == 0 ? (p->net_dns[0] ? p->net_dns : "(optional)") : "(dhcp)"); break;
    case FF_TZ: {
        int off = 0;
        (void)tz_lookup(p->timezone, &off);
        int aoff = off < 0 ? -off : off;
        snprintf(out, cap, "%s (UTC%c%d:%02d) <>", p->timezone,
                 off < 0 ? '-' : '+', aoff / 60, aoff % 60);
        break;
    }
    case FF_USER:     snprintf(out, cap, "%s", p->admin_user); break;
    case FF_PASS:     if (p->zero_root_password) snprintf(out, cap, "(disabled)"); else tui_mask(out, cap, p->admin_password); break;
    case FF_PASS2:    if (p->zero_root_password) snprintf(out, cap, "(disabled)"); else tui_mask(out, cap, f->pass2); break;
    case FF_ZEROPW:   snprintf(out, cap, "%s  < >", p->zero_root_password ? "yes (cloud SSH only)" : "no (local password)"); break;
    case FF_SSH:      snprintf(out, cap, "%s  < >", p->ssh_enabled ? "yes (yamssh :22)" : "no (disabled)"); break;
    case FF_SSHKEY:   snprintf(out, cap, "%s", p->ssh_pubkey[0] ? p->ssh_pubkey : "(optional 64-hex)"); break;
    case FF_PROF_WEB: snprintf(out, cap, "%s  yamweb + yamweb-app", f->prof_web ? "[x]" : "[ ]"); break;
    case FF_PROF_DB:  snprintf(out, cap, "%s  ysbased (:5432/:6379)", f->prof_db ? "[x]" : "[ ]"); break;
    case FF_PROF_OPS: snprintf(out, cap, "%s  yamd, ypkg3, cloud-init", f->prof_ops ? "[x]" : "[ ]"); break;
    case FF_SPID3RWEB:snprintf(out, cap, "%s  < >", p->spid3rweb ? "yes (default on)" : "no"); break;
    case FF_TUNNEL:   snprintf(out, cap, "%s  < >", p->remote_tunnel ? "YES (opt-in)" : "no (default off)"); break;
    case FF_CLOUDINIT:snprintf(out, cap, "%s  < >", p->cloud_init); break;
    case FF_INSTALL:  snprintf(out, cap, "<Enter to write disk>"); break;
    case FF_SAVE_ANS: snprintf(out, cap, "<Write /tmp/answer.conf>"); break;
    case FF_BACK:     snprintf(out, cap, "<Return to previous step>"); break;
    case FF_CANCEL:   snprintf(out, cap, "<Exit without writing>"); break;
    default: out[0] = 0; break;
    }
}

static void ft_render_field(const full_state_t *f, int ff) {
    char lbl[24], val[96];
    const char *src = ft_field_label(ff);
    usize ll = strlen(src);
    if (ll > 18) ll = 18;
    memcpy(lbl, src, ll);
    while (ll < 18) lbl[ll++] = ' ';
    lbl[ll] = 0;
    ft_field_value(f, ff, val, sizeof(val));
    if (strlen(val) > 49) val[49] = 0;
    int cur = g_full_fields[f->step][f->field];
    if (ff == cur) tui_emitf("\x1b[7m>  %s %s\x1b[0m\n", lbl, val);
    else tui_emitf("   %s %s\n", lbl, val);
}

static void ft_render(const full_state_t *f) {
    g_tui_len = 0;
    tui_emitf("\x1b[2J\x1b[H");
    tui_emitf("+--------------------------------------------------------------------------+\n");
    tui_emitf("| YamOS " YAMOS_INSTALLER_VERSION " Installer | %u CPU | %u MiB RAM | %s | %d disk(s)         |\n",
              f->sys.cpu_count ? f->sys.cpu_count : 1u,
              ft_ram_mib(f),
              f->sys.firmware_uefi ? "UEFI" : "BIOS",
              f->ndisks);
    tui_emitf("+--------------------------------------------------------------------------+\n");
    tui_emitf(" ");
    for (int i = 0; i < FS_COUNT; i++) {
        char chip[12];
        snprintf(chip, sizeof(chip), "[%d %s]", i + 1, g_full_step_short[i]);
        if (i == f->step) tui_emitf("\x1b[7m%s\x1b[0m ", chip);
        else tui_emitf("%s ", chip);
    }
    tui_emitf("\n");
    tui_emitf("  Step %d/8 - %s\n", f->step + 1, g_full_step_title[f->step]);
    tui_emitf("  ------------------------------------------------------------------------\n");

    if (f->step == FS_SYS) {
        char cpu_clip[57];
        const char *cb = f->sys.cpu_brand[0] ? f->sys.cpu_brand : "x86_64";
        usize cbl = strlen(cb);
        if (cbl > 56) cbl = 56;
        memcpy(cpu_clip, cb, cbl);
        cpu_clip[cbl] = 0;
        tui_emitf("  CPU : %s (%u core)\n",
                  cpu_clip,
                  f->sys.cpu_count ? f->sys.cpu_count : 1u);
        tui_emitf("  RAM : %u MiB total, %u MiB free | ZRAM: %u MiB | Boot: %s\n",
                  ft_ram_mib(f),
                  (u32)(f->sys.ram_free_bytes / (1024ULL * 1024ULL)),
                  f->sys.zram_mib,
                  f->sys.firmware_uefi ? "UEFI" : "Legacy BIOS");
        u32 ip = f->sys.net_ip_host;
        tui_emitf("  NIC : %s (%s) IP=%u.%u.%u.%u\n",
                  f->sys.net_name[0] ? f->sys.net_name : "none",
                  f->sys.net_link_up ? "up" : "down",
                  (ip >> 24) & 0xFF, (ip >> 16) & 0xFF, (ip >> 8) & 0xFF, ip & 0xFF);
        tui_emitf("  Disks:");
        if (f->ndisks == 0) tui_emitf(" (none found)\n");
        else {
            tui_emitf("\n");
            int show = f->ndisks > 3 ? 3 : f->ndisks;
            for (int i = 0; i < show; i++) {
                char name_pad[9], kind_pad[8];
                ft_pad_str(name_pad, sizeof(name_pad), f->disks[i].name, 8);
                ft_pad_str(kind_pad, sizeof(kind_pad), disk_kind_label(f->disks[i].kind), 7);
                tui_emitf("    %s %s %6u MiB  %s  %s\n",
                          name_pad, kind_pad,
                          ft_disk_mib(f, i),
                          f->disks[i].writable ? "rw" : "ro",
                          f->disk_has_gpt[i] ? "GPT" : "empty");
            }
        }
        tui_emitf("\n");
    } else if (f->step == FS_REVIEW) {
        const install_plan_t *p = &f->plan;
        char zstr[16];
        if (p->zram_mib == ZRAM_AUTO) strcpy(zstr, "auto");
        else snprintf(zstr, sizeof(zstr), "%u MiB", p->zram_mib);
        u32 dmib = ft_disk_mib(f, f->disk_idx);
        u32 yrest = (dmib > p->esp_mib + p->swap_mib + 4u) ? (dmib - p->esp_mib - p->swap_mib - 4u) : 0u;
        tui_emitf("  Disk     : %s (%u MiB) | ESP %u | YamFS %u | Swap %u MiB\n",
                  p->disk, dmib, p->esp_mib, p->yamfs_mib ? p->yamfs_mib : yrest, p->swap_mib);
        tui_emitf("  Encrypt  : %s | Overwrite GPT: %s\n",
                  p->encrypt ? "ChaCha20-Poly1305" : "NO", p->force ? "yes" : "no");
        tui_emitf("  Memory   : RAM %u MiB | ZRAM %s | Profile %s\n",
                  ft_ram_mib(f), zstr, p->memory_profile);
        tui_emitf("  Network  : %s | %s %s\n",
                  p->hostname, p->net_mode, strcmp(p->net_mode, "static") == 0 ? p->net_addr : "");
        tui_emitf("  Access   : %s | user=%s | SSH=%s | cloud-init=%s\n",
                  p->timezone, p->admin_user, p->ssh_enabled ? "on" : "off", p->cloud_init);
        tui_emitf("  Services : %s | Spid3rWeb=%s | tunnel=%s\n\n",
                  p->profiles, p->spid3rweb ? "on" : "off", p->remote_tunnel ? "ON" : "off");
    } else if (f->step == FS_NET) {
        u32 ip = f->sys.net_ip_host;
        tui_emitf("  Live NIC: %s (%s) IP=%u.%u.%u.%u\n",
                  f->sys.net_name[0] ? f->sys.net_name : "none",
                  f->sys.net_link_up ? "up" : "down",
                  (ip >> 24) & 0xFF, (ip >> 16) & 0xFF, (ip >> 8) & 0xFF, ip & 0xFF);
    } else if (f->step == FS_MEM) {
        tui_emitf("  Detected RAM: %u MiB total, %u MiB free (host zram=%u MiB)\n",
                  ft_ram_mib(f),
                  (u32)(f->sys.ram_free_bytes / (1024ULL * 1024ULL)),
                  f->sys.zram_mib);
        tui_emitf("  Profiles: balanced(60) low-ram(80) server(30) database(10)\n");
    } else if (f->step == FS_STORAGE && f->ndisks > 0) {
        u32 dmib = ft_disk_mib(f, f->disk_idx);
        u32 est = (dmib > f->plan.esp_mib + f->plan.swap_mib + 4u)
                  ? (dmib - f->plan.esp_mib - f->plan.swap_mib - 4u) : 0u;
        tui_emitf("  Layout: ESP=%uMiB BIOS=1MiB YamFS=%uMiB Swap=%uMiB (Total=%uMiB)\n",
                  f->plan.esp_mib, f->plan.yamfs_mib ? f->plan.yamfs_mib : est,
                  f->plan.swap_mib, dmib);
    }

    int n = g_full_field_counts[f->step];
    for (int i = 0; i < n; i++) ft_render_field(f, g_full_fields[f->step][i]);

    char err[128];
    tui_emitf("\n  Arrows move/change  Enter select/next  Tab next  Esc back  Space toggle\n");
    if (ft_validate_step(f, f->step, err, sizeof(err)))
        tui_emitf("  OK  Ready.\n");
    else
        tui_emitf("  ! %s\n", err);
    if (f->status[0]) tui_emitf("  %s\n", f->status);
    tui_flush();
}

static int full_tui_run(void) {
    full_state_t *f = &g_full_state;
    memset(f, 0, sizeof(*f));
    plan_defaults(&f->plan);
    strcpy(f->plan.profiles, "base");
    f->prof_web = 0;
    f->prof_db = 0;
    f->prof_ops = 1;
    ft_rebuild_profiles(f);
    ft_rescan(f);
    ft_sync_num_strings(f);
    f->step = FS_SYS;
    f->field = 0;
    f->running = 1;
    strncpy(f->status, "Welcome to YamOS interactive installer.", sizeof(f->status) - 1);

    while (f->running) {
        ft_render(f);
        int c = tty_getc_wait(1000);
        if (c < 0) continue;
        int key = c;
        if (c == 0x1b) {
            int c2 = tty_getc_wait(250);
            if (c2 == '[') {
                int c3 = tty_getc_wait(250);
                if (c3 == 'A') key = 'U';
                else if (c3 == 'B') key = 'D';
                else if (c3 == 'C') key = 'R';
                else if (c3 == 'D') key = 'L';
                else key = 'B';
            } else {
                key = 'B';
            }
        }
        int n = g_full_field_counts[f->step];
        int cur_f = g_full_fields[f->step][f->field];
        if (key == 'U') {
            f->field = (f->field + n - 1) % n;
            f->status[0] = 0;
        } else if (key == 'D') {
            f->field = (f->field + 1) % n;
            f->status[0] = 0;
        } else if (key == 'L' || key == 'R') {
            int dir = (key == 'L') ? -1 : 1;
            if (ft_field_is_toggle(cur_f)) {
                ft_toggle_field(f, cur_f, dir);
                f->status[0] = 0;
            }
        } else if (key == '\t') {
            char err[128];
            if (f->step < FS_REVIEW && ft_validate_step(f, f->step, err, sizeof(err))) {
                f->step++;
                f->field = 0;
                f->status[0] = 0;
            } else if (f->step < FS_REVIEW) {
                strncpy(f->status, "Fix validation error before continuing.", sizeof(f->status) - 1);
            }
        } else if (key == 'B') {
            if (f->step > FS_SYS) {
                f->step--;
                f->field = 0;
                f->status[0] = 0;
            }
        } else if (key == '\r' || key == '\n') {
            if (cur_f == FF_CONTINUE) {
                char err[128];
                if (ft_validate_step(f, f->step, err, sizeof(err))) {
                    f->step++;
                    f->field = 0;
                    f->status[0] = 0;
                } else {
                    strncpy(f->status, "Fix validation error before continuing.", sizeof(f->status) - 1);
                }
            } else if (cur_f == FF_RESCAN) {
                ft_rescan(f);
                strncpy(f->status, "Hardware re-probed.", sizeof(f->status) - 1);
            } else if (cur_f == FF_EXIT || cur_f == FF_CANCEL) {
                printf("\x1b[2J\x1b[H[INSTALL] cancelled by user\n");
                return 1;
            } else if (cur_f == FF_BACK) {
                f->step = FS_STORAGE;
                f->field = 0;
                f->status[0] = 0;
            } else if (cur_f == FF_SAVE_ANS) {
                if (ft_save_answer_file(f, "/tmp/answer.conf") == 0)
                    strncpy(f->status, "Saved /tmp/answer.conf", sizeof(f->status) - 1);
                else
                    strncpy(f->status, "Failed to write /tmp/answer.conf", sizeof(f->status) - 1);
            } else if (cur_f == FF_INSTALL) {
                char err[128];
                int bad = -1;
                for (int s = 0; s < FS_REVIEW; s++) {
                    if (!ft_validate_step(f, s, err, sizeof(err))) { bad = s; break; }
                }
                if (bad >= 0) {
                    f->step = bad;
                    f->field = 0;
                    strncpy(f->status, err, sizeof(f->status) - 1);
                } else {
                    f->step = FS_RUN;
                    g_progress_cb = ft_progress_render;
                    int rc = install_run(&f->plan);
                    g_progress_cb = NULL;
                    if (rc == 0) {
                        printf("\n  +----------------------------------------------------------------+\n");
                        printf("  |  YamOS installation completed successfully!                    |\n");
                        printf("  |  Remove install media and reboot into your new system.         |\n");
                        printf("  +----------------------------------------------------------------+\n");
                        printf("  Target: %s | Host: %s | Admin: %s | Swap: %u MiB\n",
                               f->plan.disk, f->plan.hostname, f->plan.admin_user, f->plan.swap_mib);
                        printf("  [R] Reboot now   [P] Power off   [S] Drop to shell\n");
                        for (;;) {
                            int ch = tty_getc_wait(1000);
                            if (ch == 'r' || ch == 'R') { installer_reboot(); return 0; }
                            if (ch == 'p' || ch == 'P') { installer_poweroff(); return 0; }
                            if (ch == 's' || ch == 'S' || ch == '\r' || ch == '\n') return 0;
                        }
                    } else {
                        printf("\n  [B] Back to Review   [S] Drop to shell\n");
                        for (;;) {
                            int ch = tty_getc_wait(1000);
                            if (ch == 'b' || ch == 'B') { f->step = FS_REVIEW; f->field = 0; break; }
                            if (ch == 's' || ch == 'S' || ch == '\r' || ch == '\n') return 1;
                        }
                    }
                }
            } else if (ft_field_is_toggle(cur_f)) {
                ft_toggle_field(f, cur_f, 1);
                f->status[0] = 0;
            } else {
                f->field = (f->field + 1) % n;
            }
        } else if (key == ' ' && ft_field_is_toggle(cur_f)) {
            ft_toggle_field(f, cur_f, 1);
            f->status[0] = 0;
        } else if ((key == 0x7f || key == 0x08 || (key >= 0x20 && key < 0x7f)) &&
                   ft_field_is_text(cur_f) && ft_field_active(f, cur_f)) {
            usize cap = 0;
            char *buf = ft_field_buf(f, cur_f, &cap);
            if (buf) {
                tui_edit_text(buf, cap, key);
                if (cur_f == FF_ESP || cur_f == FF_SWAP || cur_f == FF_YAMFS) {
                    ft_sync_nums_from_strings(f);
                }
            }
            f->status[0] = 0;
        }
    }
    return 1;
}

/* ---- CLI --------------------------------------------------------------- */

static void print_plan(const install_plan_t *p) {
    char zstr[16];
    if (p->zram_mib == ZRAM_AUTO) strcpy(zstr, "auto");
    else snprintf(zstr, sizeof(zstr), "%u", p->zram_mib);
    printf("PLAN disk=%s hostname=%s admin=%s network=%s profiles=%s encrypt=%s esp_mib=%u spid3rweb=%s remote_tunnel=%s\n",
           p->disk, p->hostname, p->admin_user, p->net_mode, p->profiles,
           p->encrypt ? "yes" : "no", p->esp_mib,
           p->spid3rweb ? "yes" : "no", p->remote_tunnel ? "yes" : "no");
    printf("PLAN swap_mib=%u yamfs_mib=%u zram_mib=%s memory_profile=%s timezone=%s ssh=%s cloud_init=%s\n",
           p->swap_mib, p->yamfs_mib, zstr, p->memory_profile, p->timezone,
           p->ssh_enabled ? "yes" : "no", p->cloud_init);
    if (strcmp(p->net_mode, "static") == 0)
        printf("PLAN address=%s gateway=%s dns=%s\n", p->net_addr, p->net_gw,
               p->net_dns);
}

static void print_sysinfo(void) {
    yam_installer_sysinfo_t si;
    if (get_sysinfo(&si) != 0) {
        printf("SYSINFO FAIL\n");
        return;
    }
    u32 ip = si.net_ip_host;
    printf("SYSINFO version=%s cpus=%u ram_total_mib=%u ram_free_mib=%u zram_mib=%u firmware=%s nic=%s link=%u ip=%u.%u.%u.%u cpu=\"%s\"\n",
           si.os_version, si.cpu_count,
           (u32)(si.ram_total_bytes / (1024ULL * 1024ULL)),
           (u32)(si.ram_free_bytes / (1024ULL * 1024ULL)),
           si.zram_mib, si.firmware_uefi ? "uefi" : "bios",
           si.net_name[0] ? si.net_name : "none", si.net_link_up,
           (ip >> 24) & 0xFF, (ip >> 16) & 0xFF, (ip >> 8) & 0xFF, ip & 0xFF,
           si.cpu_brand);
}

static void print_disks(void) {
    yam_installer_disk_t disks[16];
    int n = list_install_disks(disks, 16);
    printf("DISKS count=%d\n", n);
    for (int i = 0; i < n; i++) {
        u8 sec[512];
        int has_gpt = (blk_read(disks[i].name, 1, 1, sec) == 0 &&
                       memcmp(sec, "EFI PART", 8) == 0);
        printf("DISK name=%s kind=%s sectors=%lu mib=%lu sector_size=%u writable=%u gpt=%d\n",
               disks[i].name, disk_kind_label(disks[i].kind),
               (unsigned long)disks[i].sectors,
               (unsigned long)(disks[i].sectors / 2048ULL),
               disks[i].sector_size, disks[i].writable, has_gpt);
    }
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int hex_decode(const char *hex, u8 *out, usize out_len) {
    if (!hex || strlen(hex) < out_len * 2u) return -1;
    for (usize i = 0; i < out_len; i++) {
        int hi = hex_nibble(hex[i * 2u]);
        int lo = hex_nibble(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (u8)((hi << 4) | lo);
    }
    return 0;
}

static int verify_answer_ed25519(const char *raw_text, const char *sig_hex, const char *pub_arg) {
    if (!sig_hex || strlen(sig_hex) != 128u) return -1;
    if (!pub_arg || !pub_arg[0]) return -2;
    char pub_hex[256];
    memset(pub_hex, 0, sizeof(pub_hex));
    if (strlen(pub_arg) == 64u) {
        memcpy(pub_hex, pub_arg, 64u);
    } else {
        if (read_text_file(pub_arg, pub_hex, sizeof(pub_hex)) < 0) return -3;
        trim(pub_hex);
    }
    u8 pub[32], sig[64];
    if (hex_decode(pub_hex, pub, 32) != 0 || hex_decode(sig_hex, sig, 64) != 0) return -4;

    /* Canonical body = every line excluding answer_sig= */
    static char body[4096];
    usize boff = 0;
    const char *p = raw_text;
    while (*p) {
        const char *nl = strchr(p, '\n');
        usize ll = nl ? (usize)(nl - p + 1) : strlen(p);
        if (strncmp(p, "answer_sig=", 11) != 0 && boff + ll < sizeof(body)) {
            memcpy(body + boff, p, ll);
            boff += ll;
        }
        p += ll;
    }
    return ed25519_verify((const u8 *)body, boff, sig, pub) ? 0 : -5;
}

int main(int argc, char **argv) {
    static install_plan_t plan;
    plan_defaults(&plan);

    if (argc >= 2 && strcmp(argv[1], "--version") == 0) {
        printf("yaminstall %s\n", YAMOS_INSTALLER_VERSION);
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "--sysinfo") == 0) {
        print_sysinfo();
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "--list-disks") == 0) {
        print_disks();
        return 0;
    }
    int req_signed = 0;
    const char *pub_arg = "";
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--require-signed") == 0) req_signed = 1;
        else if (strcmp(argv[i], "--pubkey-hex") == 0 && i + 1 < argc) pub_arg = argv[++i];
    }
    if (argc >= 3 && strcmp(argv[1], "--print-plan") == 0) {
        static char text[4096], orig[4096];
        if (read_text_file(argv[2], text, sizeof(text)) < 0) {
            printf("PLAN FAIL reason=cannot_read_answer file=%s\n", argv[2]);
            return 1;
        }
        strncpy(orig, text, sizeof(orig) - 1);
        char err[128];
        if (parse_answer_text(text, &plan, err, sizeof(err)) != 0 ||
            validate_plan(&plan, err, sizeof(err)) != 0) {
            printf("PLAN FAIL reason=invalid error=\"%s\"\n", err);
            return 1;
        }
        if (req_signed) {
            int vr = verify_answer_ed25519(orig, plan.answer_sig, pub_arg);
            if (vr != 0) {
                printf("PLAN FAIL reason=bad_answer_sig rc=%d\n", vr);
                return 1;
            }
            printf("ANSWER_SIG PASS ed25519=1 fleet_url=%s org=%s tpm_enroll=%d zero_root_pw=%d\n",
                   plan.fleet_url, plan.fleet_org, plan.tpm_enroll, plan.zero_root_password);
        }
        print_plan(&plan);
        printf("PLAN PASS\n");
        return 0;
    }
    if (argc >= 3 && strcmp(argv[1], "--answer") == 0) {
        static char text[4096], orig[4096];
        if (read_text_file(argv[2], text, sizeof(text)) < 0) {
            printf("INSTALL FAIL reason=cannot_read_answer file=%s\n", argv[2]);
            return 1;
        }
        strncpy(orig, text, sizeof(orig) - 1);
        char err[128];
        if (parse_answer_text(text, &plan, err, sizeof(err)) != 0) {
            printf("INSTALL FAIL reason=answer_parse_error error=\"%s\"\n", err);
            return 1;
        }
        if (req_signed) {
            int vr = verify_answer_ed25519(orig, plan.answer_sig, pub_arg);
            if (vr != 0) {
                printf("INSTALL FAIL reason=bad_answer_sig rc=%d\n", vr);
                return 1;
            }
        }
        print_plan(&plan);
        return install_run(&plan) == 0 ? 0 : 1;
    }
    if (argc >= 2 && strcmp(argv[1], "--tui") == 0) {
        g_tui_mode = 1;
        install_plan_t out;
        memset(&out, 0, sizeof(out));
        int rc = tui_run(&out);
        if (rc == -2) return 1;
        return rc == 0 ? 0 : 1;
    }
    if (argc == 1 || strcmp(argv[1], "--full") == 0) {
        g_tui_mode = 1;
        return full_tui_run();
    }
    printf("usage: yaminstall [--full | --tui | --answer <file> | --print-plan <file> | --sysinfo | --list-disks | --version]\n");
    return 2;
}

void _start(int argc, char **argv, char **envp) {
    (void)envp;
    exit(main(argc, argv));
}
