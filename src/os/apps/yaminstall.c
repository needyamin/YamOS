/* ============================================================================
 * YamOS Phase 10 t1 — /bin/yaminstall: disk installer (TUI + answer file)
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

/* ---- ABI helpers ------------------------------------------------------- */

static i64 inst_ctl(u32 op, yam_installer_ctl_arg_t *a, void *extra, usize len) {
    return (i64)syscall4(SYS_INSTALLER_CTL, (u64)op, (u64)(usize)a,
                         (u64)(usize)extra, (u64)len);
}

static void sleep_ms(u32 ms) { (void)syscall1(SYS_SLEEPMS, (u64)ms); }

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
    int  encrypt;            /* default ON (Phase 3 safe defaults) */
    char vol_pass[64];
    u32  esp_mib;
    int  force;
    int  spid3rweb;          /* opt-in "Install Spid3rWeb", default ON */
    int  remote_tunnel;      /* opt-in "Remote tunnel", default OFF */
    /* Phase 6 zero-touch signed provisioning */
    char fleet_url[128];
    char fleet_ministry[48];
    char fleet_agency[48];
    char fleet_region[48];
    int  tpm_enroll;
    int  zero_root_password;
    char answer_sig[160];
} install_plan_t;

static void plan_defaults(install_plan_t *p) {
    memset(p, 0, sizeof(*p));
    strcpy(p->hostname, "yamos");
    strcpy(p->admin_user, "admin");
    strcpy(p->net_mode, "dhcp");
    strcpy(p->profiles, "base");
    p->esp_mib = 96;
    /* Phase 3 p3-2 safe defaults: encryption on, Spid3rWeb opt-in on,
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
        } else if (strcmp(k, "force") == 0) {
            p->force = (strcmp(v, "yes") == 0 || strcmp(v, "1") == 0) ? 1 : 0;
        } else if (strcmp(k, "fleet_url") == 0) {
            strncpy(p->fleet_url, v, sizeof(p->fleet_url) - 1);
        } else if (strcmp(k, "fleet_ministry") == 0) {
            strncpy(p->fleet_ministry, v, sizeof(p->fleet_ministry) - 1);
        } else if (strcmp(k, "fleet_agency") == 0) {
            strncpy(p->fleet_agency, v, sizeof(p->fleet_agency) - 1);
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

static void make_guid(u8 out[16], const char *seed, u32 salt) {
    u32 h = 2166136261u;
    for (const char *p = seed; p && *p; p++) { h ^= (u8)*p++; h *= 16777619u; }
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

static int copy_payload_list(const payload_entry_t *list, usize n,
                             char *conf, usize conf_cap, usize *conf_len,
                             int *copied) {
    for (usize i = 0; i < n; i++) {
        char dst[160];
        snprintf(dst, sizeof(dst), "/mnt/esp/boot/%s", list[i].name);
        long bytes = copy_file(list[i].src, dst);
        if (bytes < 0) {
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

    char buf[512];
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
             "telnetd=0\nysbased=%d\nyamweb-app=%d\nyamweb=%d\n",
             db ? 1 : 0, web ? 1 : 0, web ? 1 : 0);
    if (write_str_file("/mnt/target/etc/yamos/services.conf", buf) != 0) return -1;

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
             p->hostname, p->admin_user, p->net_mode, p->profiles,
             p->encrypt ? "yes" : "no",
             p->spid3rweb ? "yes" : "no",
             p->remote_tunnel ? "yes" : "no");
    if (write_str_file("/mnt/target/etc/yamos/install.conf", buf) != 0) return -1;

    /* Phase 3 p3-2: install-time opt-in switches are persisted as plain config
     * only. They never start a daemon or open a listener here: spid3rwebd
     * (Phase 4) and yamtunnel (Phase 5) are started explicitly by the admin. */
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

static int g_tui_mode;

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
    L.tag_reserve = 0;
    if (p->encrypt) L.tag_reserve = (total * 16ULL + 527ULL) / 528ULL + 64ULL;
    u64 tail = 34ULL + 2048ULL + L.tag_reserve;
    if (total <= L.yamfs_lba + 8192ULL + tail) {
        printf("INSTALL FAIL reason=disk_too_small_for_layout sectors=%lu\n",
               (unsigned long)total);
        return -1;
    }
    L.yamfs_sectors = total - L.yamfs_lba - tail;

    printf("[INSTALL] disk=%s sectors=%lu esp=%lu+%lu bios=%lu+%lu yamfs=%lu+%lu encrypt=%d\n",
           p->disk, (unsigned long)total, (unsigned long)L.esp_lba,
           (unsigned long)L.esp_sectors, (unsigned long)L.bios_lba,
           (unsigned long)L.bios_sectors, (unsigned long)L.yamfs_lba,
           (unsigned long)L.yamfs_sectors, p->encrypt);

    if (write_gpt(p->disk, &L) != 0) {
        printf("INSTALL FAIL reason=gpt_write_error\n");
        return -1;
    }
    printf("[INSTALL] gpt written (protective MBR + primary/backup headers, CRC32)\n");

    if (write_limine_bios(p->disk, L.bios_lba, L.bios_sectors) != 0) {
        printf("INSTALL FAIL reason=limine_bios_install_error\n");
        return -1;
    }
    printf("[INSTALL] limine bios stages installed (stage1 LBA0, stage2 LBA%lu)\n",
           (unsigned long)L.bios_lba);

    if (mkfs_part(p->disk, L.esp_lba, L.esp_sectors, "/mnt/esp", 1, 0, NULL) != 0) {
        printf("INSTALL FAIL reason=esp_mkfs_error\n");
        return -1;
    }
    printf("[INSTALL] esp fat32 formatted (%lu MiB)\n",
           (unsigned long)(L.esp_sectors / 2048ULL));

    if (populate_esp(p) != 0) {
        printf("INSTALL FAIL reason=esp_payload_error\n");
        return -1;
    }
    (void)unmount_mp("/mnt/esp");
    printf("[INSTALL] esp populated (uefi BOOTX64.EFI + limine.conf + payload)\n");

    if (mkfs_part(p->disk, L.yamfs_lba, L.yamfs_sectors, "/mnt/target", 0,
                  p->encrypt, p->vol_pass) != 0) {
        printf("INSTALL FAIL reason=yamfs_mkfs_error\n");
        return -1;
    }
    printf("[INSTALL] yamfs formatted (%lu sectors, encrypted=%s)\n",
           (unsigned long)L.yamfs_sectors, p->encrypt ? "yes" : "no");

    if (populate_target(p, &L) != 0) {
        printf("INSTALL FAIL reason=target_config_error\n");
        return -1;
    }

    {
        int arc = set_admin_account(p->admin_user, p->admin_password);
        if (arc != 0) {
            printf("INSTALL FAIL reason=admin_account_error rc=%d user=%s plen=%u\n",
                   arc, p->admin_user, (unsigned)strlen(p->admin_password));
            return -1;
        }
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

    (void)unmount_mp("/mnt/target");
    (void)blk_flush(p->disk);

    printf("INSTALL PASS disk=%s hostname=%s admin=%s profiles=%s network=%s "
           "encrypt=%s esp_lba=%lu yamfs_lba=%lu spid3rweb=%s remote_tunnel=%s\n",
           p->disk, p->hostname, p->admin_user, p->profiles, p->net_mode,
           p->encrypt ? "yes" : "no", (unsigned long)L.esp_lba,
           (unsigned long)L.yamfs_lba,
           p->spid3rweb ? "yes" : "no",
           p->remote_tunnel ? "yes" : "no");
    return 0;
}

/* ---- TUI ---------------------------------------------------------------
 * Phase 3 (p3-1/p3-2/p3-5): a step-based, keyboard-only installer that fits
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
    t.ndisks = list_disks(t.disks, 16);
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

/* ---- CLI --------------------------------------------------------------- */

static void print_plan(const install_plan_t *p) {
    printf("PLAN disk=%s hostname=%s admin=%s network=%s profiles=%s encrypt=%s esp_mib=%u spid3rweb=%s remote_tunnel=%s\n",
           p->disk, p->hostname, p->admin_user, p->net_mode, p->profiles,
           p->encrypt ? "yes" : "no", p->esp_mib,
           p->spid3rweb ? "yes" : "no", p->remote_tunnel ? "yes" : "no");
    if (strcmp(p->net_mode, "static") == 0)
        printf("PLAN address=%s gateway=%s dns=%s\n", p->net_addr, p->net_gw,
               p->net_dns);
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
            printf("ANSWER_SIG PASS ed25519=1 fleet_url=%s ministry=%s tpm_enroll=%d zero_root_pw=%d\n",
                   plan.fleet_url, plan.fleet_ministry, plan.tpm_enroll, plan.zero_root_password);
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
    printf("usage: yaminstall --answer <file> | --tui | --print-plan <file> | --version\n");
    return 2;
}

void _start(int argc, char **argv, char **envp) {
    (void)envp;
    exit(main(argc, argv));
}
