/* ============================================================================
 * YamOS — Kernel-Enforced Feature & Developer Tool Policy Implementation
 * Pure integer Ring-0 C11 (-mno-sse, zero heap, -Wall -Wextra -Werror)
 * ============================================================================ */
#include "feature_policy.h"
#include "audit.h"
#include "../fs/vfs.h"
#include "../lib/kprintf.h"
#include "../lib/string.h"

static const yam_feature_info_t g_features[YAM_FEAT_COUNT] = {
    { YAM_FEAT_DEV_GIT,         "dev_git",         "Native Git Client (YamGit)",          "Network / VCS",  "git (/bin/yamgit)",                                                            false, true  },
    { YAM_FEAT_DEV_SSH_CLIENT,  "dev_ssh_client",  "Outbound SSH Client (YamSSH)",        "Remote Access",  "ssh, ssh-keygen (/bin/yamssh-cli)",                                            false, true  },
    { YAM_FEAT_DEV_SFTP_SCP,    "dev_sftp_scp",    "Outbound SFTP & SCP Transfer",        "File Transfer",  "sftp, scp (/bin/yamssh-cli)",                                                  false, true  },
    { YAM_FEAT_DEV_HTTP_CLIENT, "dev_http_client", "Native HTTP/HTTPS Client (YamCurl)",  "Network / API",  "curl (/bin/yamcurl)",                                                          false, true  },
    { YAM_FEAT_DEV_ARCHIVE,     "dev_archive",     "Archive & Compression (tar/gzip)",    "Local Utilities","tar, gzip, gunzip (/bin/yamtar)",                                              true,  false },
    { YAM_FEAT_DEV_EDITOR,      "dev_editor",      "Terminal Text Editor (YamEdit)",      "Local Utilities","edit, nano (/bin/yamedit)",                                                    true,  false },
    { YAM_FEAT_DEV_COREUTILS,   "dev_coreutils",   "Core Developer Utilities",            "Local Utilities","grep, find, diff, head, tail, wc, sort, uniq, sha256sum, sha1sum, cp, mv, rm, mkdir, chmod, env (/bin/yamutils)", true,  false },
    { YAM_FEAT_DEV_DNS_LOOKUP,  "dev_dns_lookup",  "Outbound DNS Resolution",             "Network / DNS",  "dig, nslookup (/bin/yamutils)",                                                true,  true  },
    { YAM_FEAT_DEV_SSH_PTY,     "dev_ssh_pty",     "Interactive Outbound SSH PTY Shell",  "Remote Access",  "ssh (interactive PTY)",                                                        false, true  },
};

#define YAM_FEAT_LOCKDOWN_MASK \
    ((1ULL << YAM_FEAT_DEV_ARCHIVE) | (1ULL << YAM_FEAT_DEV_EDITOR) | \
     (1ULL << YAM_FEAT_DEV_COREUTILS) | (1ULL << YAM_FEAT_DEV_DNS_LOOKUP))

#define YAM_FEAT_STAGING_MASK \
    (YAM_FEAT_LOCKDOWN_MASK | (1ULL << YAM_FEAT_DEV_GIT) | \
     (1ULL << YAM_FEAT_DEV_HTTP_CLIENT))

#define YAM_FEAT_AIRGAP_DEV_MASK \
    ((1ULL << YAM_FEAT_DEV_ARCHIVE) | (1ULL << YAM_FEAT_DEV_EDITOR) | \
     (1ULL << YAM_FEAT_DEV_COREUTILS) | (1ULL << YAM_FEAT_DEV_GIT))

#define YAM_FEAT_DEVMODE_MASK ((1ULL << YAM_FEAT_COUNT) - 1ULL)

static volatile u64 g_feature_mask = YAM_FEAT_LOCKDOWN_MASK;
static volatile u64 g_feature_denied[YAM_FEAT_COUNT];

static const char *fp_basename(const char *path) {
    if (!path) return "";
    const char *b = path;
    for (const char *p = path; *p; p++) {
        if (*p == '/') b = p + 1;
    }
    return b;
}

static bool fp_save(u64 mask) {
    char buf[512];
    int pos = 0;
    const char *hdr = "# YamOS Kernel-Enforced Feature Policy (managed by /admin/features)\n";
    usize hl = strlen(hdr);
    if (hl < sizeof(buf) - 1) {
        memcpy(buf, hdr, hl);
        pos = (int)hl;
    }
    for (int i = 0; i < (int)YAM_FEAT_COUNT; i++) {
        int n = ksnprintf(buf + pos, sizeof(buf) - (usize)pos, "%s=%u\n",
                          g_features[i].key,
                          (unsigned)((mask >> i) & 1ULL));
        if (n <= 0 || (usize)(pos + n) >= sizeof(buf)) break;
        pos += n;
    }
    (void)sys_unlink(YAM_CFG_FEATURES);
    int fd = sys_open(YAM_CFG_FEATURES, 0x0001 | 0x0040 | 0x0200);
    if (fd < 0) return false;
    isize w = sys_write(fd, buf, (usize)pos);
    sys_close(fd);
    return w == (isize)pos;
}

static int fp_find_key(const char *key) {
    if (!key) return -1;
    for (int i = 0; i < (int)YAM_FEAT_COUNT; i++) {
        if (strcmp(g_features[i].key, key) == 0) return i;
    }
    return -1;
}

void feature_policy_init(void) {
    u64 mask = YAM_FEAT_LOCKDOWN_MASK;
    int fd = sys_open(YAM_CFG_FEATURES, 0);
    if (fd < 0) {
        __atomic_store_n(&g_feature_mask, mask, __ATOMIC_RELEASE);
        (void)fp_save(mask);
        kprintf_color(0xFF00FF88,
                      "[  OK  ] policy: seeded %s (preset=production mask=0x%lx)\n",
                      YAM_CFG_FEATURES, (unsigned long)mask);
        return;
    }
    char buf[1024];
    isize n = sys_read(fd, buf, sizeof(buf) - 1);
    sys_close(fd);
    if (n > 0) {
        buf[n] = '\0';
        char *p = buf;
        while (*p) {
            while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
            if (!*p) break;
            if (*p == '#') {
                while (*p && *p != '\n') p++;
                continue;
            }
            char *le = p;
            while (*le && *le != '\n' && *le != '\r') le++;
            char saved = *le;
            *le = '\0';
            char *eq = strchr(p, '=');
            if (eq) {
                *eq = '\0';
                const char *val = eq + 1;
                int id = fp_find_key(p);
                if (id >= 0) {
                    if (strcmp(val, "1") == 0 || strcmp(val, "true") == 0 || strcmp(val, "on") == 0) {
                        mask |= (1ULL << id);
                    } else if (strcmp(val, "0") == 0 || strcmp(val, "false") == 0 || strcmp(val, "off") == 0) {
                        mask &= ~(1ULL << id);
                    }
                }
            }
            p = saved ? (le + 1) : le;
        }
    }
    __atomic_store_n(&g_feature_mask, mask, __ATOMIC_RELEASE);
    kprintf_color(0xFF00FF88,
                  "[  OK  ] policy: loaded %s (preset=%s mask=0x%lx)\n",
                  YAM_CFG_FEATURES, feature_policy_preset_name(), (unsigned long)mask);
}

bool feature_policy_is_enabled(yam_feature_id_t id) {
    if ((int)id < 0 || id >= YAM_FEAT_COUNT) return false;
    return ((__atomic_load_n(&g_feature_mask, __ATOMIC_ACQUIRE) >> (int)id) & 1ULL) != 0ULL;
}

u64 feature_policy_get_mask(void) {
    return __atomic_load_n(&g_feature_mask, __ATOMIC_ACQUIRE);
}

u64 feature_policy_denied_count(yam_feature_id_t id) {
    if ((int)id < 0 || id >= YAM_FEAT_COUNT) return 0;
    return __atomic_load_n(&g_feature_denied[id], __ATOMIC_RELAXED);
}

const yam_feature_info_t *feature_policy_info(yam_feature_id_t id) {
    if ((int)id < 0 || id >= YAM_FEAT_COUNT) return NULL;
    return &g_features[id];
}

const char *feature_policy_preset_name(void) {
    u64 m = feature_policy_get_mask();
    if (m == YAM_FEAT_LOCKDOWN_MASK) return "production";
    if (m == YAM_FEAT_STAGING_MASK) return "staging";
    if (m == YAM_FEAT_AIRGAP_DEV_MASK) return "airgap_dev";
    if (m == YAM_FEAT_DEVMODE_MASK) return "developer";
    return "custom";
}

int feature_policy_set(const char *key, bool enabled, u64 actor_pid, u32 actor_uid) {
    int id = fp_find_key(key);
    if (id < 0) return -1;
    u64 mask = __atomic_load_n(&g_feature_mask, __ATOMIC_ACQUIRE);
    if (enabled) mask |= (1ULL << id);
    else mask &= ~(1ULL << id);
    __atomic_store_n(&g_feature_mask, mask, __ATOMIC_RELEASE);
    bool saved = fp_save(mask);
    char msg[96];
    ksnprintf(msg, sizeof(msg), "%s=%u", g_features[id].key, enabled ? 1u : 0u);
    audit_log("FEATURE_POLICY_CHANGE", actor_pid, actor_uid, msg);
    return saved ? 0 : -2;
}

int feature_policy_apply_preset(const char *preset, u64 actor_pid, u32 actor_uid) {
    if (!preset) return -1;
    u64 mask = 0;
    if (strcmp(preset, "production") == 0) {
        mask = YAM_FEAT_LOCKDOWN_MASK;
    } else if (strcmp(preset, "staging") == 0) {
        mask = YAM_FEAT_STAGING_MASK;
    } else if (strcmp(preset, "airgap_dev") == 0) {
        mask = YAM_FEAT_AIRGAP_DEV_MASK;
    } else if (strcmp(preset, "developer") == 0) {
        mask = YAM_FEAT_DEVMODE_MASK;
    } else {
        return -1;
    }
    __atomic_store_n(&g_feature_mask, mask, __ATOMIC_RELEASE);
    bool saved = fp_save(mask);
    char msg[96];
    ksnprintf(msg, sizeof(msg), "preset=%s mask=0x%lx", preset, (unsigned long)mask);
    audit_log("FEATURE_POLICY_CHANGE", actor_pid, actor_uid, msg);
    return saved ? 0 : -2;
}

bool feature_policy_check_elf_path(const char *path, u64 pid, u32 uid) {
    const char *base = fp_basename(path);
    yam_feature_id_t fid = YAM_FEAT_COUNT;
    if (strcmp(base, "yamgit") == 0) fid = YAM_FEAT_DEV_GIT;
    else if (strcmp(base, "yamssh-cli") == 0) {
        if (feature_policy_is_enabled(YAM_FEAT_DEV_SSH_CLIENT) ||
            feature_policy_is_enabled(YAM_FEAT_DEV_SFTP_SCP) ||
            feature_policy_is_enabled(YAM_FEAT_DEV_SSH_PTY)) {
            return true;
        }
        fid = YAM_FEAT_DEV_SSH_CLIENT;
    }
    else if (strcmp(base, "yamcurl") == 0) fid = YAM_FEAT_DEV_HTTP_CLIENT;
    else if (strcmp(base, "yamtar") == 0) fid = YAM_FEAT_DEV_ARCHIVE;
    else if (strcmp(base, "yamedit") == 0) fid = YAM_FEAT_DEV_EDITOR;
    else if (strcmp(base, "yamutils") == 0) fid = YAM_FEAT_DEV_COREUTILS;
    else return true;

    if (feature_policy_is_enabled(fid)) return true;

    __atomic_fetch_add(&g_feature_denied[fid], 1ULL, __ATOMIC_RELAXED);
    char msg[128];
    ksnprintf(msg, sizeof(msg), "feature=%s path=%s", g_features[fid].key, base);
    audit_log("FEATURE_POLICY_DENY", pid, uid, msg);
    return false;
}
