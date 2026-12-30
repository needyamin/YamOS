/* ============================================================================
 * YamKernel — YamGraph Mandatory Access Control (MAC) Engine
 *
 * Lock rank: LOCK_RANK_MAC (87) < LOCK_RANK_GRAPH (88).
 * Never calls audit_log() while holding g_mac_lock.
 * ============================================================================ */
#include "mac.h"
#include "../crypto/ed25519.h"
#include "../lib/kprintf.h"
#include "../lib/spinlock.h"
#include "../lib/string.h"
#include "../sched/sched.h"
#include "../security/audit.h"
#include "../security/keyring.h"
#include <nexus/errno.h>

/* Signed policy bundle wire format:
 *   magic[8] = "YMCPOL01"
 *   version (u32 LE)
 *   mode    (u32 LE)
 *   count   (u32 LE)
 *   key_id  (u32 LE)
 *   rules[count] (prefix[64] + level(u8) + integrity(u8) + flags(u16) + categories(u64))
 *   ed25519_sig[64] over bytes [0 .. payload_end)
 */
typedef struct __attribute__((packed)) {
    char prefix[YAM_MAC_PATH_MAX];
    u8   level;
    u8   integrity;
    u16  flags;
    u64  categories;
} mac_wire_rule_t;

typedef struct __attribute__((packed)) {
    u8  magic[8];
    u32 version;
    u32 mode;
    u32 count;
    u32 key_id;
} mac_wire_hdr_t;

static spinlock_t         g_mac_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_MAC, "mac");
static u32                g_mac_mode = YAM_MAC_MODE_ENFORCING;
static u32                g_mac_version = 1u;
static yam_mac_obj_rule_t g_mac_rules[YAM_MAC_MAX_OBJ_RULES];
static u32                g_mac_rule_count = 0u;
static u64                g_mac_checks = 0;
static u64                g_mac_audit_denies = 0;
static u64                g_mac_enforce_denies = 0;
static u64                g_mac_bundle_rejects = 0;

void mac_default_system_label(yam_mac_label_t *out) {
    if (!out) return;
    out->level = YAM_MAC_LVL_TOP_SECRET;
    out->integrity = YAM_MAC_INT_MEDIUM;
    out->flags = 0;
    out->categories = YAM_MAC_ALL_CATS;
}

static bool mac_prefix_match(const char *path, const char *prefix) {
    usize i = 0;
    if (!path || !prefix || !prefix[0]) return false;
    while (prefix[i]) {
        if (path[i] != prefix[i]) return false;
        i++;
    }
    return path[i] == '\0' || path[i] == '/' || (i > 0 && prefix[i - 1] == '/');
}

void mac_init(void) {
    u64 fl = spin_lock_irqsave(&g_mac_lock);
    memset(g_mac_rules, 0, sizeof(g_mac_rules));
    g_mac_rule_count = 0;
    g_mac_mode = YAM_MAC_MODE_ENFORCING;
    g_mac_version = 1u;
    g_mac_checks = 0;
    g_mac_audit_denies = 0;
    g_mac_enforce_denies = 0;
    g_mac_bundle_rejects = 0;

    /* Default sovereign compartment rules (root/system daemons hold TOP_SECRET + ALL_CATS) */
    static const struct { const char *p; u8 lvl; u8 integ; u64 cat; } defs[] = {
        { "/etc/yamos/classified", YAM_MAC_LVL_TOP_SECRET, YAM_MAC_INT_HIGH,   0x01ULL },
        { "/var/ministry/finance", YAM_MAC_LVL_SECRET,     YAM_MAC_INT_MEDIUM, 0x02ULL },
        { "/var/ministry/defense", YAM_MAC_LVL_TOP_SECRET, YAM_MAC_INT_HIGH,   0x04ULL },
    };
    for (u32 i = 0; i < (u32)(sizeof(defs) / sizeof(defs[0])); i++) {
        strncpy(g_mac_rules[i].prefix, defs[i].p, YAM_MAC_PATH_MAX - 1);
        g_mac_rules[i].label.level = defs[i].lvl;
        g_mac_rules[i].label.integrity = defs[i].integ;
        g_mac_rules[i].label.flags = YAM_MAC_FLAG_DEFAULT_DENY;
        g_mac_rules[i].label.categories = defs[i].cat;
        g_mac_rules[i].valid = 1u;
        g_mac_rule_count++;
    }
    spin_unlock_irqrestore(&g_mac_lock, fl);
    kprintf_color(0xFF00FF88, "[MAC] YamGraph MAC initialized (mode=enforcing BLP+Biba rules=%u ver=1)\n",
                  g_mac_rule_count);
}

u32 mac_get_mode(void) {
    return __atomic_load_n(&g_mac_mode, __ATOMIC_ACQUIRE);
}

int mac_set_mode(u32 mode) {
    if (mode > YAM_MAC_MODE_ENFORCING) return -EINVAL;
    u64 fl = spin_lock_irqsave(&g_mac_lock);
    g_mac_mode = mode;
    spin_unlock_irqrestore(&g_mac_lock, fl);
    return 0;
}

u32 mac_get_policy_version(void) {
    return __atomic_load_n(&g_mac_version, __ATOMIC_ACQUIRE);
}

void mac_get_status(yam_mac_status_t *out) {
    if (!out) return;
    u64 fl = spin_lock_irqsave(&g_mac_lock);
    out->mode = g_mac_mode;
    out->policy_version = g_mac_version;
    out->rule_count = g_mac_rule_count;
    out->_pad = 0;
    out->checks = g_mac_checks;
    out->audit_denies = g_mac_audit_denies;
    out->enforce_denies = g_mac_enforce_denies;
    out->bundle_rejects = g_mac_bundle_rejects;
    spin_unlock_irqrestore(&g_mac_lock, fl);
}

int mac_set_obj_rule(const char *prefix, const yam_mac_label_t *label) {
    if (!prefix || !prefix[0] || !label) return -EINVAL;
    if (label->level > YAM_MAC_LVL_TOP_SECRET || label->integrity > YAM_MAC_INT_KERNEL) return -EINVAL;

    u64 fl = spin_lock_irqsave(&g_mac_lock);
    for (u32 i = 0; i < YAM_MAC_MAX_OBJ_RULES; i++) {
        if (g_mac_rules[i].valid && strcmp(g_mac_rules[i].prefix, prefix) == 0) {
            g_mac_rules[i].label = *label;
            spin_unlock_irqrestore(&g_mac_lock, fl);
            return 0;
        }
    }
    if (g_mac_rule_count >= YAM_MAC_MAX_OBJ_RULES) {
        spin_unlock_irqrestore(&g_mac_lock, fl);
        return -ENOSPC;
    }
    for (u32 i = 0; i < YAM_MAC_MAX_OBJ_RULES; i++) {
        if (!g_mac_rules[i].valid) {
            memset(&g_mac_rules[i], 0, sizeof(g_mac_rules[i]));
            strncpy(g_mac_rules[i].prefix, prefix, YAM_MAC_PATH_MAX - 1);
            g_mac_rules[i].label = *label;
            g_mac_rules[i].valid = 1u;
            g_mac_rule_count++;
            spin_unlock_irqrestore(&g_mac_lock, fl);
            return 0;
        }
    }
    spin_unlock_irqrestore(&g_mac_lock, fl);
    return -ENOSPC;
}

/* Bell-LaPadula (confidentiality) + Biba (integrity) + ministry categories.
 * Returns 0 if allowed, -EACCES if denied. */
int mac_check_label(const yam_mac_label_t *subj, const yam_mac_label_t *obj, bool is_write) {
    if (!subj || !obj) return -EACCES;
    if (!is_write) {
        /* BLP Simple Security (No Read Up): subj.level >= obj.level & obj.cats subset subj.cats */
        if (subj->level < obj->level) return -EACCES;
        if ((obj->categories & subj->categories) != obj->categories) return -EACCES;
        /* Biba Simple Integrity (No Read Down): subj.integrity <= obj.integrity (skip when kernel/all-cats) */
        if (subj->categories != YAM_MAC_ALL_CATS && subj->integrity > obj->integrity) return -EACCES;
    } else {
        /* BLP *-Property (No Write Down): subj.level <= obj.level (system tasks with ALL_CATS may manage) */
        if (subj->categories != YAM_MAC_ALL_CATS && subj->level > obj->level) return -EACCES;
        if ((obj->categories & subj->categories) != obj->categories) return -EACCES;
        /* Biba *-Integrity (No Write Up): subj.integrity >= obj.integrity */
        if (subj->categories != YAM_MAC_ALL_CATS && subj->integrity < obj->integrity) return -EACCES;
    }
    return 0;
}

int mac_check_access(const struct task *t, const char *abs_path, bool is_write) {
    if (!t || !abs_path) return 0;
    u32 mode = __atomic_load_n(&g_mac_mode, __ATOMIC_ACQUIRE);
    if (mode == YAM_MAC_MODE_OFF) return 0;

    bool matched = false;
    yam_mac_label_t obj_lbl;
    memset(&obj_lbl, 0, sizeof(obj_lbl));
    usize best_len = 0;

    u64 fl = spin_lock_irqsave(&g_mac_lock);
    for (u32 i = 0; i < YAM_MAC_MAX_OBJ_RULES; i++) {
        if (!g_mac_rules[i].valid) continue;
        if (mac_prefix_match(abs_path, g_mac_rules[i].prefix)) {
            usize pl = strlen(g_mac_rules[i].prefix);
            if (!matched || pl > best_len) {
                matched = true;
                best_len = pl;
                obj_lbl = g_mac_rules[i].label;
            }
        }
    }
    if (matched) g_mac_checks++;
    spin_unlock_irqrestore(&g_mac_lock, fl);

    if (!matched) return 0;

    yam_mac_label_t subj = t->mac_label;
    int rc = mac_check_label(&subj, &obj_lbl, is_write);
    if (rc == 0) return 0;

    if (mode == YAM_MAC_MODE_AUDIT) {
        __atomic_fetch_add(&g_mac_audit_denies, 1u, __ATOMIC_RELAXED);
        audit_log("MAC_AUDIT_DENY", t->id, t->uid, abs_path);
        return 0;
    }

    __atomic_fetch_add(&g_mac_enforce_denies, 1u, __ATOMIC_RELAXED);
    audit_log("MAC_ENFORCE_DENY", t->id, t->uid, abs_path);
    return -EACCES;
}

static int mac_load_signed_policy_impl(const u8 *bundle, usize len, const u8 *selftest_pk) {
    if (!bundle || len < sizeof(mac_wire_hdr_t) + ED25519_SIG_BYTES) {
        __atomic_fetch_add(&g_mac_bundle_rejects, 1u, __ATOMIC_RELAXED);
        return -EINVAL;
    }
    const mac_wire_hdr_t *hdr = (const mac_wire_hdr_t *)bundle;
    if (memcmp(hdr->magic, "YMCPOL01", 8) != 0) {
        __atomic_fetch_add(&g_mac_bundle_rejects, 1u, __ATOMIC_RELAXED);
        return -EINVAL;
    }
    u32 count = hdr->count;
    u32 new_mode = hdr->mode;
    u32 new_ver = hdr->version;
    u32 key_id = hdr->key_id;
    if (new_mode > YAM_MAC_MODE_ENFORCING || count > YAM_MAC_MAX_OBJ_RULES) {
        __atomic_fetch_add(&g_mac_bundle_rejects, 1u, __ATOMIC_RELAXED);
        return -EINVAL;
    }
    usize expected = sizeof(mac_wire_hdr_t) + (usize)count * sizeof(mac_wire_rule_t) + ED25519_SIG_BYTES;
    if (len != expected) {
        __atomic_fetch_add(&g_mac_bundle_rejects, 1u, __ATOMIC_RELAXED);
        return -EINVAL;
    }
    u32 cur_ver = mac_get_policy_version();
    if (new_ver <= cur_ver) {
        __atomic_fetch_add(&g_mac_bundle_rejects, 1u, __ATOMIC_RELAXED);
        return -EPERM; /* anti-downgrade */
    }
    usize msg_len = len - ED25519_SIG_BYTES;
    const u8 *sig = bundle + msg_len;
    bool sig_ok = selftest_pk
        ? ed25519_verify(bundle, msg_len, sig, selftest_pk)
        : keyring_verify_ed25519_keyid(key_id, bundle, msg_len, sig);
    if (!sig_ok) {
        __atomic_fetch_add(&g_mac_bundle_rejects, 1u, __ATOMIC_RELAXED);
        return -EACCES;
    }

    u64 fl = spin_lock_irqsave(&g_mac_lock);
    memset(g_mac_rules, 0, sizeof(g_mac_rules));
    g_mac_rule_count = 0;
    for (u32 i = 0; i < count && i < YAM_MAC_MAX_OBJ_RULES; i++) {
        usize off = sizeof(mac_wire_hdr_t) + (usize)i * sizeof(mac_wire_rule_t);
        if (off + sizeof(mac_wire_rule_t) > msg_len) break;
        mac_wire_rule_t wr;
        memcpy(&wr, bundle + off, sizeof(wr));
        memcpy(g_mac_rules[i].prefix, wr.prefix, YAM_MAC_PATH_MAX);
        g_mac_rules[i].prefix[YAM_MAC_PATH_MAX - 1] = '\0';
        g_mac_rules[i].label.level = wr.level;
        g_mac_rules[i].label.integrity = wr.integrity;
        g_mac_rules[i].label.flags = wr.flags;
        g_mac_rules[i].label.categories = wr.categories;
        g_mac_rules[i].valid = 1u;
        g_mac_rule_count++;
    }
    g_mac_mode = new_mode;
    g_mac_version = new_ver;
    spin_unlock_irqrestore(&g_mac_lock, fl);
    if (!selftest_pk) {
        audit_log("MAC_POLICY_LOAD", 0, 0, "signed MAC policy bundle activated");
    }
    return 0;
}

int mac_load_signed_policy(const u8 *bundle, usize len) {
    return mac_load_signed_policy_impl(bundle, len, NULL);
}

usize mac_format_proc(char *buf, usize cap) {
    if (!buf || cap == 0) return 0;
    yam_mac_status_t st;
    mac_get_status(&st);
    const char *mstr = (st.mode == YAM_MAC_MODE_ENFORCING) ? "enforcing"
                     : (st.mode == YAM_MAC_MODE_AUDIT)     ? "audit" : "off";
    int n = ksnprintf(buf, cap,
                      "mode=%s version=%u rules=%u checks=%lu audit_denies=%lu enforce_denies=%lu bundle_rejects=%lu\n",
                      mstr, st.policy_version, st.rule_count,
                      (unsigned long)st.checks, (unsigned long)st.audit_denies,
                      (unsigned long)st.enforce_denies, (unsigned long)st.bundle_rejects);
    if (n < 0) return 0;
    return ((usize)n >= cap) ? (cap - 1) : (usize)n;
}

int mac_self_test(void) {
    /* 1. Bell-LaPadula: No Read Up & No Write Down */
    yam_mac_label_t low  = { YAM_MAC_LVL_CONFID, YAM_MAC_INT_MEDIUM, 0, 0x01ULL };
    yam_mac_label_t high = { YAM_MAC_LVL_TOP_SECRET, YAM_MAC_INT_MEDIUM, 0, 0x01ULL };
    yam_mac_label_t other_cat = { YAM_MAC_LVL_TOP_SECRET, YAM_MAC_INT_MEDIUM, 0, 0x02ULL };

    if (mac_check_label(&low, &high, false) == 0) return -1;       /* NRU */
    if (mac_check_label(&high, &low, true) == 0) return -2;        /* NWD */
    if (mac_check_label(&high, &other_cat, false) == 0) return -3; /* Cross-ministry read */
    if (mac_check_label(&high, &other_cat, true) == 0) return -4;  /* Cross-ministry write */
    if (mac_check_label(&high, &high, false) != 0) return -5;      /* Same label ok */

    /* 2. Biba: No Read Down & No Write Up */
    yam_mac_label_t hi_int = { YAM_MAC_LVL_SECRET, YAM_MAC_INT_HIGH, 0, 0x01ULL };
    yam_mac_label_t lo_int = { YAM_MAC_LVL_SECRET, YAM_MAC_INT_LOW,  0, 0x01ULL };
    if (mac_check_label(&hi_int, &lo_int, false) == 0) return -6;  /* NRD */
    if (mac_check_label(&lo_int, &hi_int, true) == 0) return -7;   /* NWU */

    /* 3. Signed versioned policy bundle verification & tamper/downgrade rejection
     *    Uses an ephemeral in-memory key so repeated self-tests are idempotent and
     *    do not pollute the global keyring revocation table. */
    u8 seed[32], pk[32];
    for (int i = 0; i < 32; i++) seed[i] = (u8)(0x81 + i * 5);
    ed25519_pubkey(seed, pk);
    const u32 tmp_kid = 0xF0000077u;

    /* Unknown/unregistered key_id MUST be rejected by public API */
    u8 bundle[sizeof(mac_wire_hdr_t) + sizeof(mac_wire_rule_t) + ED25519_SIG_BYTES];
    memset(bundle, 0, sizeof(bundle));
    mac_wire_hdr_t *hdr = (mac_wire_hdr_t *)bundle;
    memcpy(hdr->magic, "YMCPOL01", 8);
    hdr->version = mac_get_policy_version() + 1u;
    hdr->mode = YAM_MAC_MODE_ENFORCING;
    hdr->count = 1u;
    hdr->key_id = tmp_kid;
    mac_wire_rule_t *wr = (mac_wire_rule_t *)(bundle + sizeof(mac_wire_hdr_t));
    strncpy(wr->prefix, "/var/ministry/test", YAM_MAC_PATH_MAX - 1);
    wr->level = YAM_MAC_LVL_SECRET;
    wr->integrity = YAM_MAC_INT_HIGH;
    wr->categories = 0x08ULL;
    usize msg_len = sizeof(bundle) - ED25519_SIG_BYTES;
    ed25519_sign(seed, bundle, msg_len, bundle + msg_len);

    if (mac_load_signed_policy(bundle, sizeof(bundle)) == 0) return -8;

    /* Tamper check must reject */
    bundle[sizeof(mac_wire_hdr_t) + 1] ^= 0xFFu;
    int bad_rc = mac_load_signed_policy_impl(bundle, sizeof(bundle), pk);
    bundle[sizeof(mac_wire_hdr_t) + 1] ^= 0xFFu;
    if (bad_rc == 0) return -9;

    /* Load valid bundle, confirm downgrade rejected, restore clean defaults */
    int good_rc = mac_load_signed_policy_impl(bundle, sizeof(bundle), pk);
    int down_rc = mac_load_signed_policy_impl(bundle, sizeof(bundle), pk);
    mac_init();
    if (good_rc != 0 || down_rc == 0) return -10;

    kprintf_color(0xFF00FF88,
                  "[MAC] BLP/Biba/ministry-compartment + signed-bundle self-test: PASS\n");
    return 0;
}
