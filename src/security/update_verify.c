/* ============================================================================
 * YamOS 1.1 Phase 1 — Signed Update Manifest Verification (spid3r_web)
 * ============================================================================ */
#include "update_verify.h"
#include "../crypto/ed25519.h"
#include "../lib/string.h"

/* Build-time trust anchor override (same mechanism as src/security/keyring.c):
 * scripts/signing/ensure_signing_keys.py emits build/keys/yamos_build_keys.h for the
 * active signing key; when the header is absent (host tamper harness, syntax
 * checks) the public release anchor below is used. */
#if defined(__has_include)
#if __has_include("yamos_build_keys.h")
#include "yamos_build_keys.h"
#endif
#endif

#ifdef YAMOS_BUILD_SPID3RWEB_ED25519_PUBKEY
#define UPDATE_PINNED_PUBKEY YAMOS_BUILD_SPID3RWEB_ED25519_PUBKEY
#else
/* Public release anchor (same 32-byte key as the YamOS release keyring,
 * formerly tools/ypkg/spid3r-runtime-ed25519.pub). Public keys are not
 * secrets; the private half never lives in the tree. */
#define UPDATE_PINNED_PUBKEY { \
    0x16, 0x4c, 0xde, 0x3e, 0xfe, 0xe9, 0xb1, 0x83, \
    0xf9, 0x3e, 0x93, 0xff, 0x2b, 0xd8, 0x65, 0x69, \
    0x43, 0xb7, 0x51, 0xad, 0x71, 0x84, 0xbf, 0x80, \
    0xf1, 0xae, 0xd2, 0x26, 0x4f, 0xec, 0x0a, 0x4c \
}
#endif

#ifdef YAMOS_BUILD_SPID3RWEB_KEYID
#define UPDATE_PINNED_KEYID YAMOS_BUILD_SPID3RWEB_KEYID
#else
#define UPDATE_PINNED_KEYID YAM_UPDATE_KEYID_SPID3RWEB
#endif

static const u8 g_pinned_pub[YAM_UPDATE_PUBKEY_BYTES] = UPDATE_PINNED_PUBKEY;

/* ---- Trust store -------------------------------------------------------- */

typedef struct {
    bool used;
    u32  id;
    char name[32];
    u8   pub[YAM_UPDATE_PUBKEY_BYTES];
    bool revoked;
    bool builtin;
} update_key_t;

static update_key_t g_keys[YAM_UPDATE_MAX_KEYS];
static u32 g_revoked_ids[YAM_UPDATE_MAX_REVOKED];
static u32 g_revoked_count;
static bool g_trust_ready;

static void upd_copy_str(char *dst, usize cap, const char *src) {
    if (!dst || cap == 0) return;
    usize i = 0;
    if (src) {
        for (; i + 1 < cap && src[i]; i++) dst[i] = src[i];
    }
    dst[i] = 0;
}

static bool upd_streq(const char *a, const char *b) {
    if (!a || !b) return false;
    while (*a && *b) {
        if (*a != *b) return false;
        a++;
        b++;
    }
    return *a == *b;
}

static bool upd_startswith(const char *s, const char *prefix) {
    if (!s || !prefix) return false;
    while (*prefix) {
        if (*s != *prefix) return false;
        s++;
        prefix++;
    }
    return true;
}

static bool upd_id_revoked(u32 id) {
    for (u32 i = 0; i < g_revoked_count; i++) {
        if (g_revoked_ids[i] == id) return true;
    }
    return false;
}

static void upd_record_revoked(u32 id) {
    if (upd_id_revoked(id)) return;
    if (g_revoked_count < YAM_UPDATE_MAX_REVOKED) {
        g_revoked_ids[g_revoked_count++] = id;
    }
}

static update_key_t *upd_find_id(u32 id) {
    for (u32 i = 0; i < YAM_UPDATE_MAX_KEYS; i++) {
        if (g_keys[i].used && g_keys[i].id == id) return &g_keys[i];
    }
    return NULL;
}

static void upd_trust_ensure(void) {
    if (g_trust_ready) return;
    g_trust_ready = true;
    memset(g_keys, 0, sizeof(g_keys));
    memset(g_revoked_ids, 0, sizeof(g_revoked_ids));
    g_revoked_count = 0;

    update_key_t *slot = &g_keys[0];
    slot->used = true;
    slot->id = UPDATE_PINNED_KEYID;
    upd_copy_str(slot->name, sizeof(slot->name), "spid3rweb-primary");
    memcpy(slot->pub, g_pinned_pub, YAM_UPDATE_PUBKEY_BYTES);
    slot->revoked = false;
    slot->builtin = true;
}

const u8 *yam_update_trust_pinned_pubkey(void) {
    upd_trust_ensure();
    return g_pinned_pub;
}

const char *yam_update_anchor_hex(void) {
    static char hex[YAM_UPDATE_PUBKEY_BYTES * 2 + 1];
    static bool ready = false;
    if (!ready) {
        static const char digits[] = "0123456789abcdef";
        for (usize i = 0; i < YAM_UPDATE_PUBKEY_BYTES; i++) {
            hex[i * 2]     = digits[(g_pinned_pub[i] >> 4) & 0x0Fu];
            hex[i * 2 + 1] = digits[g_pinned_pub[i] & 0x0Fu];
        }
        hex[YAM_UPDATE_PUBKEY_BYTES * 2] = 0;
        ready = true;
    }
    return hex;
}

int yam_update_trust_count(void) {
    upd_trust_ensure();
    u32 n = 0;
    for (u32 i = 0; i < YAM_UPDATE_MAX_KEYS; i++) {
        if (g_keys[i].used) n++;
    }
    return (int)n;
}

bool yam_update_trust_get(u32 index, yam_update_key_info_t *out) {
    upd_trust_ensure();
    if (!out) return false;
    u32 seen = 0;
    for (u32 i = 0; i < YAM_UPDATE_MAX_KEYS; i++) {
        if (!g_keys[i].used) continue;
        if (seen++ != index) continue;
        memset(out, 0, sizeof(*out));
        out->key_id = g_keys[i].id;
        upd_copy_str(out->name, sizeof(out->name), g_keys[i].name);
        memcpy(out->pub, g_keys[i].pub, YAM_UPDATE_PUBKEY_BYTES);
        out->revoked = g_keys[i].revoked || upd_id_revoked(g_keys[i].id);
        out->builtin = g_keys[i].builtin;
        return true;
    }
    return false;
}

int yam_update_trust_add(u32 key_id, const char *name, const u8 pub[YAM_UPDATE_PUBKEY_BYTES]) {
    if (!pub) return YAM_UPDATE_ERR_ARG;
    upd_trust_ensure();
    if (key_id == 0) return YAM_UPDATE_ERR_ARG;
    if (upd_id_revoked(key_id)) return -2;
    if (upd_find_id(key_id)) return -3;

    u32 nonzero = 0;
    for (u32 i = 0; i < YAM_UPDATE_PUBKEY_BYTES; i++) nonzero |= pub[i];
    if (nonzero == 0) return -4;

    for (u32 i = 0; i < YAM_UPDATE_MAX_KEYS; i++) {
        if (g_keys[i].used) continue;
        g_keys[i].used = true;
        g_keys[i].id = key_id;
        upd_copy_str(g_keys[i].name, sizeof(g_keys[i].name), name ? name : "key");
        memcpy(g_keys[i].pub, pub, YAM_UPDATE_PUBKEY_BYTES);
        g_keys[i].revoked = false;
        g_keys[i].builtin = false;
        return 0;
    }
    return -5;
}

int yam_update_trust_rotate(u32 old_id, u32 new_id, const char *name,
                            const u8 pub[YAM_UPDATE_PUBKEY_BYTES]) {
    upd_trust_ensure();
    if (old_id == new_id || new_id == 0) return YAM_UPDATE_ERR_ARG;
    int rc = yam_update_trust_add(new_id, name, pub);
    if (rc != 0) return rc;
    (void)yam_update_trust_revoke(old_id);
    return 0;
}

int yam_update_trust_revoke(u32 key_id) {
    upd_trust_ensure();
    if (key_id == 0) return YAM_UPDATE_ERR_ARG;
    upd_record_revoked(key_id);
    update_key_t *k = upd_find_id(key_id);
    if (k) k->revoked = true;
    return 0;
}

bool yam_update_trust_revoked(u32 key_id) {
    upd_trust_ensure();
    if (upd_id_revoked(key_id)) return true;
    update_key_t *k = upd_find_id(key_id);
    return k ? k->revoked : false;
}

/* ---- Hex helpers -------------------------------------------------------- */

static int upd_hex_nib(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

static bool upd_hex_decode_lower(const char *hex, u8 *out, usize bytes) {
    if (!hex) return false;
    for (usize i = 0; i < bytes; i++) {
        int hi = upd_hex_nib(hex[i * 2]);
        int lo = upd_hex_nib(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = (u8)((hi << 4) | lo);
    }
    return hex[bytes * 2] == 0;
}

static bool upd_is_lower_hex(const char *s, usize n) {
    if (!s) return false;
    for (usize i = 0; i < n; i++) {
        if (upd_hex_nib(s[i]) < 0) return false;
    }
    return s[n] == 0;
}

/* ---- Tiny flat JSON parser --------------------------------------------- */

#define UPD_MAX_VERSION   31
#define UPD_MAX_NAME      31
#define UPD_MAX_URL       255
#define UPD_MAX_MIGRATION 127
#define UPD_MAX_ALG       15

typedef struct {
    u64  schema;
    u64  published_at;
    u64  key_id;
    char name[UPD_MAX_NAME + 1];
    char version[UPD_MAX_VERSION + 1];
    char commit[41];
    char tarball_url[UPD_MAX_URL + 1];
    char tarball_sha256[65];
    char min_yamos[UPD_MAX_VERSION + 1];
    char migration[UPD_MAX_MIGRATION + 1];
    char alg[UPD_MAX_ALG + 1];
    char sig_hex[129];
} update_manifest_t;

enum {
    F_SCHEMA = 1u << 0,
    F_NAME = 1u << 1,
    F_VERSION = 1u << 2,
    F_COMMIT = 1u << 3,
    F_URL = 1u << 4,
    F_SHA = 1u << 5,
    F_MINY = 1u << 6,
    F_MIG = 1u << 7,
    F_PUB = 1u << 8,
    F_KEYID = 1u << 9,
    F_ALG = 1u << 10,
    F_SIG = 1u << 11,
    F_ALL = (1u << 12) - 1u,
};

static const char *upd_skip_ws(const char *p) {
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    return p;
}

static bool upd_parse_u64(const char **pp, u64 *out) {
    const char *p = *pp;
    if (*p < '0' || *p > '9') return false;
    u64 v = 0;
    int digits = 0;
    while (*p >= '0' && *p <= '9') {
        if (++digits > 19) return false;
        v = v * 10u + (u64)(*p - '0');
        p++;
    }
    *pp = p;
    *out = v;
    return true;
}

static bool upd_json_string(const char **pp, char *out, usize cap) {
    const char *p = *pp;
    if (*p != '"') return false;
    p++;
    usize n = 0;
    while (*p && *p != '"') {
        unsigned char c = (unsigned char)*p;
        if (c == '\\' || c < 0x20u) return false;
        if (n + 1 >= cap) return false;
        out[n++] = (char)c;
        p++;
    }
    if (*p != '"') return false;
    out[n] = 0;
    *pp = p + 1;
    return true;
}

/* Parse a flat JSON object into `m`. Returns true only for a well-formed,
 * duplicate-free object with the expected value types. */
static bool upd_parse_manifest(const char *json, update_manifest_t *m) {
    memset(m, 0, sizeof(*m));
    if (!json) return false;
    const char *p = upd_skip_ws(json);
    if (*p != '{') return false;
    p++;
    p = upd_skip_ws(p);
    u32 seen = 0;

    if (*p != '}') {
        for (;;) {
            p = upd_skip_ws(p);
            char key[32];
            if (!upd_json_string(&p, key, sizeof(key))) return false;
            p = upd_skip_ws(p);
            if (*p != ':') return false;
            p++;
            p = upd_skip_ws(p);

            if (*p == '"') {
                char val[UPD_MAX_URL + 1];
                if (!upd_json_string(&p, val, sizeof(val))) return false;
                u32 bit = 0;
                if (upd_streq(key, "name")) {
                    bit = F_NAME;
                    if (strlen(val) > UPD_MAX_NAME) return false;
                    upd_copy_str(m->name, sizeof(m->name), val);
                } else if (upd_streq(key, "version")) {
                    bit = F_VERSION;
                    if (strlen(val) > UPD_MAX_VERSION) return false;
                    upd_copy_str(m->version, sizeof(m->version), val);
                } else if (upd_streq(key, "commit")) {
                    bit = F_COMMIT;
                    if (strlen(val) != 40) return false;
                    upd_copy_str(m->commit, sizeof(m->commit), val);
                } else if (upd_streq(key, "tarball_url")) {
                    bit = F_URL;
                    if (strlen(val) > UPD_MAX_URL) return false;
                    upd_copy_str(m->tarball_url, sizeof(m->tarball_url), val);
                } else if (upd_streq(key, "tarball_sha256")) {
                    bit = F_SHA;
                    if (strlen(val) != 64) return false;
                    upd_copy_str(m->tarball_sha256, sizeof(m->tarball_sha256), val);
                } else if (upd_streq(key, "min_yamos")) {
                    bit = F_MINY;
                    if (strlen(val) > UPD_MAX_VERSION) return false;
                    upd_copy_str(m->min_yamos, sizeof(m->min_yamos), val);
                } else if (upd_streq(key, "migration")) {
                    bit = F_MIG;
                    if (strlen(val) > UPD_MAX_MIGRATION) return false;
                    upd_copy_str(m->migration, sizeof(m->migration), val);
                } else if (upd_streq(key, "alg")) {
                    bit = F_ALG;
                    if (strlen(val) > UPD_MAX_ALG) return false;
                    upd_copy_str(m->alg, sizeof(m->alg), val);
                } else if (upd_streq(key, "sig")) {
                    bit = F_SIG;
                    if (strlen(val) != 128) return false;
                    upd_copy_str(m->sig_hex, sizeof(m->sig_hex), val);
                } else if (upd_streq(key, "key_id")) {
                    bit = F_KEYID;
                    u64 v = 0;
                    const char *q = val;
                    if (q[0] == '0' && (q[1] == 'x' || q[1] == 'X')) {
                        q += 2;
                        int digits = 0;
                        while (*q) {
                            int nib = upd_hex_nib(*q);
                            if (nib < 0 || ++digits > 8) return false;
                            v = (v << 4) | (u64)nib;
                            q++;
                        }
                        if (digits == 0) return false;
                    } else {
                        if (!upd_parse_u64(&q, &v) || *q != 0) return false;
                    }
                    m->key_id = v;
                }
                if (bit) {
                    if (seen & bit) return false;
                    seen |= bit;
                }
            } else if (*p == '-' || (*p >= '0' && *p <= '9')) {
                u64 v = 0;
                if (*p == '-') return false;
                if (!upd_parse_u64(&p, &v)) return false;
                u32 bit = 0;
                if (upd_streq(key, "schema")) {
                    bit = F_SCHEMA;
                    m->schema = v;
                } else if (upd_streq(key, "published_at")) {
                    bit = F_PUB;
                    m->published_at = v;
                } else if (upd_streq(key, "key_id")) {
                    bit = F_KEYID;
                    m->key_id = v;
                }
                if (bit) {
                    if (seen & bit) return false;
                    seen |= bit;
                }
            } else if (*p == 't' || *p == 'f' || *p == 'n') {
                /* Unknown boolean/null fields are tolerated and ignored. */
                if (*p == 't' && p[1] == 'r' && p[2] == 'u' && p[3] == 'e') p += 4;
                else if (*p == 'f' && p[1] == 'a' && p[2] == 'l' && p[3] == 's' && p[4] == 'e') p += 5;
                else if (*p == 'n' && p[1] == 'u' && p[2] == 'l' && p[3] == 'l') p += 4;
                else return false;
            } else {
                return false;
            }

            p = upd_skip_ws(p);
            if (*p == ',') {
                p++;
                continue;
            }
            if (*p == '}') {
                p++;
                break;
            }
            return false;
        }
    } else {
        p++;
    }
    p = upd_skip_ws(p);
    if (*p != 0) return false;
    return seen == F_ALL;
}

static bool upd_valid_version(const char *v) {
    if (!v || !v[0]) return false;
    int parts = 0;
    int digits = 0;
    for (const char *p = v; ; p++) {
        if (*p >= '0' && *p <= '9') {
            if (++digits > 6) return false;
        } else if (*p == '.' || *p == 0) {
            if (digits == 0) return false;
            parts++;
            if (parts > 3) return false;
            if (*p == 0) break;
            digits = 0;
        } else {
            return false;
        }
    }
    return parts >= 1 && parts <= 3;
}

/* Compare dotted numeric versions ("1.2.3"). Missing components count as 0. */
static int upd_ver_cmp(const char *a, const char *b) {
    u32 pa[3] = {0, 0, 0};
    u32 pb[3] = {0, 0, 0};
    for (int side = 0; side < 2; side++) {
        const char *s = side == 0 ? a : b;
        u32 *dst = side == 0 ? pa : pb;
        int idx = 0;
        if (!s) continue;
        while (*s && idx < 3) {
            u32 v = 0;
            while (*s >= '0' && *s <= '9') {
                v = v * 10u + (u32)(*s - '0');
                s++;
            }
            dst[idx++] = v;
            if (*s == '.') s++;
            else break;
        }
    }
    for (int i = 0; i < 3; i++) {
        if (pa[i] < pb[i]) return -1;
        if (pa[i] > pb[i]) return 1;
    }
    return 0;
}

static bool upd_append(char *out, usize cap, usize *pos, const char *s) {
    while (*s) {
        if (*pos + 1 >= cap) return false;
        out[(*pos)++] = *s++;
    }
    return true;
}

static bool upd_append_u64(char *out, usize cap, usize *pos, u64 v) {
    char tmp[24];
    int n = 0;
    if (v == 0) tmp[n++] = '0';
    while (v > 0 && n < 24) {
        tmp[n++] = (char)('0' + (v % 10u));
        v /= 10u;
    }
    while (n > 0) {
        if (*pos + 1 >= cap) return false;
        out[(*pos)++] = tmp[--n];
    }
    return true;
}

static bool upd_append_hex32(char *out, usize cap, usize *pos, u32 v) {
    static const char digits[] = "0123456789abcdef";
    if (*pos + 8 >= cap) return false;
    for (int i = 7; i >= 0; i--) {
        out[(*pos)++] = digits[(v >> (i * 4)) & 0x0Fu];
    }
    return true;
}

/* Canonical signing bytes (docs/spid3rweb.md §3):
 *   SPID3RWEB-UPDATE-V1\n
 *   name=...\nversion=...\ncommit=...\ntarball_url=...\ntarball_sha256=...\n
 *   min_yamos=...\nmigration=...\npublished_at=...\nkey_id=0x........\n
 */
static bool upd_build_canonical(const update_manifest_t *m, char *out, usize cap, usize *out_len) {
    usize pos = 0;
    if (!upd_append(out, cap, &pos, "SPID3RWEB-UPDATE-V1\n")) return false;
    if (!upd_append(out, cap, &pos, "name=")) return false;
    if (!upd_append(out, cap, &pos, m->name)) return false;
    if (!upd_append(out, cap, &pos, "\nversion=")) return false;
    if (!upd_append(out, cap, &pos, m->version)) return false;
    if (!upd_append(out, cap, &pos, "\ncommit=")) return false;
    if (!upd_append(out, cap, &pos, m->commit)) return false;
    if (!upd_append(out, cap, &pos, "\ntarball_url=")) return false;
    if (!upd_append(out, cap, &pos, m->tarball_url)) return false;
    if (!upd_append(out, cap, &pos, "\ntarball_sha256=")) return false;
    if (!upd_append(out, cap, &pos, m->tarball_sha256)) return false;
    if (!upd_append(out, cap, &pos, "\nmin_yamos=")) return false;
    if (!upd_append(out, cap, &pos, m->min_yamos)) return false;
    if (!upd_append(out, cap, &pos, "\nmigration=")) return false;
    if (!upd_append(out, cap, &pos, m->migration)) return false;
    if (!upd_append(out, cap, &pos, "\npublished_at=")) return false;
    if (!upd_append_u64(out, cap, &pos, m->published_at)) return false;
    if (!upd_append(out, cap, &pos, "\nkey_id=0x")) return false;
    if (!upd_append_hex32(out, cap, &pos, m->key_id)) return false;
    if (!upd_append(out, cap, &pos, "\n")) return false;
    out[pos] = 0;
    *out_len = pos;
    return true;
}

/* ---- Result/reason names ------------------------------------------------ */

const char *yam_update_reason(int code) {
    switch (code) {
        case YAM_UPDATE_OK: return "ok";
        case YAM_UPDATE_ERR_ARG: return "arg";
        case YAM_UPDATE_ERR_MANIFEST: return "manifest";
        case YAM_UPDATE_ERR_KEY: return "key";
        case YAM_UPDATE_ERR_REVOKED: return "revoked";
        case YAM_UPDATE_ERR_SIG: return "sig";
        case YAM_UPDATE_ERR_HASH: return "hash";
        case YAM_UPDATE_ERR_STALE: return "stale";
        case YAM_UPDATE_ERR_UNSUPPORTED: return "unsupported";
        default: return "unknown";
    }
}

const char *yam_update_audit_reason(int code) {
    /* audit-events.md UPDATE_VERIFY_FAIL reason token */
    if (code == YAM_UPDATE_ERR_REVOKED) return "key";
    if (code == YAM_UPDATE_ERR_ARG) return "manifest";
    return yam_update_reason(code);
}

/* ---- Verification ------------------------------------------------------- */

int yam_update_verify_manifest_json(const char *json,
                                    const char *installed_version,
                                    const char *installed_commit,
                                    const char *yamos_version) {
    upd_trust_ensure();
    if (!json) return YAM_UPDATE_ERR_ARG;

    update_manifest_t m;
    if (!upd_parse_manifest(json, &m)) return YAM_UPDATE_ERR_MANIFEST;
    if (m.schema != YAM_UPDATE_SCHEMA) return YAM_UPDATE_ERR_MANIFEST;
    if (!upd_streq(m.alg, "ed25519")) return YAM_UPDATE_ERR_MANIFEST;
    if (!upd_streq(m.name, YAM_UPDATE_NAME)) return YAM_UPDATE_ERR_MANIFEST;
    if (!upd_valid_version(m.version) || !upd_valid_version(m.min_yamos)) {
        return YAM_UPDATE_ERR_MANIFEST;
    }
    if (!upd_is_lower_hex(m.commit, 40)) return YAM_UPDATE_ERR_MANIFEST;
    if (!upd_is_lower_hex(m.tarball_sha256, 64)) return YAM_UPDATE_ERR_MANIFEST;
    if (!upd_is_lower_hex(m.sig_hex, 128)) return YAM_UPDATE_ERR_MANIFEST;
    if (m.published_at == 0 || m.key_id == 0) return YAM_UPDATE_ERR_MANIFEST;
    /* tarball_url must be HTTPS and printable ASCII, no spaces. */
    if (!upd_startswith(m.tarball_url, "https://")) return YAM_UPDATE_ERR_MANIFEST;
    if (strlen(m.tarball_url) <= 8) return YAM_UPDATE_ERR_MANIFEST;
    for (const char *p = m.tarball_url; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c <= 0x20u || c >= 0x7fu) return YAM_UPDATE_ERR_MANIFEST;
    }
    for (const char *p = m.migration; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20u || c >= 0x7fu) return YAM_UPDATE_ERR_MANIFEST;
    }

    update_key_t *key = upd_find_id((u32)m.key_id);
    if (!key) return YAM_UPDATE_ERR_KEY;
    if (key->revoked || upd_id_revoked(key->id)) return YAM_UPDATE_ERR_REVOKED;

    char canonical[1024];
    usize clen = 0;
    if (!upd_build_canonical(&m, canonical, sizeof(canonical), &clen)) {
        return YAM_UPDATE_ERR_MANIFEST;
    }
    u8 sig[YAM_UPDATE_SIG_BYTES];
    if (!upd_hex_decode_lower(m.sig_hex, sig, sizeof(sig))) return YAM_UPDATE_ERR_MANIFEST;
    if (!ed25519_verify((const u8 *)canonical, (usize)clen, sig, key->pub)) {
        return YAM_UPDATE_ERR_SIG;
    }

    /* Replay / downgrade protection (T-02): never accept an older version. */
    if (installed_version && installed_version[0]) {
        int cmp = upd_ver_cmp(m.version, installed_version);
        if (cmp < 0) return YAM_UPDATE_ERR_STALE;
        if (cmp == 0 && installed_commit && installed_commit[0] &&
            !upd_streq(m.commit, installed_commit)) {
            return YAM_UPDATE_ERR_STALE;
        }
    }

    /* Minimum YamOS version gate. */
    if (yamos_version && yamos_version[0] &&
        upd_ver_cmp(yamos_version, m.min_yamos) < 0) {
        return YAM_UPDATE_ERR_UNSUPPORTED;
    }
    return YAM_UPDATE_OK;
}

int yam_update_verify_tarball_bytes(const u8 *data, usize len,
                                    const char *expected_sha256_hex) {
    if (!data || !upd_is_lower_hex(expected_sha256_hex, 64)) return YAM_UPDATE_ERR_ARG;
    u8 digest[32];
    yam_sha256(data, len, digest);
    static const char digits[] = "0123456789abcdef";
    char actual[65];
    for (usize i = 0; i < 32; i++) {
        actual[i * 2]     = digits[(digest[i] >> 4) & 0x0Fu];
        actual[i * 2 + 1] = digits[digest[i] & 0x0Fu];
    }
    actual[64] = 0;
    u8 diff = 0;
    for (usize i = 0; i < 64; i++) {
        diff |= (u8)(actual[i] ^ expected_sha256_hex[i]);
    }
    return diff == 0 ? YAM_UPDATE_OK : YAM_UPDATE_ERR_HASH;
}

/* ---- Trust store text loader ------------------------------------------- */

static bool upd_parse_keyid_token(const char *s, u32 *out) {
    if (!s || !s[0]) return false;
    u64 v = 0;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        const char *p = s + 2;
        int digits = 0;
        while (*p) {
            int nib = upd_hex_nib(*p);
            if (nib < 0 || ++digits > 8) return false;
            v = (v << 4) | (u64)nib;
            p++;
        }
        if (digits == 0) return false;
    } else {
        const char *p = s;
        if (!upd_parse_u64(&p, &v) || *p != 0) return false;
    }
    if (v == 0 || v > 0xFFFFFFFFULL) return false;
    *out = (u32)v;
    return true;
}

static bool upd_token(const char *line, usize *pos, char *tok, usize cap) {
    const char *p = line + *pos;
    while (*p == ' ' || *p == '\t') p++;
    if (!*p) { *pos = (usize)(p - line); return false; }
    usize n = 0;
    while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
        if (n + 1 >= cap) return false;
        tok[n++] = *p++;
    }
    tok[n] = 0;
    *pos = (usize)(p - line);
    return true;
}

int yam_update_trust_load_text(const char *text) {
    upd_trust_ensure();
    if (!text) return YAM_UPDATE_ERR_ARG;
    const char *p = text;
    while (*p) {
        const char *eol = p;
        while (*eol && *eol != '\n') eol++;
        usize len = (usize)(eol - p);
        char line[320];
        if (len >= sizeof(line)) return YAM_UPDATE_ERR_MANIFEST;
        memcpy(line, p, len);
        line[len] = 0;
        p = *eol ? eol + 1 : eol;

        usize lpos = 0;
        while (line[lpos] == ' ' || line[lpos] == '\t') lpos++;
        if (line[lpos] == 0 || line[lpos] == '#') continue;

        bool have_id = false, have_pub = false, have_rev = false;
        u32 key_id = 0, rev_id = 0;
        char name[32];
        name[0] = 0;
        u8 pub[YAM_UPDATE_PUBKEY_BYTES];

        char tok[200];
        while (upd_token(line, &lpos, tok, sizeof(tok))) {
            if (tok[0] == '#') break;
            if (strncmp(tok, "key_id=", 7) == 0) {
                if (!upd_parse_keyid_token(tok + 7, &key_id)) return YAM_UPDATE_ERR_MANIFEST;
                have_id = true;
            } else if (strncmp(tok, "revoked=", 8) == 0) {
                if (!upd_parse_keyid_token(tok + 8, &rev_id)) return YAM_UPDATE_ERR_MANIFEST;
                have_rev = true;
            } else if (strncmp(tok, "pub=", 4) == 0) {
                if (!upd_hex_decode_lower(tok + 4, pub, sizeof(pub))) return YAM_UPDATE_ERR_MANIFEST;
                have_pub = true;
            } else if (strncmp(tok, "name=", 5) == 0) {
                upd_copy_str(name, sizeof(name), tok + 5);
            } else {
                return YAM_UPDATE_ERR_MANIFEST;
            }
        }
        if (have_rev) {
            if (have_id || have_pub) return YAM_UPDATE_ERR_MANIFEST;
            (void)yam_update_trust_revoke(rev_id);
            continue;
        }
        if (!have_id || !have_pub) return YAM_UPDATE_ERR_MANIFEST;
        /* A trust file may re-state the built-in anchor but never replace its bytes. */
        if (key_id == UPDATE_PINNED_KEYID) {
            if (memcmp(pub, g_pinned_pub, YAM_UPDATE_PUBKEY_BYTES) != 0) {
                return YAM_UPDATE_ERR_MANIFEST;
            }
            continue;
        }
        if (upd_find_id(key_id)) continue;
        int rc = yam_update_trust_add(key_id, name[0] ? name : "spid3rweb", pub);
        if (rc != 0) return YAM_UPDATE_ERR_MANIFEST;
    }
    return YAM_UPDATE_OK;
}

#include "../crypto/ml_dsa65.h"

int yam_update_verify_dual_pqc(const u8 *msg, usize msg_len,
                               const u8 ed_pk[32],
                               const u8 mldsa_pk[1952],
                               const u8 ed_sig[64],
                               const u8 mldsa_sig[3309]) {
    if (!msg || !ed_pk || !mldsa_pk || !ed_sig || !mldsa_sig) return YAM_UPDATE_ERR_ARG;
    return (pqc_dual_verify(ed_pk, mldsa_pk, msg, msg_len, ed_sig, mldsa_sig) == 0)
           ? YAM_UPDATE_OK : YAM_UPDATE_ERR_SIG;
}
