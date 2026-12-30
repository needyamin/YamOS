/* ============================================================================
 * YamKernel — Kernel Keyring (Ed25519 Trust Store, Key Lifecycle & Volume Keys)
 * ============================================================================ */
#include "keyring.h"
#include "../crypto/pqc_fips202.h"
#include "../crypto/ml_kem768.h"
#include "../crypto/ml_dsa65.h"
#include "../lib/kprintf.h"
#include "../lib/string.h"
#include "../mem/heap.h"

extern void kpanic(const char *msg);

/* Build-time trust anchors. scripts/signing/ensure_signing_keys.py emits this header
 * for the active signing keys (external KMS/env or ephemeral build/keys/ dev
 * keys); when absent we fall back to the public release anchor. */
#if defined(__has_include)
#if __has_include("yamos_build_keys.h")
#include "yamos_build_keys.h"
#define KEYRING_HAVE_BUILD_KEYS 1
#endif
#endif

#ifdef KEYRING_HAVE_BUILD_KEYS
static const u8 g_release_ed25519_pub[ED25519_PUBKEY_BYTES] = YAMOS_BUILD_PINNED_ED25519_PUBKEY;
#else
/* Public release anchor (formerly tools/ypkg/spid3r-runtime-ed25519.pub).
 * Public keys are not secrets; the private half never lives in the tree. */
static const u8 g_release_ed25519_pub[ED25519_PUBKEY_BYTES] = {
    0x16, 0x4c, 0xde, 0x3e, 0xfe, 0xe9, 0xb1, 0x83,
    0xf9, 0x3e, 0x93, 0xff, 0x2b, 0xd8, 0x65, 0x69,
    0x43, 0xb7, 0x51, 0xad, 0x71, 0x84, 0xbf, 0x80,
    0xf1, 0xae, 0xd2, 0x26, 0x4f, 0xec, 0x0a, 0x4c
};
#endif

typedef struct {
    bool used;
    u32  id;
    char name[YAM_KEYRING_KEYNAME_MAX];
    u8   pub[ED25519_PUBKEY_BYTES];
    u32  generation;
    bool revoked;
    bool builtin;
} keyring_key_t;

typedef struct {
    bool used;
    char name[YAM_KEYRING_VOLUME_NAME_MAX];
    u8   key[32];
    u32  owner_uid;
    u32  generation;
} keyring_volume_key_t;

static keyring_key_t g_keys[YAM_KEYRING_MAX_KEYS];
static u32 g_key_count;
static u32 g_key_generation = 1;
static u32 g_revoked_ids[YAM_KEYRING_MAX_REVOKED];
static u32 g_revoked_count;

static keyring_volume_key_t g_vol_keys[YAM_KEYRING_MAX_VOLUME_KEYS];
static u32 g_vol_generation = 1;
static u32 g_vol_zeroize_count;

static bool g_keyring_ready;

static void keyring_zeroize(void *p, usize n) {
    volatile u8 *v = (volatile u8 *)p;
    for (usize i = 0; i < n; i++) v[i] = 0;
}

static void keyring_str_copy(char *dst, usize cap, const char *src) {
    if (!dst || cap == 0) return;
    usize i = 0;
    if (src) {
        for (; i + 1 < cap && src[i]; i++) dst[i] = src[i];
    }
    dst[i] = 0;
}

static int keyring_name_eq(const char *a, const char *b) {
    if (!a || !b) return 0;
    return strcmp(a, b) == 0;
}

static bool keyring_id_in_revoked(u32 id) {
    for (u32 i = 0; i < g_revoked_count; i++) {
        if (g_revoked_ids[i] == id) return true;
    }
    return false;
}

static void keyring_record_revoked(u32 id) {
    if (keyring_id_in_revoked(id)) return;
    if (g_revoked_count < YAM_KEYRING_MAX_REVOKED) {
        g_revoked_ids[g_revoked_count++] = id;
    }
}

static keyring_key_t *keyring_find_id(u32 id) {
    for (u32 i = 0; i < YAM_KEYRING_MAX_KEYS; i++) {
        if (g_keys[i].used && g_keys[i].id == id) return &g_keys[i];
    }
    return NULL;
}

static void keyring_ensure_init(void) {
    if (g_keyring_ready) return;
    g_keyring_ready = true;
    memset(g_keys, 0, sizeof(g_keys));
    memset(g_revoked_ids, 0, sizeof(g_revoked_ids));
    g_key_count = 0;
    g_revoked_count = 0;
    g_key_generation = 1;

    keyring_key_t *slot = &g_keys[0];
    slot->used = true;
    slot->id = YAM_KEYRING_KEYID_PINNED;
    keyring_str_copy(slot->name, sizeof(slot->name), "sec-b-runtime");
    memcpy(slot->pub, g_release_ed25519_pub, ED25519_PUBKEY_BYTES);
    slot->generation = g_key_generation++;
    slot->builtin = true;
    slot->revoked = false;
    g_key_count = 1;
}

const u8 *keyring_spid3r_pubkey(void) {
    keyring_ensure_init();
    keyring_key_t *k = keyring_find_id(YAM_KEYRING_KEYID_PINNED);
    return k ? k->pub : g_release_ed25519_pub;
}

static bool keyring_pub_is_active(const u8 pub[ED25519_PUBKEY_BYTES]) {
    for (u32 i = 0; i < YAM_KEYRING_MAX_KEYS; i++) {
        if (!g_keys[i].used || g_keys[i].revoked) continue;
        u32 diff = 0;
        for (u32 b = 0; b < ED25519_PUBKEY_BYTES; b++) {
            diff |= (u32)(pub[b] ^ g_keys[i].pub[b]);
        }
        if (diff == 0) return true;
    }
    return false;
}

bool keyring_verify_ed25519(const u8 *msg, usize msg_len,
                            const u8 sig[ED25519_SIG_BYTES],
                            const u8 *opt_pubkey, u32 flags) {
    if (!sig || (!msg && msg_len > 0)) return false;
    keyring_ensure_init();

    if (opt_pubkey) {
        if (flags & YAM_KEYRING_FLAG_PINNED) {
            /* The supplied key must be an active registered key; a revoked key
             * is rejected even though its bytes still match the slot. */
            if (!keyring_pub_is_active(opt_pubkey)) return false;
        }
        return ed25519_verify(msg, msg_len, sig, opt_pubkey);
    }

    /* NULL key selector: accept if any active (non-revoked) key verifies. */
    for (u32 i = 0; i < YAM_KEYRING_MAX_KEYS; i++) {
        if (!g_keys[i].used || g_keys[i].revoked) continue;
        if (ed25519_verify(msg, msg_len, sig, g_keys[i].pub)) return true;
    }
    return false;
}

bool keyring_verify_ed25519_keyid(u32 key_id, const u8 *msg, usize msg_len,
                                  const u8 sig[ED25519_SIG_BYTES]) {
    if (!sig || (!msg && msg_len > 0)) return false;
    keyring_ensure_init();
    keyring_key_t *k = keyring_find_id(key_id);
    if (!k || k->revoked || keyring_id_in_revoked(key_id)) return false;
    return ed25519_verify(msg, msg_len, sig, k->pub);
}

int keyring_add_key(u32 id, const char *name, const u8 pub[ED25519_PUBKEY_BYTES]) {
    if (!pub) return -1;
    keyring_ensure_init();
    if (id == 0 || id == YAM_KEYRING_KEYID_PINNED) return -1;
    if (keyring_id_in_revoked(id)) return -2;
    if (keyring_find_id(id)) return -3;

    u32 nonzero = 0;
    for (u32 i = 0; i < ED25519_PUBKEY_BYTES; i++) nonzero |= pub[i];
    if (nonzero == 0) return -4;

    for (u32 i = 0; i < YAM_KEYRING_MAX_KEYS; i++) {
        if (g_keys[i].used) continue;
        g_keys[i].used = true;
        g_keys[i].id = id;
        keyring_str_copy(g_keys[i].name, sizeof(g_keys[i].name), name ? name : "key");
        memcpy(g_keys[i].pub, pub, ED25519_PUBKEY_BYTES);
        g_keys[i].generation = g_key_generation++;
        g_keys[i].revoked = false;
        g_keys[i].builtin = false;
        g_key_count++;
        return 0;
    }
    return -5;
}

int keyring_rotate_key(u32 old_id, u32 new_id, const char *name,
                       const u8 pub[ED25519_PUBKEY_BYTES]) {
    keyring_ensure_init();
    if (old_id == new_id || new_id == 0) return -1;
    int rc = keyring_add_key(new_id, name, pub);
    if (rc != 0) return rc;
    (void)keyring_revoke_key(old_id);
    return 0;
}

int keyring_revoke_key(u32 id) {
    keyring_ensure_init();
    if (id == 0) return -1;
    keyring_record_revoked(id);
    keyring_key_t *k = keyring_find_id(id);
    if (k) {
        k->revoked = true;
    }
    return 0;
}

bool keyring_key_revoked(u32 id) {
    keyring_ensure_init();
    if (keyring_id_in_revoked(id)) return true;
    keyring_key_t *k = keyring_find_id(id);
    return k ? k->revoked : false;
}

int keyring_key_count(void) {
    keyring_ensure_init();
    return (int)g_key_count;
}

bool keyring_key_get(u32 index, yam_keyring_key_info_t *out) {
    keyring_ensure_init();
    if (!out) return false;
    u32 seen = 0;
    for (u32 i = 0; i < YAM_KEYRING_MAX_KEYS; i++) {
        if (!g_keys[i].used) continue;
        if (seen++ != index) continue;
        memset(out, 0, sizeof(*out));
        out->id = g_keys[i].id;
        keyring_str_copy(out->name, sizeof(out->name), g_keys[i].name);
        memcpy(out->pubkey, g_keys[i].pub, ED25519_PUBKEY_BYTES);
        out->generation = g_keys[i].generation;
        out->active = !g_keys[i].revoked && !keyring_id_in_revoked(g_keys[i].id);
        out->revoked = g_keys[i].revoked || keyring_id_in_revoked(g_keys[i].id);
        out->builtin = g_keys[i].builtin;
        return true;
    }
    return false;
}

u32 keyring_generation(void) {
    keyring_ensure_init();
    return g_key_generation;
}

/* ---- Volume keys ---- */

static keyring_volume_key_t *keyring_vol_find(const char *volume) {
    if (!volume) return NULL;
    for (u32 i = 0; i < YAM_KEYRING_MAX_VOLUME_KEYS; i++) {
        if (g_vol_keys[i].used && keyring_name_eq(g_vol_keys[i].name, volume)) {
            return &g_vol_keys[i];
        }
    }
    return NULL;
}

int keyring_volume_key_set(const char *volume, const u8 key[32], u32 owner_uid) {
    if (!volume || !volume[0] || !key) return -1;
    if (strlen(volume) >= YAM_KEYRING_VOLUME_NAME_MAX) return -1;
    keyring_volume_key_t *slot = keyring_vol_find(volume);
    if (!slot) {
        for (u32 i = 0; i < YAM_KEYRING_MAX_VOLUME_KEYS; i++) {
            if (!g_vol_keys[i].used) { slot = &g_vol_keys[i]; break; }
        }
    }
    if (!slot) return -2;
    if (slot->used) keyring_zeroize(slot->key, sizeof(slot->key));
    memset(slot, 0, sizeof(*slot));
    slot->used = true;
    keyring_str_copy(slot->name, sizeof(slot->name), volume);
    memcpy(slot->key, key, 32);
    slot->owner_uid = owner_uid;
    slot->generation = g_vol_generation++;
    return 0;
}

int keyring_volume_key_get(const char *volume, u32 caller_uid, u8 key_out[32]) {
    if (!volume || !key_out) return -1;
    keyring_volume_key_t *slot = keyring_vol_find(volume);
    if (!slot) return -1;
    if (caller_uid != 0 && caller_uid != slot->owner_uid) {
        kprintf_color(0xFFFF5555,
                      "[KEYRING] volume key access DENIED vol=%s caller_uid=%u owner_uid=%u\n",
                      volume, caller_uid, slot->owner_uid);
        return -2;
    }
    memcpy(key_out, slot->key, 32);
    return 0;
}

int keyring_volume_key_owner(const char *volume, u32 *owner_uid_out) {
    if (!owner_uid_out) return -1;
    keyring_volume_key_t *slot = keyring_vol_find(volume);
    if (!slot) return -1;
    *owner_uid_out = slot->owner_uid;
    return 0;
}

int keyring_volume_key_zeroize(const char *volume) {
    if (!volume) return -1;
    keyring_volume_key_t *slot = keyring_vol_find(volume);
    if (!slot) return -1;
    keyring_zeroize(slot->key, sizeof(slot->key));
    keyring_zeroize(slot, sizeof(*slot));
    g_vol_zeroize_count++;
    return 0;
}

bool keyring_volume_key_present(const char *volume) {
    return keyring_vol_find(volume) != NULL;
}

u32 keyring_volume_key_count(void) {
    u32 n = 0;
    for (u32 i = 0; i < YAM_KEYRING_MAX_VOLUME_KEYS; i++) {
        if (g_vol_keys[i].used) n++;
    }
    return n;
}

u32 keyring_volume_key_zeroize_count(void) {
    return g_vol_zeroize_count;
}

/* ---- Self-test ---- */

static void keyring_test_drop_key(u32 id) {
    for (u32 i = 0; i < YAM_KEYRING_MAX_KEYS; i++) {
        if (g_keys[i].used && g_keys[i].id == id) {
            keyring_zeroize(&g_keys[i], sizeof(g_keys[i]));
            g_key_count--;
            return;
        }
    }
}

static void keyring_test_forget_revoked(u32 id) {
    for (u32 i = 0; i < g_revoked_count; i++) {
        if (g_revoked_ids[i] == id) {
            for (u32 j = i + 1; j < g_revoked_count; j++) {
                g_revoked_ids[j - 1] = g_revoked_ids[j];
            }
            g_revoked_count--;
            return;
        }
    }
}

void keyring_self_test(void) {
    /* RFC 8032 §7.1 Test Vector 1 (empty message) */
    static const u8 tv_pk[32] = {
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7,
        0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
        0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25,
        0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a
    };
    static const u8 tv_sig[64] = {
        0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72,
        0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82, 0x8a,
        0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74,
        0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49, 0x01, 0x55,
        0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac,
        0xc6, 0x1e, 0x39, 0x70, 0x1c, 0xf9, 0xb4, 0x6b,
        0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24,
        0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b
    };
    /* RFC 8032 §7.1 Test Vector 2 (message 0x72) */
    static const u8 tv2_msg[1] = { 0x72 };
    static const u8 tv2_pk[32] = {
        0x3d, 0x40, 0x17, 0xc3, 0xe8, 0x43, 0x89, 0x5a,
        0x92, 0xb7, 0x0a, 0xa7, 0x4d, 0x1b, 0x7e, 0xbc,
        0x9c, 0x98, 0x2c, 0xcf, 0x2e, 0xc4, 0x96, 0x8c,
        0xc0, 0xcd, 0x55, 0xf1, 0x2a, 0xf4, 0x66, 0x0c
    };
    static const u8 tv2_sig[64] = {
        0x92, 0xa0, 0x09, 0xa9, 0xf0, 0xd4, 0xca, 0xb8,
        0x72, 0x0e, 0x82, 0x0b, 0x5f, 0x64, 0x25, 0x40,
        0xa2, 0xb2, 0x7b, 0x54, 0x16, 0x50, 0x3f, 0x8f,
        0xb3, 0x76, 0x22, 0x23, 0xeb, 0xdb, 0x69, 0xda,
        0x08, 0x5a, 0xc1, 0xe4, 0x3e, 0x15, 0x99, 0x6e,
        0x45, 0x8f, 0x36, 0x13, 0xd0, 0xf1, 0x1d, 0x8c,
        0x38, 0x7b, 0x2e, 0xae, 0xb4, 0x30, 0x2a, 0xee,
        0xb0, 0x0d, 0x29, 0x16, 0x12, 0xbb, 0x0c, 0x00
    };

    keyring_ensure_init();

    if (!ed25519_verify((const u8 *)"", 0, tv_sig, tv_pk)) {
        kpanic("[KEYRING] RFC 8032 Ed25519 positive vector failed");
    }

    u8 bad_sig[64];
    memcpy(bad_sig, tv_sig, sizeof(bad_sig));
    bad_sig[0] ^= 0x01u;
    if (ed25519_verify((const u8 *)"", 0, bad_sig, tv_pk)) {
        kpanic("[KEYRING] RFC 8032 Ed25519 negative vector accepted tampered sig");
    }

    /* RFC 8032 §7.1 Test Vector 1 signing seed: proves the kernel signer
     * (used for TPM attestation quotes) matches the independent vectors. */
    static const u8 tv_seed[32] = {
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60,
        0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
        0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19,
        0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60
    };
    u8 signer_pk[ED25519_PUBKEY_BYTES];
    u8 signer_sig[ED25519_SIG_BYTES];
    ed25519_pubkey(tv_seed, signer_pk);
    if (memcmp(signer_pk, tv_pk, ED25519_PUBKEY_BYTES) != 0) {
        kpanic("[KEYRING] RFC 8032 Ed25519 pubkey derivation mismatch");
    }
    ed25519_sign(tv_seed, (const u8 *)"", 0, signer_sig);
    if (memcmp(signer_sig, tv_sig, ED25519_SIG_BYTES) != 0) {
        kpanic("[KEYRING] RFC 8032 Ed25519 signing vector mismatch");
    }

    /* Check wrong-message rejection against pinned Spid3r key */
    static const u8 dummy_msg[8] = { 'S','P','I','D','3','R','!','0' };
    if (keyring_verify_ed25519(dummy_msg, sizeof(dummy_msg), tv_sig, NULL, YAM_KEYRING_FLAG_PINNED)) {
        kpanic("[KEYRING] Pinned Ed25519 key accepted invalid signature");
    }

    /* Multi-key IDs + rotation/revocation drill (uses reserved test IDs). */
    const u32 k_old = 0xF0000001u, k_new = 0xF0000002u;
    if (keyring_add_key(k_old, "drill-old", tv_pk) != 0) {
        kpanic("[KEYRING] key rotation drill: add old key failed");
    }
    if (!keyring_verify_ed25519_keyid(k_old, (const u8 *)"", 0, tv_sig)) {
        kpanic("[KEYRING] key rotation drill: old key rejected valid signature");
    }
    if (keyring_verify_ed25519_keyid(k_new, (const u8 *)"", 0, tv_sig)) {
        kpanic("[KEYRING] key rotation drill: unknown key accepted signature");
    }
    if (keyring_rotate_key(k_old, k_new, "drill-new", tv2_pk) != 0) {
        kpanic("[KEYRING] key rotation drill: rotate failed");
    }
    if (keyring_verify_ed25519_keyid(k_old, (const u8 *)"", 0, tv_sig)) {
        kpanic("[KEYRING] key rotation drill: revoked key still accepted signature");
    }
    if (keyring_verify_ed25519((const u8 *)"", 0, tv_sig, tv_pk, YAM_KEYRING_FLAG_PINNED)) {
        kpanic("[KEYRING] key rotation drill: pinned verify accepted revoked key");
    }
    if (!keyring_verify_ed25519_keyid(k_new, tv2_msg, sizeof(tv2_msg), tv2_sig)) {
        kpanic("[KEYRING] key rotation drill: rotated key rejected valid signature");
    }
    if (!keyring_verify_ed25519(tv2_msg, sizeof(tv2_msg), tv2_sig, NULL, 0)) {
        kpanic("[KEYRING] key rotation drill: active-set verify missed rotated key");
    }
    if (keyring_add_key(k_old, "drill-old-again", tv_pk) == 0) {
        kpanic("[KEYRING] key rotation drill: revoked key ID was re-added");
    }
    if (keyring_revoke_key(k_new) != 0 || !keyring_key_revoked(k_new)) {
        kpanic("[KEYRING] key rotation drill: revoke failed");
    }
    if (keyring_verify_ed25519_keyid(k_new, tv2_msg, sizeof(tv2_msg), tv2_sig)) {
        kpanic("[KEYRING] key rotation drill: key verified after revoke");
    }
    /* Clean up drill slots so only the real trust anchors remain. */
    keyring_test_drop_key(k_old);
    keyring_test_drop_key(k_new);
    keyring_test_forget_revoked(k_old);
    keyring_test_forget_revoked(k_new);

    kprintf_color(0xFF00FF88,
                  "[KEYRING] multi-key rotation/revocation drill: PASS (old revoked, new active)\n");

    /* Volume key access control + zeroize drill. */
    static const u8 vkey[32] = {
        0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,
        0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f
    };
    u8 out[32];
    if (keyring_volume_key_set("drill-vol", vkey, 1000) != 0) {
        kpanic("[KEYRING] volume key drill: set failed");
    }
    if (keyring_volume_key_get("drill-vol", 1000, out) != 0 ||
        memcmp(out, vkey, 32) != 0) {
        kpanic("[KEYRING] volume key drill: owner could not read key");
    }
    if (keyring_volume_key_get("drill-vol", 2000, out) == 0) {
        kpanic("[KEYRING] volume key drill: non-owner read allowed");
    }
    u32 zc0 = keyring_volume_key_zeroize_count();
    if (keyring_volume_key_zeroize("drill-vol") != 0 ||
        keyring_volume_key_present("drill-vol") ||
        keyring_volume_key_zeroize_count() != zc0 + 1) {
        kpanic("[KEYRING] volume key drill: zeroize failed");
    }
    kprintf_color(0xFF00FF88,
                  "[KEYRING] volume key access-control/zeroize drill: PASS (owner ok, other denied, wiped)\n");

    kprintf_color(0xFF00FF88, "[KEYRING] Ed25519 RFC 8032 self-test: PASS (pinned SEC-B key active)\n");
}

/* ---- Phase 4 PQC Dual-Signature Trust Slot (ML-DSA-65 / FIPS 204) ---- */
static bool g_pqc_pk_set = false;
static u32  g_pqc_key_id = 0;
static u8   g_pqc_mldsa_pk[YAM_KEYRING_MLDSA65_PK_BYTES];

int keyring_set_pqc_pubkey(u32 key_id, const u8 mldsa_pk[YAM_KEYRING_MLDSA65_PK_BYTES]) {
    if (!mldsa_pk || key_id == 0) return -1;
    memcpy(g_pqc_mldsa_pk, mldsa_pk, YAM_KEYRING_MLDSA65_PK_BYTES);
    g_pqc_key_id = key_id;
    g_pqc_pk_set = true;
    return 0;
}

int keyring_get_pqc_pubkey(u32 *out_key_id, u8 mldsa_pk_out[YAM_KEYRING_MLDSA65_PK_BYTES]) {
    if (!g_pqc_pk_set) return -1;
    if (out_key_id) *out_key_id = g_pqc_key_id;
    if (mldsa_pk_out) memcpy(mldsa_pk_out, g_pqc_mldsa_pk, YAM_KEYRING_MLDSA65_PK_BYTES);
    return 0;
}

bool keyring_verify_dual_pqc(u32 ed_key_id, const u8 *msg, usize msg_len,
                             const u8 ed_sig[ED25519_SIG_BYTES],
                             const u8 mldsa_sig[YAM_KEYRING_MLDSA65_SIG_BYTES]) {
    if (!ed_sig || !mldsa_sig || !g_pqc_pk_set) return false;
    keyring_ensure_init();
    keyring_key_t *k = keyring_find_id(ed_key_id);
    if (!k || k->revoked || keyring_id_in_revoked(ed_key_id)) return false;
    return pqc_dual_verify(k->pub, g_pqc_mldsa_pk, msg, msg_len, ed_sig, mldsa_sig) == 0;
}

int keyring_pqc_self_test(void) {
    int r1 = pqc_fips202_selftest();
    if (r1 != 0) return -1;
    int r2 = pqc_hybrid_kex_selftest();
    if (r2 != 0) return -2;
    int r3 = mldsa65_selftest();
    if (r3 != 0) return -3;
    /* Verify keyring_verify_dual_pqc with ephemeral key slot and clean up */
    u8 *buf = (u8 *)kmalloc(MLDSA65_PK_BYTES + MLDSA65_SK_BYTES + MLDSA65_SIG_BYTES);
    if (!buf) return -4;
    u8 *pk = buf;
    u8 *sk = buf + MLDSA65_PK_BYTES;
    u8 *sig = buf + MLDSA65_PK_BYTES + MLDSA65_SK_BYTES;
    u8 seed[32], rnd[32], ed_seed[32], ed_pk[32], ed_sig[64];
    for (u32 i = 0; i < 32; i++) {
        seed[i] = (u8)(0x5A + i * 3);
        rnd[i] = (u8)(0xC3 ^ i);
        ed_seed[i] = (u8)(0x17 + i * 9);
    }
    static const u8 msg[] = "YAM-KEYRING-PQC-DUAL-SELFTEST";
    int rc = 0;
    const u32 tmp_ed_id = 0xF0000099u;
    if (mldsa65_keygen(seed, pk, sk) != 0 ||
        mldsa65_sign(sk, msg, sizeof(msg) - 1, rnd, sig) != 0) {
        rc = -5;
    } else {
        ed25519_pubkey(ed_seed, ed_pk);
        ed25519_sign(ed_seed, msg, sizeof(msg) - 1, ed_sig);
        if (keyring_add_key(tmp_ed_id, "pqc-drill", ed_pk) != 0 ||
            keyring_set_pqc_pubkey(0x50514301u, pk) != 0) {
            rc = -6;
        } else {
            bool ok = keyring_verify_dual_pqc(tmp_ed_id, msg, sizeof(msg) - 1, ed_sig, sig);
            sig[5] ^= 0x01u;
            bool bad_pq = keyring_verify_dual_pqc(tmp_ed_id, msg, sizeof(msg) - 1, ed_sig, sig);
            sig[5] ^= 0x01u;
            ed_sig[2] ^= 0x01u;
            bool bad_ed = keyring_verify_dual_pqc(tmp_ed_id, msg, sizeof(msg) - 1, ed_sig, sig);
            if (!ok || bad_pq || bad_ed) rc = -7;
            keyring_test_drop_key(tmp_ed_id);
        }
    }
    pqc_zeroize(buf, MLDSA65_PK_BYTES + MLDSA65_SK_BYTES + MLDSA65_SIG_BYTES);
    kfree(buf);
    if (rc == 0) {
        kprintf_color(0xFF00FF88,
                      "[PQC] FIPS 202 + ML-KEM-768/X25519 hybrid + ML-DSA-65/Ed25519 dual-sig: PASS\n");
    }
    return rc;
}
