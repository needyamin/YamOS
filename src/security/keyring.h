/* ============================================================================
 * YamKernel — Kernel Keyring (Ed25519 Trust Store, Key Lifecycle & Volume Keys)
 * ============================================================================ */
#ifndef _SECURITY_KEYRING_H
#define _SECURITY_KEYRING_H

#include <nexus/types.h>
#include "../crypto/ed25519.h"

#define YAM_KEYRING_FLAG_PINNED 1u

/* Well-known key IDs. ID 1 is the build's pinned SEC-B runtime key (the public
 * half comes from build/keys/yamos_build_keys.h when present, else the
 * compiled-in release anchor). */
#define YAM_KEYRING_KEYID_PINNED    1u
#define YAM_KEYRING_MAX_KEYS        8
#define YAM_KEYRING_KEYNAME_MAX     24
#define YAM_KEYRING_MAX_REVOKED     16
#define YAM_KEYRING_MAX_VOLUME_KEYS 8
#define YAM_KEYRING_VOLUME_NAME_MAX 32

typedef struct {
    u32  id;
    char name[YAM_KEYRING_KEYNAME_MAX];
    u8   pubkey[ED25519_PUBKEY_BYTES];
    u32  generation;
    bool active;
    bool revoked;
    bool builtin;
} yam_keyring_key_info_t;

/* Verify an Ed25519 signature. With `opt_pubkey == NULL` the signature is
 * accepted if it verifies under any active (non-revoked) registered key. With
 * `opt_pubkey != NULL` that explicit 32-byte key is used; when
 * `YAM_KEYRING_FLAG_PINNED` is set it must also match an active registered
 * key (a revoked key is rejected even if the bytes match). */
bool keyring_verify_ed25519(const u8 *msg, usize msg_len,
                            const u8 sig[ED25519_SIG_BYTES],
                            const u8 *opt_pubkey, u32 flags);

/* Verify against a specific key ID (fails if unknown or revoked). */
bool keyring_verify_ed25519_keyid(u32 key_id, const u8 *msg, usize msg_len,
                                  const u8 sig[ED25519_SIG_BYTES]);

/* Key lifecycle: add, rotate (add new + revoke old), revoke, query. */
int  keyring_add_key(u32 id, const char *name, const u8 pub[ED25519_PUBKEY_BYTES]);
int  keyring_rotate_key(u32 old_id, u32 new_id, const char *name,
                        const u8 pub[ED25519_PUBKEY_BYTES]);
int  keyring_revoke_key(u32 id);
bool keyring_key_revoked(u32 id);
int  keyring_key_count(void);
bool keyring_key_get(u32 index, yam_keyring_key_info_t *out);
u32  keyring_generation(void);

/* Access-controlled symmetric volume keys (Phase 7 t4). Keys are owned by the
 * UID that unlocked them; root may read any key, other UIDs are denied.
 * `zeroize` overwrites key material with a volatile wipe and drops the slot. */
int  keyring_volume_key_set(const char *volume, const u8 key[32], u32 owner_uid);
int  keyring_volume_key_get(const char *volume, u32 caller_uid, u8 key_out[32]);
int  keyring_volume_key_zeroize(const char *volume);
int  keyring_volume_key_owner(const char *volume, u32 *owner_uid_out);
bool keyring_volume_key_present(const char *volume);
u32  keyring_volume_key_count(void);
u32  keyring_volume_key_zeroize_count(void);

const u8 *keyring_spid3r_pubkey(void);
void keyring_self_test(void);

/* Phase 4 PQC dual-signature trust anchor (ML-DSA-65 / FIPS 204 + Ed25519). */
#define YAM_KEYRING_MLDSA65_PK_BYTES 1952u
#define YAM_KEYRING_MLDSA65_SIG_BYTES 3309u

int  keyring_set_pqc_pubkey(u32 key_id, const u8 mldsa_pk[YAM_KEYRING_MLDSA65_PK_BYTES]);
int  keyring_get_pqc_pubkey(u32 *out_key_id, u8 mldsa_pk_out[YAM_KEYRING_MLDSA65_PK_BYTES]);
bool keyring_verify_dual_pqc(u32 ed_key_id, const u8 *msg, usize msg_len,
                             const u8 ed_sig[ED25519_SIG_BYTES],
                             const u8 mldsa_sig[YAM_KEYRING_MLDSA65_SIG_BYTES]);
int  keyring_pqc_self_test(void);

#endif /* _SECURITY_KEYRING_H */
