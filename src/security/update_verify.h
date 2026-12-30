/* ============================================================================
 * YamOS 1.1 Phase 1 — Signed Update Manifest Verification (spid3r_web)
 *
 * Portable, zero-heap verifier shared by the Ring-3 PAL (yam_pal_p10.c) and the
 * host tamper harness (scripts/host/update_verify_host.c). It verifies the
 * Ed25519 signature over the canonical manifest bytes, pins/rotates/revokes
 * maintainer keys (same model as the kernel keyring), refuses replayed older
 * manifests and checks tarball SHA-256.
 * ============================================================================ */
#ifndef _SECURITY_UPDATE_VERIFY_H
#define _SECURITY_UPDATE_VERIFY_H

#include <nexus/types.h>

#define YAM_UPDATE_SCHEMA            1u
#define YAM_UPDATE_NAME              "spid3r_web"
#define YAM_UPDATE_KEYID_SPID3RWEB   0x53505742u  /* "SPWB" */
#define YAM_UPDATE_PUBKEY_BYTES      32
#define YAM_UPDATE_SIG_BYTES         64
#define YAM_UPDATE_MAX_KEYS          8u
#define YAM_UPDATE_MAX_REVOKED       16u

/* Typed result codes (stable; printed by `ypkg3 update-verify`). */
#define YAM_UPDATE_OK                0
#define YAM_UPDATE_ERR_ARG          (-1)
#define YAM_UPDATE_ERR_MANIFEST     (-2)  /* bad JSON / schema / field / url */
#define YAM_UPDATE_ERR_KEY          (-3)  /* unknown key_id */
#define YAM_UPDATE_ERR_REVOKED      (-4)  /* key_id revoked */
#define YAM_UPDATE_ERR_SIG          (-5)  /* signature mismatch / tampered byte */
#define YAM_UPDATE_ERR_HASH         (-6)  /* tarball SHA-256 mismatch */
#define YAM_UPDATE_ERR_STALE        (-7)  /* replay / downgrade of older manifest */
#define YAM_UPDATE_ERR_UNSUPPORTED  (-8)  /* min_yamos newer than running YamOS */

typedef struct {
    u32  key_id;
    char name[32];
    u8   pub[YAM_UPDATE_PUBKEY_BYTES];
    bool revoked;
    bool builtin;
} yam_update_key_info_t;

/* Human/CLI reason token: ok,arg,manifest,key,revoked,sig,hash,stale,unsupported */
const char *yam_update_reason(int code);

/* Audit `reason=` token per docs/security/audit-events.md (sig|hash|stale|key|manifest|unsupported) */
const char *yam_update_audit_reason(int code);

/* Lowercase hex of the built-in pinned spid3r_web maintainer pubkey. */
const char *yam_update_anchor_hex(void);
const u8 *yam_update_trust_pinned_pubkey(void);

/* Trust store (pinned key + rotation/revocation, mirrors src/security/keyring.c). */
int  yam_update_trust_count(void);
bool yam_update_trust_get(u32 index, yam_update_key_info_t *out);
int  yam_update_trust_add(u32 key_id, const char *name, const u8 pub[YAM_UPDATE_PUBKEY_BYTES]);
int  yam_update_trust_rotate(u32 old_id, u32 new_id, const char *name,
                             const u8 pub[YAM_UPDATE_PUBKEY_BYTES]);
int  yam_update_trust_revoke(u32 key_id);
bool yam_update_trust_revoked(u32 key_id);

/* Load extra public keys / revocations from a text file body:
 *   key_id=0x53505743 name=next pub=<64 hex>
 *   revoked=0x53505742
 * Comments start with '#'. Never overrides the built-in pinned anchor bytes. */
int yam_update_trust_load_text(const char *text);

/* Verify a flat JSON manifest (spid3rweb-manifest.json).
 *   installed_version/commit : currently installed spid3r_web ("" when none)
 *   yamos_version            : running YamOS version ("" skips min_yamos check)
 * Returns YAM_UPDATE_OK or one of the typed error codes above. */
int yam_update_verify_manifest_json(const char *json,
                                    const char *installed_version,
                                    const char *installed_commit,
                                    const char *yamos_version);

/* Verify a downloaded tarball against the manifest's tarball_sha256. */
int yam_update_verify_tarball_bytes(const u8 *data, usize len,
                                    const char *expected_sha256_hex);

/* Phase 4 PQC dual-signature verification (Ed25519 + ML-DSA-65).
 * Both signatures MUST verify; returns YAM_UPDATE_OK or YAM_UPDATE_ERR_SIG. */
int yam_update_verify_dual_pqc(const u8 *msg, usize msg_len,
                               const u8 ed_pk[32],
                               const u8 mldsa_pk[1952],
                               const u8 ed_sig[64],
                               const u8 mldsa_sig[3309]);

#endif /* _SECURITY_UPDATE_VERIFY_H */
