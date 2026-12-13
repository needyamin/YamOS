/* ============================================================================
 * YamKernel — Kernel Keyring (Ed25519 Trust Store for SEC-B Runtime Verification)
 * ============================================================================ */
#ifndef _SECURITY_KEYRING_H
#define _SECURITY_KEYRING_H

#include <nexus/types.h>
#include "../crypto/ed25519.h"

/* Verify an Ed25519 signature against the pinned kernel keyring key (if `opt_pubkey`
 * is NULL) or an explicit 32-byte key (if `opt_pubkey` is non-NULL, which must
 * match the pinned key when `KEYRING_FLAG_PINNED` is requested). */
bool keyring_verify_ed25519(const u8 *msg, usize msg_len,
                            const u8 sig[ED25519_SIG_BYTES],
                            const u8 *opt_pubkey, u32 flags);

const u8 *keyring_spid3r_pubkey(void);
void keyring_self_test(void);

#define YAM_KEYRING_FLAG_PINNED 1u

#endif /* _SECURITY_KEYRING_H */
