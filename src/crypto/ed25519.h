/* ============================================================================
 * YamKernel — RFC 8032 Ed25519 Signature Verification (-mno-sse, zero heap)
 * Uses mbedTLS SHA-512 and constant-size 16-limb GF(2^255 - 19) arithmetic.
 * ============================================================================ */
#ifndef _CRYPTO_ED25519_H
#define _CRYPTO_ED25519_H

#include <nexus/types.h>

#define ED25519_PUBKEY_BYTES 32
#define ED25519_SIG_BYTES    64

/* Verify an RFC 8032 Ed25519 signature `sig` (64 bytes) over `msg[0..msg_len]`
 * using `pubkey` (32 bytes). Returns true iff valid (including canonical S < L
 * and canonical compressed R/A checks). */
bool ed25519_verify(const u8 *msg, usize msg_len,
                    const u8 sig[ED25519_SIG_BYTES],
                    const u8 pubkey[ED25519_PUBKEY_BYTES]);

/* Pure-integer FIPS 180-4 SHA-256 (-mno-sse, zero heap) for Ring-0 boot/audit use. */
void yam_sha256(const void *data, usize len, u8 out[32]);

#endif /* _CRYPTO_ED25519_H */
