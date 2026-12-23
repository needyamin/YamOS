/* ============================================================================
 * YamKernel — ChaCha20-Poly1305 AEAD (RFC 8439, pure integer, no FPU)
 * ============================================================================ */
#ifndef _CRYPTO_CHACHA20POLY1305_H
#define _CRYPTO_CHACHA20POLY1305_H

#include <nexus/types.h>

#define YAM_AEAD_KEY_BYTES   32
#define YAM_AEAD_NONCE_BYTES 12
#define YAM_AEAD_TAG_BYTES   16

/* XOR `len` bytes of `in` with the ChaCha20 keystream (counter block start
 * `counter`). `in` and `out` may alias. */
void yam_chacha20_xor(const u8 key[YAM_AEAD_KEY_BYTES], u32 counter,
                      const u8 nonce[YAM_AEAD_NONCE_BYTES],
                      const u8 *in, u8 *out, usize len);

/* One-shot Poly1305 MAC over `msg`. */
void yam_poly1305_mac(const u8 key[32], const u8 *msg, usize len, u8 tag[16]);

/* AEAD seal: writes `pt_len` ciphertext bytes and a 16-byte tag. */
void yam_aead_seal(const u8 key[YAM_AEAD_KEY_BYTES],
                   const u8 nonce[YAM_AEAD_NONCE_BYTES],
                   const u8 *aad, usize aad_len,
                   const u8 *pt, usize pt_len,
                   u8 *ct, u8 tag[YAM_AEAD_TAG_BYTES]);

/* AEAD open: verifies tag in constant time, decrypts into `pt`.
 * Returns 0 on success, -1 on authentication failure. */
int yam_aead_open(const u8 key[YAM_AEAD_KEY_BYTES],
                  const u8 nonce[YAM_AEAD_NONCE_BYTES],
                  const u8 *aad, usize aad_len,
                  const u8 *ct, usize ct_len,
                  const u8 tag[YAM_AEAD_TAG_BYTES],
                  u8 *pt);

void yam_chacha20poly1305_self_test(void);

#endif /* _CRYPTO_CHACHA20POLY1305_H */
