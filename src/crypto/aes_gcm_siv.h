/* ============================================================================
 * YamOS National-Security Crypto Core — RFC 8452 AES-256-GCM-SIV
 * Built strictly on vetted mbedTLS AES-256 block cipher (zero hand-rolled AES).
 * Dual-mode pure-integer C11 (Ring-0 kernel + Ring-3/host).
 * ============================================================================ */
#ifndef _CRYPTO_AES_GCM_SIV_H
#define _CRYPTO_AES_GCM_SIV_H

#include <stdint.h>
#include <stddef.h>

#define AES_GCM_SIV_KEY_BYTES   32u
#define AES_GCM_SIV_NONCE_BYTES 12u
#define AES_GCM_SIV_TAG_BYTES   16u

int aes256_gcm_siv_seal(const uint8_t key[32],
                        const uint8_t nonce[12],
                        const uint8_t *aad, size_t aad_len,
                        const uint8_t *pt, size_t pt_len,
                        uint8_t *ct, uint8_t tag[16]);

int aes256_gcm_siv_open(const uint8_t key[32],
                        const uint8_t nonce[12],
                        const uint8_t *aad, size_t aad_len,
                        const uint8_t *ct, size_t ct_len,
                        const uint8_t tag[16],
                        uint8_t *pt);

/* RFC 8452 Appendix C.2 KAT + tamper rejection + nonce-misuse test. Returns 0 on PASS. */
int aes256_gcm_siv_selftest(void);

#endif /* _CRYPTO_AES_GCM_SIV_H */
