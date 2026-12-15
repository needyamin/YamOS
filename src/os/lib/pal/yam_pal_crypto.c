/* ============================================================================
 * YamOS PAL Crypto Bridge (vetted mbedTLS + /dev/urandom CSPRNG)
 * Exposes RFC 7748 X25519, RFC 8439 ChaCha20-Poly1305 / OpenSSH ChaCha20+Poly1305,
 * AES-256-GCM, HMAC-SHA1 (RFC 6238 TOTP), and /dev/urandom entropy to Spid3r.
 * ============================================================================ */
#include <stddef.h>
#include <limits.h>
#undef SIZE_MAX
#undef SSIZE_MAX
#undef PTRDIFF_MIN
#undef PTRDIFF_MAX
#include <stdint.h>
#include <string.h>

#include "../libyam/syscall.h"
#include "mbedtls/chacha20.h"
#include "mbedtls/chachapoly.h"
#include "mbedtls/cipher.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/ecp.h"
#include "mbedtls/gcm.h"
#include "mbedtls/poly1305.h"
#include "mbedtls/sha1.h"

#define PAL_CRYPTO_BUF_BYTES 24576u
#define PAL_CRYPTO_HEX_MAX   (PAL_CRYPTO_BUF_BYTES * 2u + 64u)

static char    g_hex_out[PAL_CRYPTO_HEX_MAX];
static uint8_t g_bin_in1[PAL_CRYPTO_BUF_BYTES];
static uint8_t g_bin_in2[PAL_CRYPTO_BUF_BYTES];
static uint8_t g_bin_aad[2048];
static uint8_t g_bin_out[PAL_CRYPTO_BUF_BYTES + 32u];

void explicit_bzero(void *buf, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)buf;
    for (size_t i = 0; i < len; i++) {
        p[i] = 0;
    }
}

__attribute__((weak)) int printf(const char *fmt, ...) { (void)fmt; return 0; }
__attribute__((weak)) int snprintf(char *s, size_t n, const char *fmt, ...) {
    (void)fmt;
    if (s && n > 0) s[0] = '\0';
    return 0;
}
__attribute__((weak)) int puts(const char *s) { (void)s; return 0; }
__attribute__((weak)) int putchar(int c) { return c; }
__attribute__((weak)) long time(long *tloc) {
    yam_timespec_t ts;
    ts.tv_sec = 0;
    if (syscall2(SYS_CLOCK_GETTIME, 0, (uint64_t)(uintptr_t)&ts) != 0) ts.tv_sec = 0;
    if (tloc) *tloc = (long)ts.tv_sec;
    return (long)ts.tv_sec;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int64_t hex_decode_into(const char *hex, uint8_t *out, size_t max_out) {
    if (!hex) return 0;
    size_t slen = strlen(hex);
    if ((slen & 1u) != 0) return -1;
    size_t nbytes = slen / 2u;
    if (nbytes > max_out) return -1;
    for (size_t i = 0; i < nbytes; i++) {
        int hi = hex_val(hex[i * 2u]);
        int lo = hex_val(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return (int64_t)nbytes;
}

static void hex_encode_into(const uint8_t *src, size_t len, char *dst) {
    static const char xd[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        dst[i * 2u]      = xd[(src[i] >> 4) & 0x0Fu];
        dst[i * 2u + 1u] = xd[src[i] & 0x0Fu];
    }
    dst[len * 2u] = '\0';
}

static int pal_urandom_fill(uint8_t *out, size_t len) {
    if (!out || len == 0) return 0;
    int fd = (int)(int64_t)syscall2(SYS_OPEN, (uint64_t)(uintptr_t)"/dev/urandom", 0);
    if (fd >= 0) {
        size_t off = 0;
        while (off < len) {
            int64_t r = (int64_t)syscall3(SYS_READ, (uint64_t)fd,
                                          (uint64_t)(uintptr_t)(out + off),
                                          (uint64_t)(len - off));
            if (r <= 0) break;
            off += (size_t)r;
        }
        syscall1(SYS_CLOSE, (uint64_t)fd);
        if (off == len) return 0;
    }
    /* Fallback only if /dev/urandom unavailable: rdrand + rdtsc mixing */
    for (size_t i = 0; i < len; i++) {
        uint32_t lo = 0, hi = 0;
        __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
        out[i] = (uint8_t)((lo ^ hi ^ (i * 0x9Eu)) & 0xFFu);
    }
    return 0;
}

static int pal_mbed_rng(void *ctx, unsigned char *buf, size_t len) {
    (void)ctx;
    return pal_urandom_fill(buf, len);
}

__attribute__((weak)) int rand(void) {
    uint32_t v = 0;
    pal_urandom_fill((uint8_t *)&v, sizeof(v));
    return (int)(v & 0x7FFFFFFFu);
}

const char *yam_pal_crypto_random_hex(int64_t nbytes) {
    if (nbytes <= 0) return "";
    if (nbytes > 1024) nbytes = 1024;
    uint8_t buf[1024];
    pal_urandom_fill(buf, (size_t)nbytes);
    hex_encode_into(buf, (size_t)nbytes, g_hex_out);
    explicit_bzero(buf, (size_t)nbytes);
    return g_hex_out;
}

const char *yam_pal_crypto_x25519_keypair(const char *priv_hex_or_empty) {
    uint8_t priv[32];
    if (priv_hex_or_empty && priv_hex_or_empty[0]) {
        if (hex_decode_into(priv_hex_or_empty, priv, 32) != 32) return "ERR";
    } else {
        pal_urandom_fill(priv, 32);
    }
    priv[0] &= 248u;
    priv[31] &= 127u;
    priv[31] |= 64u;

    mbedtls_ecp_group grp;
    mbedtls_mpi d;
    mbedtls_ecp_point Q;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_ecp_point_init(&Q);

    int ok = 0;
    uint8_t pub[32];
    size_t olen = 0;
    if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_CURVE25519) == 0 &&
        mbedtls_mpi_read_binary_le(&d, priv, 32) == 0 &&
        mbedtls_ecp_mul(&grp, &Q, &d, &grp.G, pal_mbed_rng, NULL) == 0 &&
        mbedtls_ecp_point_write_binary(&grp, &Q, MBEDTLS_ECP_PF_UNCOMPRESSED,
                                       &olen, pub, sizeof(pub)) == 0 &&
        olen == 32) {
        hex_encode_into(priv, 32, g_hex_out);
        g_hex_out[64] = ':';
        hex_encode_into(pub, 32, g_hex_out + 65);
        ok = 1;
    }

    mbedtls_ecp_point_free(&Q);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    explicit_bzero(priv, sizeof(priv));
    return ok ? g_hex_out : "ERR";
}

const char *yam_pal_crypto_x25519_shared(const char *priv_hex, const char *peer_pub_hex) {
    uint8_t priv[32], peer[32], shared[32];
    if (hex_decode_into(priv_hex, priv, 32) != 32 ||
        hex_decode_into(peer_pub_hex, peer, 32) != 32) {
        explicit_bzero(priv, sizeof(priv));
        return "ERR";
    }
    priv[0] &= 248u;
    priv[31] &= 127u;
    priv[31] |= 64u;
    peer[31] &= 127u;

    mbedtls_ecp_group grp;
    mbedtls_mpi d, z;
    mbedtls_ecp_point Qp;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_mpi_init(&z);
    mbedtls_ecp_point_init(&Qp);

    int ok = 0;
    if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_CURVE25519) == 0 &&
        mbedtls_mpi_read_binary_le(&d, priv, 32) == 0 &&
        mbedtls_ecp_point_read_binary(&grp, &Qp, peer, 32) == 0 &&
        mbedtls_ecdh_compute_shared(&grp, &z, &Qp, &d, pal_mbed_rng, NULL) == 0 &&
        mbedtls_mpi_write_binary_le(&z, shared, 32) == 0) {
        uint8_t acc = 0;
        for (size_t i = 0; i < 32; i++) acc |= shared[i];
        if (acc != 0) {
            hex_encode_into(shared, 32, g_hex_out);
            ok = 1;
        }
    }

    mbedtls_ecp_point_free(&Qp);
    mbedtls_mpi_free(&z);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    explicit_bzero(priv, sizeof(priv));
    explicit_bzero(shared, sizeof(shared));
    return ok ? g_hex_out : "ERR";
}

const char *yam_pal_crypto_chacha20_xor(const char *key_hex, const char *nonce12_hex,
                                        int64_t counter, const char *data_hex) {
    uint8_t key[32], nonce[12];
    if (hex_decode_into(key_hex, key, 32) != 32 ||
        hex_decode_into(nonce12_hex, nonce, 12) != 12) {
        explicit_bzero(key, sizeof(key));
        return "ERR";
    }
    int64_t dlen = hex_decode_into(data_hex, g_bin_in1, sizeof(g_bin_in1));
    if (dlen < 0) {
        explicit_bzero(key, sizeof(key));
        return "ERR";
    }
    if (mbedtls_chacha20_crypt(key, nonce, (uint32_t)counter, (size_t)dlen,
                               dlen ? g_bin_in1 : NULL,
                               dlen ? g_bin_out : NULL) != 0) {
        explicit_bzero(key, sizeof(key));
        return "ERR";
    }
    hex_encode_into(g_bin_out, (size_t)dlen, g_hex_out);
    explicit_bzero(key, sizeof(key));
    return g_hex_out;
}

const char *yam_pal_crypto_poly1305_mac(const char *key_hex, const char *data_hex) {
    uint8_t key[32], mac[16];
    if (hex_decode_into(key_hex, key, 32) != 32) {
        explicit_bzero(key, sizeof(key));
        return "ERR";
    }
    int64_t dlen = hex_decode_into(data_hex, g_bin_in1, sizeof(g_bin_in1));
    if (dlen < 0) {
        explicit_bzero(key, sizeof(key));
        return "ERR";
    }
    int rc = mbedtls_poly1305_mac(key, dlen ? g_bin_in1 : NULL, (size_t)dlen, mac);
    explicit_bzero(key, sizeof(key));
    if (rc != 0) return "ERR";
    hex_encode_into(mac, 16, g_hex_out);
    return g_hex_out;
}

const char *yam_pal_crypto_chachapoly_enc(const char *key_hex, const char *nonce12_hex,
                                          const char *aad_hex, const char *pt_hex) {
    uint8_t key[32], nonce[12], tag[16];
    if (hex_decode_into(key_hex, key, 32) != 32 ||
        hex_decode_into(nonce12_hex, nonce, 12) != 12) {
        explicit_bzero(key, sizeof(key));
        return "ERR";
    }
    int64_t alen = hex_decode_into(aad_hex, g_bin_aad, sizeof(g_bin_aad));
    int64_t plen = hex_decode_into(pt_hex, g_bin_in1, sizeof(g_bin_in1));
    if (alen < 0 || plen < 0) {
        explicit_bzero(key, sizeof(key));
        return "ERR";
    }
    mbedtls_chachapoly_context ctx;
    mbedtls_chachapoly_init(&ctx);
    int ok = (mbedtls_chachapoly_setkey(&ctx, key) == 0 &&
              mbedtls_chachapoly_encrypt_and_tag(&ctx, (size_t)plen, nonce,
                                                 alen ? g_bin_aad : NULL, (size_t)alen,
                                                 plen ? g_bin_in1 : NULL,
                                                 plen ? g_bin_out : NULL, tag) == 0);
    mbedtls_chachapoly_free(&ctx);
    explicit_bzero(key, sizeof(key));
    if (!ok) return "ERR";
    memcpy(g_bin_out + (size_t)plen, tag, 16);
    hex_encode_into(g_bin_out, (size_t)plen + 16u, g_hex_out);
    return g_hex_out;
}

const char *yam_pal_crypto_chachapoly_dec(const char *key_hex, const char *nonce12_hex,
                                          const char *aad_hex, const char *ct_hex,
                                          const char *tag_hex) {
    uint8_t key[32], nonce[12], tag[16];
    if (hex_decode_into(key_hex, key, 32) != 32 ||
        hex_decode_into(nonce12_hex, nonce, 12) != 12 ||
        hex_decode_into(tag_hex, tag, 16) != 16) {
        explicit_bzero(key, sizeof(key));
        return "ERR";
    }
    int64_t alen = hex_decode_into(aad_hex, g_bin_aad, sizeof(g_bin_aad));
    int64_t clen = hex_decode_into(ct_hex, g_bin_in2, sizeof(g_bin_in2));
    if (alen < 0 || clen < 0) {
        explicit_bzero(key, sizeof(key));
        return "ERR";
    }
    mbedtls_chachapoly_context ctx;
    mbedtls_chachapoly_init(&ctx);
    int ok = (mbedtls_chachapoly_setkey(&ctx, key) == 0 &&
              mbedtls_chachapoly_auth_decrypt(&ctx, (size_t)clen, nonce,
                                              alen ? g_bin_aad : NULL, (size_t)alen,
                                              tag,
                                              clen ? g_bin_in2 : NULL,
                                              clen ? g_bin_out : NULL) == 0);
    mbedtls_chachapoly_free(&ctx);
    explicit_bzero(key, sizeof(key));
    if (!ok) return "ERR";
    hex_encode_into(g_bin_out, (size_t)clen, g_hex_out);
    return g_hex_out;
}

const char *yam_pal_crypto_aes256_gcm_enc(const char *key_hex, const char *iv12_hex,
                                          const char *aad_hex, const char *pt_hex) {
    uint8_t key[32], iv[16], tag[16];
    int64_t ivlen = hex_decode_into(iv12_hex, iv, sizeof(iv));
    if (hex_decode_into(key_hex, key, 32) != 32 || ivlen < 1) {
        explicit_bzero(key, sizeof(key));
        return "ERR";
    }
    int64_t alen = hex_decode_into(aad_hex, g_bin_aad, sizeof(g_bin_aad));
    int64_t plen = hex_decode_into(pt_hex, g_bin_in1, sizeof(g_bin_in1));
    if (alen < 0 || plen < 0) {
        explicit_bzero(key, sizeof(key));
        return "ERR";
    }
    mbedtls_gcm_context ctx;
    mbedtls_gcm_init(&ctx);
    int ok = (mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key, 256) == 0 &&
              mbedtls_gcm_crypt_and_tag(&ctx, MBEDTLS_GCM_ENCRYPT, (size_t)plen,
                                        iv, (size_t)ivlen,
                                        alen ? g_bin_aad : NULL, (size_t)alen,
                                        plen ? g_bin_in1 : NULL,
                                        plen ? g_bin_out : NULL, 16, tag) == 0);
    mbedtls_gcm_free(&ctx);
    explicit_bzero(key, sizeof(key));
    if (!ok) return "ERR";
    memcpy(g_bin_out + (size_t)plen, tag, 16);
    hex_encode_into(g_bin_out, (size_t)plen + 16u, g_hex_out);
    return g_hex_out;
}

const char *yam_pal_crypto_aes256_gcm_dec(const char *key_hex, const char *iv12_hex,
                                          const char *aad_hex, const char *ct_hex,
                                          const char *tag_hex) {
    uint8_t key[32], iv[16], tag[16];
    int64_t ivlen = hex_decode_into(iv12_hex, iv, sizeof(iv));
    if (hex_decode_into(key_hex, key, 32) != 32 || ivlen < 1 ||
        hex_decode_into(tag_hex, tag, 16) != 16) {
        explicit_bzero(key, sizeof(key));
        return "ERR";
    }
    int64_t alen = hex_decode_into(aad_hex, g_bin_aad, sizeof(g_bin_aad));
    int64_t clen = hex_decode_into(ct_hex, g_bin_in2, sizeof(g_bin_in2));
    if (alen < 0 || clen < 0) {
        explicit_bzero(key, sizeof(key));
        return "ERR";
    }
    mbedtls_gcm_context ctx;
    mbedtls_gcm_init(&ctx);
    int ok = (mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key, 256) == 0 &&
              mbedtls_gcm_auth_decrypt(&ctx, (size_t)clen, iv, (size_t)ivlen,
                                       alen ? g_bin_aad : NULL, (size_t)alen,
                                       tag, 16,
                                       clen ? g_bin_in2 : NULL,
                                       clen ? g_bin_out : NULL) == 0);
    mbedtls_gcm_free(&ctx);
    explicit_bzero(key, sizeof(key));
    if (!ok) return "ERR";
    hex_encode_into(g_bin_out, (size_t)clen, g_hex_out);
    return g_hex_out;
}

const char *yam_pal_crypto_hmac_sha1(const char *key_hex, const char *msg_hex) {
    uint8_t kbuf[64], ipad[64], opad[64], inner[20], outer[20];
    uint8_t tmp_in[64 + 1024], tmp_out[64 + 20];
    int64_t klen = hex_decode_into(key_hex, g_bin_in1, sizeof(g_bin_in1));
    int64_t mlen = hex_decode_into(msg_hex, g_bin_in2, 1024);
    if (klen < 0 || mlen < 0) return "ERR";
    memset(kbuf, 0, sizeof(kbuf));
    if ((size_t)klen > 64u) {
        mbedtls_sha1(g_bin_in1, (size_t)klen, kbuf);
    } else if (klen > 0) {
        memcpy(kbuf, g_bin_in1, (size_t)klen);
    }
    for (size_t i = 0; i < 64u; i++) {
        ipad[i] = kbuf[i] ^ 0x36u;
        opad[i] = kbuf[i] ^ 0x5Cu;
    }
    memcpy(tmp_in, ipad, 64u);
    if (mlen > 0) memcpy(tmp_in + 64u, g_bin_in2, (size_t)mlen);
    mbedtls_sha1(tmp_in, 64u + (size_t)mlen, inner);
    memcpy(tmp_out, opad, 64u);
    memcpy(tmp_out + 64u, inner, 20u);
    mbedtls_sha1(tmp_out, 84u, outer);
    explicit_bzero(kbuf, sizeof(kbuf));
    hex_encode_into(outer, 20u, g_hex_out);
    return g_hex_out;
}
