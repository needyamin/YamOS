/* ============================================================================
 * YamOS PAL Crypto Bridge (vetted mbedTLS + /dev/urandom CSPRNG + TPM 2.0)
 * Exposes RFC 7748 X25519, RFC 8439 ChaCha20-Poly1305 / OpenSSH ChaCha20+Poly1305,
 * AES-256-GCM (hex & zero-hex binary ptr+len), HMAC-SHA1 (RFC 6238 TOTP),
 * /dev/urandom entropy, and TPM 2.0 PCR-bound seal/unseal to Spid3r.
 *
 * Thread-safety: zero global mutable crypto scratch buffers. Per-call heap
 * buffers handle payloads up to 4 MiB, and hex string returns use a
 * per-thread buffer stored in a pthread TSD key.
 * ============================================================================ */
#include <stddef.h>
#include <limits.h>
#undef SIZE_MAX
#undef SSIZE_MAX
#undef PTRDIFF_MIN
#undef PTRDIFF_MAX
#include <stdint.h>
#include <string.h>

#ifdef YAMOS_PAL_HOST_TEST
#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <unistd.h>
#ifndef YAM_TPM_MAX_PCRS
#define YAM_TPM_MAX_PCRS 24
#endif
typedef pthread_key_t pal_pthread_key_t;
static uint8_t g_host_mock_pcrs[YAM_TPM_MAX_PCRS][32];
static volatile int g_host_mock_tpm_rc = 0;

void yam_pal_host_set_mock_pcr(uint32_t idx, const uint8_t val[32]) {
    if (idx < YAM_TPM_MAX_PCRS && val) {
        memcpy(g_host_mock_pcrs[idx], val, 32);
    }
}
void yam_pal_host_set_mock_tpm_rc(int rc) {
    g_host_mock_tpm_rc = rc;
}
#else
#include "../libyam/syscall.h"
extern void *malloc(size_t size);
extern void  free(void *ptr);
extern int   pthread_key_create(unsigned int *key, void (*destructor)(void *));
extern void *pthread_getspecific(unsigned int key);
extern int   pthread_setspecific(unsigned int key, const void *value);
typedef unsigned int pal_pthread_key_t;
#endif

#include "mbedtls/chacha20.h"
#include "mbedtls/chachapoly.h"
#include "mbedtls/cipher.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/ecp.h"
#include "mbedtls/gcm.h"
#include "mbedtls/poly1305.h"
#include "mbedtls/sha1.h"
#include "mbedtls/sha256.h"

#define PAL_CRYPTO_MAX_BYTES (4u * 1024u * 1024u)
#define PAL_CRYPTO_HEX_MAX   (PAL_CRYPTO_MAX_BYTES * 2u + 64u)
#define PAL_TPM_SEAL_HDR_LEN 36u
#define PAL_TPM_SEAL_TAG_LEN 16u
#define PAL_TPM_SEAL_OVH_LEN (PAL_TPM_SEAL_HDR_LEN + PAL_TPM_SEAL_TAG_LEN)
#define PAL_TPM_SEAL_MAX_SEC 4096u

static void pal_zeroize(void *buf, size_t len) {
    if (!buf || len == 0) return;
    volatile uint8_t *p = (volatile uint8_t *)buf;
    for (size_t i = 0; i < len; i++) {
        p[i] = 0;
    }
}

#ifndef YAMOS_PAL_HOST_TEST
void explicit_bzero(void *buf, size_t len) {
    pal_zeroize(buf, len);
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
#endif

/* ---- Thread-local hex output buffer ---- */
typedef struct {
    char  *buf;
    size_t cap;
} pal_hex_tls_t;

static volatile int      g_hex_key_state = 0; /* 0=uninit, 1=initing, 2=ready */
static pal_pthread_key_t g_hex_key;

static void pal_hex_tls_dtor(void *p) {
    pal_hex_tls_t *h = (pal_hex_tls_t *)p;
    if (!h) return;
    if (h->buf && h->cap > 0) {
        pal_zeroize(h->buf, h->cap);
        free(h->buf);
    }
    free(h);
}

static int pal_ensure_hex_key(void) {
    int st = __atomic_load_n(&g_hex_key_state, __ATOMIC_ACQUIRE);
    if (st == 2) return 0;
    int expected = 0;
    if (__atomic_compare_exchange_n(&g_hex_key_state, &expected, 1, 0,
                                    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        if (pthread_key_create(&g_hex_key, pal_hex_tls_dtor) != 0) {
            __atomic_store_n(&g_hex_key_state, 0, __ATOMIC_RELEASE);
            return -1;
        }
        __atomic_store_n(&g_hex_key_state, 2, __ATOMIC_RELEASE);
        return 0;
    }
    while (__atomic_load_n(&g_hex_key_state, __ATOMIC_ACQUIRE) == 1) {
        __asm__ volatile("pause");
    }
    return (__atomic_load_n(&g_hex_key_state, __ATOMIC_ACQUIRE) == 2) ? 0 : -1;
}

static char *pal_tls_hex_buf(size_t need) {
    if (need == 0) need = 1;
    if (need > PAL_CRYPTO_HEX_MAX) return NULL;
    if (pal_ensure_hex_key() != 0) return NULL;

    pal_hex_tls_t *h = (pal_hex_tls_t *)pthread_getspecific(g_hex_key);
    if (!h) {
        h = (pal_hex_tls_t *)malloc(sizeof(*h));
        if (!h) return NULL;
        h->buf = NULL;
        h->cap = 0;
        if (pthread_setspecific(g_hex_key, h) != 0) {
            free(h);
            return NULL;
        }
    }
    if (h->cap < need) {
        size_t nc = (need < 256u) ? 256u : need;
        char *nb = (char *)malloc(nc);
        if (!nb) return NULL;
        if (h->buf && h->cap > 0) {
            pal_zeroize(h->buf, h->cap);
            free(h->buf);
        }
        h->buf = nb;
        h->cap = nc;
    }
    h->buf[0] = '\0';
    return h->buf;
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

static int64_t hex_decode_alloc(const char *hex, uint8_t **out_ptr, size_t max_bytes) {
    *out_ptr = NULL;
    if (!hex || hex[0] == '\0') return 0;
    size_t slen = strlen(hex);
    if ((slen & 1u) != 0) return -1;
    size_t nbytes = slen / 2u;
    if (nbytes > max_bytes) return -1;
    if (nbytes == 0) return 0;
    uint8_t *buf = (uint8_t *)malloc(nbytes);
    if (!buf) return -1;
    for (size_t i = 0; i < nbytes; i++) {
        int hi = hex_val(hex[i * 2u]);
        int lo = hex_val(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) {
            pal_zeroize(buf, nbytes);
            free(buf);
            return -1;
        }
        buf[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_ptr = buf;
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
#ifdef YAMOS_PAL_HOST_TEST
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        size_t off = 0;
        while (off < len) {
            ssize_t r = read(fd, out + off, len - off);
            if (r <= 0) break;
            off += (size_t)r;
        }
        close(fd);
        if (off == len) return 0;
    }
#else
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
#endif
    /* Fallback only if /dev/urandom unavailable: rdtsc mixing */
    for (size_t i = 0; i < len; i++) {
        uint32_t lo = 0, hi = 0;
        __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
        out[i] = (uint8_t)((lo ^ hi ^ (uint32_t)(i * 0x9Eu)) & 0xFFu);
    }
    return 0;
}

static int pal_mbed_rng(void *ctx, unsigned char *buf, size_t len) {
    (void)ctx;
    return pal_urandom_fill(buf, len);
}

#ifndef YAMOS_PAL_HOST_TEST
__attribute__((weak)) int rand(void) {
    uint32_t v = 0;
    pal_urandom_fill((uint8_t *)&v, sizeof(v));
    return (int)(v & 0x7FFFFFFFu);
}
#endif

static void pal_put_u32_le(uint8_t out[4], uint32_t v) {
    out[0] = (uint8_t)(v & 0xFFu);
    out[1] = (uint8_t)((v >> 8) & 0xFFu);
    out[2] = (uint8_t)((v >> 16) & 0xFFu);
    out[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static uint32_t pal_get_u32_le(const uint8_t in[4]) {
    return (uint32_t)in[0] |
           ((uint32_t)in[1] << 8) |
           ((uint32_t)in[2] << 16) |
           ((uint32_t)in[3] << 24);
}

/* ---- Existing hex APIs (refactored to be fully thread-safe, up to 4 MiB) ---- */
const char *yam_pal_crypto_random_hex(int64_t nbytes) {
    if (nbytes <= 0) return "";
    if (nbytes > 65536) nbytes = 65536;
    size_t nb = (size_t)nbytes;
    uint8_t *buf = (uint8_t *)malloc(nb);
    if (!buf) return "";
    char *hex_out = pal_tls_hex_buf(nb * 2u + 1u);
    if (!hex_out) {
        free(buf);
        return "";
    }
    pal_urandom_fill(buf, nb);
    hex_encode_into(buf, nb, hex_out);
    pal_zeroize(buf, nb);
    free(buf);
    return hex_out;
}

const char *yam_pal_crypto_x25519_keypair(const char *priv_hex_or_empty) {
    uint8_t priv[32];
    if (priv_hex_or_empty && priv_hex_or_empty[0]) {
        if (hex_decode_into(priv_hex_or_empty, priv, 32) != 32) {
            pal_zeroize(priv, sizeof(priv));
            return "ERR";
        }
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

    char *hex_out = NULL;
    int ok = 0;
    uint8_t pub[32];
    size_t olen = 0;
    if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_CURVE25519) == 0 &&
        mbedtls_mpi_read_binary_le(&d, priv, 32) == 0 &&
        mbedtls_ecp_mul(&grp, &Q, &d, &grp.G, pal_mbed_rng, NULL) == 0 &&
        mbedtls_ecp_point_write_binary(&grp, &Q, MBEDTLS_ECP_PF_UNCOMPRESSED,
                                       &olen, pub, sizeof(pub)) == 0 &&
        olen == 32) {
        hex_out = pal_tls_hex_buf(130u);
        if (hex_out) {
            hex_encode_into(priv, 32, hex_out);
            hex_out[64] = ':';
            hex_encode_into(pub, 32, hex_out + 65);
            ok = 1;
        }
    }

    mbedtls_ecp_point_free(&Q);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    pal_zeroize(priv, sizeof(priv));
    pal_zeroize(pub, sizeof(pub));
    return (ok && hex_out) ? hex_out : "ERR";
}

const char *yam_pal_crypto_x25519_shared(const char *priv_hex, const char *peer_pub_hex) {
    uint8_t priv[32], peer[32], shared[32];
    if (hex_decode_into(priv_hex, priv, 32) != 32 ||
        hex_decode_into(peer_pub_hex, peer, 32) != 32) {
        pal_zeroize(priv, sizeof(priv));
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

    char *hex_out = NULL;
    int ok = 0;
    if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_CURVE25519) == 0 &&
        mbedtls_mpi_read_binary_le(&d, priv, 32) == 0 &&
        mbedtls_ecp_point_read_binary(&grp, &Qp, peer, 32) == 0 &&
        mbedtls_ecdh_compute_shared(&grp, &z, &Qp, &d, pal_mbed_rng, NULL) == 0 &&
        mbedtls_mpi_write_binary_le(&z, shared, 32) == 0) {
        uint8_t acc = 0;
        for (size_t i = 0; i < 32; i++) acc |= shared[i];
        if (acc != 0) {
            hex_out = pal_tls_hex_buf(65u);
            if (hex_out) {
                hex_encode_into(shared, 32, hex_out);
                ok = 1;
            }
        }
    }

    mbedtls_ecp_point_free(&Qp);
    mbedtls_mpi_free(&z);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    pal_zeroize(priv, sizeof(priv));
    pal_zeroize(shared, sizeof(shared));
    return (ok && hex_out) ? hex_out : "ERR";
}

const char *yam_pal_crypto_chacha20_xor(const char *key_hex, const char *nonce12_hex,
                                        int64_t counter, const char *data_hex) {
    uint8_t key[32], nonce[12];
    if (hex_decode_into(key_hex, key, 32) != 32 ||
        hex_decode_into(nonce12_hex, nonce, 12) != 12) {
        pal_zeroize(key, sizeof(key));
        return "ERR";
    }
    uint8_t *in_buf = NULL;
    int64_t dlen = hex_decode_alloc(data_hex, &in_buf, PAL_CRYPTO_MAX_BYTES);
    if (dlen < 0) {
        pal_zeroize(key, sizeof(key));
        return "ERR";
    }
    size_t dl = (size_t)dlen;
    uint8_t *out_buf = (dl > 0) ? (uint8_t *)malloc(dl) : NULL;
    char *hex_out = pal_tls_hex_buf(dl * 2u + 1u);
    int ok = 0;
    if ((!dl || out_buf) && hex_out) {
        if (mbedtls_chacha20_crypt(key, nonce, (uint32_t)counter, dl, in_buf, out_buf) == 0) {
            hex_encode_into(out_buf, dl, hex_out);
            ok = 1;
        }
    }
    if (in_buf) { pal_zeroize(in_buf, dl); free(in_buf); }
    if (out_buf) { pal_zeroize(out_buf, dl); free(out_buf); }
    pal_zeroize(key, sizeof(key));
    return (ok && hex_out) ? hex_out : "ERR";
}

const char *yam_pal_crypto_poly1305_mac(const char *key_hex, const char *data_hex) {
    uint8_t key[32], mac[16];
    if (hex_decode_into(key_hex, key, 32) != 32) {
        pal_zeroize(key, sizeof(key));
        return "ERR";
    }
    uint8_t *in_buf = NULL;
    int64_t dlen = hex_decode_alloc(data_hex, &in_buf, PAL_CRYPTO_MAX_BYTES);
    if (dlen < 0) {
        pal_zeroize(key, sizeof(key));
        return "ERR";
    }
    size_t dl = (size_t)dlen;
    int rc = mbedtls_poly1305_mac(key, in_buf, dl, mac);
    if (in_buf) { pal_zeroize(in_buf, dl); free(in_buf); }
    pal_zeroize(key, sizeof(key));
    if (rc != 0) return "ERR";
    char *hex_out = pal_tls_hex_buf(33u);
    if (!hex_out) return "ERR";
    hex_encode_into(mac, 16, hex_out);
    return hex_out;
}

const char *yam_pal_crypto_chachapoly_enc(const char *key_hex, const char *nonce12_hex,
                                          const char *aad_hex, const char *pt_hex) {
    uint8_t key[32], nonce[12], tag[16];
    if (hex_decode_into(key_hex, key, 32) != 32 ||
        hex_decode_into(nonce12_hex, nonce, 12) != 12) {
        pal_zeroize(key, sizeof(key));
        return "ERR";
    }
    uint8_t *aad_buf = NULL;
    uint8_t *pt_buf = NULL;
    int64_t alen = hex_decode_alloc(aad_hex, &aad_buf, PAL_CRYPTO_MAX_BYTES);
    int64_t plen = (alen >= 0) ? hex_decode_alloc(pt_hex, &pt_buf, PAL_CRYPTO_MAX_BYTES) : -1;
    if (alen < 0 || plen < 0) {
        if (aad_buf) { pal_zeroize(aad_buf, (size_t)alen); free(aad_buf); }
        pal_zeroize(key, sizeof(key));
        return "ERR";
    }
    size_t al = (size_t)alen;
    size_t pl = (size_t)plen;
    uint8_t *out_buf = (uint8_t *)malloc(pl + 16u);
    char *hex_out = pal_tls_hex_buf((pl + 16u) * 2u + 1u);
    int ok = 0;
    if (out_buf && hex_out) {
        mbedtls_chachapoly_context ctx;
        mbedtls_chachapoly_init(&ctx);
        if (mbedtls_chachapoly_setkey(&ctx, key) == 0 &&
            mbedtls_chachapoly_encrypt_and_tag(&ctx, pl, nonce, aad_buf, al,
                                               pt_buf, pl ? out_buf : NULL, tag) == 0) {
            memcpy(out_buf + pl, tag, 16u);
            hex_encode_into(out_buf, pl + 16u, hex_out);
            ok = 1;
        }
        mbedtls_chachapoly_free(&ctx);
    }
    if (aad_buf) { pal_zeroize(aad_buf, al); free(aad_buf); }
    if (pt_buf) { pal_zeroize(pt_buf, pl); free(pt_buf); }
    if (out_buf) { pal_zeroize(out_buf, pl + 16u); free(out_buf); }
    pal_zeroize(key, sizeof(key));
    pal_zeroize(tag, sizeof(tag));
    return (ok && hex_out) ? hex_out : "ERR";
}

const char *yam_pal_crypto_chachapoly_dec(const char *key_hex, const char *nonce12_hex,
                                          const char *aad_hex, const char *ct_hex,
                                          const char *tag_hex) {
    uint8_t key[32], nonce[12], tag[16];
    if (hex_decode_into(key_hex, key, 32) != 32 ||
        hex_decode_into(nonce12_hex, nonce, 12) != 12 ||
        hex_decode_into(tag_hex, tag, 16) != 16) {
        pal_zeroize(key, sizeof(key));
        return "ERR";
    }
    uint8_t *aad_buf = NULL;
    uint8_t *ct_buf = NULL;
    int64_t alen = hex_decode_alloc(aad_hex, &aad_buf, PAL_CRYPTO_MAX_BYTES);
    int64_t clen = (alen >= 0) ? hex_decode_alloc(ct_hex, &ct_buf, PAL_CRYPTO_MAX_BYTES) : -1;
    if (alen < 0 || clen < 0) {
        if (aad_buf) { pal_zeroize(aad_buf, (size_t)alen); free(aad_buf); }
        pal_zeroize(key, sizeof(key));
        return "ERR";
    }
    size_t al = (size_t)alen;
    size_t cl = (size_t)clen;
    uint8_t *out_buf = (cl > 0) ? (uint8_t *)malloc(cl) : NULL;
    char *hex_out = pal_tls_hex_buf(cl * 2u + 1u);
    int ok = 0;
    if ((!cl || out_buf) && hex_out) {
        mbedtls_chachapoly_context ctx;
        mbedtls_chachapoly_init(&ctx);
        if (mbedtls_chachapoly_setkey(&ctx, key) == 0 &&
            mbedtls_chachapoly_auth_decrypt(&ctx, cl, nonce, aad_buf, al,
                                            tag, ct_buf, out_buf) == 0) {
            hex_encode_into(out_buf, cl, hex_out);
            ok = 1;
        }
        mbedtls_chachapoly_free(&ctx);
    }
    if (aad_buf) { pal_zeroize(aad_buf, al); free(aad_buf); }
    if (ct_buf) { pal_zeroize(ct_buf, cl); free(ct_buf); }
    if (out_buf) { pal_zeroize(out_buf, cl); free(out_buf); }
    pal_zeroize(key, sizeof(key));
    return (ok && hex_out) ? hex_out : "ERR";
}

const char *yam_pal_crypto_aes256_gcm_enc(const char *key_hex, const char *iv12_hex,
                                          const char *aad_hex, const char *pt_hex) {
    uint8_t key[32], iv[16], tag[16];
    int64_t ivlen = hex_decode_into(iv12_hex, iv, sizeof(iv));
    if (hex_decode_into(key_hex, key, 32) != 32 || ivlen < 1) {
        pal_zeroize(key, sizeof(key));
        return "ERR";
    }
    uint8_t *aad_buf = NULL;
    uint8_t *pt_buf = NULL;
    int64_t alen = hex_decode_alloc(aad_hex, &aad_buf, PAL_CRYPTO_MAX_BYTES);
    int64_t plen = (alen >= 0) ? hex_decode_alloc(pt_hex, &pt_buf, PAL_CRYPTO_MAX_BYTES) : -1;
    if (alen < 0 || plen < 0) {
        if (aad_buf) { pal_zeroize(aad_buf, (size_t)alen); free(aad_buf); }
        pal_zeroize(key, sizeof(key));
        return "ERR";
    }
    size_t al = (size_t)alen;
    size_t pl = (size_t)plen;
    uint8_t *out_buf = (uint8_t *)malloc(pl + 16u);
    char *hex_out = pal_tls_hex_buf((pl + 16u) * 2u + 1u);
    int ok = 0;
    if (out_buf && hex_out) {
        mbedtls_gcm_context ctx;
        mbedtls_gcm_init(&ctx);
        if (mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key, 256) == 0 &&
            mbedtls_gcm_crypt_and_tag(&ctx, MBEDTLS_GCM_ENCRYPT, pl,
                                      iv, (size_t)ivlen, aad_buf, al,
                                      pt_buf, pl ? out_buf : NULL, 16, tag) == 0) {
            memcpy(out_buf + pl, tag, 16u);
            hex_encode_into(out_buf, pl + 16u, hex_out);
            ok = 1;
        }
        mbedtls_gcm_free(&ctx);
    }
    if (aad_buf) { pal_zeroize(aad_buf, al); free(aad_buf); }
    if (pt_buf) { pal_zeroize(pt_buf, pl); free(pt_buf); }
    if (out_buf) { pal_zeroize(out_buf, pl + 16u); free(out_buf); }
    pal_zeroize(key, sizeof(key));
    pal_zeroize(tag, sizeof(tag));
    return (ok && hex_out) ? hex_out : "ERR";
}

const char *yam_pal_crypto_aes256_gcm_dec(const char *key_hex, const char *iv12_hex,
                                          const char *aad_hex, const char *ct_hex,
                                          const char *tag_hex) {
    uint8_t key[32], iv[16], tag[16];
    int64_t ivlen = hex_decode_into(iv12_hex, iv, sizeof(iv));
    if (hex_decode_into(key_hex, key, 32) != 32 || ivlen < 1 ||
        hex_decode_into(tag_hex, tag, 16) != 16) {
        pal_zeroize(key, sizeof(key));
        return "ERR";
    }
    uint8_t *aad_buf = NULL;
    uint8_t *ct_buf = NULL;
    int64_t alen = hex_decode_alloc(aad_hex, &aad_buf, PAL_CRYPTO_MAX_BYTES);
    int64_t clen = (alen >= 0) ? hex_decode_alloc(ct_hex, &ct_buf, PAL_CRYPTO_MAX_BYTES) : -1;
    if (alen < 0 || clen < 0) {
        if (aad_buf) { pal_zeroize(aad_buf, (size_t)alen); free(aad_buf); }
        pal_zeroize(key, sizeof(key));
        return "ERR";
    }
    size_t al = (size_t)alen;
    size_t cl = (size_t)clen;
    uint8_t *out_buf = (cl > 0) ? (uint8_t *)malloc(cl) : NULL;
    char *hex_out = pal_tls_hex_buf(cl * 2u + 1u);
    int ok = 0;
    if ((!cl || out_buf) && hex_out) {
        mbedtls_gcm_context ctx;
        mbedtls_gcm_init(&ctx);
        if (mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key, 256) == 0 &&
            mbedtls_gcm_auth_decrypt(&ctx, cl, iv, (size_t)ivlen,
                                     aad_buf, al, tag, 16,
                                     ct_buf, out_buf) == 0) {
            hex_encode_into(out_buf, cl, hex_out);
            ok = 1;
        }
        mbedtls_gcm_free(&ctx);
    }
    if (aad_buf) { pal_zeroize(aad_buf, al); free(aad_buf); }
    if (ct_buf) { pal_zeroize(ct_buf, cl); free(ct_buf); }
    if (out_buf) { pal_zeroize(out_buf, cl); free(out_buf); }
    pal_zeroize(key, sizeof(key));
    return (ok && hex_out) ? hex_out : "ERR";
}

const char *yam_pal_crypto_hmac_sha1(const char *key_hex, const char *msg_hex) {
    uint8_t kbuf[64], ipad[64], opad[64], inner[20], outer[20];
    uint8_t *key_in = NULL;
    uint8_t *msg_in = NULL;
    int64_t klen = hex_decode_alloc(key_hex, &key_in, PAL_CRYPTO_MAX_BYTES);
    int64_t mlen = (klen >= 0) ? hex_decode_alloc(msg_hex, &msg_in, PAL_CRYPTO_MAX_BYTES) : -1;
    if (klen < 0 || mlen < 0) {
        if (key_in) { pal_zeroize(key_in, (size_t)klen); free(key_in); }
        return "ERR";
    }
    size_t kl = (size_t)klen;
    size_t ml = (size_t)mlen;
    memset(kbuf, 0, sizeof(kbuf));
    if (kl > 64u) {
        mbedtls_sha1(key_in, kl, kbuf);
    } else if (kl > 0) {
        memcpy(kbuf, key_in, kl);
    }
    for (size_t i = 0; i < 64u; i++) {
        ipad[i] = kbuf[i] ^ 0x36u;
        opad[i] = kbuf[i] ^ 0x5Cu;
    }

    uint8_t *tmp_in = (uint8_t *)malloc(64u + ml);
    uint8_t tmp_out[64u + 20u];
    char *hex_out = pal_tls_hex_buf(41u);
    int ok = 0;
    if (tmp_in && hex_out) {
        memcpy(tmp_in, ipad, 64u);
        if (ml > 0 && msg_in) memcpy(tmp_in + 64u, msg_in, ml);
        if (mbedtls_sha1(tmp_in, 64u + ml, inner) == 0) {
            memcpy(tmp_out, opad, 64u);
            memcpy(tmp_out + 64u, inner, 20u);
            if (mbedtls_sha1(tmp_out, 84u, outer) == 0) {
                hex_encode_into(outer, 20u, hex_out);
                ok = 1;
            }
        }
    }
    if (tmp_in) { pal_zeroize(tmp_in, 64u + ml); free(tmp_in); }
    if (key_in) { pal_zeroize(key_in, kl); free(key_in); }
    if (msg_in) { pal_zeroize(msg_in, ml); free(msg_in); }
    pal_zeroize(kbuf, sizeof(kbuf));
    pal_zeroize(ipad, sizeof(ipad));
    pal_zeroize(opad, sizeof(opad));
    pal_zeroize(inner, sizeof(inner));
    pal_zeroize(tmp_out, sizeof(tmp_out));
    return (ok && hex_out) ? hex_out : "ERR";
}

/* ---- Phase 5 (p5-t2): Zero-hex binary ptr+len crypto PAL APIs ---- */
int64_t yam_pal_crypto_random_bin(uint8_t *out, int64_t nbytes) {
    if (nbytes < 0 || nbytes > (int64_t)PAL_CRYPTO_MAX_BYTES) return -1;
    if (nbytes > 0 && !out) return -1;
    if (nbytes == 0) return 0;
    if (pal_urandom_fill(out, (size_t)nbytes) != 0) return -1;
    return nbytes;
}

int64_t yam_pal_aes256_gcm_seal_bin(const uint8_t *key32, const uint8_t *iv12,
                                    const uint8_t *aad, int64_t aad_len,
                                    const uint8_t *pt, int64_t pt_len,
                                    uint8_t *out_ct_tag, int64_t out_cap) {
    if (!key32 || !iv12 || !out_ct_tag) return -1;
    if (aad_len < 0 || aad_len > (int64_t)PAL_CRYPTO_MAX_BYTES) return -1;
    if (pt_len < 0 || pt_len > (int64_t)PAL_CRYPTO_MAX_BYTES) return -1;
    if (aad_len > 0 && !aad) return -1;
    if (pt_len > 0 && !pt) return -1;
    if (out_cap < pt_len + 16) return -1;

    uint8_t tag[16];
    mbedtls_gcm_context ctx;
    mbedtls_gcm_init(&ctx);
    int rc = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key32, 256);
    if (rc == 0) {
        rc = mbedtls_gcm_crypt_and_tag(&ctx, MBEDTLS_GCM_ENCRYPT, (size_t)pt_len,
                                       iv12, 12u,
                                       aad_len ? aad : NULL, (size_t)aad_len,
                                       pt_len ? pt : NULL,
                                       pt_len ? out_ct_tag : NULL,
                                       16u, tag);
    }
    mbedtls_gcm_free(&ctx);
    if (rc != 0) {
        if (pt_len > 0) pal_zeroize(out_ct_tag, (size_t)pt_len);
        pal_zeroize(tag, sizeof(tag));
        return -1;
    }
    memcpy(out_ct_tag + (size_t)pt_len, tag, 16u);
    pal_zeroize(tag, sizeof(tag));
    return pt_len + 16;
}

int64_t yam_pal_aes256_gcm_open_bin(const uint8_t *key32, const uint8_t *iv12,
                                    const uint8_t *aad, int64_t aad_len,
                                    const uint8_t *ct_tag, int64_t ct_tag_len,
                                    uint8_t *out_pt, int64_t out_cap) {
    if (!key32 || !iv12 || !ct_tag) return -1;
    if (ct_tag_len < 16) return -1;
    int64_t pt_len = ct_tag_len - 16;
    if (pt_len > (int64_t)PAL_CRYPTO_MAX_BYTES) return -1;
    if (aad_len < 0 || aad_len > (int64_t)PAL_CRYPTO_MAX_BYTES) return -1;
    if (aad_len > 0 && !aad) return -1;
    if (pt_len > 0 && !out_pt) return -1;
    if (out_cap < pt_len) return -1;

    mbedtls_gcm_context ctx;
    mbedtls_gcm_init(&ctx);
    int rc = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key32, 256);
    if (rc == 0) {
        rc = mbedtls_gcm_auth_decrypt(&ctx, (size_t)pt_len,
                                      iv12, 12u,
                                      aad_len ? aad : NULL, (size_t)aad_len,
                                      ct_tag + (size_t)pt_len, 16u,
                                      pt_len ? ct_tag : NULL,
                                      pt_len ? out_pt : NULL);
    }
    mbedtls_gcm_free(&ctx);
    if (rc != 0) {
        if (pt_len > 0) pal_zeroize(out_pt, (size_t)pt_len);
        return -1;
    }
    return pt_len;
}

/* ---- Phase 5 (p5-t7): TPM 2.0 PCR read & PCR-bound seal/unseal ---- */
static int pal_tpm_read_pcr_raw(uint32_t idx, uint8_t out32[32]) {
    if (!out32 || idx >= YAM_TPM_MAX_PCRS) return -1;
#ifdef YAMOS_PAL_HOST_TEST
    if (g_host_mock_tpm_rc != 0) return g_host_mock_tpm_rc;
    memcpy(out32, g_host_mock_pcrs[idx], 32);
    return 0;
#else
    yam_tpm_pcr_t p;
    memset(&p, 0, sizeof(p));
    int64_t rc = (int64_t)syscall5(SYS_TPM_CTL, YAM_TPM_CTL_PCR_READ,
                                   (uint64_t)idx, (uint64_t)(uintptr_t)&p, 0, 0);
    if (rc != 0) return -1;
    memcpy(out32, p.digest, 32);
    return 0;
#endif
}

static int pal_tpm_derive_key(uint32_t pcr_mask, const uint8_t salt[16], uint8_t out_key[32]) {
    static const uint8_t domain[] = "YAMOS-TPM2-SEAL-V1";
    uint8_t mask_le[4];
    pal_put_u32_le(mask_le, pcr_mask);

    mbedtls_sha256_context sha;
    mbedtls_sha256_init(&sha);
    int rc = mbedtls_sha256_starts(&sha, 0);
    if (rc == 0) rc = mbedtls_sha256_update(&sha, domain, sizeof(domain) - 1u);
    if (rc == 0) rc = mbedtls_sha256_update(&sha, mask_le, sizeof(mask_le));
    if (rc == 0) rc = mbedtls_sha256_update(&sha, salt, 16u);

    uint8_t dig[32];
    for (uint32_t p = 0; rc == 0 && p < YAM_TPM_MAX_PCRS; p++) {
        if (((pcr_mask >> p) & 1u) == 0u) continue;
        if (pal_tpm_read_pcr_raw(p, dig) != 0) {
            rc = -1;
            break;
        }
        uint8_t pbyte = (uint8_t)p;
        rc = mbedtls_sha256_update(&sha, &pbyte, 1u);
        if (rc == 0) rc = mbedtls_sha256_update(&sha, dig, 32u);
    }
    if (rc == 0) rc = mbedtls_sha256_finish(&sha, out_key);
    mbedtls_sha256_free(&sha);
    pal_zeroize(dig, sizeof(dig));
    pal_zeroize(&sha, sizeof(sha));
    if (rc != 0) {
        pal_zeroize(out_key, 32u);
        return -1;
    }
    return 0;
}

int64_t yam_pal_tpm_pcr_read(int64_t pcr_index, uint8_t *out32, int64_t out_cap) {
    if (pcr_index < 0 || pcr_index >= YAM_TPM_MAX_PCRS) return -1;
    if (!out32 || out_cap < 32) return -1;
    if (pal_tpm_read_pcr_raw((uint32_t)pcr_index, out32) != 0) return -1;
    return 32;
}

const char *yam_pal_tpm_pcr_read_hex(int64_t pcr_index) {
    uint8_t dig[32];
    if (yam_pal_tpm_pcr_read(pcr_index, dig, 32) != 32) return "";
    char *hex_out = pal_tls_hex_buf(65u);
    if (!hex_out) return "";
    hex_encode_into(dig, 32u, hex_out);
    return hex_out;
}

/* Wire format: "YTS1"(4) | pcr_mask_le(4) | salt(16) | iv(12) | ct(secret_len) | tag(16) */
int64_t yam_pal_tpm_seal(int64_t pcr_mask, const uint8_t *secret, int64_t secret_len,
                         uint8_t *out_blob, int64_t out_cap) {
    if (pcr_mask <= 0 || (uint64_t)pcr_mask >= (1ULL << YAM_TPM_MAX_PCRS)) return -1;
    if (secret_len < 0 || secret_len > (int64_t)PAL_TPM_SEAL_MAX_SEC) return -1;
    if (secret_len > 0 && !secret) return -1;
    if (!out_blob || out_cap < (int64_t)PAL_TPM_SEAL_OVH_LEN + secret_len) return -1;

    uint32_t mask = (uint32_t)pcr_mask;
    uint8_t *hdr = out_blob;
    hdr[0] = 'Y'; hdr[1] = 'T'; hdr[2] = 'S'; hdr[3] = '1';
    pal_put_u32_le(hdr + 4, mask);
    pal_urandom_fill(hdr + 8, 16u);  /* salt */
    pal_urandom_fill(hdr + 24, 12u); /* iv */

    uint8_t wrap_key[32];
    if (pal_tpm_derive_key(mask, hdr + 8, wrap_key) != 0) {
        pal_zeroize(hdr, PAL_TPM_SEAL_HDR_LEN);
        return -1;
    }

    int64_t sealed = yam_pal_aes256_gcm_seal_bin(
        wrap_key, hdr + 24,
        hdr, (int64_t)PAL_TPM_SEAL_HDR_LEN,
        secret, secret_len,
        out_blob + PAL_TPM_SEAL_HDR_LEN,
        out_cap - (int64_t)PAL_TPM_SEAL_HDR_LEN);
    pal_zeroize(wrap_key, sizeof(wrap_key));
    if (sealed < 0) {
        pal_zeroize(hdr, PAL_TPM_SEAL_HDR_LEN);
        return -1;
    }
    return (int64_t)PAL_TPM_SEAL_HDR_LEN + sealed;
}

int64_t yam_pal_tpm_unseal(const uint8_t *blob, int64_t blob_len,
                           uint8_t *out_secret, int64_t out_cap) {
    if (!blob || blob_len < (int64_t)PAL_TPM_SEAL_OVH_LEN) return -1;
    int64_t secret_len = blob_len - (int64_t)PAL_TPM_SEAL_OVH_LEN;
    if (secret_len > (int64_t)PAL_TPM_SEAL_MAX_SEC) return -1;
    if (secret_len > 0 && !out_secret) return -1;
    if (out_cap < secret_len) return -1;
    if (blob[0] != 'Y' || blob[1] != 'T' || blob[2] != 'S' || blob[3] != '1') return -1;

    uint32_t mask = pal_get_u32_le(blob + 4);
    if (mask == 0u || mask >= (1u << YAM_TPM_MAX_PCRS)) return -1;

    uint8_t wrap_key[32];
    if (pal_tpm_derive_key(mask, blob + 8, wrap_key) != 0) {
        if (secret_len > 0) pal_zeroize(out_secret, (size_t)secret_len);
        return -1;
    }

    int64_t opened = yam_pal_aes256_gcm_open_bin(
        wrap_key, blob + 24,
        blob, (int64_t)PAL_TPM_SEAL_HDR_LEN,
        blob + PAL_TPM_SEAL_HDR_LEN,
        blob_len - (int64_t)PAL_TPM_SEAL_HDR_LEN,
        out_secret, out_cap);
    pal_zeroize(wrap_key, sizeof(wrap_key));
    if (opened < 0) {
        if (secret_len > 0) pal_zeroize(out_secret, (size_t)secret_len);
        return -1;
    }
    return opened;
}
