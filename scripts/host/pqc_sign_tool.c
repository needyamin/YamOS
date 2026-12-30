/* ============================================================================
 * Host ML-DSA-65 / Ed25519 Signing Tool (used by hsm_quorum_ceremony.py)
 * Usage:
 *   pqc_sign_tool sign   <mldsa_seed_hex64> <msg_file> <sig_out_bin> <pk_out_bin>
 *   pqc_sign_tool verify <pk_bin> <msg_file> <sig_bin>
 * ============================================================================ */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "crypto/ml_dsa65.h"
#include "crypto/pqc_fips202.h"

static uint8_t *read_all(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0) { fclose(f); return NULL; }
    uint8_t *buf = (uint8_t *)malloc((size_t)(sz ? sz : 1));
    if (!buf) { fclose(f); return NULL; }
    size_t n = sz > 0 ? fread(buf, 1, (size_t)sz, f) : 0;
    fclose(f);
    *out_len = n;
    return buf;
}

static int hex_to_bytes(const char *hex, uint8_t *out, size_t n) {
    if (strlen(hex) != n * 2) return -1;
    for (size_t i = 0; i < n; i++) {
        unsigned int v = 0;
        if (sscanf(hex + i * 2, "%2x", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 6 && strcmp(argv[1], "sign") == 0) {
        uint8_t seed[32], rnd[32];
        if (hex_to_bytes(argv[2], seed, 32) != 0) return 2;
        memset(rnd, 0x5A, 32);
        size_t mlen = 0;
        uint8_t *msg = read_all(argv[3], &mlen);
        if (!msg) return 3;
        uint8_t *pk = malloc(MLDSA65_PK_BYTES);
        uint8_t *sk = malloc(MLDSA65_SK_BYTES);
        uint8_t *sig = malloc(MLDSA65_SIG_BYTES);
        int rc = (mldsa65_keygen(seed, pk, sk) == 0 &&
                  mldsa65_sign(sk, msg, mlen, rnd, sig) == 0) ? 0 : 4;
        if (rc == 0) {
            FILE *fs = fopen(argv[4], "wb");
            FILE *fp = fopen(argv[5], "wb");
            if (!fs || !fp ||
                fwrite(sig, 1, MLDSA65_SIG_BYTES, fs) != MLDSA65_SIG_BYTES ||
                fwrite(pk, 1, MLDSA65_PK_BYTES, fp) != MLDSA65_PK_BYTES) rc = 5;
            if (fs) fclose(fs);
            if (fp) fclose(fp);
        }
        pqc_zeroize(seed, 32);
        pqc_zeroize(sk, MLDSA65_SK_BYTES);
        free(msg); free(pk); free(sk); free(sig);
        return rc;
    }
    if (argc == 5 && strcmp(argv[1], "verify") == 0) {
        size_t plen = 0, mlen = 0, slen = 0;
        uint8_t *pk = read_all(argv[2], &plen);
        uint8_t *msg = read_all(argv[3], &mlen);
        uint8_t *sig = read_all(argv[4], &slen);
        int rc = (pk && msg && sig &&
                  plen == MLDSA65_PK_BYTES && slen == MLDSA65_SIG_BYTES &&
                  mldsa65_verify(pk, msg, mlen, sig) == 0) ? 0 : 6;
        free(pk); free(msg); free(sig);
        return rc;
    }
    fprintf(stderr, "usage: pqc_sign_tool sign|verify ...\n");
    return 1;
}
