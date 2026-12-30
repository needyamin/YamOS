/* ============================================================================
 * YamOS 1.1 Phase 1 — Host tamper harness for src/security/update_verify.c
 *
 * Compiled and driven by scripts/probes/platform/spid3rweb_update_probe.py with the host C compiler:
 *   cc -std=c11 -O2 -Isrc -Isrc/include scripts/host/update_verify_host.c \
 *      src/security/update_verify.c src/crypto/ed25519.c -o build/host/update_verify_host
 *
 * Commands:
 *   update_verify_host anchor
 *   update_verify_host trust
 *   update_verify_host verify --manifest <file> [--installed <ver>]
 *       [--installed-commit <sha>] [--yamos <ver>] [--add-key <id> <pubhex>]
 *       [--revoke <id>] [--trust-file <file>] [--tarball <file>]
 *
 * verify prints: RESULT code=<int> reason=<token> audit_reason=<token>
 * and exits 0 on YAM_UPDATE_OK, 1 on a typed rejection, 2 on usage/IO errors.
 * ============================================================================ */
#include <stdio.h>
#include <stdlib.h>

#include "lib/string.h"
#include "security/update_verify.h"

static char *h_read_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz < 0 || sz > 32 * 1024 * 1024) { fclose(f); return NULL; }
    if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }
    char *buf = (char *)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return NULL; }
    size_t n = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[n] = 0;
    if (out_len) *out_len = n;
    return buf;
}

static int h_parse_id(const char *s, u32 *out) {
    if (!s || !s[0]) return 0;
    unsigned long long v = 0;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        char *end = NULL;
        v = strtoull(s + 2, &end, 16);
        if (!end || *end != 0) return 0;
    } else {
        char *end = NULL;
        v = strtoull(s, &end, 10);
        if (!end || *end != 0) return 0;
    }
    if (v == 0 || v > 0xFFFFFFFFULL) return 0;
    *out = (u32)v;
    return 1;
}

static int h_decode_pub(const char *hex, u8 out[YAM_UPDATE_PUBKEY_BYTES]) {
    if (!hex || strlen(hex) != YAM_UPDATE_PUBKEY_BYTES * 2) return 0;
    for (usize i = 0; i < YAM_UPDATE_PUBKEY_BYTES; i++) {
        int hi, lo;
        char a = hex[i * 2], b = hex[i * 2 + 1];
        if (a >= '0' && a <= '9') hi = a - '0';
        else if (a >= 'a' && a <= 'f') hi = a - 'a' + 10;
        else return 0;
        if (b >= '0' && b <= '9') lo = b - '0';
        else if (b >= 'a' && b <= 'f') lo = b - 'a' + 10;
        else return 0;
        out[i] = (u8)((hi << 4) | lo);
    }
    return 1;
}

static void h_print_trust(void) {
    int n = yam_update_trust_count();
    printf("TRUST count=%d\n", n);
    for (int i = 0; i < n; i++) {
        yam_update_key_info_t info;
        if (!yam_update_trust_get((u32)i, &info)) continue;
        printf("KEY id=0x%08x name=%s revoked=%d builtin=%d\n",
               info.key_id, info.name, info.revoked ? 1 : 0, info.builtin ? 1 : 0);
    }
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: update_verify_host <anchor|trust|verify> [args]\n");
        return 2;
    }
    if (strcmp(argv[1], "anchor") == 0) {
        printf("ANCHOR %s\n", yam_update_anchor_hex());
        return 0;
    }
    if (strcmp(argv[1], "trust") == 0) {
        h_print_trust();
        return 0;
    }
    if (strcmp(argv[1], "verify") != 0) {
        fprintf(stderr, "unknown command: %s\n", argv[1]);
        return 2;
    }

    const char *manifest_path = NULL;
    const char *installed = "";
    const char *installed_commit = "";
    const char *yamos = "";
    const char *tarball_path = NULL;
    const char *trust_path = NULL;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--manifest") == 0 && i + 1 < argc) {
            manifest_path = argv[++i];
        } else if (strcmp(argv[i], "--installed") == 0 && i + 1 < argc) {
            installed = argv[++i];
        } else if (strcmp(argv[i], "--installed-commit") == 0 && i + 1 < argc) {
            installed_commit = argv[++i];
        } else if (strcmp(argv[i], "--yamos") == 0 && i + 1 < argc) {
            yamos = argv[++i];
        } else if (strcmp(argv[i], "--tarball") == 0 && i + 1 < argc) {
            tarball_path = argv[++i];
        } else if (strcmp(argv[i], "--trust-file") == 0 && i + 1 < argc) {
            trust_path = argv[++i];
        } else if (strcmp(argv[i], "--add-key") == 0 && i + 2 < argc) {
            u32 id = 0;
            u8 pub[YAM_UPDATE_PUBKEY_BYTES];
            if (!h_parse_id(argv[i + 1], &id) || !h_decode_pub(argv[i + 2], pub)) {
                fprintf(stderr, "bad --add-key arguments\n");
                return 2;
            }
            int rc = yam_update_trust_add(id, "harness-key", pub);
            if (rc != 0) {
                fprintf(stderr, "yam_update_trust_add failed rc=%d\n", rc);
                return 2;
            }
            i += 2;
        } else if (strcmp(argv[i], "--revoke") == 0 && i + 1 < argc) {
            u32 id = 0;
            if (!h_parse_id(argv[++i], &id)) {
                fprintf(stderr, "bad --revoke id\n");
                return 2;
            }
            (void)yam_update_trust_revoke(id);
        } else {
            fprintf(stderr, "unknown argument: %s\n", argv[i]);
            return 2;
        }
    }

    if (trust_path) {
        size_t tlen = 0;
        char *tbuf = h_read_file(trust_path, &tlen);
        if (!tbuf) {
            fprintf(stderr, "cannot read trust file: %s\n", trust_path);
            return 2;
        }
        int trc = yam_update_trust_load_text(tbuf);
        free(tbuf);
        if (trc != YAM_UPDATE_OK) {
            printf("TRUST_LOAD code=%d reason=%s\n", trc, yam_update_reason(trc));
            return 1;
        }
    }

    if (!manifest_path) {
        fprintf(stderr, "missing --manifest\n");
        return 2;
    }
    size_t mlen = 0;
    char *mbuf = h_read_file(manifest_path, &mlen);
    if (!mbuf) {
        fprintf(stderr, "cannot read manifest: %s\n", manifest_path);
        return 2;
    }
    int rc = yam_update_verify_manifest_json(mbuf, installed, installed_commit, yamos);
    free(mbuf);

    if (rc == YAM_UPDATE_OK && tarball_path) {
        size_t tlen = 0;
        char *tbuf = h_read_file(tarball_path, &tlen);
        if (!tbuf) {
            fprintf(stderr, "cannot read tarball: %s\n", tarball_path);
            return 2;
        }
        /* Re-read manifest to get the signed tarball_sha256 (small file, simple). */
        char *m2 = h_read_file(manifest_path, NULL);
        char sha[65];
        sha[0] = 0;
        if (m2) {
            const char *p = strstr(m2, "\"tarball_sha256\"");
            if (p) {
                p = strchr(p, ':');
                if (p) {
                    p++;
                    while (*p == ' ' || *p == '\t') p++;
                    if (*p == '"') {
                        const char *q = p + 1;
                        usize n = 0;
                        while (q[n] && q[n] != '"' && n < 64) {
                            sha[n] = q[n];
                            n++;
                        }
                        sha[n] = 0;
                    }
                }
            }
        }
        rc = yam_update_verify_tarball_bytes((const u8 *)tbuf, (usize)tlen, sha);
        free(tbuf);
        free(m2);
    }

    printf("RESULT code=%d reason=%s audit_reason=%s\n",
           rc, yam_update_reason(rc), yam_update_audit_reason(rc));
    return rc == YAM_UPDATE_OK ? 0 : 1;
}
