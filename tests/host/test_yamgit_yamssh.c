/* Host C11 Unit & Interop Test Harness for Native YamGit + Outbound YamSSH */
#define YAM_HOST_TEST 1
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "../../src/os/lib/yamgit/yam_zlib.h"
#include "../../src/os/lib/yamgit/yam_git.h"
#include "../../src/os/lib/yamssh/ssh_client.h"

/* Host wrappers for symbols expected by freestanding-built third_party/mbedtls */
struct tm *mbedtls_platform_gmtime_r(const time_t *tt, struct tm *tm_buf) {
    return gmtime_r(tt, tm_buf);
}

int mbedtls_hardware_poll(void *data, unsigned char *output, size_t len, size_t *olen) {
    (void)data;
    if (!output || !olen) return -1;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, output + got, len - got);
        if (n <= 0) { close(fd); return -1; }
        got += (size_t)n;
    }
    close(fd);
    *olen = got;
    return 0;
}

static void test_zlib(void) {
    const char *cases[] = {
        "",
        "a",
        "hello native YamOS YamGit zlib!",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        size_t in_len = strlen(cases[i]);
        uint8_t *zbuf = NULL, *rbuf = NULL;
        size_t zlen = 0, rlen = 0, consumed = 0;
        assert(yam_zlib_deflate((const uint8_t *)cases[i], in_len, &zbuf, &zlen) == 0);
        assert(yam_zlib_inflate(zbuf, zlen, &consumed, &rbuf, &rlen, 0) == 0);
        assert(consumed == zlen);
        assert(rlen == in_len);
        if (in_len > 0) assert(memcmp(rbuf, cases[i], in_len) == 0);

        /* Corrupt Adler-32 trailer must fail */
        zbuf[zlen - 1] ^= 0xFFu;
        uint8_t *bad = NULL; size_t bad_len = 0;
        assert(yam_zlib_inflate(zbuf, zlen, NULL, &bad, &bad_len, 0) != 0);
        free(zbuf);
        free(rbuf);
    }

    /* 128 KiB pseudo-random incompressible payload (multi-block stored fallback) */
    size_t big = 131072u;
    uint8_t *src = (uint8_t *)malloc(big);
    assert(src != NULL);
    uint32_t x = 0x12345678u;
    for (size_t i = 0; i < big; i++) {
        x = x * 1664525u + 1013904223u;
        src[i] = (uint8_t)(x >> 24);
    }
    uint8_t *zbuf = NULL, *rbuf = NULL;
    size_t zlen = 0, rlen = 0, consumed = 0;
    assert(yam_zlib_deflate(src, big, &zbuf, &zlen) == 0);
    /* Append trailing garbage bytes to verify exact consumed_out */
    uint8_t *padded = (uint8_t *)malloc(zlen + 16u);
    memcpy(padded, zbuf, zlen);
    memset(padded + zlen, 0x5A, 16u);
    assert(yam_zlib_inflate(padded, zlen + 16u, &consumed, &rbuf, &rlen, 0) == 0);
    assert(consumed == zlen);
    assert(rlen == big);
    assert(memcmp(rbuf, src, big) == 0);
    free(src); free(zbuf); free(padded); free(rbuf);
    printf("[PASS] test_zlib\n");
}

static void test_path_safety(void) {
    assert(yam_git_is_safe_relpath("README.md") == 1);
    assert(yam_git_is_safe_relpath("src/kernel/main.c") == 1);
    assert(yam_git_is_safe_relpath("") == 0);
    assert(yam_git_is_safe_relpath("/etc/passwd") == 0);
    assert(yam_git_is_safe_relpath("../escape.txt") == 0);
    assert(yam_git_is_safe_relpath("a/../b") == 0);
    assert(yam_git_is_safe_relpath(".git/config") == 0);
    assert(yam_git_is_safe_relpath(".GIT/HEAD") == 0);
    assert(yam_git_is_safe_relpath("sub/.git/hooks/pre-commit") == 0);
    assert(yam_git_is_safe_relpath("a\\b") == 0);
    assert(yam_git_is_safe_relpath("dir/") == 0);
    printf("[PASS] test_path_safety\n");
}

static int run_git_cli(const char *cwd, int argc, const char **argv,
                       const char *key_path, const char *kh_path, int hk_policy,
                       const char *ca_path) {
    yam_strbuf_t out = {0};
    yam_git_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.key_path = key_path;
    ctx.known_hosts_path = kh_path;
    ctx.hk_policy = hk_policy;
    ctx.ca_path = ca_path;
    ctx.out = &out;
    int rc = yam_git_run_argv(cwd, argc, argv, &ctx);
    if (out.data && out.len > 0) fwrite(out.data, 1, out.len, stdout);
    if (rc != 0 && ctx.err[0]) fprintf(stderr, "yamgit err: %s\n", ctx.err);
    yam_sb_free(&out);
    return rc;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <mode> [args...]\n", argv[0]);
        return 2;
    }
    const char *mode = argv[1];
    if (strcmp(mode, "unit") == 0) {
        test_zlib();
        test_path_safety();
        return 0;
    }
    if (strcmp(mode, "inflate") == 0 && argc >= 4) {
        uint8_t *in = NULL; size_t in_len = 0;
        assert(yam_fs_read_file(argv[2], &in, &in_len) == 0);
        uint8_t *out = NULL; size_t out_len = 0, cons = 0;
        int rc = yam_zlib_inflate(in, in_len, &cons, &out, &out_len, 0);
        assert(rc == 0 && cons == in_len);
        assert(yam_fs_write_file_atomic(argv[3], out, out_len, 0644u) == 0);
        free(in); free(out);
        return 0;
    }
    if (strcmp(mode, "deflate") == 0 && argc >= 4) {
        uint8_t *in = NULL; size_t in_len = 0;
        assert(yam_fs_read_file(argv[2], &in, &in_len) == 0);
        uint8_t *out = NULL; size_t out_len = 0;
        int rc = yam_zlib_deflate(in, in_len, &out, &out_len);
        assert(rc == 0);
        assert(yam_fs_write_file_atomic(argv[3], out, out_len, 0644u) == 0);
        free(in); free(out);
        return 0;
    }
    if (strcmp(mode, "unpack") == 0 && argc >= 4) {
        uint8_t *pack = NULL; size_t plen = 0;
        assert(yam_fs_read_file(argv[3], &pack, &plen) == 0);
        size_t nobj = 0;
        char err[256] = {0};
        int rc = yam_git_unpack_packfile(argv[2], pack, plen, &nobj, err, sizeof(err));
        free(pack);
        if (rc != 0) { fprintf(stderr, "unpack failed: %s\n", err); return 1; }
        printf("[PASS] unpacked %zu objects\n", nobj);
        return 0;
    }
    if (strcmp(mode, "keygen") == 0 && argc >= 4) {
        char pub[256] = {0}, err[256] = {0};
        int rc = yam_ssh_keygen_ed25519(argv[2], argv[3], pub, sizeof(pub), err, sizeof(err));
        if (rc != 0) { fprintf(stderr, "keygen failed: %s\n", err); return 1; }
        uint8_t seed[32], pk[32];
        assert(yam_ssh_load_ed25519_key(argv[2], seed, pk, err, sizeof(err)) == 0);
        struct stat st;
        assert(stat(argv[2], &st) == 0);
        assert((st.st_mode & 0777) == 0600);
        printf("%s\n", pub);
        return 0;
    }
    if (strcmp(mode, "ssh-exec") == 0 && argc >= 8) {
        yam_ssh_opts_t opts;
        memset(&opts, 0, sizeof(opts));
        opts.host = argv[2];
        opts.port = (uint16_t)atoi(argv[3]);
        opts.user = argv[4];
        opts.key_path = argv[5];
        opts.known_hosts_path = argv[6];
        opts.hk_policy = (yam_ssh_hostkey_policy_t)atoi(argv[7]);
        const char *cmd = (argc >= 9) ? argv[8] : "true";
        yam_ssh_client_t cli;
        int rc = yam_ssh_connect(&cli, &opts);
        if (rc != YAM_SSH_OK) {
            fprintf(stderr, "ssh connect rc=%d: %s\n", rc, cli.err);
            return rc < 0 ? -rc : rc;
        }
        rc = yam_ssh_channel_open_exec(&cli, cmd);
        if (rc != YAM_SSH_OK) {
            fprintf(stderr, "ssh exec rc=%d: %s\n", rc, cli.err);
            yam_ssh_close(&cli);
            return 1;
        }
        uint8_t buf[4096];
        for (;;) {
            int is_err = 0;
            int n = yam_ssh_channel_read(&cli, buf, sizeof(buf), &is_err);
            if (n <= 0) break;
            fwrite(buf, 1, (size_t)n, is_err ? stderr : stdout);
        }
        int status = yam_ssh_channel_wait_close(&cli);
        yam_ssh_close(&cli);
        return status;
    }
    if (strcmp(mode, "git") == 0 && argc >= 4) {
        const char *cwd = argv[2];
        const char *key = getenv("YAM_TEST_KEY");
        const char *kh  = getenv("YAM_TEST_KH");
        const char *ca  = getenv("YAM_TEST_CA");
        int hkp = getenv("YAM_TEST_HK") ? atoi(getenv("YAM_TEST_HK")) : 0;
        return run_git_cli(cwd, argc - 3, (const char **)(argv + 3), key, kh, hkp, ca);
    }
    if (strcmp(mode, "malicious-tree") == 0 && argc >= 3) {
        const char *gd = argv[2];
        yam_oid_t blob_oid, tree_oid;
        assert(yam_git_odb_write(gd, YAM_OBJ_BLOB, (const uint8_t *)"pwn", 3, &blob_oid) == 0);
        uint8_t tbuf[128];
        const char *hdr = "100644 ../escape.txt";
        size_t hl = strlen(hdr) + 1u;
        memcpy(tbuf, hdr, hl);
        memcpy(tbuf + hl, blob_oid.b, 20u);
        assert(yam_git_odb_write(gd, YAM_OBJ_TREE, tbuf, hl + 20u, &tree_oid) == 0);
        char err[256] = {0};
        assert(yam_git_checkout_tree("/tmp/yam-never-write", gd, &tree_oid, err, sizeof(err)) != 0);
        printf("[PASS] blocked malicious tree: %s\n", err);
        return 0;
    }
    fprintf(stderr, "unknown mode: %s\n", mode);
    return 2;
}
