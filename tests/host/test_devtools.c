/* Host C11 Unit & Interop Test Harness for Native YamOS Devtools */
#define YAM_HOST_TEST 1
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "../../src/os/lib/yamarchive/yam_tar_gz.h"
#include "../../src/os/lib/yamnet_cli/yam_curl.h"
#include "../../src/os/lib/yamssh/ssh_client.h"
#include "../../src/os/lib/yamssh/ssh_xfer.h"
#include "../../src/os/lib/yamutils/yam_utils.h"
#include "../../src/os/lib/yamedit/yam_edit.h"
#include "../../src/os/lib/yamgit/yam_git.h"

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

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    if (argc < 2) {
        fprintf(stderr, "usage: test_devtools <tar|curl|sftp|scp|utils|edit|git> ...\n");
        return 2;
    }
    const char *sub = argv[1];
    char *out = NULL;
    size_t olen = 0;
    char err[320];
    err[0] = '\0';

    if (strcmp(sub, "tar") == 0) {
        int rc = yam_tar_run_argv(argc - 2, (const char **)(argv + 2), &out, &olen, err, sizeof(err));
        if (out && olen) fwrite(out, 1, olen, stdout);
        if (err[0]) fprintf(stderr, "%s\n", err);
        free(out);
        return rc;
    }
    if (strcmp(sub, "curl") == 0) {
        int insecure = 0;
        int rc = yam_curl_run_argv(argc - 2, (const char **)(argv + 2), &out, &olen, err, sizeof(err), &insecure);
        if (out && olen) fwrite(out, 1, olen, stdout);
        if (err[0]) fprintf(stderr, "%s\n", err);
        free(out);
        return rc;
    }
    if (strcmp(sub, "utils") == 0) {
        int rc = yam_utils_run_argv(argc - 2, (const char **)(argv + 2), &out, &olen, err, sizeof(err));
        if (out && olen) fwrite(out, 1, olen, stdout);
        if (err[0]) fprintf(stderr, "%s\n", err);
        free(out);
        return rc;
    }
    if (strcmp(sub, "edit") == 0) {
        if (argc < 4) return 2;
        int rc = yam_edit_run(argv[2], argv[3], &out, &olen, err, sizeof(err));
        if (out && olen) fwrite(out, 1, olen, stdout);
        if (err[0]) fprintf(stderr, "%s\n", err);
        free(out);
        return rc;
    }
    if (strcmp(sub, "git") == 0) {
        if (argc < 3) return 2;
        yam_strbuf_t sb = {0};
        yam_git_ctx_t ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.out = &sb;
        ctx.ca_path = getenv("YAM_TEST_CA");
        ctx.key_path = getenv("YAM_TEST_KEY");
        ctx.known_hosts_path = getenv("YAM_TEST_KH");
        ctx.hk_policy = getenv("YAM_TEST_HK") ? atoi(getenv("YAM_TEST_HK")) : 0;
        int rc = yam_git_run_argv(argv[2], argc - 3, (const char **)(argv + 3), &ctx);
        if (sb.data && sb.len) fwrite(sb.data, 1, sb.len, stdout);
        if (ctx.err[0]) fprintf(stderr, "%s\n", ctx.err);
        yam_sb_free(&sb);
        return rc;
    }
    if (strcmp(sub, "sftp") == 0) {
        /* sftp <host> <port> <user> <key> <kh> <hk> <op> [a1] [a2] */
        if (argc < 9) return 2;
        yam_ssh_opts_t opts;
        memset(&opts, 0, sizeof(opts));
        opts.host = argv[2];
        opts.port = (uint16_t)atoi(argv[3]);
        opts.user = argv[4];
        opts.key_path = argv[5];
        opts.known_hosts_path = argv[6];
        opts.hk_policy = (yam_ssh_hostkey_policy_t)atoi(argv[7]);
        yam_ssh_client_t cli;
        if (yam_ssh_connect(&cli, &opts) != YAM_SSH_OK) {
            fprintf(stderr, "connect: %s\n", cli.err);
            return 1;
        }
        yam_sftp_t sftp;
        int rc = yam_sftp_open_session(&sftp, &cli);
        if (rc == 0) {
            const char *op = argv[8];
            const char *a1 = argc > 9 ? argv[9] : ".";
            const char *a2 = argc > 10 ? argv[10] : "";
            if (strcmp(op, "ls") == 0) {
                rc = yam_sftp_ls(&sftp, a1, &out, &olen);
                if (out && olen) fwrite(out, 1, olen, stdout);
                free(out);
            } else if (strcmp(op, "put") == 0) {
                rc = yam_sftp_put(&sftp, a1, a2);
            } else if (strcmp(op, "get") == 0) {
                rc = yam_sftp_get(&sftp, a1, a2);
            } else if (strcmp(op, "mkdir") == 0) {
                rc = yam_sftp_mkdir(&sftp, a1);
            } else if (strcmp(op, "rm") == 0) {
                rc = yam_sftp_rm(&sftp, a1);
            } else if (strcmp(op, "rn") == 0) {
                rc = yam_sftp_rename(&sftp, a1, a2);
            } else {
                rc = 2;
            }
        }
        if (rc != 0) fprintf(stderr, "sftp: %s\n", sftp.err);
        yam_ssh_close(&cli);
        return rc == 0 ? 0 : 1;
    }
    if (strcmp(sub, "scp") == 0) {
        /* scp <host> <port> <user> <key> <kh> <hk> <put|get> <src> <dst> */
        if (argc < 11) return 2;
        yam_ssh_opts_t opts;
        memset(&opts, 0, sizeof(opts));
        opts.host = argv[2];
        opts.port = (uint16_t)atoi(argv[3]);
        opts.user = argv[4];
        opts.key_path = argv[5];
        opts.known_hosts_path = argv[6];
        opts.hk_policy = (yam_ssh_hostkey_policy_t)atoi(argv[7]);
        yam_ssh_client_t cli;
        if (yam_ssh_connect(&cli, &opts) != YAM_SSH_OK) {
            fprintf(stderr, "connect: %s\n", cli.err);
            return 1;
        }
        int rc = (strcmp(argv[8], "put") == 0)
            ? yam_scp_put(&cli, argv[9], argv[10], err, sizeof(err))
            : yam_scp_get(&cli, argv[9], argv[10], err, sizeof(err));
        if (rc != 0) fprintf(stderr, "scp: %s\n", err);
        yam_ssh_close(&cli);
        return rc == 0 ? 0 : 1;
    }
    fprintf(stderr, "unknown subcommand: %s\n", sub);
    return 2;
}
