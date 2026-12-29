/* ============================================================================
 * YamOS Outbound YamSSH PAL Bridge (exposes native ssh_client.c to Spid3r)
 * ============================================================================ */
#include <stddef.h>
#include <stdint.h>
#include "../libyam/syscall.h"
#include "../yamssh/ssh_client.h"
#include "../yamssh/ssh_xfer.h"
int64_t yam_pal_feature_enabled(int64_t feat_id);

void  *malloc(size_t size);
void  *realloc(void *ptr, size_t new_size);
void   free(void *ptr);
void  *memcpy(void *dst, const void *src, size_t n);
void  *memset(void *dst, int c, size_t n);
size_t strlen(const char *s);
int64_t read(int fd, void *buf, size_t count);
int64_t write(int fd, const void *buf, size_t count);
int64_t yam_pal_audit_log(const char *cat, const char *msg);

static char *g_ssh_stdout = NULL;
static size_t g_ssh_stdout_cap = 0;
static char *g_ssh_stderr = NULL;
static size_t g_ssh_stderr_cap = 0;
static char g_ssh_err[320];

static void ssh_pal_set_err(const char *msg) {
    if (!msg) msg = "";
    size_t n = strlen(msg);
    if (n >= sizeof(g_ssh_err)) n = sizeof(g_ssh_err) - 1u;
    memcpy(g_ssh_err, msg, n);
    g_ssh_err[n] = '\0';
}

static void ssh_pal_append(char **buf, size_t *len, size_t *cap, const uint8_t *data, size_t add) {
    const size_t MAX_CAP = 512u * 1024u;
    if (*len >= MAX_CAP) return;
    if (add > MAX_CAP - *len) add = MAX_CAP - *len;
    if (*len + add + 1u > *cap) {
        size_t nc = *cap ? *cap : 4096u;
        while (nc < *len + add + 1u) nc *= 2u;
        if (nc > MAX_CAP + 1u) nc = MAX_CAP + 1u;
        char *nb = (char *)realloc(*buf, nc);
        if (!nb) return;
        *buf = nb;
        *cap = nc;
    }
    memcpy(*buf + *len, data, add);
    *len += add;
    (*buf)[*len] = '\0';
}

const char *yam_pal_ssh_last_stdout(void) { return g_ssh_stdout ? g_ssh_stdout : ""; }
const char *yam_pal_ssh_last_stderr(void) { return g_ssh_stderr ? g_ssh_stderr : ""; }
const char *yam_pal_ssh_last_error(void)  { return g_ssh_err; }

const char *yam_pal_ssh_keygen(const char *priv_path, const char *comment) {
    static char out[320];
    char pub[256];
    char err[256];
    pub[0] = '\0';
    err[0] = '\0';
    int rc = yam_ssh_keygen_ed25519(priv_path, comment, pub, sizeof(pub), err, sizeof(err));
    if (rc != YAM_SSH_OK) {
        ssh_pal_set_err(err);
        memcpy(out, "ERR:", 4u);
        size_t el = strlen(err);
        if (el > sizeof(out) - 5u) el = sizeof(out) - 5u;
        memcpy(out + 4u, err, el);
        out[4u + el] = '\0';
        return out;
    }
    (void)yam_pal_audit_log("SSH_CLI_KEYGEN", priv_path ? priv_path : "id_ed25519");
    size_t pl = strlen(pub);
    if (pl >= sizeof(out)) pl = sizeof(out) - 1u;
    memcpy(out, pub, pl);
    out[pl] = '\0';
    return out;
}

int64_t yam_pal_ssh_known_hosts_add(const char *kh_path, const char *host,
                                    int64_t port, const char *pubkey_line) {
    char err[256];
    err[0] = '\0';
    int rc = yam_ssh_known_hosts_add(kh_path, host, (uint16_t)(port > 0 ? port : 22),
                                     pubkey_line, err, sizeof(err));
    if (rc != YAM_SSH_OK) {
        ssh_pal_set_err(err);
        return -1;
    }
    (void)yam_pal_audit_log("SSH_CLI_KH_ADD", host ? host : "?");
    return 0;
}

int64_t yam_pal_ssh_exec(const char *host, int64_t port, const char *user,
                         const char *key_path, const char *password,
                         const char *known_hosts, int64_t hk_policy,
                         const char *cmd) {
    size_t out_len = 0, err_len = 0;
    if (g_ssh_stdout) g_ssh_stdout[0] = '\0';
    if (g_ssh_stderr) g_ssh_stderr[0] = '\0';
    g_ssh_err[0] = '\0';
    if (!yam_pal_feature_enabled(1 /* YAM_FEAT_DEV_SSH_CLIENT */)) {
        ssh_pal_set_err("ssh blocked by policy (enable dev_ssh_client in /admin/features)");
        (void)yam_pal_audit_log("FEATURE_POLICY_DENY", "feature=dev_ssh_client");
        return -13;
    }

    yam_ssh_opts_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.host = host;
    opts.port = (uint16_t)(port > 0 ? port : 22);
    opts.user = user;
    opts.key_path = key_path;
    opts.password = (password && password[0]) ? password : NULL;
    opts.known_hosts_path = known_hosts;
    opts.hk_policy = (hk_policy == 1) ? YAM_SSH_HK_ACCEPT_NEW :
                     (hk_policy == 2) ? YAM_SSH_HK_INSECURE : YAM_SSH_HK_STRICT;

    yam_ssh_client_t cli;
    int rc = yam_ssh_connect(&cli, &opts);
    if (rc != YAM_SSH_OK) {
        ssh_pal_set_err(cli.err);
        if (rc == YAM_SSH_ERR_HOSTKEY_MISM) {
            (void)yam_pal_audit_log("SSH_CLI_HOSTKEY_MISMATCH", host ? host : "?");
        } else {
            (void)yam_pal_audit_log("SSH_CLI_CONNECT_FAIL", host ? host : "?");
        }
        return (int64_t)rc;
    }
    if (opts.hk_policy == YAM_SSH_HK_INSECURE) {
        (void)yam_pal_audit_log("SSH_CLI_HOSTKEY_BYPASS", host ? host : "?");
    }

    const char *exec_cmd = (cmd && cmd[0]) ? cmd : "true";
    rc = yam_ssh_channel_open_exec(&cli, exec_cmd);
    if (rc != YAM_SSH_OK) {
        ssh_pal_set_err(cli.err);
        yam_ssh_close(&cli);
        return (int64_t)rc;
    }
    (void)yam_pal_audit_log("SSH_CLI_EXEC", host ? host : "?");

    uint8_t buf[8192];
    for (;;) {
        int is_err = 0;
        int n = yam_ssh_channel_read(&cli, buf, sizeof(buf), &is_err);
        if (n < 0) {
            ssh_pal_set_err(cli.err);
            yam_ssh_close(&cli);
            return -1;
        }
        if (n == 0) break;
        if (is_err) {
            ssh_pal_append(&g_ssh_stderr, &err_len, &g_ssh_stderr_cap, buf, (size_t)n);
        } else {
            ssh_pal_append(&g_ssh_stdout, &out_len, &g_ssh_stdout_cap, buf, (size_t)n);
        }
    }
    int status = yam_ssh_channel_wait_close(&cli);
    yam_ssh_close(&cli);
    return (int64_t)status;
}

int64_t yam_pal_sftp_exec(const char *host, int64_t port, const char *user,
                          const char *key_path, const char *known_hosts,
                          int64_t hk_policy, const char *op,
                          const char *arg1, const char *arg2) {
    size_t out_len = 0;
    if (g_ssh_stdout) g_ssh_stdout[0] = '\0';
    g_ssh_err[0] = '\0';
    if (!yam_pal_feature_enabled(2 /* YAM_FEAT_DEV_SFTP_SCP */)) {
        ssh_pal_set_err("sftp blocked by policy (enable dev_sftp_scp in /admin/features)");
        (void)yam_pal_audit_log("FEATURE_POLICY_DENY", "feature=dev_sftp_scp");
        return -13;
    }
    yam_ssh_opts_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.host = host;
    opts.port = (uint16_t)(port > 0 ? port : 22);
    opts.user = user;
    opts.key_path = key_path;
    opts.known_hosts_path = known_hosts;
    opts.hk_policy = (hk_policy == 1) ? YAM_SSH_HK_ACCEPT_NEW :
                     (hk_policy == 2) ? YAM_SSH_HK_INSECURE : YAM_SSH_HK_STRICT;
    yam_ssh_client_t cli;
    if (yam_ssh_connect(&cli, &opts) != YAM_SSH_OK) {
        ssh_pal_set_err(cli.err);
        return -1;
    }
    yam_sftp_t sftp;
    int rc = yam_sftp_open_session(&sftp, &cli);
    if (rc == 0) {
        if (!op || !op[0] || op[0] == 'l') {
            char *ls = NULL; size_t lsl = 0;
            rc = yam_sftp_ls(&sftp, (arg1 && arg1[0]) ? arg1 : ".", &ls, &lsl);
            if (ls && lsl > 0) ssh_pal_append(&g_ssh_stdout, &out_len, &g_ssh_stdout_cap, (const uint8_t *)ls, lsl);
            if (ls) free(ls);
        } else if (op[0] == 'g') {
            rc = yam_sftp_get(&sftp, arg1, arg2);
        } else if (op[0] == 'p') {
            rc = yam_sftp_put(&sftp, arg1, arg2);
        } else if (op[0] == 'm') {
            rc = yam_sftp_mkdir(&sftp, arg1);
        } else if (op[0] == 'r' && op[1] == 'm') {
            rc = yam_sftp_rm(&sftp, arg1);
        } else if (op[0] == 'r' && op[1] == 'n') {
            rc = yam_sftp_rename(&sftp, arg1, arg2);
        } else {
            rc = -2;
        }
    }
    if (rc != 0) ssh_pal_set_err(sftp.err[0] ? sftp.err : "sftp operation failed");
    (void)yam_pal_audit_log("SFTP_CLI_OP", rc == 0 ? "ok" : "fail");
    yam_ssh_close(&cli);
    return (int64_t)rc;
}

int64_t yam_pal_scp_transfer(const char *host, int64_t port, const char *user,
                             const char *key_path, const char *known_hosts,
                             int64_t hk_policy, int64_t upload,
                             const char *src, const char *dst) {
    g_ssh_err[0] = '\0';
    if (!yam_pal_feature_enabled(2 /* YAM_FEAT_DEV_SFTP_SCP */)) {
        ssh_pal_set_err("scp blocked by policy (enable dev_sftp_scp in /admin/features)");
        (void)yam_pal_audit_log("FEATURE_POLICY_DENY", "feature=dev_sftp_scp");
        return -13;
    }
    yam_ssh_opts_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.host = host;
    opts.port = (uint16_t)(port > 0 ? port : 22);
    opts.user = user;
    opts.key_path = key_path;
    opts.known_hosts_path = known_hosts;
    opts.hk_policy = (hk_policy == 1) ? YAM_SSH_HK_ACCEPT_NEW :
                     (hk_policy == 2) ? YAM_SSH_HK_INSECURE : YAM_SSH_HK_STRICT;
    yam_ssh_client_t cli;
    if (yam_ssh_connect(&cli, &opts) != YAM_SSH_OK) {
        ssh_pal_set_err(cli.err);
        return -1;
    }
    char err[256]; err[0] = '\0';
    int rc = upload ? yam_scp_put(&cli, src, dst, err, sizeof(err))
                    : yam_scp_get(&cli, src, dst, err, sizeof(err));
    if (rc != 0) ssh_pal_set_err(err[0] ? err : "scp transfer failed");
    (void)yam_pal_audit_log("SCP_CLI_OP", rc == 0 ? "ok" : "fail");
    yam_ssh_close(&cli);
    return (int64_t)rc;
}

int64_t yam_pal_ssh_shell(const char *host, int64_t port, const char *user,
                          const char *key_path, const char *password,
                          const char *known_hosts, int64_t hk_policy) {
    if (!yam_pal_feature_enabled(8 /* YAM_FEAT_DEV_SSH_PTY */)) {
        ssh_pal_set_err("interactive SSH PTY blocked by policy (enable dev_ssh_pty in /admin/features)");
        (void)yam_pal_audit_log("FEATURE_POLICY_DENY", "feature=dev_ssh_pty");
        return -13;
    }
    g_ssh_err[0] = '\0';
    yam_ssh_opts_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.host = host;
    opts.port = (uint16_t)(port > 0 ? port : 22);
    opts.user = user;
    opts.key_path = key_path;
    opts.password = (password && password[0]) ? password : NULL;
    opts.known_hosts_path = known_hosts;
    opts.hk_policy = (hk_policy == 1) ? YAM_SSH_HK_ACCEPT_NEW :
                     (hk_policy == 2) ? YAM_SSH_HK_INSECURE : YAM_SSH_HK_STRICT;

    yam_ssh_client_t cli;
    int rc = yam_ssh_connect(&cli, &opts);
    if (rc != YAM_SSH_OK) {
        ssh_pal_set_err(cli.err);
        if (rc == YAM_SSH_ERR_HOSTKEY_MISM) {
            (void)yam_pal_audit_log("SSH_CLI_HOSTKEY_MISMATCH", host ? host : "?");
        }
        return (int64_t)rc;
    }
    rc = yam_ssh_channel_open_pty_shell(&cli, "xterm-256color", 80u, 24u);
    if (rc != YAM_SSH_OK) {
        ssh_pal_set_err(cli.err);
        yam_ssh_close(&cli);
        return (int64_t)rc;
    }
    (void)yam_pal_audit_log("SSH_CLI_SHELL", host ? host : "?");

    uint8_t buf[2048];
    typedef struct { int fd; uint16_t events; uint16_t revents; } yam_pfd_t;
    int sfd = yam_ssh_tcp_fd(&cli);
    for (;;) {
        if (yam_ssh_has_pending_rx(&cli)) {
            int is_err = 0;
            int n = yam_ssh_channel_read(&cli, buf, sizeof(buf), &is_err);
            if (n <= 0) break;
            (void)write(1, buf, (size_t)n);
            continue;
        }
        if (sfd >= 0) {
            yam_pfd_t pfds[2];
            pfds[0].fd = 0;   pfds[0].events = 0x001u /* POLLIN */; pfds[0].revents = 0;
            pfds[1].fd = sfd; pfds[1].events = 0x001u /* POLLIN */; pfds[1].revents = 0;
            int64_t pr = (int64_t)syscall3(SYS_POLL, (u64)pfds, 2u, 50u);
            if (pr < 0) break;
            if (pr == 0) continue;
            if (pfds[0].revents & 0x001u) {
                int64_t rn = read(0, buf, sizeof(buf));
                if (rn == 0) {
                    (void)yam_ssh_channel_send_eof(&cli);
                } else if (rn > 0) {
                    if (yam_ssh_channel_write(&cli, buf, (size_t)rn) != YAM_SSH_OK) break;
                }
            }
            if (pfds[1].revents & (0x001u | 0x008u | 0x010u)) {
                int is_err = 0;
                int n = yam_ssh_channel_read(&cli, buf, sizeof(buf), &is_err);
                if (n <= 0) break;
                (void)write(1, buf, (size_t)n);
            }
        } else {
            int is_err = 0;
            int n = yam_ssh_channel_read(&cli, buf, sizeof(buf), &is_err);
            if (n <= 0) break;
            (void)write(1, buf, (size_t)n);
        }
    }
    int status = yam_ssh_channel_wait_close(&cli);
    yam_ssh_close(&cli);
    return (int64_t)status;
}
