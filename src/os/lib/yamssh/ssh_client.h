#ifndef YAM_SSH_CLIENT_H
#define YAM_SSH_CLIENT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    YAM_SSH_HK_STRICT     = 0, /* Reject unknown or mismatched host keys (default) */
    YAM_SSH_HK_ACCEPT_NEW = 1, /* TOFU unknown host keys; ALWAYS reject mismatches */
    YAM_SSH_HK_INSECURE   = 2  /* Explicit opt-in bypass (audited) */
} yam_ssh_hostkey_policy_t;

#define YAM_SSH_OK                  0
#define YAM_SSH_ERR_PARAM          -1
#define YAM_SSH_ERR_IO             -2
#define YAM_SSH_ERR_PROTO          -3
#define YAM_SSH_ERR_CRYPTO         -4
#define YAM_SSH_ERR_HOSTKEY_UNK    -5
#define YAM_SSH_ERR_HOSTKEY_MISM   -6
#define YAM_SSH_ERR_AUTH           -7
#define YAM_SSH_ERR_CHANNEL        -8
#define YAM_SSH_ERR_KEYFMT         -9

#define YAM_SSH_CIPHER_NONE        0
#define YAM_SSH_CIPHER_CHACHA20    1
#define YAM_SSH_CIPHER_AES256GCM   2

#define YAM_SSH_LOCAL_WINDOW_INIT  (2u * 1024u * 1024u)
#define YAM_SSH_LOCAL_WINDOW_REFILL (512u * 1024u)
#define YAM_SSH_LOCAL_MAX_PKT      32768u
#define YAM_SSH_MAX_WIRE_PKT       (256u * 1024u)

typedef struct {
    void *ctx;
    int (*read_fn)(void *ctx, uint8_t *buf, size_t len);
    int (*write_fn)(void *ctx, const uint8_t *buf, size_t len);
    void (*close_fn)(void *ctx);
} yam_ssh_io_t;

typedef struct {
    const char *host;
    uint16_t    port;
    const char *user;
    const char *key_path;         /* optional path to openssh-key-v1 ed25519 key */
    const char *password;         /* optional password auth fallback */
    const char *known_hosts_path; /* optional user known_hosts path */
    yam_ssh_hostkey_policy_t hk_policy;
    const yam_ssh_io_t *custom_io; /* NULL = use default TCP socket */
} yam_ssh_opts_t;

typedef struct {
    yam_ssh_io_t io;
    int own_io;

    /* Exchange / session identifiers */
    uint8_t session_id[32];
    int     have_session_id;
    int     cipher_c2s;
    int     cipher_s2c;
    uint32_t seq_tx;
    uint32_t seq_rx;
    uint8_t key_tx[64];
    uint8_t key_rx[64];
    uint8_t iv_tx[12];
    uint8_t iv_rx[12];
    uint64_t gcm_ctr_tx;
    uint64_t gcm_ctr_rx;
    int     encrypted;

    /* Server host key fingerprint (SHA-256 base64 without padding or hex) */
    uint8_t host_pub[32];
    char    host_fpr[65];

    /* Single active session channel */
    int      channel_open;
    uint32_t local_chan;
    uint32_t remote_chan;
    uint32_t remote_window;
    uint32_t remote_max_pkt;
    uint32_t local_window;
    uint32_t local_consumed;
    int      remote_eof;
    int      remote_closed;
    int      have_exit_status;
    int      exit_status;

    /* Read staging buffer for oversized CHANNEL_DATA packets */
    uint8_t *rx_pending;
    size_t   rx_pending_len;
    size_t   rx_pending_off;
    int      rx_pending_stderr;

    char err[256];
} yam_ssh_client_t;

/* Keygen & OpenSSH key format (`openssh-key-v1`) */
int yam_ssh_keygen_ed25519(const char *priv_path, const char *comment,
                           char *pub_line_out, size_t pub_cap,
                           char *err, size_t err_cap);
int yam_ssh_load_ed25519_key(const char *priv_path,
                             uint8_t seed32_out[32], uint8_t pub32_out[32],
                             char *err, size_t err_cap);

/* known_hosts helpers */
int yam_ssh_known_hosts_check(const char *user_kh, const char *host, uint16_t port,
                              const uint8_t pub32[32], yam_ssh_hostkey_policy_t policy,
                              char *err, size_t err_cap);
int yam_ssh_known_hosts_add(const char *kh_path, const char *host, uint16_t port,
                            const char *pubkey_line, char *err, size_t err_cap);

/* Connection, authentication, and session channel operations */
int yam_ssh_connect(yam_ssh_client_t *cli, const yam_ssh_opts_t *opts);
int yam_ssh_channel_open_exec(yam_ssh_client_t *cli, const char *cmd);
int yam_ssh_channel_open_subsystem(yam_ssh_client_t *cli, const char *subsystem);
int yam_ssh_channel_open_pty_shell(yam_ssh_client_t *cli, const char *term,
                                   uint32_t cols, uint32_t rows);
int yam_ssh_channel_write(yam_ssh_client_t *cli, const uint8_t *data, size_t len);
int yam_ssh_channel_send_eof(yam_ssh_client_t *cli);
/* Returns >0 bytes read into `buf`, 0 on EOF/channel close, <0 on error. */
int yam_ssh_channel_read(yam_ssh_client_t *cli, uint8_t *buf, size_t cap,
                         int *is_stderr);
int yam_ssh_channel_wait_close(yam_ssh_client_t *cli);
int yam_ssh_tcp_fd(const yam_ssh_client_t *cli);
int yam_ssh_has_pending_rx(const yam_ssh_client_t *cli);
void yam_ssh_close(yam_ssh_client_t *cli);

/* Utility: RFC 4251 ssh-ed25519 wire blob <-> base64 line */
int yam_ssh_format_ed25519_publine(const uint8_t pub32[32], const char *comment,
                                   char *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* YAM_SSH_CLIENT_H */
