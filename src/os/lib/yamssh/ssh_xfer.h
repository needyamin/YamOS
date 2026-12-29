#ifndef YAM_SSH_XFER_H
#define YAM_SSH_XFER_H

#include "ssh_client.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Binary SFTP v3 Client (draft-ietf-secsh-filexfer-02) over ssh_client.c */
typedef struct {
    yam_ssh_client_t *ssh;
    uint32_t next_id;
    uint32_t server_ver;
    char err[256];
} yam_sftp_t;

int yam_sftp_open_session(yam_sftp_t *sftp, yam_ssh_client_t *ssh);
int yam_sftp_ls(yam_sftp_t *sftp, const char *remote_dir, char **out_buf, size_t *out_len);
int yam_sftp_get(yam_sftp_t *sftp, const char *remote_path, const char *local_path);
int yam_sftp_put(yam_sftp_t *sftp, const char *local_path, const char *remote_path);
int yam_sftp_mkdir(yam_sftp_t *sftp, const char *remote_path);
int yam_sftp_rm(yam_sftp_t *sftp, const char *remote_path);
int yam_sftp_rename(yam_sftp_t *sftp, const char *old_path, const char *new_path);

/* OpenSSH SCP wire protocol client (`scp -f` download / `scp -t` upload) */
int yam_scp_get(yam_ssh_client_t *ssh, const char *remote_path, const char *local_path,
                char *err, size_t err_cap);
int yam_scp_put(yam_ssh_client_t *ssh, const char *local_path, const char *remote_path,
                char *err, size_t err_cap);

#ifdef __cplusplus
}
#endif

#endif /* YAM_SSH_XFER_H */
