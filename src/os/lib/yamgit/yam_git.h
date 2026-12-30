#ifndef YAM_GIT_H
#define YAM_GIT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint8_t b[20];
} yam_oid_t;

typedef enum {
    YAM_OBJ_COMMIT    = 1,
    YAM_OBJ_TREE      = 2,
    YAM_OBJ_BLOB      = 3,
    YAM_OBJ_TAG       = 4,
    YAM_OBJ_OFS_DELTA = 6,
    YAM_OBJ_REF_DELTA = 7
} yam_git_obj_type_t;

typedef struct {
    uint32_t ctime_sec;
    uint32_t mtime_sec;
    uint32_t dev;
    uint32_t ino;
    uint32_t mode;   /* 0100644 or 0100755 */
    uint32_t uid;
    uint32_t gid;
    uint32_t size;
    yam_oid_t oid;
    char *path;      /* repo-relative POSIX path */
} yam_git_index_entry_t;

typedef struct {
    yam_git_index_entry_t *entries;
    size_t count;
    size_t cap;
} yam_git_index_t;

typedef struct {
    uint32_t mode;
    yam_oid_t oid;
    char *path;
} yam_git_tree_item_t;

typedef struct {
    yam_git_tree_item_t *items;
    size_t count;
    size_t cap;
} yam_git_tree_list_t;

typedef enum {
    YAM_GIT_TRANS_UNKNOWN = 0,
    YAM_GIT_TRANS_SSH     = 1,
    YAM_GIT_TRANS_HTTPS   = 2,
    YAM_GIT_TRANS_HTTP    = 3
} yam_git_transport_t;

typedef struct {
    yam_git_transport_t transport;
    char user[128];
    char pass[256];
    char host[256];
    uint16_t port;
    char path[512];
} yam_git_remote_url_t;

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} yam_strbuf_t;

typedef struct {
    const char *key_path;
    const char *known_hosts_path;
    const char *ca_path;
    int hk_policy; /* 0=strict, 1=accept-new, 2=insecure */
    int depth;     /* 0=full history, >0=shallow depth */
    yam_strbuf_t *out;
    char err[320];
} yam_git_ctx_t;

/* ---- Utility & Strbuf ---- */
void yam_git_set_err(yam_git_ctx_t *ctx, const char *msg);
int  yam_sb_append(yam_strbuf_t *sb, const char *s, size_t n);
int  yam_sb_append_str(yam_strbuf_t *sb, const char *s);
void yam_sb_free(yam_strbuf_t *sb);

void yam_oid_to_hex(const yam_oid_t *oid, char out[41]);
int  yam_oid_from_hex(const char *hex, yam_oid_t *out);
int  yam_oid_cmp(const yam_oid_t *a, const yam_oid_t *b);
int  yam_oid_is_zero(const yam_oid_t *a);
void yam_sha1_bytes(const uint8_t *data, size_t len, uint8_t out[20]);

const char *yam_git_type_name(int type);
int  yam_git_type_from_name(const char *name);

/* Cross-platform FS helpers (PAL syscalls on YamOS, POSIX under YAM_HOST_TEST) */
int  yam_fs_mkdir_p(const char *path, uint32_t mode);
int  yam_fs_read_file(const char *path, uint8_t **out, size_t *out_len);
int  yam_fs_write_file_atomic(const char *path, const uint8_t *data, size_t len, uint32_t mode);
int  yam_fs_exists(const char *path);
int  yam_fs_unlink(const char *path);
int  yam_fs_stat_info(const char *path, uint32_t *size_out, uint32_t *mtime_out,
                      uint32_t *mode_out, uint32_t *ino_out);
int  yam_fs_listdir(const char *dir, char ***names_out, size_t *count_out);
void yam_fs_free_list(char **names, size_t count);
int  yam_fs_getcwd(char *buf, size_t cap);
int64_t yam_fs_unix_time(void);
const char *yam_fs_getenv(const char *name);
int  yam_git_is_safe_relpath(const char *rel);

/* ---- Object Database, Refs & Config (yam_git_obj.c) ---- */
int yam_git_hash_object(int type, const uint8_t *data, size_t len, yam_oid_t *oid_out);
int yam_git_odb_write(const char *gitdir, int type, const uint8_t *data, size_t len,
                      yam_oid_t *oid_out);
int yam_git_odb_read(const char *gitdir, const yam_oid_t *oid,
                     int *type_out, uint8_t **data_out, size_t *len_out);
int yam_git_odb_exists(const char *gitdir, const yam_oid_t *oid);

int yam_git_read_ref(const char *gitdir, const char *refname, yam_oid_t *oid_out);
int yam_git_write_ref(const char *gitdir, const char *refname, const yam_oid_t *oid);
int yam_git_write_symref(const char *gitdir, const char *symref, const char *target);
int yam_git_resolve_head(const char *gitdir, char *branch_ref_out, size_t cap,
                         yam_oid_t *oid_out);

int yam_git_config_get(const char *gitdir, const char *section, const char *sub,
                       const char *key, char *val_out, size_t cap);
int yam_git_config_set(const char *cfg_path, const char *section, const char *sub,
                       const char *key, const char *val);

int yam_git_parse_commit_tree(const uint8_t *data, size_t len, yam_oid_t *tree_out);
int yam_git_parse_commit_parent(const uint8_t *data, size_t len, yam_oid_t *parent_out);
int yam_git_is_ancestor(const char *gitdir, const yam_oid_t *anc, const yam_oid_t *desc);

/* ---- Packfile v2 & Delta Engine (yam_git_pack.c) ---- */
int yam_git_apply_delta(const uint8_t *base, size_t base_len,
                        const uint8_t *delta, size_t delta_len,
                        uint8_t **out_buf, size_t *out_len);
int yam_git_unpack_packfile(const char *gitdir, const uint8_t *pack, size_t pack_len,
                            size_t *objects_out, char *err, size_t err_cap);
int yam_git_read_object_from_pack(const char *gitdir, const char *pack_path,
                                  const char *idx_path, const yam_oid_t *oid,
                                  int *type_out, uint8_t **data_out, size_t *len_out);
int yam_git_build_packfile(const char *gitdir,
                           const yam_oid_t *want_oids, size_t n_want,
                           const yam_oid_t *have_oids, size_t n_have,
                           uint8_t **pack_out, size_t *pack_len,
                           char *err, size_t err_cap);

/* ---- Index v2, Tree Builder & Hardened Checkout (yam_git_index.c) ---- */
void yam_git_index_free(yam_git_index_t *idx);
int  yam_git_index_read(const char *gitdir, yam_git_index_t *idx);
int  yam_git_index_write(const char *gitdir, yam_git_index_t *idx);
int  yam_git_index_add_entry(yam_git_index_t *idx, const char *relpath,
                             uint32_t mode, const yam_oid_t *oid,
                             uint32_t size, uint32_t mtime, uint32_t ino);

void yam_git_tree_list_free(yam_git_tree_list_t *tl);
int  yam_git_write_tree_from_index(const char *gitdir, const yam_git_index_t *idx,
                                   yam_oid_t *tree_oid);
int  yam_git_read_tree_recursive(const char *gitdir, const yam_oid_t *tree_oid,
                                 const char *prefix, yam_git_tree_list_t *out);
int  yam_git_checkout_tree(const char *workdir, const char *gitdir,
                           const yam_oid_t *tree_oid, char *err, size_t err_cap);
int  yam_git_checkout_commit(const char *workdir, const char *gitdir,
                             const yam_oid_t *commit_oid, char *err, size_t err_cap);

/* ---- Smart Git Protocol (SSH & HTTPS) (yam_git_proto.c) ---- */
typedef struct {
    char name[160];
    yam_oid_t oid;
} yam_git_remote_ref_t;

int yam_git_parse_url(const char *url, yam_git_remote_url_t *out);
int yam_git_remote_fetch_pack(const char *gitdir, const char *url,
                              const yam_oid_t *haves, size_t n_haves,
                              yam_git_remote_ref_t **refs_out, size_t *n_refs_out,
                              char *head_symref_out, size_t sym_cap,
                              yam_git_ctx_t *ctx);
int yam_git_remote_push_ref(const char *gitdir, const char *url,
                            const char *refname, const yam_oid_t *new_oid,
                            yam_git_ctx_t *ctx);

/* ---- Command Dispatcher (yam_git_cmd.c) ---- */
int yam_git_run_argv(const char *cwd, int argc, const char **argv, yam_git_ctx_t *ctx);

#ifdef __cplusplus
}
#endif

#endif /* YAM_GIT_H */
