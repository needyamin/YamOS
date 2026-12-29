#ifndef YAM_TAR_GZ_H
#define YAM_TAR_GZ_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* RFC 1952 gzip / gunzip */
int yam_gzip_compress(const uint8_t *in, size_t in_len, const char *orig_name,
                      uint8_t **out_buf, size_t *out_len);
int yam_gzip_decompress(const uint8_t *in, size_t in_len,
                        uint8_t **out_buf, size_t *out_len, size_t max_out);

/* POSIX USTAR tar */
int yam_tar_create(int n_paths, const char **paths, int gzip,
                   const char *archive_path, char *out_log, size_t log_cap,
                   char *err, size_t err_cap);
int yam_tar_extract(const char *archive_path, const char *dest_dir,
                    int gzip, int list_only,
                    char *out_log, size_t log_cap,
                    char *err, size_t err_cap);

/* CLI entrypoint: argv[0] = "tar" | "gzip" | "gunzip" */
int yam_tar_run_argv(int argc, const char **argv,
                     char **out_buf, size_t *out_len,
                     char *err, size_t err_cap);

#ifdef __cplusplus
}
#endif

#endif /* YAM_TAR_GZ_H */
