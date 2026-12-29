#ifndef YAM_UTILS_H
#define YAM_UTILS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Unified diff using Myers O(ND) algorithm (also reused by YamGit `git diff`).
 * Returns 0 if identical, 1 if differences written, <0 on error. */
int yam_diff_unified(const char *label_a, const uint8_t *a, size_t alen,
                     const char *label_b, const uint8_t *b, size_t blen,
                     int ctx_lines, char **out_buf, size_t *out_len);

/* CLI entrypoint: argv[0] = grep|find|diff|head|tail|wc|sort|uniq|dig|nslookup|
 *                           sha256sum|sha1sum|cp|mv|rm|mkdir|chmod|env */
int yam_utils_run_argv(int argc, const char **argv,
                       char **out_buf, size_t *out_len,
                       char *err, size_t err_cap);

#ifdef __cplusplus
}
#endif

#endif /* YAM_UTILS_H */
