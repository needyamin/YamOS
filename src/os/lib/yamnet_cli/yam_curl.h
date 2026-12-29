#ifndef YAM_CURL_H
#define YAM_CURL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

int yam_curl_run_argv(int argc, const char **argv,
                      char **out_buf, size_t *out_len,
                      char *err, size_t err_cap,
                      int *used_insecure_out);

#ifdef __cplusplus
}
#endif

#endif /* YAM_CURL_H */
