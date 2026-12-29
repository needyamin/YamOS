/* YamOS Native tar/gzip PAL Bridge */
#include <stddef.h>
#include <stdint.h>
#include "../yamarchive/yam_tar_gz.h"

void  *malloc(size_t size);
void   free(void *ptr);
void  *memcpy(void *dst, const void *src, size_t n);
size_t strlen(const char *s);
int    strncmp(const char *a, const char *b, size_t n);

static char *g_tar_out = NULL;
static char  g_tar_err[320];

const char *yam_pal_tar_last_output(void) { return g_tar_out ? g_tar_out : ""; }
const char *yam_pal_tar_last_error(void)  { return g_tar_err; }

int64_t yam_pal_tar_exec_args(const char *args_sep) {
    if (g_tar_out) { free(g_tar_out); g_tar_out = NULL; }
    g_tar_err[0] = '\0';
    size_t slen = args_sep ? strlen(args_sep) : 0u;
    char *copy = (char *)malloc(slen + 1u);
    if (!copy) return 1;
    if (slen) memcpy(copy, args_sep, slen);
    copy[slen] = '\0';

    const char *argv[64];
    int argc = 0;
    static const char sep[] = "<<<YAMSEP>>>";
    const size_t seplen = sizeof(sep) - 1u;
    if (slen) {
        char *p = copy;
        while (argc < 64) {
            argv[argc++] = p;
            char *next = NULL;
            for (char *q = p; *q; q++) {
                if (q[0] == '<' && strncmp(q, sep, seplen) == 0) { next = q; break; }
            }
            if (!next) break;
            *next = '\0';
            p = next + seplen;
        }
    }
    size_t olen = 0;
    int rc = yam_tar_run_argv(argc, argv, &g_tar_out, &olen, g_tar_err, sizeof(g_tar_err));
    free(copy);
    return (int64_t)rc;
}
