/* YamOS Native Developer Coreutils PAL Bridge */
#include <stddef.h>
#include <stdint.h>
#include "../yamutils/yam_utils.h"

void  *malloc(size_t size);
void   free(void *ptr);
void  *memcpy(void *dst, const void *src, size_t n);
size_t strlen(const char *s);
int    strncmp(const char *a, const char *b, size_t n);
int64_t yam_pal_feature_enabled(int64_t feat_id);
int64_t yam_pal_audit_log(const char *cat, const char *msg);

static char *g_utils_out = NULL;
static char  g_utils_err[320];

const char *yam_pal_utils_last_output(void) { return g_utils_out ? g_utils_out : ""; }
const char *yam_pal_utils_last_error(void)  { return g_utils_err; }

int64_t yam_pal_utils_exec_args(const char *args_sep) {
    if (g_utils_out) { free(g_utils_out); g_utils_out = NULL; }
    g_utils_err[0] = '\0';
    if (!yam_pal_feature_enabled(6 /* YAM_FEAT_DEV_COREUTILS */)) {
        const char *m = "yamutils blocked by policy (enable dev_coreutils in /admin/features)";
        size_t ml = strlen(m);
        memcpy(g_utils_err, m, ml + 1u);
        (void)yam_pal_audit_log("FEATURE_POLICY_DENY", "feature=dev_coreutils");
        return -13;
    }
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
    int rc = yam_utils_run_argv(argc, argv, &g_utils_out, &olen, g_utils_err, sizeof(g_utils_err));
    free(copy);
    return (int64_t)rc;
}
