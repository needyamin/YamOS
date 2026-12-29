/* ============================================================================
 * YamOS Native YamGit PAL Bridge (exposes yam_git_cmd.c to Spid3r)
 * ============================================================================ */
#include <stddef.h>
#include <stdint.h>
#include "../yamgit/yam_git.h"

void  *malloc(size_t size);
void   free(void *ptr);
void  *memset(void *dst, int c, size_t n);
void  *memcpy(void *dst, const void *src, size_t n);
size_t strlen(const char *s);
int    strcmp(const char *a, const char *b);
int    strncmp(const char *a, const char *b, size_t n);
int64_t yam_pal_audit_log(const char *cat, const char *msg);

static char *g_git_out = NULL;
static char  g_git_err[320];

const char *yam_pal_git_last_output(void) { return g_git_out ? g_git_out : ""; }
const char *yam_pal_git_last_error(void)  { return g_git_err; }

int64_t yam_pal_git_exec_args(const char *cwd, const char *args_us) {
    if (g_git_out) { free(g_git_out); g_git_out = NULL; }
    g_git_err[0] = '\0';

    size_t slen = args_us ? strlen(args_us) : 0u;
    char *copy = (char *)malloc(slen + 1u);
    if (!copy) {
        memcpy(g_git_err, "OOM parsing yamgit args", 24u);
        return 1;
    }
    if (slen > 0) memcpy(copy, args_us, slen);
    copy[slen] = '\0';

    const char *argv[64];
    int argc = 0;
    static const char k_sep[] = "<<<YAMSEP>>>";
    const size_t k_sep_len = sizeof(k_sep) - 1u;
    if (slen > 0) {
        char *p = copy;
        while (argc < 64) {
            argv[argc++] = p;
            char *next = NULL;
            for (char *q = p; *q; q++) {
                if (q[0] == '<' && strncmp(q, k_sep, k_sep_len) == 0) {
                    next = q;
                    break;
                }
            }
            if (!next) break;
            *next = '\0';
            p = next + k_sep_len;
        }
    }

    yam_strbuf_t out = {0};
    yam_git_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.key_path = "/home/root/.ssh/id_ed25519";
    ctx.known_hosts_path = "/home/root/.ssh/known_hosts";
    ctx.ca_path = "/etc/yamos/certs/ca-bundle.pem";
    ctx.hk_policy = 0; /* STRICT by default */
    ctx.out = &out;

    int rc = yam_git_run_argv(cwd, argc, argv, &ctx);

    if (argc > 0) {
        int ai = 0;
        while (ai + 1 < argc && strcmp(argv[ai], "-C") == 0) ai += 2;
        if (ai < argc) {
            const char *sub = argv[ai];
            if (strcmp(sub, "clone") == 0) (void)yam_pal_audit_log("GIT_CLONE", rc == 0 ? "ok" : "fail");
            else if (strcmp(sub, "commit") == 0) (void)yam_pal_audit_log("GIT_COMMIT", rc == 0 ? "ok" : "fail");
            else if (strcmp(sub, "push") == 0) (void)yam_pal_audit_log("GIT_PUSH", rc == 0 ? "ok" : "fail");
            else if (strcmp(sub, "pull") == 0) (void)yam_pal_audit_log("GIT_PULL", rc == 0 ? "ok" : "fail");
        }
    }

    g_git_out = out.data;
    size_t el = strlen(ctx.err);
    if (el >= sizeof(g_git_err)) el = sizeof(g_git_err) - 1u;
    memcpy(g_git_err, ctx.err, el);
    g_git_err[el] = '\0';

    free(copy);
    return (int64_t)rc;
}
