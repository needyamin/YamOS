/* YamOS Native Terminal Editor PAL Bridge */
#include <stddef.h>
#include <stdint.h>
#include "../yamedit/yam_edit.h"

void   free(void *ptr);
void  *memcpy(void *dst, const void *src, size_t n);
size_t strlen(const char *s);
int64_t yam_pal_feature_enabled(int64_t feat_id);
int64_t yam_pal_audit_log(const char *cat, const char *msg);

static char *g_ed_out = NULL;
static char  g_ed_err[320];

const char *yam_pal_edit_last_output(void) { return g_ed_out ? g_ed_out : ""; }
const char *yam_pal_edit_last_error(void)  { return g_ed_err; }

int64_t yam_pal_edit_file(const char *path, const char *script) {
    if (g_ed_out) { free(g_ed_out); g_ed_out = NULL; }
    g_ed_err[0] = '\0';
    if (!yam_pal_feature_enabled(5 /* YAM_FEAT_DEV_EDITOR */)) {
        const char *m = "yamedit blocked by policy (enable dev_editor in /admin/features)";
        size_t ml = strlen(m);
        memcpy(g_ed_err, m, ml + 1u);
        (void)yam_pal_audit_log("FEATURE_POLICY_DENY", "feature=dev_editor");
        return -13;
    }
    size_t olen = 0;
    const char *scr = (script && script[0]) ? script : NULL;
    int rc = yam_edit_run(path, scr, &g_ed_out, &olen, g_ed_err, sizeof(g_ed_err));
    return (int64_t)rc;
}
