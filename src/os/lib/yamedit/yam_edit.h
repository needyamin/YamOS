#ifndef YAM_EDIT_H
#define YAM_EDIT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Run YamEdit.
 * - Interactive VT100 full-screen mode if script == NULL.
 * - Scripted non-interactive mode if script != NULL (ops separated by ';'):
 *     i:<text>            append a new line with <text>
 *     a:<n>:<text>        insert <text> before 1-based line <n>
 *     d:<n>               delete 1-based line <n>
 *     r:<n>:<text>        replace 1-based line <n> with <text>
 *     s:<find>:<repl>     replace first occurrence on every line
 *     f:<pat>             find <pat> (appends match line:col to out_buf)
 *     w                   write file atomically
 *     q                   quit
 */
int yam_edit_run(const char *path, const char *script,
                 char **out_buf, size_t *out_len,
                 char *err, size_t err_cap);

#ifdef __cplusplus
}
#endif

#endif /* YAM_EDIT_H */
