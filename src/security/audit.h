/* ============================================================================
 * YamKernel — Tamper-Evident Hash-Chained Audit Log (/var/log/audit.yamlog)
 * ============================================================================ */
#ifndef _SECURITY_AUDIT_H
#define _SECURITY_AUDIT_H

#include <nexus/types.h>

#define AUDIT_LOG_PATH "/var/log/audit.yamlog"

void audit_init(void);
void audit_log(const char *cat, u64 pid, u32 uid, const char *msg);
int  audit_flush(void);
u64  audit_entry_count(void);
void audit_get_tip_hash(char out_hex[65]);
bool audit_verify_file(const char *path, u64 *entries_ok, u64 *bad_seq);
void audit_self_test(void);

#endif
