/* ============================================================================
 * YamKernel — Tamper-Evident Hash-Chained Audit Log (/var/log/audit.yamlog)
 * ============================================================================ */
#ifndef _SECURITY_AUDIT_H
#define _SECURITY_AUDIT_H

#include <nexus/types.h>

#define AUDIT_LOG_PATH "/var/log/audit.yamlog"

#define AUDIT_BP_FLUSH       0u
#define AUDIT_BP_BLOCK       1u
#define AUDIT_BP_DROP        2u
#define AUDIT_MAX_CHECKPOINTS 32u

typedef struct {
    u64 start_seq;
    u64 end_seq;
    u64 ts_ns;
    u8  merkle_root[32];
    u8  rfc3161_hash[32];
    u8  ed25519_sig[64];
    u8  pubkey[32];
    u32 key_id;
    u32 _pad;
} yam_audit_checkpoint_t;

void audit_init(void);
void audit_log(const char *cat, u64 pid, u32 uid, const char *msg);
int  audit_flush(void);
u64  audit_entry_count(void);
void audit_get_tip_hash(char out_hex[65]);
bool audit_verify_file(const char *path, u64 *entries_ok, u64 *bad_seq);
void audit_self_test(void);

/* Phase 4: WORM sealing, signed Merkle root checkpoints & lossless backpressure */
void  audit_worm_seal(void);
bool  audit_is_worm_sealed(void);
int   audit_emit_checkpoint(yam_audit_checkpoint_t *out);
u32   audit_checkpoint_count(void);
bool  audit_checkpoint_get(u32 index, yam_audit_checkpoint_t *out);
usize audit_format_merkle_proc(char *buf, usize cap);
void  audit_set_backpressure_policy(u32 policy);

#endif
