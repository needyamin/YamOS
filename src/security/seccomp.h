/* ============================================================================
 * YamKernel — Seccomp-lite per-task syscall sandbox (Phase 7 t3)
 *
 * A sealable, inherited syscall policy made of a 256-bit allow bitmap plus a
 * small rule table for ERRNO / KILL / AUDIT overrides. Once sealed the policy
 * can never be relaxed and is inherited across fork() and execve() (the
 * latter under no_new_privs).
 * ============================================================================ */
#ifndef _SECURITY_SECCOMP_H
#define _SECURITY_SECCOMP_H

#include <nexus/types.h>
#include "../kernel/api/syscall.h"

/* ABI constants and yam_seccomp_rule_t / yam_seccomp_info_t live in
 * src/kernel/api/syscall.h (YAM_PHASE7_SEC_ABI_DEFINED). */

typedef struct {
    u8  active;
    u8  sealed;
    u8  default_act;
    u8  no_new_privs;
    u16 rule_count;
    u16 _pad;
    u32 generation;
    u32 profile;
    u64 allow_bits[4]; /* 256-bit allow bitmap */
    yam_seccomp_rule_t rules[YAM_SECCOMP_MAX_RULES];
} task_seccomp_t;

struct task;
void seccomp_init(void);
int  seccomp_set_rules(const yam_seccomp_rule_t *rules, u32 count, u32 default_act, u32 flags);
int  seccomp_apply_profile(u32 profile_id, u32 flags);
/* Apply a sealed service profile to a specific task (used by sched_spawn to
 * confine freshly spawned service images before they become runnable). */
int  seccomp_apply_profile_to(struct task *t, u32 profile_id, u32 flags);
int  seccomp_seal(void);
int  seccomp_set_no_new_privs(void);
void seccomp_get_info(yam_seccomp_info_t *out);
u32  seccomp_profile_for_service(const char *name);
const char *seccomp_profile_name(u32 profile_id);

/* Returns 0 to allow the call; a negative errno to fail it. For KILL rules the
 * current task's pending_kill flag is raised (the syscall exit path reaps it). */
i64  seccomp_check_syscall(u64 nr);
void seccomp_self_test(void);

#endif /* _SECURITY_SECCOMP_H */
