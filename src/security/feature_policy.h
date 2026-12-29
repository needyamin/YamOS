/* ============================================================================
 * YamOS — Kernel-Enforced Feature & Developer Tool Policy (/etc/yamos/features.conf)
 *
 * Every ON/OFF switch exposed in /admin/features is enforced directly in Ring-0
 * (ELF spawn/exec gate + SYS_NET_CTL DNS gate + PAL subcommand gates).
 * Default policy on fresh install is Production Lockdown: local utilities stay
 * enabled; outbound developer/network tools start disabled until explicitly
 * enabled by an authenticated administrator.
 * ============================================================================ */
#ifndef _SECURITY_FEATURE_POLICY_H
#define _SECURITY_FEATURE_POLICY_H

#include <nexus/types.h>

#define YAM_CFG_FEATURES "/etc/yamos/features.conf"

typedef enum {
    YAM_FEAT_DEV_GIT         = 0,
    YAM_FEAT_DEV_SSH_CLIENT  = 1,
    YAM_FEAT_DEV_SFTP_SCP    = 2,
    YAM_FEAT_DEV_HTTP_CLIENT = 3,
    YAM_FEAT_DEV_ARCHIVE     = 4,
    YAM_FEAT_DEV_EDITOR      = 5,
    YAM_FEAT_DEV_COREUTILS   = 6,
    YAM_FEAT_DEV_DNS_LOOKUP  = 7,
    YAM_FEAT_DEV_SSH_PTY     = 8,
    YAM_FEAT_COUNT           = 9
} yam_feature_id_t;

typedef struct {
    yam_feature_id_t id;
    const char *key;
    const char *label;
    const char *category;
    const char *binaries;
    bool default_on;
    bool outbound_risk;
} yam_feature_info_t;

void feature_policy_init(void);
bool feature_policy_is_enabled(yam_feature_id_t id);
u64  feature_policy_get_mask(void);
u64  feature_policy_denied_count(yam_feature_id_t id);
const yam_feature_info_t *feature_policy_info(yam_feature_id_t id);
const char *feature_policy_preset_name(void);

int  feature_policy_set(const char *key, bool enabled, u64 actor_pid, u32 actor_uid);
int  feature_policy_apply_preset(const char *preset, u64 actor_pid, u32 actor_uid);

/* Returns true if ELF execution is permitted by policy; false logs audit + increments denied counter. */
bool feature_policy_check_elf_path(const char *path, u64 pid, u32 uid);

#endif /* _SECURITY_FEATURE_POLICY_H */
