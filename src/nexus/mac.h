/* ============================================================================
 * YamKernel — YamGraph Mandatory Access Control (MAC) Engine
 * Bell-LaPadula confidentiality (NRU/NWD + 64-bit compartment categories),
 * Biba integrity (NRD/NWU), default-deny compartment table, audit vs enforcing
 * modes, and Ed25519-signed versioned policy bundles.
 * ============================================================================ */
#ifndef _NEXUS_MAC_H
#define _NEXUS_MAC_H

#include <nexus/types.h>

#define YAM_MAC_MODE_OFF        0u
#define YAM_MAC_MODE_AUDIT      1u
#define YAM_MAC_MODE_ENFORCING  2u

#define YAM_MAC_LVL_UNCLASS     0u
#define YAM_MAC_LVL_RESTRICTED  1u
#define YAM_MAC_LVL_CONFID      2u
#define YAM_MAC_LVL_SECRET      3u
#define YAM_MAC_LVL_TOP_SECRET  4u

#define YAM_MAC_INT_UNTRUSTED   0u
#define YAM_MAC_INT_LOW         1u
#define YAM_MAC_INT_MEDIUM      2u
#define YAM_MAC_INT_HIGH        3u
#define YAM_MAC_INT_KERNEL      4u

#define YAM_MAC_FLAG_DEFAULT_DENY 0x0001u
#define YAM_MAC_MAX_OBJ_RULES     32u
#define YAM_MAC_PATH_MAX          64u
#define YAM_MAC_ALL_CATS          0xFFFFFFFFFFFFFFFFULL

typedef struct {
    u8  level;
    u8  integrity;
    u16 flags;
    u64 categories;
} yam_mac_label_t;

typedef struct {
    char            prefix[YAM_MAC_PATH_MAX];
    yam_mac_label_t label;
    u8              valid;
    u8              _pad[7];
} yam_mac_obj_rule_t;

typedef struct {
    u32 mode;
    u32 policy_version;
    u32 rule_count;
    u32 _pad;
    u64 checks;
    u64 audit_denies;
    u64 enforce_denies;
    u64 bundle_rejects;
} yam_mac_status_t;

struct task;

void mac_init(void);
u32  mac_get_mode(void);
int  mac_set_mode(u32 mode);
u32  mac_get_policy_version(void);
void mac_get_status(yam_mac_status_t *out);
void mac_default_system_label(yam_mac_label_t *out);
int  mac_set_obj_rule(const char *prefix, const yam_mac_label_t *label);
int  mac_check_label(const yam_mac_label_t *subj, const yam_mac_label_t *obj, bool is_write);
int  mac_check_access(const struct task *t, const char *abs_path, bool is_write);
int  mac_load_signed_policy(const u8 *bundle, usize len);
usize mac_format_proc(char *buf, usize cap);
int  mac_self_test(void);

#endif /* _NEXUS_MAC_H */
