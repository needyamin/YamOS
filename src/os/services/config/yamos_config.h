/* ============================================================================
 * YamKernel — Persistent System Configuration (/etc/yamos)
 *
 * Replaces the GUI-era /var/lib/yamos/system.pro profile. Everything here is
 * plain text on the persistent FAT32 volume, so it survives reboot and can be
 * read/written without any compositor:
 *
 *   /etc/yamos/hostname       single line, the machine name
 *   /etc/yamos/passwd         name:x:x:uid:gid:home:admin (scrubbed; no hashes)
 *   /etc/yamos/shadow         name:salt:argon2id_hash:totp:sshkey:must_change (authd only)
 *   /etc/yamos/services.conf  name=0|1   (autostart on next boot)
 *   /etc/yamos/net.conf       mode/address/gateway/dns for eth0
 *
 * : Password verification/derivation lives exclusively in the
 * Ring-3 authd service (Argon2id). The kernel-side SHA-256 verifier has been
 * retired; credential operations fail closed when authd is unavailable.
 * ============================================================================ */
#pragma once

#include <nexus/types.h>

#define YAM_CFG_DIR       "/etc/yamos"
#define YAM_CFG_HOSTNAME  "/etc/yamos/hostname"
#define YAM_CFG_PASSWD    "/etc/yamos/passwd"
#define YAM_CFG_SHADOW    "/etc/yamos/shadow"
#define YAM_CFG_SERVICES  "/etc/yamos/services.conf"
#define YAM_CFG_NET       "/etc/yamos/net.conf"
#define YAM_CFG_NODE      "/etc/yamos/node.conf"
#define YAM_CFG_TEST_SEED "/etc/yamos/test-seed"
#define YAM_CFG_SCHEMA_V1 "# schema=yamos.config/v1\n"

#define YAM_ACCOUNT_NAME_MAX 32
#define YAM_ACCOUNT_HOME_MAX 96

typedef struct {
    char name[YAM_ACCOUNT_NAME_MAX];
    char home[YAM_ACCOUNT_HOME_MAX];
    u32  uid;
    u32  gid;
    bool admin;
    bool must_change;
} yam_account_t;

/* ---- Hostname ---- */
bool yam_hostname_get(char *out, usize cap);
bool yam_hostname_set(const char *name);

/* ---- Accounts ----
 * All of these operate on the persistent passwd file. `verify` is the only
 * function that ever sees a clear-text password besides `set`. */
bool yam_accounts_exist(void);
bool yam_has_usable_admin(void);
bool yam_account_lookup(const char *user, yam_account_t *out);
bool yam_account_verify(const char *user, const char *password, yam_account_t *out);
bool yam_account_verify_totp(const char *user, const char *password, const char *totp_code, yam_account_t *out);
bool yam_account_set(const char *user, const char *password, bool admin);
bool yam_account_set_ex(const char *user, const char *password, bool admin, bool must_change);
bool yam_account_set_admin(const char *user, bool admin);
bool yam_account_set_totp(const char *user, const char *secret_hex);
/* verify a 6-digit code against a candidate TOTP secret without
 * persisting it (authd TOTP_VERIFY). Used by TOTP enrollment before TOTP_SET. */
bool yam_account_totp_verify(const char *user, const char *secret_hex, const char *code);
bool yam_account_totp_status(const char *user, bool *out_enabled, int *out_recovery_remaining);
bool yam_account_totp_gen_recovery(const char *user, char *out_csv, usize cap);
bool yam_account_set_sshkey(const char *user, const char *pubkey_hex);
bool yam_account_delete(const char *user);
int  yam_account_list(yam_account_t *out, int max);
u32  yam_account_next_uid(void);

/* ---- Service autostart policy ---- */
bool yam_service_cfg_enabled(const char *name, bool fallback);
bool yam_service_cfg_set(const char *name, bool enabled);

/* ---- Network configuration (eth0) ----
 * Addresses are stored in host byte order, exactly like net_interface_t, so
 * callers never have to convert. `mode` decides who owns the address at boot:
 * YAM_NET_DHCP lets the dhcpd service lease one, YAM_NET_STATIC applies the
 * stored address/gateway/dns directly. */
typedef enum { YAM_NET_DHCP = 0, YAM_NET_STATIC = 1 } yam_net_mode_t;

typedef struct {
    yam_net_mode_t mode;
    u32 ip;          /* host byte order */
    u8  prefix;      /* 0..32 */
    u32 gateway;
    u32 dns;
} yam_net_cfg_t;

/* Loads net.conf. Returns false when the file is absent or unparsable, in
 * which case the caller should fall back to DHCP. */
bool yam_net_cfg_load(yam_net_cfg_t *out);
bool yam_net_cfg_save(const yam_net_cfg_t *cfg);

/* ---- Node identity configuration (/etc/yamos/node.conf) ---- */
typedef struct {
    char node_id[64];
    char cluster_domain[96];
    char role[32];
} yam_node_cfg_t;

bool yam_node_cfg_load(yam_node_cfg_t *out);
bool yam_node_cfg_save(const yam_node_cfg_t *cfg);
bool yam_cfg_valid_schema(const char *buf, usize len);
