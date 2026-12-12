/* ============================================================================
 * YamKernel — Persistent System Configuration (/etc/yamos)
 *
 * Replaces the GUI-era /var/lib/yamos/system.pro profile. Everything here is
 * plain text on the persistent FAT32 volume, so it survives reboot and can be
 * read/written without any compositor:
 *
 *   /etc/yamos/hostname       single line, the machine name
 *   /etc/yamos/passwd         name:salt:hash:uid:gid:home:admin
 *   /etc/yamos/services.conf  name=0|1   (autostart on next boot)
 *
 * Passwords are never stored in clear text: each record keeps an 8-byte random
 * salt and SHA-256(salt||password) stretched over YAM_PASS_ITER rounds.
 * ============================================================================ */
#pragma once

#include <nexus/types.h>

#define YAM_CFG_DIR       "/etc/yamos"
#define YAM_CFG_HOSTNAME  "/etc/yamos/hostname"
#define YAM_CFG_PASSWD    "/etc/yamos/passwd"
#define YAM_CFG_SERVICES  "/etc/yamos/services.conf"

#define YAM_PASS_SALT_LEN 8
#define YAM_PASS_HASH_LEN 32
#define YAM_PASS_ITER     4096
#define YAM_ACCOUNT_NAME_MAX 32
#define YAM_ACCOUNT_HOME_MAX 96

typedef struct {
    char name[YAM_ACCOUNT_NAME_MAX];
    char home[YAM_ACCOUNT_HOME_MAX];
    u32  uid;
    u32  gid;
    bool admin;
} yam_account_t;

/* ---- Hostname ---- */
bool yam_hostname_get(char *out, usize cap);
bool yam_hostname_set(const char *name);

/* ---- Accounts ----
 * All of these operate on the persistent passwd file. `verify` is the only
 * function that ever sees a clear-text password besides `set`. */
bool yam_accounts_exist(void);
bool yam_account_lookup(const char *user, yam_account_t *out);
bool yam_account_verify(const char *user, const char *password, yam_account_t *out);
bool yam_account_set(const char *user, const char *password, bool admin);
bool yam_account_delete(const char *user);
int  yam_account_list(yam_account_t *out, int max);
u32  yam_account_next_uid(void);

/* ---- Service autostart policy ---- */
bool yam_service_cfg_enabled(const char *name, bool fallback);
bool yam_service_cfg_set(const char *name, bool enabled);
