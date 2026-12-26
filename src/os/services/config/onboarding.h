/* ============================================================================
 * YamOS 1.1 Phase 3 — first-run onboarding state (shared by /admin and the
 * console `wizard` command).
 *
 * Single plain-text state file: /etc/yamos/onboarding.conf. Both front-ends
 * read and write the same keys so a wizard started on the console can be
 * resumed in /admin (and vice versa). Every flag is a completion record; the
 * checklist is derived from these flags plus the real install-time config
 * files (spid3rweb.toml / yamtunnel.toml).
 *
 * Safety: opt-in switches only persist configuration. Nothing in this module
 * starts a service or opens a listener.
 * ============================================================================ */
#pragma once

#include <nexus/types.h>

#define YAM_ONBOARD_CONF      "/etc/yamos/onboarding.conf"
#define YAM_ONBOARD_TZ_FILE   "/etc/yamos/timezone"
#define YAM_ONBOARD_SPID3RWEB "/etc/yamos/spid3rweb.toml"
#define YAM_ONBOARD_TUNNEL    "/etc/yamos/yamtunnel.toml"
#define YAM_ONBOARD_CONNECTORS "/etc/yamos/connectors.conf"

#define YAM_ONBOARD_STEPS   6
#define YAM_WIZARD_STEPS    5

typedef struct {
    bool dismissed;
    bool wizard_skipped;
    bool wizard_completed;
    int  wizard_step;          /* 0 .. YAM_WIZARD_STEPS-1 */
    bool hostname_done;
    bool password_done;
    bool totp_done;
    bool timezone_done;
    bool spid3rweb_done;
    bool docker_done;
    bool tunnel_enabled;
    char timezone[48];
    char docker_endpoint[160];
} yam_onboarding_t;

void yam_onboarding_defaults(yam_onboarding_t *s);
bool yam_onboarding_load(yam_onboarding_t *s);
bool yam_onboarding_save(const yam_onboarding_t *s);

/* Timezone allowlist (IANA name + UTC offset in minutes). Returns the
 * canonical name pointer or NULL when the name is not in the allowlist. */
const char *yam_onboarding_tz_name(const char *tz, int *offset_min);
bool yam_onboarding_write_timezone(const char *tz);

/* Opt-in config writers (config only; never starts a daemon/listener). */
bool yam_onboarding_spid3rweb_set(bool enabled);
bool yam_onboarding_tunnel_set(bool enabled);
bool yam_onboarding_spid3rweb_enabled(void);
bool yam_onboarding_tunnel_enabled(void);
bool yam_onboarding_write_connectors(const char *docker_endpoint);

/* CSPRNG hex + RFC 4648 base32 (for otpauth:// URIs). */
void yam_onboarding_random_hex(char *out, usize nbytes);
void yam_onboarding_base32_from_hex(const char *hex, char *out, usize cap);

/* Checklist metadata. */
const char *yam_onboarding_step_id(int index);          /* NULL past end */
const char *yam_onboarding_step_title(const char *id);
const char *yam_onboarding_step_desc(const char *id);
const char *yam_onboarding_step_href(const char *id);
bool yam_onboarding_step_valid(const char *id);
bool yam_onboarding_step_done(const yam_onboarding_t *s, const char *id);

/* Guided wizard step id: hostname, password, totp, timezone, options. */
const char *yam_onboarding_wizard_id(int index);
