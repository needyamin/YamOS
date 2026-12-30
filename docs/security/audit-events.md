# YamOS 1.1 — Audit Event Schema

Phase 0 (P0-6). The audit log is the only record of who enabled the tunnel, what the
updater verified, and which connector request was served. This file fixes the schema
and the required event names before those features exist.

## 1. Storage &amp; chain

- API: `audit_log(event, pid, uid, detail)` (`src/security/audit.h`), written to
  `/var/log/audit.yamlog` (persistent YamFS) and mirrored to the kernel log ring.
- Each record carries a SHA-256 hash over the previous record's hash plus the current
  record fields, forming an append-only chain. `yaudit verify --json` re-walks the chain
  and reports the first broken sequence number.
- Records are never rewritten or deleted by services. Rotation keeps the chain head so
  verification continues across segments.
- `detail` is a short free-text/`key=value` string. **No secret material** (passwords,
  tokens, keys, cookies, `APP_KEY`) may ever appear in it.

## 2. Record fields

| Field | Type | Meaning |
| --- | --- | --- |
| `seq` | u64 | monotonic record number |
| `ts_ms` | u64 | monotonic milliseconds since boot |
| `event` | string | `UPPER_SNAKE` event name (tables below) |
| `pid` | u64 | acting task id (0 when kernel-initiated) |
| `uid` | u32 | acting uid |
| `detail` | string | short context, `key=value` pairs, no secrets |
| `prev_hash` | hex | previous record hash |
| `hash` | hex | SHA-256(prev_hash ‖ record) |

## 3. Event naming

`<DOMAIN>_<ACTION>[_<OUTCOME>]`, where domain is one of `ADMIN`, `AUTH`, `CAP`,
`SECCOMP`, `UPDATE`, `TUNNEL`, `GUEST`, `CONNECTOR`, `KEY`. Outcome suffixes are
`_FAIL`, `_DENY`, `_OK` only when the plain event name would be ambiguous.

## 4. Events already emitted (1.0.0-LTS)

| Event | When | Source |
| --- | --- | --- |
| `ADMIN_SETUP` | first-run admin account created | `admin_api.c` |
| `ADMIN_LOGIN` / `ADMIN_LOGIN_FAIL` / `ADMIN_LOGIN_DENY` | login outcomes | `admin_api.c` |
| `ADMIN_LOCKOUT` | 5 consecutive failures → 30 s lockout | `admin_api.c` |
| `ADMIN_CSRF_DENY` / `ADMIN_ORIGIN_DENY` / `ADMIN_SID_IP_MISMATCH` | session/CSRF/Origin violations | `admin_api.c` |
| `ADMIN_LOGOUT` | session destroyed | `admin_api.c` |
| `ADMIN_REAUTH_OK` / `ADMIN_REAUTH_DENY` | re-authentication for a mutating connector action (Docker start/stop) succeeded / failed or was missing | `admin_api.c` (action name only, never the password/TOTP) |
| `ADMIN_CONTAINER_ACTION` | admin-triggered Docker container start/stop after re-auth | `admin_api.c` (action, exit code) |
| `SECCOMP_PROFILE` / `SECCOMP_DENY` / `SECCOMP_KILL` / `SECCOMP_AUDIT` / `SECCOMP_SEAL` | sandbox policy applied / enforced | `seccomp.c` |
| `CAP_DENY` / `AUTH_DENY` | capability or root-uid check failed | `syscall.c` |
| `KEYRING_*` | key rotation / revocation / volume key drill | `keyring.c` |

## 5. Required events for 1.1

### Guest (Phase 2, `yamguestd`)

| Event | When | `detail` fields |
| --- | --- | --- |
| `GUEST_AGENT_START` | daemon starts, backdoor version detected | `backdoor=0x…` |
| `GUESTINFO_SET` | a `guestinfo.*` value is published | `key=…` (value only if non-secret: ip/hostname/version) |
| `GUEST_SHUTDOWN_REQ` | hypervisor requests shutdown/reboot | `action=shutdown\|reboot` |
| `GUEST_TIMESYNC` | clock stepped from host time | `delta_ms=…` |

### Update pipeline (Phases 1/4, `spid3rwebd`)

| Event | When | `detail` fields |
| --- | --- | --- |
| `UPDATE_CHECK` | timer poll or `ypkg3 update-verify` succeeded | `latest=<sha7> installed=<sha7> newer=0\|1` |
| `UPDATE_VERIFY_FAIL` | signature / hash / freshness / unknown or revoked key rejected | `reason=sig\|hash\|stale\|key\|manifest\|unsupported` |
| `UPDATE_STAGE` | verified commit staged into a YamFS snapshot | `rev=<sha7> snapshot=<name>` |
| `UPDATE_BUILD_FAIL` | build or migration failed before switch | `rev=<sha7> stage=build\|migrate` |
| `UPDATE_HEALTH_FAIL` | new generation failed `/health` | `rev=<sha7> attempt=<n>` |
| `UPDATE_SWITCH` | traffic moved to new generation | `from=<sha7> to=<sha7>` |
| `UPDATE_ROLLBACK` | previous snapshot restored | `to=<sha7> reason=…` |
| `UPDATE_AUTO_TOGGLE` | auto-update enabled/disabled | `enabled=0\|1` |

### Tunnel &amp; connectors (Phase 5, `yamtunnel`)

| Event | When | `detail` fields |
| --- | --- | --- |
| `TUNNEL_KEYGEN` | WireGuard static keypair generated at `0600` | `path=… mode=0600` (never key bytes) |
| `TUNNEL_ENABLE` / `TUNNEL_DISABLE` | admin toggles the tunnel | `mode=… outbound_only=… listener_physical_nic=0` / `wg0_down=1` |
| `TUNNEL_ENABLE_FAIL` | `wg0` configuration failed | `reason=wg_config rc=…` |
| `TUNNEL_SELFTEST` | kernel + loopback WireGuard handshake test | `wg_loopback=pass\|fail kernel_mask=…` |
| `TUNNEL_PEER_ADD` / `TUNNEL_PEER_REVOKE` | peer registered or removed | `name=<device>` |
| `TUNNEL_ENROLL_ISSUE` / `TUNNEL_ENROLL_REDEEM` / `TUNNEL_ENROLL_FAIL` | one-time token lifecycle | `name=<device>` / `reason=expired\|used\|unknown\|device\|malformed` (never token) |
| `TUNNEL_KILLSWITCH` | egress kill-switch armed/released and hard rules applied | `armed=0\|1 metadata_blocked=1` |
| `TUNNEL_LOGIN` / `TUNNEL_LOGOUT` | tunnel admin login (via httpd Argon2id+TOTP) / logout | `user=<name>` |
| `TUNNEL_RECOVER` | console recovery path used | `via=console killswitch=off listener=stopped` |
| `TUNNEL_GATEWAY_AUTH_DENY` / `TUNNEL_GATEWAY_AUTH_FAIL` | unauthenticated / bad login attempt | `path=…` or `user=…` (never password) |
| `TUNNEL_GATEWAY_CSRF_DENY` / `TUNNEL_GATEWAY_ORIGIN_DENY` / `TUNNEL_GATEWAY_HOST_DENY` | CSRF, Origin or Host header check failed | `path=…` / `origin=…` / `host=…` |
| `TUNNEL_GATEWAY_ROUTE_DENY` | method or route outside gateway allowlist | `path=…` or `reason=method` |
| `TUNNEL_GATEWAY_RATELIMIT` | rate or connection-cap limit hit | `bucket=…` or `reason=conn_cap` |
| `TUNNEL_GATEWAY_HEADER_LIMIT` | oversized header block or header count | `reason=header_bytes\|header_count` |
| `TUNNEL_GATEWAY_TIMEOUT` | connection deadline exceeded (slowloris) | `reason=slowloris age_ms=…` |
| `TUNNEL_GATEWAY_TLS_VERSION` / `TUNNEL_GATEWAY_DENY` | non-TLS1.3 negotiated or wildcard bind refused | `version=…` / `reason=wildcard_bind_refused` |
| `CONNECTOR_DENY` | connector request outside allowlist | `kind=docker id=… method=… reason=…` |
| `CONNECTOR_SSRF_DENY` | connector targeted metadata / link-local | `kind=… host=…` |
| `CONNECTOR_TLS_PIN_FAIL` | Docker TLS leaf certificate SHA-256 pin mismatch | `host=… port=…` |
| `CONNECTOR_ONBOARD` / `CONNECTOR_ONBOARD_FAIL` / `CONNECTOR_ONBOARD_DENY` | host onboarding saved / connection test failed / invalid input | `kind=… id=… mode=0600` (never token secret) |
| `CONNECTOR_REMOVE` | host onboarding removed | `id=…` |
| `ADMIN_TUNNEL_ACTION` / `ADMIN_TUNNEL_ENROLL` / `ADMIN_TUNNEL_REVOKE` / `ADMIN_TUNNEL_HOST_ADD` | admin API tunnel actions | `op` / `name` / `kind` (never token or secret) |

Secrets (`token_secret`, WG private key, session `sid`) and one-time plaintext
enrollment tokens are never written to the audit log.

### Onboarding (Phase 3)

| Event | When | `detail` fields |
| --- | --- | --- |
| `ONBOARD_STEP` | checklist step marked complete | `step=<id>` |
| `ONBOARD_DISMISS` / `ONBOARD_REOPEN` | checklist dismissed or reopened | admin user |
| `ONBOARD_SKIP` / `ONBOARD_RESUME` / `ONBOARD_FINISH` | wizard skipped, resumed or finished | admin user |
| `ONBOARD_PASSWORD` | admin password updated from onboarding | `user=<name>` (never the password) |
| `ONBOARD_TOTP_BEGIN` / `ONBOARD_TOTP` / `ONBOARD_TOTP_FAIL` | TOTP enrollment started / confirmed / rejected | `user=<name>` (never the secret or code) |
| `ONBOARD_TIMEZONE` | timezone preference stored | `timezone=<name> offset_min=<n>` |
| `ONBOARD_SPID3RWEB` | Spid3rWeb opt-in config written | `enabled=0\|1 listener=0` |
| `ONBOARD_TUNNEL` | remote tunnel opt-in config written | `enabled=0\|1 listener=0` |
| `ONBOARD_CONNECTOR` | Docker walkthrough saved | `kind endpoint=… listener=0` |
| `SPID3RWEB_SECRET` | one-time `APP_KEY` generated | `path=/etc/yamos/spid3rweb.env masked=true` |
| `SPID3RWEB_CHECK_FAIL` / `SPID3RWEB_VERIFY_FAIL` | manifest fetch or Ed25519 / SHA-256 verification refused | `reason=sig\|hash\|stale\|key\|manifest\|tarball_fetch\|tarball_write code=<n>` |
| `SPID3RWEB_PIN_REFUSE` | manifest commit does not match channel pin | `channel=stable\|security pin=<7> manifest=<7>` |
| `SPID3RWEB_STAGE` / `SPID3RWEB_BUILD` / `SPID3RWEB_MIGRATE` | signed source staged, built, migrated | `rev=<name> files=<n> snapshot=<name> mode=<aot\|bundle\|source>` |
| `SPID3RWEB_HEALTH_FAIL` | new generation failed `/api/health` | `rev=<name> url=<local> tries=<n>` |
| `SPID3RWEB_SWITCH` | zero-downtime upstream generation swap | `rev=<name> upstream=<addr> reload=scm_rights` |
| `SPID3RWEB_PRUNE` | old revision removed | `removed=<name>` |
| `SPID3RWEB_ROLLBACK` | YamFS snapshot restored and upstream repointed | `reason=<one line> rev=<name> snapshot=<name> restored=<bool>` |
| `SPID3RWEB_ENABLE` / `SPID3RWEB_DISABLE` | yamd units installed/removed | `channel=<name> units=<paths>` |
| `ADMIN_SPID3RWEB_CONFIG` / `ADMIN_SPID3RWEB_CHECK` / `ADMIN_SPID3RWEB_UPDATE` / `ADMIN_SPID3RWEB_ROLLBACK` | admin Update Center actions | admin user, `ok\|rejected\|rolled_back\|failed` |

### Keys (Phases 1/4/5)

| Event | When | `detail` fields |
| --- | --- | --- |
| `KEY_GENERATED` | new key/token material created | `kind=wg\|app_key\|enroll` |
| `KEY_ROTATED` / `KEY_REVOKED` | rotation or revocation completed | `kind=… key_id=…` |
| `KEY_SEAL_SKIPPED` | TPM absent, key stored unsealed | `kind=…` |
| `KEY_ZEROIZED` | key wiped on lock/unmount | `kind=…` |

## 6. Query &amp; retention

- `/api/admin/audit` returns the tail (bounded `ADMIN_AUDIT_TAIL_MAX`) for the dashboard.
- `yaudit verify --json` verifies chain integrity; `yaudit tail` prints recent events.
- Retention: audit records outlive the events they describe; no service may truncate
  the log. Space pressure is handled by rotation with chain head preservation.
- CI: `make verify-security` asserts the chain self-test passes and that admin deny
  events appear in the log during the red-team run.

## 7. Enforcement in Phase 0

`scripts/probes/security/security_baseline_probe.py` checks that:

- this schema document exists and names every event the later phases must emit;
- `audit_log` remains the single write path (no raw writes to `/var/log/audit.yamlog`
  outside `src/security/audit.c`);
- admin deny paths in `admin_api.c` still call `audit_log(...)`.
