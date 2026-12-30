# spid3r_web Signed Updates — Manifest, Trust Store &amp; Verification

Phase 1 of the YamOS 1.1 plan. This is the contract the updater (Phase 4,
`spid3rwebd`) and the installer rely on: an update is only real if it carries a
valid Ed25519 signature from a pinned maintainer key over the canonical manifest
bytes, the tarball matches the signed SHA-256, and the manifest is not older
than what is already installed. When anything does not check out, YamOS
**refuses** — it never guesses, never falls back to an unsigned tarball.

Related: [`security/threat-model-1.1.md`](security/threat-model-1.1.md) (T-01,
T-02, T-15), [`security/key-lifecycle.md`](security/key-lifecycle.md),
[`security/audit-events.md`](security/audit-events.md).

## 1. Artifacts

| Artifact | Where | Notes |
| --- | --- | --- |
| `spid3rweb-manifest.json` | GitHub release asset of `needyamin/spid3r_web` | flat JSON, signed (this document) |
| `spid3r_web-<version>.tar.gz` | GitHub release asset | source tarball; `tarball_sha256` in manifest |
| Trust anchor | compiled into `src/security/update_verify.c` | public key only, mirrored in `vendor.lock.json` |
| Extra trust keys | `/etc/yamos/trust/spid3rweb-ed25519.pub` | optional, 0644, public keys + revocations |
| Lockfile | `vendor.lock.json` → `update_trust` | pins manifest URL, key id, pubkey hash; checked by CI |

## 2. Manifest schema (`spid3rweb-manifest.json`)

```json
{
  "schema": 1,
  "name": "spid3r_web",
  "version": "1.2.0",
  "commit": "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
  "tarball_url": "https://github.com/needyamin/spid3r_web/releases/download/v1.2.0/spid3r_web-1.2.0.tar.gz",
  "tarball_sha256": "64 lowercase hex chars",
  "min_yamos": "1.1.0",
  "migration": "php artisan migrate --force",
  "published_at": 1798000000,
  "key_id": "0x53505742",
  "alg": "ed25519",
  "sig": "128 lowercase hex chars"
}
```

| Field | Rule |
| --- | --- |
| `schema` | must be `1` |
| `name` | must be `spid3r_web` |
| `version` | dotted numeric `MAJOR[.MINOR[.PATCH]]`, compared numerically |
| `commit` | 40 lowercase hex chars, the tagged commit SHA of `spid3r_web` |
| `tarball_url` | must start with `https://`, printable ASCII, no spaces (max 255) |
| `tarball_sha256` | 64 lowercase hex chars of the tarball bytes |
| `min_yamos` | dotted numeric; manifest is refused if the running YamOS is older |
| `migration` | optional one-line hint (may be `""`), printable ASCII, max 127 chars |
| `published_at` | unix seconds, must be `> 0` |
| `key_id` | `"0x"` + 8 lowercase hex digits (or a JSON integer) |
| `alg` | must be `ed25519` |
| `sig` | 128 lowercase hex chars = Ed25519 signature over §3 canonical bytes |

Parsing is strict: unknown fields are ignored, but duplicate keys, nested
objects/arrays, escape sequences, control characters, wrong value types and
trailing garbage are all rejected as `manifest`.

## 3. Canonical signing bytes

The signature is computed over this exact UTF-8 byte string (LF line endings,
fixed field order, trailing LF). No JSON canonicalisation ambiguity:

```
SPID3RWEB-UPDATE-V1
name=<name>
version=<version>
commit=<commit>
tarball_url=<tarball_url>
tarball_sha256=<tarball_sha256>
min_yamos=<min_yamos>
migration=<migration>
published_at=<published_at decimal>
key_id=0x<8 lowercase hex digits>
```

The same bytes are built by `src/security/update_verify.c`
(`upd_build_canonical`) and `scripts/signing/spid3rweb_manifest.py` (`canonical_bytes`).
A 1-byte change to any signed field or to the signature itself must fail with
`YAM_UPDATE_ERR_SIG`.

## 4. Trust store &amp; key lifecycle

- **Pinned maintainer key**: key id `0x53505742` (`YAM_UPDATE_KEYID_SPID3RWEB`,
  "SPWB"), public key bytes `164cde3efee9b183f93e93ff2bd8656943b751ad7184bf80f1aed2264fec0a4c`
  (the same Ed25519 root of trust as the YamOS release keyring; the private
  half never lives in the repository).
- **Build override**: `scripts/signing/ensure_signing_keys.py` emits
  `YAMOS_BUILD_SPID3RWEB_ED25519_PUBKEY` / `YAMOS_BUILD_SPID3RWEB_KEYID` in
  `build/keys/yamos_build_keys.h` so dev/release builds verify against the
  active build key, exactly like `keyring.c`.
- **Rotation** (same model as `src/security/keyring.c`): add the new key id
  first, then revoke the old id (`yam_update_trust_rotate`). Both keys verify
  during the overlap window; the old id is permanently on the revocation list
  and can never be re-added.
- **Revocation**: `yam_update_trust_revoke(key_id)` rejects signatures from that
  id with `YAM_UPDATE_ERR_REVOKED`.
- **Trust file** `/etc/yamos/trust/spid3rweb-ed25519.pub` (0644, public only):

  ```
  # YamOS update trust store
  key_id=0x53505743 name=spid3rweb-next pub=<64 hex>
  revoked=0x53505742
  ```

  A trust file may restate the built-in anchor but **cannot replace its bytes**
  — a different key claiming `0x53505742` is rejected.
- **Losing the trust ring** means updates fail closed until an administrator
  installs a valid public key; there is no unsigned path.

## 5. Verification flow &amp; typed errors

`ypkg3 update-verify` fetches the manifest (`https://` via TLS 1.3 through
`yamos_tls_cli_connect`, `http://` only for a local test mirror, or a plain
file path), then calls the Ring-3 PAL helper
`yam_pal_p10_update_verify_manifest()` → `yam_update_verify_manifest_json()`:

1. parse + validate every manifest field (§2);
2. look up `key_id` in the trust store (unknown → `key`, revoked → `revoked`);
3. verify the Ed25519 signature over §3 canonical bytes (`sig`);
4. refuse downgrade/replay: `version` lower than installed, or same version with
   a different commit (`stale`);
5. refuse if running YamOS `< min_yamos` (`unsupported`);
6. optionally verify the downloaded tarball SHA-256 with
   `yam_pal_p10_update_verify_tarball_file()` (`hash`).

| Code | `reason` | Audit `reason=` | Meaning |
| --- | --- | --- | --- |
| `0` | `ok` | — | manifest accepted |
| `-1` | `arg` | `manifest` | bad arguments / unreadable file |
| `-2` | `manifest` | `manifest` | malformed JSON, wrong schema/name/alg/url/hex, duplicate field |
| `-3` | `key` | `key` | unknown key id |
| `-4` | `revoked` | `key` | key id revoked |
| `-5` | `sig` | `sig` | signature mismatch / 1-byte tamper |
| `-6` | `hash` | `hash` | tarball SHA-256 mismatch |
| `-7` | `stale` | `stale` | replay/downgrade of older manifest |
| `-8` | `unsupported` | `unsupported` | running YamOS older than `min_yamos` |

Audit events (see [`security/audit-events.md`](security/audit-events.md)):

- rejection → `UPDATE_VERIFY_FAIL` with `reason=<sig|hash|stale|key|manifest|unsupported>`;
- acceptance → `UPDATE_CHECK` with `latest=<sha7> installed=<sha7> newer=1`.

CLI:

```sh
ypkg3 update-verify /path/or/https-url/spid3rweb-manifest.json \
    [--installed 1.1.0] [--installed-commit <40-hex>] [--yamos 1.1.0] \
    [--tarball spid3r_web-1.2.0.tar.gz]
# PASS → exit 0:  YPKG3 UPDATE PASS version=1.2.0 commit=a1b2c3d ...
# FAIL → exit 1:  YPKG3 UPDATE REJECT reason=sig code=-5
```

## 6. Upstream release contract (`needyamin/spid3r_web`)

Every tagged release (`v*`) of `spid3r_web` publishes exactly two release
assets built by a CI job on the repo:

1. `spid3r_web-<version>.tar.gz` — `git archive` of the tagged commit;
2. `spid3rweb-manifest.json` — generated and signed with
   `scripts/signing/spid3rweb_manifest.py sign` using the maintainer seed held in CI
   secrets (never in the repo), with `commit` = `$GITHUB_SHA` of the tag,
   `tarball_sha256` = SHA-256 of asset 1, `key_id` = the published maintainer
   key, and `tarball_url` pointing at the release asset over `https://`.

Example job step (in `spid3r_web`'s workflow):

```yaml
- name: Publish signed update manifest
  run: |
    python3 scripts/signing/spid3rweb_manifest.py sign \
      --seed-file "$SPID3RWEB_SIGNING_SEED_FILE" \
      --version "${GITHUB_REF_NAME#v}" \
      --commit "$GITHUB_SHA" \
      --tarball "dist/spid3r_web-${GITHUB_REF_NAME#v}.tar.gz" \
      --tarball-url "https://github.com/needyamin/spid3r_web/releases/download/${GITHUB_REF_NAME}/spid3r_web-${GITHUB_REF_NAME#v}.tar.gz" \
      --min-yamos 1.1.0 \
      --out dist/spid3rweb-manifest.json
    gh release upload "$GITHUB_REF_NAME" dist/spid3rweb-manifest.json
```

**Fallback when no signed manifest exists** (no release yet, asset missing,
CI failed): YamOS **refuses to update** and keeps the installed version. It
never derives a manifest from a branch head, never trusts a tarball without a
matching signed `tarball_sha256`, and never asks the user to "skip
verification". A manual local install is an explicit administrator action
outside the auto-update path.

## 7. CI &amp; verification

- `vendor.lock.json` → `update_trust` pins the manifest URL, `key_id`,
  `pinned_pubkey_hex` and `pinned_pubkey_sha256`. `tools/ci/verify_vendor_lock.py`
  (run by `make check-vendor-lock`) fails if the URL stops being HTTPS, the
  schema/algorithm changes, the hash mismatches, or the C anchor / key id drifts
  from the lockfile without an explicit lockfile update.
- `make verify-spid3rweb` (`scripts/probes/platform/spid3rweb_update_probe.py`) compiles
  `scripts/host/update_verify_host.c` against `src/security/update_verify.c` and
  runs the tamper suite: accept valid manifest + tarball; refuse 1-byte sig /
  commit / tarball tamper, wrong key, unknown key id, revoked key, truncated
  manifest, missing/duplicate fields, wrong name/alg/http URL, replay of an
  older signed manifest, same version with a different commit, `min_yamos` too
  new; rotation/revocation via trust file; local HTTP mirror serving good and
  tampered artifacts; lockfile mutation checks; static wiring of PAL helpers and
  `ypkg3 update-verify` audit events.
- The gate is a prerequisite of `make verify-p8` / `make verify-security`.

## 8. Phase 4 — `spid3rwebd` install &amp; always-current pipeline

`spid3rwebd` (`src/os/apps/spid3rwebd.matrix`) is a Ring-3 Spid3r service
running under `yamd` with the `YAM_PROFILE_UPDATER` capability profile and the
`YAM_SECCOMP_PROFILE_UPDATER` seccomp profile. It is **default-off**: the
installer and first-run wizard only write `/etc/yamos/spid3rweb.toml`; no
listener, timer, or daemon is started until an administrator enables it.

### State machine

`idle → check → verify → stage → build → migrate → health → switch → prune → installed`,
persisted at `/var/lib/spid3rweb/state.json` so a reboot mid-update resumes
safely. Each state transition is audited; any refusal leaves the installed
revision and `yamweb` upstream untouched.

| State | Action |
| --- | --- |
| `check` | Load `/etc/yamos/trust/spid3rweb-ed25519.pub`, fetch the signed manifest over HTTPS (`http://` is accepted only for loopback local mirrors), check the channel pin. |
| `verify` | `yam_pal_p10_update_verify_manifest()` (Ed25519 + freshness + `min_yamos`), then download the tarball and `yam_pal_p10_update_verify_tarball_file()` (SHA-256). |
| `stage` | `yamfsctl snapshot /mnt/yamfs spid3rweb-pre-<rev>` before extracting the ustar source bundle into `/mnt/yamfs/apps/spid3rweb/<rev>`. Unsafe paths (`..`, absolute, symlink) are refused. |
| `build` | Compile `<rev>/app.matrix` with the in-guest `/usr/bin/spid3r` toolchain when present (`--target x86_64-unknown-yamos --release`), otherwise stage the signed source bundle. |
| `migrate` | Generate `APP_KEY` once into `/etc/yamos/spid3rweb.env` (0600); run `spid3r magic key:generate` / `magic migrate` when the toolchain is present and apply `<rev>/migrations.sql`. |
| `health` | Spawn the new generation on a fresh loopback port (`9001`/`9002`) and poll `/api/health` until it answers `{"ok":true}`. A staged release can ship `health.json` (`{"healthy":false}`) as a readiness gate. |
| `switch` | Repoint `/etc/yamos/sites/*.toml` upstream and run `yamwebctl reload` — `yamweb.matrix` swaps worker generations via `SCM_RIGHTS` with zero downtime — then drain the old generation with a timeout. The signed pin moves only after health passes. |
| `prune` | Remove the staged tarball and revisions older than the last two. |

### Channels, pins, and secrets

- `channel=stable` (default) uses `stable_commit`; `channel=security` uses
  `security_commit`. An explicitly configured pin is a 40-hex commit SHA —
  never a floating branch — and a manifest whose commit differs is refused with
  `SPID3RWEB_PIN_REFUSE`. When no explicit pin is set, the channel advances to
  the newest signed manifest; the verified commit is recorded in
  `stable_last_verified` / `security_last_verified` only after the manifest
  verifies and the new generation passes `/api/health`.
- `APP_KEY` is generated once with `yamos_crypto_random_hex(32)` and stored in
  `/etc/yamos/spid3rweb.env` with mode `0600`. The daemon, admin API, and CLI
  always report `"app_key":"***"` and never include the value in logs or audit
  events.

### Units and control surface

`/bin/spid3rwebd enable` installs `50-spid3rweb.timer` (6 h interval + up to
10 min jitter via `yamd` `jitter_ms`) and `51-spid3rweb.service` (restart
backoff + 5-failure crash-loop quarantine) into `/etc/yamos/services/`.
`disable` removes both units.

- CLI: `yamwebctl spid3rweb status|check|update|rollback|enable|disable|secret`
- Admin API (session + CSRF + origin gated, audited):
  `GET /api/admin/apps/spid3rweb/status`,
  `POST /api/admin/apps/spid3rweb/{config,check,update,rollback}`
- Audited events: `SPID3RWEB_SECRET`, `SPID3RWEB_CHECK_FAIL`,
  `SPID3RWEB_VERIFY_FAIL`, `SPID3RWEB_PIN_REFUSE`, `SPID3RWEB_STAGE`,
  `SPID3RWEB_BUILD`, `SPID3RWEB_MIGRATE`, `SPID3RWEB_HEALTH_FAIL`,
  `SPID3RWEB_SWITCH`, `SPID3RWEB_PRUNE`, `SPID3RWEB_ROLLBACK`,
  `ADMIN_SPID3RWEB_*`.

### Update Center page (Phase 6)

`/admin/updates` (SPA route `/admin/updates`, nav **Update Center**) renders the
Spid3rWeb update state from `GET /api/admin/updates/status` (alias of
`/api/admin/apps/spid3rweb/status`, same CSRF/Origin/session gate):

- Installed version/commit/revision, channel, upstream, last check, last
  verified commit, pinned commit, update/rollback counters, masked `APP_KEY`
  (`"app_key":"***"` + `app_key_status` / `app_key_mode`).
- Latest signed manifest summary (`latest_version`, `latest_commit`,
  `latest_published_at`, `latest_migration`, `latest_checked_at`) recorded by
  `spid3rwebd check|update` in `state.json` (`last_manifest`).
- Bounded update/health history (`history`: last 12 `{ts,event,detail}` entries
  for `check`, `verify_failed`, `check_failed`, `health_failed`, `switch`,
  `rollback`) rendered as the changelog trail and health-history table.
- Actions: channel save, auto-update toggle (`enabled` → yamd timer units),
  **Check now**, **Update** and **Rollback** via
  `POST /api/admin/updates/{config,check,update,rollback}` (aliases of the
  existing `apps/spid3rweb/*` routes; update/rollback require confirmation in
  the UI). No listener is opened by any of these actions.

### QEMU verification

`scripts/probes/platform/spid3rweb_qemu_probe.py` (invoked by `make verify-spid3rweb`) boots
YamOS against a local HTTPS mirror signed with the active build anchor and
proves: install v1.0.0 → update v1.1.0 (`.tar.gz` via HTTP `302` redirect and
`Transfer-Encoding: chunked`) → HTTP `404` returns structured
`upstream_no_release_published` → offline signed `.tar.gz` bundle upload via
`POST /api/admin/updates/upload` (`upload-bundle` v1.1.1) → 1-byte signature
tamper refused with `code=-5` → signed unhealthy v1.2.0 fails `/api/health`
and automatically rolls back to v1.1.1, with audit lines for each stage.

### HTTP/1.1 streaming, `.tar.gz` extraction & offline bundles (v1.1)

- `yam_pal_p10_http_fetch_file()` checks HTTP status codes (requiring `200 OK`),
  follows up to 4 `301`/`302`/`307`/`308` redirects with SSRF checks on every
  hop and no HTTPS→HTTP downgrade, decodes `Transfer-Encoding: chunked` at the
  raw byte level, and streams binary downloads directly to disk.
- `yam_pal_p10_extract_archive()` decompresses RFC 1952 gzip / RFC 1951 DEFLATE
  (stored, fixed, and dynamic Huffman) with CRC32 + ISIZE checks and extracts
  POSIX `ustar` archives while rejecting absolute paths, `..`, backslashes,
  symlinks, hardlinks, FIFOs, and device nodes.
- When upstream `needyamin/spid3r_web` has no published release manifest
  (`ERR:http_404`), `spid3rwebd` sets `last_error = "upstream_no_release_published"`
  and `/admin/updates` guides admins to configure a custom signed mirror URL or
  upload an offline signed bundle verified by the same pinned Ed25519 trust store.

## Phase N6 — per-site release bindings, pre-migration DB snapshots & two-mode rollback

- `spid3rwebd status` includes `sites[]` applicability (`framework`, `custom`, `pinned`),
  `update_targets[]`, `prev_upstream` / `prev_revision` / `prev_version` / `prev_commit`.
- `POST /api/admin/sites/pin` sets a site's release policy (framework/custom/pinned, optional
  40-hex commit pin) in the site manifest and `/etc/yamos/release-pins/<site_id>.toml`.
- Updates write `/var/lib/yamos/update-targets.txt` with framework site IDs only; custom and
  pinned site manifests are never repointed.
- Before `migrate`, `spid3rwebd` snapshots each framework target database via
  `yamdbctl db backup` into `/var/lib/yamos/update-db-backups/<tag>/` and records them in
  `state.db_backups`.
- `POST /api/admin/updates/rollback` defaults to legacy code-only rollback; `mode=code_and_db`
  requires elevation (`updates.rollback_db`), a `updates.rollback` plan (`ROLLBACK CODE+DB`)
  and matching `plan_hash`/`confirm_text`; it restores only the recorded target DB snapshots,
  repoints framework sites to the previous generation port and respawns the previous backend.
  Without a pre-update snapshot the plan returns `409 no_pre_update_snapshot`.
