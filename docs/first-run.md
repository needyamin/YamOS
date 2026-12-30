# First-run experience (YamOS 1.1, Phase 3)

The path from "insert ISO" to "I'm in the dashboard" is three surfaces sharing
one state file:

1. **Installer** (`/bin/yaminstall`) — step-based TUI and answer-file front-ends
   over the same install engine.
2. **Console wizard** (`wizard` in the kernel shell) — first-boot guided setup.
3. **`/admin` Getting Started page** — onboarding checklist + guided wizard,
   server-persisted, skippable and resumable.

All three write configuration only. No first-run surface starts a service or
opens a network listener.

## 1. Installer TUI (`yaminstall --tui`)

A keyboard-only, 80×24-safe wizard with a branded header and a six-step rail:

```
  [1 Disk] > [2 Network] > [3 Admin] > [4 Options] > [5 Review] > [6 Install]
```

| Step | Fields | Live validation |
| --- | --- | --- |
| 1 Disk | disk selector (writable, ≥128 MiB, 512-byte sectors) | readable error naming the disk |
| 2 Network | mode (dhcp/static), address CIDR, gateway, DNS | IPv4/CIDR syntax, static requires an address |
| 3 Admin | hostname, admin user, password, confirm password | token charset/length, min 8 chars, match |
| 4 Options | encrypt (default **yes**), volume passphrase + confirm, web/db/ops profiles, Spid3rWeb (default **yes**), remote tunnel (default **off**) | passphrase min 8 + match when encryption is on |
| 5 Review | summary of every choice | first invalid step jumps back with the reason |
| 6 Install | runs the shared install engine | prints `INSTALL PASS ...` |

Keys: **Up/Down** move between fields, **Left/Right** change toggles, **Enter**
selects/advances, **Space** toggles, **Tab** validates and moves to the next
step, **Esc** goes back one step, typing edits text fields. Every screen prints
a validation line (`OK ...` or `! <reason>`) and stays within 80 columns × 24
rows (ASCII only, state is never colour-only).

### Answer-file parity

`--answer <file>` / `--print-plan <file>` accept the same plan the TUI edits:

| Key | Default | Notes |
| --- | --- | --- |
| `encrypt` | `yes` | `yes` requires `volume_passphrase` (≥ 8 chars) |
| `volume_passphrase` | – | required when encryption is on |
| `spid3rweb` | `yes` | opt-in "Install Spid3rWeb" (config only) |
| `remote_tunnel` | `no` | opt-in remote tunnel (config only, default off) |

The installer persists:

- `/etc/yamos/install.conf` — layout, hostname, network, profiles, `encrypt=`,
  `spid3rweb=`, `remote_tunnel=`.
- `/etc/yamos/spid3rweb.toml` — `enabled=1|0`, `channel=stable`,
  `install_from_source=1|0`.
- `/etc/yamos/yamtunnel.toml` — `enabled=0|1`, `mode=outbound` (default 0).

`services.conf` is written explicitly for every switchable service and never
contains `spid3rwebd` or `yamtunnel`; a fresh install therefore adds no inbound
port. `spid3rwebd` (Phase 4) and `yamtunnel` (Phase 5) start only when the admin
enables them.

### Encryption on by default

Encrypted volumes use the ChaCha20-Poly1305 volume-crypto path with a key
derived from the passphrase and the block device name. Because the key is not
persisted, boot asks for the passphrase before mounting an encrypted GPT
`YAMOS-YAMFS` partition:

```
[VFS] encrypted volume on vd0: enter passphrase:
[VFS] encrypted volume on vd0 unlocked
```

Three wrong passphrases cause the partition to be skipped — the installer/boot
path never formats a volume after a failed unlock, so data is not destroyed. A
partition with no input for 3 seconds keeps the legacy "format if blank"
behaviour.

**Caveat:** the pre-scheduler unlock prompt polls COM1 directly, so it works on
serial/headless consoles (QEMU `-serial`, VMware serial, serial-over-LAN). A
framebuffer-only local keyboard is not serviced at that boot stage yet — see
`known-issues.md`.

## 2. Console wizard (`wizard`)

Available on the kernel console (login as admin when accounts already exist):

```
wizard            start or resume the guided wizard
wizard status     show checklist progress and state
wizard reset      restart the guided wizard (checklist flags kept)
wizard restart    start over even if completed
```

Steps: **1/5 Hostname**, **2/5 Admin password** (echo-off, confirm),
**3/5 TOTP enrollment** (prints a hex secret + `otpauth://` URI, verifies a
6-digit code through authd before storing), **4/5 Timezone** (allowlisted IANA
names), **5/5 Spid3rWeb + remote tunnel** (Spid3rWeb defaults yes, tunnel
defaults no).

Every prompt accepts `skip` to skip a step and `q` to save and exit; re-running
`wizard` resumes at the saved step (`[WIZARD] Resuming at step N/5`). The
first-boot banner and shell welcome point to `wizard`.

## 3. `/admin` Getting Started page

`/admin/onboarding` (nav item **Getting Started**, with a remaining-steps
badge) renders:

- a progress bar and **Dismiss checklist** / **Reopen checklist** control
  (persisted server-side);
- a **Guided wizard** card with a step rail
  (Hostname → Password → TOTP → Timezone → Options), **Back**, **Skip for now**,
  **Resume wizard**, **Next** and **Finish setup**;
- the **Onboarding checklist** with one row per step, `done` / `remaining`
  badge, description, a deep link (`/admin/onboarding?step=<id>`) and inline
  controls:
  - hostname update, admin password update (min 8 chars + confirm),
  - TOTP enrollment (`totp_begin` → secret + otpauth URI → `totp_confirm`),
  - timezone select, one-click **Set up Spid3rWeb**,
  - Docker walkthrough form (endpoint stored disabled).

Checklist steps: `hostname`, `password`, `totp`, `timezone`, `spid3rweb`,
`docker`. Completion is derived from `/etc/yamos/onboarding.conf`
plus the real config files (`spid3rweb.toml` enabled=1 marks the Spid3rWeb step
done even if installed with the installer).

### Admin API

| Route | Purpose |
| --- | --- |
| `GET /api/admin/onboarding` | steps (id/title/description/href/done), completed/total, dismissed, wizard `{step,total,step_id,skipped,completed}`, timezone + offset, spid3rweb/tunnel/connectors state (`listener:false`) |
| `POST /api/admin/onboarding` | actions: `complete`, `dismiss`, `reopen`, `wizard_step`, `wizard_skip`, `wizard_resume`, `wizard_finish`, `wizard_reset`, `set_timezone`, `set_password`, `totp_begin`, `totp_confirm`, `spid3rweb_setup`, `spid3rweb_disable`, `tunnel_optin`, `connector_walkthrough` |

All POSTs require the admin session cookie, `X-Yam-CSRF`, same-origin
`Origin`, and are audited (`ONBOARD_*` events). Passwords are never logged;
the pending TOTP secret lives only in kernel memory until confirmed and is
zeroed after use.

### State file

`/etc/yamos/onboarding.conf` is shared by the console wizard and `/admin`:

```
dismissed=0 wizard_skipped=0 wizard_completed=0 wizard_step=0
hostname_done=1 password_done=1 totp_done=1 timezone_done=1
spid3rweb_done=1 docker_done=1 tunnel=0
timezone=Asia/Dhaka docker_endpoint=...
```

Other files: `/etc/yamos/timezone` (`timezone=`, `offset_min=`),
`/etc/yamos/spid3rweb.toml`, `/etc/yamos/yamtunnel.toml`,
`/etc/yamos/connectors.conf` (`*_listen=0`).

Timezone is stored as a preference; the kernel RTC remains UTC.

## 4. Brand & accessibility

- `assets/branding/tokens.css` is the canonical token source; `admin_ui.html`
  embeds the same declarations and `scripts/probes/platform/admin_dashboard_probe.py` checks parity.
- Visible `:focus-visible` ring on every interactive control.
- `@media (prefers-reduced-motion: reduce)` disables animations/transitions.
- Installer TUI: keyboard-only path, ASCII-only 80×24 frames, text labels next
  to every state colour.
- Admin onboarding forms have labels, `role="progressbar"` with
  `aria-valuenow`, and `aria-label`s on icon-only navigation.

## 5. Verification

- `make verify-installer` — unattended plan/validation (including encryption
  default-on and boolean rejection), safe option files, default-off services,
  console wizard skip/resume/complete/new-password login, TUI step rail + live
  validation + Esc/Tab + review + 80×24 frame bounds, encrypted TUI boot
  unlock, and the legacy encrypted answer-file install.
- `make verify-admin` — onboarding API auth, checklist shape, wizard
  skip/resume, timezone allowlist, hostname step, TOTP enroll (wrong code
  rejected, valid code accepted), password change + login with TOTP, Spid3rWeb
  config-only setup, tunnel default-off/opt-in, connector walkthrough
  (`listen=0`), dismiss/reopen, all steps complete, no new listeners/services,
  and UI/token/a11y parity.
- `make verify-phase0` — static security invariants (unchanged, still green).

## 6. Known limits

- Boot-time volume unlock reads the serial console only (pre-scheduler).
- Console `login` does not prompt for a TOTP code; `/admin` login does.
- Spid3rWeb, tunnel and connector opt-ins are persisted configuration only
  until their Phase 4/5 daemons land.
