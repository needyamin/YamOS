# Probes

The four scripts in `scripts/` are how this project avoids claiming things it has
not observed. Every one of them boots QEMU or inspects an artifact and exits
non-zero on failure.

They require `qemu-system-x86_64`, `python3` and — for the disk checks —
`mtools`.

## `console_probe.py`

Boots the ISO with a serial socket, waits for the REPL banner, drives commands,
and writes the transcript.

```bash
python3 scripts/probes/boot/console_probe.py build/probe.log \
    --cmd "ls /home" --cmd "ip addr" --cmd "service list"
```

| Option | Default | Meaning |
| --- | --- | --- |
| `logfile` | — | Where the transcript is written |
| `--disk` | `build/yamos-fat32.disk` | Volume to attach as `vd0` |
| `--iso` | `build/yamkernel.iso` | ISO to boot |
| `--cmd` | — | A command to type; repeatable |
| `--boot-timeout` | 60 s | How long to wait for the banner |
| `--settle` | 8 s | Wait after each command (per command, can be 2× this) |
| `--quiet` | 0.5 s | Wait before the first command |
| `--qemu-arg` | — | Extra QEMU arguments; repeatable |

### Two things that will waste your time

- **It anchors on the string `"for commands."`** from the REPL banner. It does
  not match a bare prompt, because the console prints a prompt *before* the boot
  probes and `[INIT] System ready` also precedes them.
- **It writes its log only on exit.** Never wrap it in a short `timeout` — you
  get no transcript at all, which looks like a boot failure.

`setup`, `login` and `passwd` prompt interactively, so they cannot be driven by
`--cmd`. `setup <host> <user> <pw>` and `useradd <name> <pw>` take their
arguments inline and **can** be driven.

## `admin_dashboard_probe.py`

Boots the ISO with host forwards to `:80` and `:8080`, then verifies `/`,
`/status`, the `/admin` dashboard, brand assets, YamDB Studio, Spid3rWeb Apps
(`yamweb` + `yamweb-app`), CSRF/auth hardening, and rate limiting via
`make verify-admin`.

## `framebuffer_shutdown_probe.py`

Verifies `/dev/fb0` graphical/headless behavior and graceful ACPI S5 poweroff
persistence (via `make verify-fb`).

## `verify_fat32.py`

No QEMU. Reads a disk image's BPB and fails if the geometry is not a genuine
FAT32.

```bash
python3 scripts/build/verify_fat32.py build/yamos-fat32.disk
```

It checks: boot signature, jump byte, power-of-two sector and cluster sizes,
non-zero FAT size and total sectors, that the volume is larger than its own
metadata, and — the one that matters — that the **cluster count exceeds 65525**.
It then cross-checks `BS_FilSysType32`, `BPB_FATSz16 == 0`, `BPB_RootEntCnt == 0`
and `BPB_FSVer32 == 0`.

It runs automatically as part of the `$(DISK_IMG)` make rule, so a bad image
fails the build rather than the boot. Full background in
[filesystem.md](filesystem.md#why-the-volume-is-40-mib).

## `tls_console_probe.sh`

The one probe that cannot live inside `verify-log`, because `verify-log` boots
without host forwarding and nothing would ever reach port 2323.

```bash
make verify-tls          # inside the build container, e1000
make verify-tls-virtio   # same probe, virtio-net
```

The NIC is chosen by `YAMOS_NIC` (`e1000` by default). The QEMU device flag
differs only in `-device`; the probe is otherwise identical, which is the point:
DHCP → ARP → TCP → TLS → console exercises the whole stack on whichever driver
bound, not just a ping.

It boots with `hostfwd=tcp::2323-:2323`, deletes any certificate already sitting
on the disk image so the guest re-seeds from the one this build generated, then
drives `openssl s_client` against it and asserts:

| Assertion | Why it matters |
| --- | --- |
| `net stack bound <nic>` | the driver under test is the one that bound — without this a run could pass on the other NIC |
| `Verify return code: 0 (ok)` | the served certificate is the one we built |
| `depth=0 CN = yamos.local` | the subject actually came from the guest |
| `New, TLSv1.3, Cipher is ...` | a real handshake, not a truncated one |
| console answered `ver` | the rings bridge correctly through TLS |
| plaintext client got no console | no silent fallback reopened the hole |

`s_client` writes the session summary to **stdout** and only the certificate
chain trace to stderr — grepping the wrong stream is why the first version of
this probe reported a failure while the handshake was fine.

The console-reply assertion matches `YamOS v`, not a version number: the
version lives in `yamos_version.h` only, and a probe that spells it out becomes
a second source of truth. This assertion also used to look for the retired
`YamKernel` brand and failed on **both** NICs for that reason alone while the
console was answering correctly.

## `keyboard_irq_probe.py`

The only probe that presses a key, and the only way to test an interrupt.

```bash
make verify-irq          # inside the build container
```

`verify-log` boots the kernel and asserts the services came up, but nothing in
it presses a key — so a routed-but-silent IRQ1 and a working keyboard produce
identical logs. This probe boots with `-monitor unix:`, waits for the shell
banner, then types `ver` with QEMU's `sendkey` and requires the version line to
come back on the serial console. The whole chain has to work:

```
sendkey -> 8042 -> IRQ1 -> IO-APIC (GSI from the MADT override table)
        -> vector 33 -> keyboard_isr -> ring buffer -> shell -> COM1
```

Two details that matter:

- **Anchor on `"for commands."`, then wait for output to go quiet.** A strict
  "text ends with a prompt" check races the service table, which keeps printing
  after the first prompt appears. The first version of this probe failed for
  that reason while the keyboard was fine.
- **Only check text received after the keys were sent.** The version string
  appears twice earlier in the boot log, so scanning the whole transcript passes
  even when nothing was typed.

## Adding a probe

Follow the shape of `admin_dashboard_probe.py` or `framebuffer_shutdown_probe.py`:

1. Boot QEMU with a serial socket or `-serial file:`, never an interactive
   terminal.
2. Anchor on a version-independent string, not a prompt.
3. Assert on the transcript and `sys.exit(1)` on failure.
4. Print the relevant log lines on failure, so the failure is diagnosable
   without re-running.
5. If you add it to a make target, make the target fail — a gate that cannot fail
   is decoration.

## Files

| Script | Checks |
| --- | --- |
| `console_probe.py` | Boot + arbitrary console commands |
| `admin_dashboard_probe.py` | HTTP `/`, `/status`, Web Admin Dashboard, brand assets, YamDB Studio & Spid3rWeb Apps |
| `orchestrator_probe.py` | Phase N2 `yamstackd` orchestrator: plan/job enqueue latency, saga fault rollback, crash-mid-cascade resume, reconciler graph match |
| `bindings_policy_probe.py` | Phase N3 bindings: cert/SNI lifecycle + alias refcount, site delete unpublishes route, firewall owner registry + backup/restore, net safe-apply auto-revert + boot-id revert, exposure cache, elevation tokens/revoke/lockout |
| `unified_ui_shell_probe.py` | Phase N4 unified UI shell: 16 nav items, jobs drawer/palette/impact modal static markers, brand token parity, no-CDN, unified init+yamd services, Stop != Disable, live `plan_hash`/`confirm_text` 409 gating for every destructive action, atomic `expect_mtime` saves, graph/jobs summary endpoints |
| `apps_db_studio_probe.py` | Phase N5 flagship: Site Workspace aggregate + wizard-style provisioning (sqlite + pg16), unified DB catalog (`/api/admin/databases` `databases[]` with ownership + site links), cross-engine row isolation, per-DB backups (`db_backup`/`backups list`), sandbox restore, overwrite restore gated by elevation + `plan_hash` + typed confirm with pre-restore safety snapshot, destructive SQL impact guard (`409 impact_required`, `app_table`/`owner_site`) + pre-DDL snapshot, default cascade delete cleanup + recovery bin restore, shared/external DB protections, relink detach/unlink, coordinated role password rotation with health gate, env protected-key rejection + save&amp;apply restart, idempotent double-submit and fault rollback |
| `tls_console_probe.sh` | Port 2323 completes a verified TLS handshake and refuses plaintext |
| `keyboard_irq_probe.py` | PS/2 keyboard delivers IRQ1 — types `ver` via `sendkey` |
| `framebuffer_shutdown_probe.py` | `/dev/fb0` and ACPI S5 shutdown persistence |
| `verify_fat32.py` | Disk image is a real FAT32 |
| `runtime_probe.py` .. `lts_certification_probe.py` | Full subsystem QEMU verification gates wired in `Makefile` |

## Phase N4 unified UI shell gate

Run `make verify-n4` (or `python3 scripts/probes/platform/unified_ui_shell_probe.py`) after building
`build/yamkernel.iso`. The probe checks the static shell invariants of
`src/os/services/httpd/admin_ui.html` (16 `<nav>` buttons, `#jobsBtn`/`#jobsDrawer`,
`#globalSearchBtn`/`#cmdPalette`, `#impactModal` + `openImpact(...)`, token parity
with `assets/branding/tokens.css`, no CDN links, `:focus-visible` and
`prefers-reduced-motion`), then boots QEMU and verifies:

- `/api/admin/services` merges PID-1 manifest services and `yamd` DAG units into
  one list carrying `supervisor` (`init` or `yamd`), `kind`, `state`, `running`,
  `ready`, `enabled`, `boot`, `description` and `used_by` graph URNs. Boot
  enable/disable is separate from running state (Stop != Disable).
- Destructive planner actions (`unit.stop|restart|disable`, `proc.signal|kill`,
  `fw.flush`, `fw_rule.delete`, `fs.delete`, `volume.rollback`, `user.delete`,
  `user.set_role`, `pkg.remove|upgrade`) require elevation tokens where scoped
  and return HTTP 409 (`code` = `plan_hash_required` or `confirm_required`)
  when `POST /api/admin/jobs` is called without a valid `plan_hash` or matching
  typed confirmation (`confirm_text` or legacy `confirm`).
- Processes (`GET /api/admin/tasks`) expose `start_tick`; `pid_start_ms` is
  verified on signal/kill (PID-reuse identity protection) and
  `action:'restart_service'`/`'stop_managed'` delegate to the unit plan job path.
- `handle_fs_write` saves atomically (`<path>.tmp` + `fsync` + `rename`) and
  enforces `expect_mtime` optimistic concurrency using a content+mtime version
  token returned by `fs/read` and `fs/write` (409 `code:"conflict"` on mismatch).
- Lightweight UI poller endpoints: `GET /api/admin/jobs?active=1` (`active_count`
  and active-only `jobs`), `GET /api/admin/jobs?local=1` (kernel-local guarded
  jobs), and `GET /api/admin/graph?summary=1` (compact nodes + `graph_rev`).

## Phase N5 Spid3rWeb Apps & YamDB Studio gate

Run `make verify-n5` (or `python3 scripts/probes/platform/apps_db_studio_probe.py`) after building
`build/yamkernel.iso`. The probe first checks static markers in
`src/os/services/httpd/admin_ui.html` (Site Workspace `loadSiteWorkspace`/`data-wsv`,
`#wsEnvBody`/`#wsSaveEnv`, New Website wizard `renderSiteWizard`/`#wizHost`/`#wizCreate`/`idem_key`,
unified Studio `dbQueryStr`/`runGuardedSql`/`data-snap-sandbox`/`data-snap-overwrite`/`dbRotatePw`,
recovery strip, `data-opendb-urn`, `data-adopt-db`, 16 nav items preserved, no CDN), then boots
QEMU and verifies:

- **Wizard-style provisioning**: `POST /api/admin/plan` + `/api/admin/jobs` with
  `template=starter`, `db_ownership=owned` creates a sqlite site (`shop.test.local`) and a pg16
  site (`blog.test.local`) each with a dedicated owned database (`<sid>.db`), unique loopback
  port, healthy worker (`/api/admin/sites/detail`), YamWeb reachability and idempotent
  double-submit (`idem_key` returns the same job id).
- **Unified catalog & isolation**: `GET /api/admin/databases` returns `databases[]` with
  `db_urn`, `engine`, `path`, `ownership`, `sites[{urn,host}]`, `managed`, `engine_up` (while
  keeping legacy `catalogs`/`sites` keys); rows inserted into one site's DB never appear in the
  other across sqlite/pg16.
- **Per-DB backups & restores**: `POST /api/admin/db/backup` creates a verified snapshot
  (`integrity=ok`) under `/var/lib/yamos/backups/dbs/<engine>/<db>/`; `db.restore mode=sandbox`
  creates a new standalone database labelled `… (restore preview)` without touching the live DB;
  `mode=overwrite` requires elevation (`403` without), `plan_hash` and typed `RESTORE <db>`
  confirmation, takes a `pre-restore` safety snapshot, restarts linked workers and leaves other
  sites' databases untouched.
- **Destructive SQL guard**: `DROP TABLE` on a table of a site-linked database returns
  `409 code=impact_required` with `app_table:true`, `owner_site`, `plan_hash` and
  `confirm_phrase:"DROP <table>"`; replaying with the plan hash and typed phrase succeeds and
  records a `pre-ddl` snapshot.
- **Cascade delete & recovery bin**: default `site.delete retention=cascade_snapshot` removes
  TOML, worker unit, sqlite DB, secrets, doc_root, catalog entry and port, makes `/site/<host>/`
  return 404, records a recovery entry with DB backup; `recovery.restore` recreates the site,
  worker and the exact inserted data row and consumes the recovery entry.
- **Shared/external rules & credentials**: `db.create` standalone; `site.link_db` relinks with
  `old_policy=detach` (old owned DB becomes standalone, data intact) and `site.unlink_db` keeps
  the DB; deleting a linked DB returns `409 db_linked`; dropping the YSBASE external profile DB
  returns `403 external_db_protected`; `db/role/rotate-password` requires elevation, rotates the
  engine role, updates linked site secrets, rolling-restarts workers and keeps `/api/health` 200.
- **Environment & faults**: `apps/env` rejects edits to protected binding keys
  (`400 protected_binding_key`) and `save & apply` restarts the worker with a health gate;
  injected fault at `worker.start` rolls the provision back with no orphan TOML/unit/DB/secrets.

## Phase N6 — Cross-entity lifecycle (`make verify-n6`)

Run `make verify-n6` (or `python3 scripts/probes/platform/lifecycle_integrations_probe.py`) after building `build/yamkernel.iso`.
The probe first checks static markers in `admin_ui.html` (unified timeline, console context
selector/read-only guard, exposure table, Docker inspect/links/YamPods,
release-policy buttons, `yamstackctl` chips, 15 nav items preserved, no CDN) and in `yamstackctl.c`, then boots QEMU and verifies:

- **Console upgrades**: `pwd`/`cd` persistence, relative `ls`, read-only guard
  (`403 read_only_denied` for mutating commands while read-only binaries succeed), Tab
  filesystem completion (`/api/admin/fs/complete`), async `sleep 4` job that returns in
  milliseconds while `/api/admin/overview` stays responsive and completes later, async
  binary streaming via `/api/admin/jobs?job_id=job-exec-…&offset=N`, post-command
  reconciler endpoint, and site-context execution (cwd = doc_root, env loaded, secret value
  never returned).
- **Unified logs**: `/api/admin/logs/unified` returns audit/klog/yamweb entries with
  `audit_readonly:true`; `APP_KEY=<secret>` in an executed command is masked (`APP_KEY=***`)
  and the raw value never appears; `source=`/`q=` filters work; `logs clear` clears only the
  kernel ring and appends `ADMIN_LOGS` + `ADMIN_KLOG_CLEAR` audit lines while audit entries
  survive and `clear_audit` is rejected with 400.
- **Docker & YamPods**: container published port 9001 resolves to the linked site via
  `/api/admin/docker/links`; `connectors/docker/inspect` masks `APP_KEY` / `DB_PASSWORD`
  values and keeps non-secret env; `docker.container_stop` plan returns both options and
  `STOP <cid>` confirm; stop without password/wrong password → 403 and with password on a
  non-control host → `container_control_opt_in_required`; `GET /api/admin/yampods` lists a
  launched YamPod registered as `yam://pod/n6pod`, can be linked as a dependency, and
  exec/remove without re-auth return 403 while password-authenticated exec/logs/remove work;
  deleting the Docker-linked site issues zero mutating Docker requests.
- **Remote Access exposure**: exposure publish via the planner job (legacy endpoint 403
  without elevation, plan 403 without elevation, job `done`, `published:true` with route id);
  `tunnel/disable` and `tunnel/killswitch_on` return `409 impact_required` listing the exact
  published site with `DISABLE TUNNEL` / `ARM KILLSWITCH` phrases, and confirmed disable then
  enable succeed; peer revoke is guarded with `REVOKE <name>`; async `hosts/test via_job`
  returns 202 and completes as a `tun.host_test` job while the legacy sync call still works;
  unpublishing keeps the worker PID, `/api/health` 200 and the database row intact.
- **Update Center**: site pin API and applicability (`framework` / `custom` / `pinned`);
  signed mirror update to 1.0.0 repoints only the framework site's upstream (custom and
  pinned manifests byte-identical, target list contains only the framework site); update to
  1.1.0 records a per-DB pre-migration sqlite snapshot under
  `/var/lib/yamos/update-db-backups/`; code+DB rollback returns 403 without elevation/plan,
  `409 confirm_required` on wrong phrase, and on success restores only the target DB
  (`pre-update-row` kept, `post-update-row` gone), repoints back to the previous generation
  port and leaves custom/pinned manifests untouched; legacy code-only rollback keeps the DB
  (`post-codeonly-row` still present).
- **CLI parity & deleted-site logs**: `yamstackctl graph status/--json`, `graph orphans`,
  `plan site.delete <host>` produces the same `plan_hash` as `/api/admin/plan`,
  `reconcile now`, `job list/status`, `job run db.create … --yes --option engine=sqlite`
  completes and audits `actor=cli:<uid>`, `job run` without `--yes` refuses with
  `CONFIRM REQUIRED`; after cascading the site, unified audit logs filtered by the deleted
  site's URN still contain its pre-delete events; kernel log is clean.

## v1.1.0 Verification Gates

- **`make verify-phase0`**: Static security foundation checks (threat model, seccomp/capability profiles for new daemons, default-off rules, admin hardening invariants).
- **`make verify-vmware`**: Live QEMU `vmxnet3` bind/DHCP, bounded backdoor `GETVERSION`, `YAM_GUEST_OP_MOCK` one-way boot lock, `yamguestd`, exact `http://<ip>/admin` first-boot banner & QR code, clean shutdown/reboot, and AHCI SATA BIOS/UEFI install+boot.
- **`make verify-spid3rweb`**: Host Ed25519 + SHA-256 tamper harness + live QEMU HTTPS mirror proving v1.0.0 install, v1.1.0 `.tar.gz` via HTTP `302` redirect and `Transfer-Encoding: chunked`, HTTP `404` → `upstream_no_release_published`, offline signed bundle upload via `POST /api/admin/updates/upload`, signature tamper refusal, and unhealthy v1.2.0 automatic rollback.
- **`make verify-tunnel`**: Policy unit tests (`-Wall -Wextra -Werror`), WireGuard loopback handshake, pinned-TLS & TCP Docker Engine onboarding, removed `pve` refusal, `CONNECTOR_SSRF_DENY` audit event, gateway TLS 1.3 + CSRF/Origin/rate-limit/slowloris red-team suite, seccomp confinement, and console recovery.
- **`make verify-docker`**: Host-side HTTP + pinned-TLS Docker Engine mocks over `10.0.2.2`, `GET /info`, `/images/json`, `/containers/json?all=1`, `/stats?stream=false`, chunked + 8-byte `raw-stream` log demux, lifecycle actions, hard C JSON safety blocks (`Privileged`, `Binds`, `NetworkMode:"host"`), host update/remove, and Local YamPods CRUD.

## Phase N7 — Legacy migration, adoption & drift self-healing (`make verify-n7`)

Run `make verify-n7` (or `python3 scripts/probes/platform/migration_resilience_probe.py`). The probe injects legacy site
manifests/databases (per-site SQLite file, shared PG `yamos`, YSBase, shared SQLite file used
by two sites, missing DB file) into a fresh FAT32 disk copy before boot and verifies:

- **Migration**: legacy TOMLs get minted `s_<8hex>` site IDs and rewritten ownership/
  worker_mode fields; conservative ownership (`owned`+`legacy_file` for sole-owner
  `/var/lib/sqlite/<host>.db`, `shared` for shared sqlite/pg `yamos`, `external` for ysbase,
  `shared_legacy` worker); reconciler reports `legacy_shared_db` and `missing_db_file`
  findings with planner actions.
- **Orphan Center actions**: unmanaged DB adopt as standalone; orphan unit cleanup; unmanaged
  data-file cleanup requires typed `DELETE <name>` (wrong phrase → 409) and keeps a verified
  pre-delete backup; `manifest_missing` repair recreates the TOML from graph spec;
  `missing_db_file` repair without a backup returns `409 no_backup_available`.
- **Isolation**: preview lists tables; `site.isolate` filtered clone copies only selected
  tables into a new owned DB, switches TOML/worker/port (worker running, health verified),
  old shared links released (`released_by` audit), source DB and other site untouched.
- **Legacy deletes & recovery**: shared PG site cascade detaches from `yamos` without
  dropping the DB and without stopping the shared legacy worker; sole-owner legacy SQLite
  cascade removes its exact `.db` file; recovery archive is `ready` with `integrity=ok`,
  0700/0600 metadata, `env.public`, `db.backup`; restore keeps APP_KEY by default and rotates
  it with `rotate_app_key:true`.
- **Scale & concurrency**: 36 extra site manifests are created; `/api/admin/apps` and
  `/api/admin/databases` pagination exposes all >32 sites; 15 parallel plans return the same
  `plan_hash`; 15 concurrent double-submits with one `idem_key` produce a single job.
- **Hard power-off crash matrix**: real `SIGKILL` of QEMU mid `site.create` and mid
  `site.delete`; reboot of the same disk converges the job to `done`/`rolled_back`, leaves no
  orphan findings for the site, and keeps migrated site IDs unchanged (idempotent migration).
