# Services, Accounts and Configuration

PID 1 is a small service manager. It is not systemd and does not try to be: no
dependency graph, no socket activation, no supervision beyond a restart verb.

## PID 1

`sched_spawn("init", init_task, NULL, 0)` in `main.c` is the last thing the
kernel does before handing over. By then `vfs_init()` has already mounted the
initrd at `/`. `init_task()` (`src/os/bin/init.c`) then:

1. Initialises `devfs` and registers the boot modules as `/bin/*`.
2. Loads persistent config — hostname, accounts, service policy — printing an
   honest `[  OK  ]` or `[ FAIL ]` line for each.
3. Spawns every service whose autostart is enabled. The console `shell` is one
   of those services, not a separate step.
4. Prints `[INIT] System ready - 10/15 services started` (with `telnetd`, `pg16d`, `mysqld`, `yamweb-app`, and `yamweb` disabled by default in `services.conf`).

## Registered services

Declared in a static table in `init.c`:

| Service | Does |
| --- | --- |
| `authd` | Ring-3 Spid3r identity daemon (`src/os/apps/authd.matrix`): owns `/etc/yamos/shadow` (`Argon2id`, TOTP, Ed25519 keys) over `auth_channel` |
| `net-init` | Brings up eth0 and applies `/etc/yamos/net.conf` |
| `dhcpd` | Requests a lease, applies it, then **exits** |
| `syslog` | Drains the kernel log ring into `/var/log/messages` and flushes `/var/log/audit.yamlog` |
| `cron` | Runs `/etc/yamos/crontab` entries |
| `httpd` | Serves `GET /status` on port 80 |
| `telnetd` | Loopback remote console behind Ring-3 `/bin/tls-worker` on port `2323` (**disabled by default** in `services.conf`) |
| `yamssh` | Ring-3 Spid3r SSHv2 + SFTP v3 server on port `22` (`authd`-backed) |
| `mtls-admin` | Ring-3 mutual-TLS admin daemon (`uid=1000`) on port `8443` verifying `/etc/yamos/admin-ca.crt` |
| `pg16d` | Native PostgreSQL 16.4 wire-protocol server on port `5432` (`/mnt/yamfs/pg16/yamos.db`, `2 MiB` hugepage SHM; disabled by default in `services.conf`) |
| `mysqld` | Native MySQL 8.4.3 wire-protocol server on port `3306` (`/mnt/yamfs/mysql/yamos.db`, `2 MiB` hugepage SHM; disabled by default in `services.conf`) |
| `yamweb-app` | Ring-3 Spid3r `web.matrix` + `DbPool` app backend on `:9001` (HTTP) and `:9000` (FastCGI); disabled by default in `services.conf` |
| `yamweb` | Ring-3 multi-worker Spid3r `YamWeb` reverse proxy (`HTTP/1.1` + `h2` + `TLS 1.3` + `ACMEv2`) on `:8080` / `:443`; disabled by default in `services.conf` |
| `yamd` | Ring-3 Spid3r unit supervisor (DAG start order, restart/watchdog, quarantine) over `/run/yamos/yamd.sock` |
| `yamstackd` | Ring-3 Spid3r lifecycle orchestrator (`src/os/apps/yamstackd.matrix`): SQLite WAL graph/job store `/var/lib/yamos/graph.db`, dry-run planner, saga runner with compensation, reconciler and boot recovery, control socket `/run/yamos/stackd.sock`; N3 adapters for site certs/SNI, firewall owner registry, tunnel exposure routes and a 5 s background tunnel-status cache |
| `shell` | The console REPL (runs forever) |
| `boot-probes` | Runs the boot ABI, orphan, rename, and clock probes |

Each row carries `name`, entry function, autostart and a policy flag. A
trampoline wraps every service entry so `running` is cleared when the task
returns — that is why `service status` tells the truth instead of reporting
whatever it last set.

**`dhcpd` legitimately reports `stopped`.** It exits once the lease is applied,
while the address stays configured. `service restart dhcpd` is a real renew.

## The service API

`src/os/bin/service_manager.h`, implemented in `init.c` over the static table:

```c
int  yam_service_count(void);
const yam_service_t *yam_service_get(int i);
int  yam_service_find(const char *name);
bool yam_service_start/stop/restart(int idx);
```

The shell's `service` command is a thin wrapper over these.

## Accounts

`/etc/yamos/passwd` (scrubbed `x:x` metadata) and `/etc/yamos/shadow` (Argon2id hashes, TOTP secrets, Ed25519 SSH keys — readable only by `authd`):

```
name:salt:hash:uid:gid:home:admin
```

`authd` (`src/os/apps/authd.matrix`) owns `/etc/yamos/shadow` via its `YamGraph` capability grant (`YAM_CAP_SHADOW`), and `login`, `sshkey`, and `YamSSH` verify credentials over `auth_channel` using **Argon2id** rather than reading hashes in-process from `passwd`.

## Configuration files

All under `/etc/yamos`, which is a subtree alias onto the persistent volume:

| File | Contents |
| --- | --- |
| `hostname` | The machine name, one line |
| `passwd` | Account records (above) |
| `services.conf` | Per-boot autostart |
| `net.conf` | `mode=`, `address=`, `gateway=`, `dns=` |
| `crontab` | `<interval_seconds> <program>`, one per line |

Accessors live in `src/os/services/config/yamos_config.c` and are declared in
`yamos_config.h` — including `yam_net_cfg_t`, which is **not** in `net.h`.

### cron-lite

`/etc/yamos/crontab` runs a **program**, not a shell line. Re-entering the REPL
from a timer would fight the console for input. `service restart cron` re-reads
the table.

## Logging

- `klog` keeps a **256-line** ring, each line up to 160 bytes.
- `dmesg` prints it; `dmesg -c` drains it.
- `syslog` flushes the ring into `/var/log/messages` and **rotates at 32 KB**,
  keeping the previous file as `.1`. Rotation is by size, which keeps the FAT32
  write cost proportional to what actually happened.

## Identity IPC boundary (`authd`)

`authd` (`src/os/apps/authd.matrix`) is auto-started at
boot and binds `auth_channel`; `/etc/yamos/passwd` is scrubbed (`x:x`), password
hashes and keys live in `/etc/yamos/shadow`, and `login`/`sshkey`/`YamSSH`
authenticate through `authd` IPC rather than reading hashes directly. See
[zero-trust.md](zero-trust.md).

## Declarative Ring-3 DAG Supervisor (`/sbin/yamd`) & Cloud Init

`/sbin/yamd` (`src/os/apps/yamd.matrix`) provides
declarative Ring-3 TOML unit supervision (`/etc/yamos/services/*.toml`) with
topological DAG startup, socket/timer activation, per-unit cgroup v2 slices,
exponential backoff restarts (`< 200 ms`), and `/var/log/yamd/journal.jsonl`,
alongside `/bin/cloud-init` (EC2 IMDSv2, GCE, NoCloud) and `/bin/yamlog` (`/metrics`).
See [cloud-ops-yampods.md](cloud-ops-yampods.md).

## Cloud Images, Hardening & Soak Tooling (`1.1.0`)

`NO_HZ` tickless idle (`lapic-oneshot` under QEMU TCG / `IA32_TSC_DEADLINE` + `kvm-clock` when exposed by KVM), `virtio-rng` ChaCha20 CSPRNG seeding, `/proc/{mounts,hypervisor,timer_stats,entropy}`, `make cloud-images`, `/bin/yam-fuzz`, `/bin/cloud-soak` (`make soak-24h`), `make verify-reproducible`, and `make sbom` are shipped under `YAMOS_VERSION` `"1.0.0-LTS"`.
See [cloud-certification-lts.md](cloud-certification-lts.md).

## Bindings (Phase N3)

- **Firewall ownership** — `fw_owners` rows in `graph.db` map a stable rule
  signature (`v1|dir|proto|src_u32|src_mask_u32|dst_u32|dst_mask_u32|dst_port|action`,
  SHA-256 hex) + current `rule_id` to an `owner_urn`. `GET /api/admin/firewall`
  reports `sig_hash`, `owner_urn` and `managed`; managed deletes and the default
  `flush` (`mode=manual_only`) run as `yamstackd` planner jobs. Every flush writes
  `/var/lib/yamos/fw-backups/<ts>.json` + `latest.json`; `POST /api/admin/firewall
  {"action":"restore"}` restores rules and owners. Legacy `force:true` /
  `mode:"all"` still flushes everything.
- **Certificates & SNI** — `cert.issue` writes `/etc/yamos/certs/sites/<site_id>/
  {cert.pem,key.pem(0600),meta.json}` (ECDSA P-256 self-signed, or an alias copy
  via `cert_alias`) and publishes the host through the YamWeb SNI hot-reload SHM
  (`SNI:<host>|<cert>|<key>`); `cert.remove` sends `SNI_DEL:<host>`, unlinks the
  site's cert files and keeps the shared `urn:yamos:cert:<sha256>` graph node
  while other `site` nodes still have a `uses` edge. Site `status_json` carries
  `cert_state` (`local|pending|issued|error`), `cert_expires_ms` and
  `last_error`; `/.well-known/acme-challenge/` stays reachable for http-01.
- **Network safe-apply** — `POST /api/admin/net/config` stages
  `/var/lib/yamos/net-pending.json` (`previous`, `proposed`, `previous_live`,
  `deadline_ms`, `boot_id`) before applying; `POST /api/admin/net/confirm`
  persists `net.conf` and clears pending; `POST /api/admin/net/revert` or the
  PID-1 tick (deadline expiry, or `boot_id` mismatch from `/tmp/yamos-boot.id`
  after a reboot) restores the previous interface config. `GET
  /api/admin/net/pending` feeds the global countdown banner in the admin UI.
- **Exposure** — `GET /api/admin/exposure` joins `site` nodes, routes from
  `/etc/yamos/tunnel/routes.json` and the cached `yamtunnel status`
  (`/var/lib/yamos/tunnel-status.json`, refreshed by `yamstackd` every 5 s) plus
  `host-tests.json`; `POST /api/admin/exposure/publish|unpublish` enqueue
  `yamstackd` jobs that call `yamtunnel route-publish|route-unpublish` and
  create/remove the `exposes` edge and `status_json.published`.
- **Elevation tokens** — `POST /api/admin/reauth` verifies password (+ optional
  TOTP), issues a 32-byte random hex token scoped from `{scopes:[...]}` stored in
  `g_elevations[16]` in Ring-0, bound to the session sid + client IP, expiring
  on the monotonic clock (`ttl_ms=300000`, `max_expires_ms=now+900000`). It is
  required (JSON `elevation` field) for `fw.flush`, `fw_rule.delete`,
  `exposure.publish` and `exposure.unpublish` planner/job submissions; 5 failed
  attempts lock the IP out for 30 s; logout or `/api/admin/reauth/revoke` kills
  the tokens.

## Unified UI Shell & Guarded Units (Phase N4)

- **Shared shell** — `admin_ui.html` adds `#jobsBtn` + `#jobsCount` + slide-over
  `#jobsDrawer`, `#globalSearchBtn` + `#cmdPalette` (`Ctrl+K` / `Cmd+K`, index from
  `/api/admin/graph?summary=1` plus pages/actions), and `#impactModal` +
  `openImpact({action, target_urn, extra, options, mapOption})`. The adaptive jobs
  poller hits `GET /api/admin/jobs?active=1` every 2 s while jobs are active and
  backs off to 10 s when idle. `api()` surfaces structured `code`, `hint`, `plan`
  and `status` fields and preserves the deep-link URL on 401 session expiry.
- **Impact Modal** — plans via `POST /api/admin/plan` (acquiring an elevation
  token via re-auth only in memory when 403 `elevation` is returned), renders
  policy radio cards (250 ms debounced re-plan), delete/detach/keep/protected
  groups, restrictions with jump links and typed confirmation phrase, polls
  `graph_rev` every 5 s for staleness, submits `{plan_hash, confirm_text,
  elevation}` to `POST /api/admin/jobs`, and hands off to the Jobs Drawer.
- **Router & deep links** — `navigate(tab, params, opts)` + `applyDeepLink(tab)`
  keep `/admin/<slug>?...` synchronized and honor `host/view/status/db/new`
  (apps), `db_urn/table/sub/engine` (databases), `focus/sup/group` (services),
  `pid/owner` (tasks), `section/focus` (net), `path/edit` (storage), `user`
  (users), `name/manager` (packages), `section=rollback` (updates),
  `section/host` (remote), `host/cid` (docker),
  `urn/job/sources` (logs), `ctx` (console) and `step`/`oblink` (onboarding).
- **Unified units** — `GET /api/admin/services` merges PID-1 services with
  `yamd` units (`supervisor`, `kind`, `ready`, `boot`, `used_by`, `description`).
  `unit.start|stop|restart|enable|disable` plans run through the orchestrator
  (`unit.*` ops for `init` run as kernel-local guarded jobs in `admin_api.c`;
  `yamd` units execute in `yamstackd` via `yamd` control commands). Boot
  enable/disable never stops or starts the process.
- **Guarded local actions** — `proc.signal`/`proc.kill` (with `pid_start_ms`
  identity check), `user.delete` (`transfer_to`, `archive_home` default true,
  mandatory session revoke), `user.set_role` (`authd` `SETROLE` op via
  `yam_account_set_admin`, separate from `passwd`), `pkg.install|upgrade|remove`
  (`manager` `ypkg`/`ypkg3`, core OS package protection), `fs.delete` and
  `volume.snapshot|volume.rollback` (pre-rollback safety snapshot plus
  affected-DB list in plan `result`) are planned by `yamstackd` for canonical
  `plan_hash`/`confirm_phrase` and executed by Ring-0 after verifying
  `plan_hash` + `confirm_text`. Results appear under `job-local-*` ids in
  `/api/admin/jobs`.

## Phase N5 — Spid3rWeb Apps & YamDB Studio

- **yamstackd (`src/os/apps/yamstackd.matrix`)** — new ops: `db.catalog` (unified logical DB list
  across sqlite/pg16/mysql/ysbase with ownership, sites, managed, engine_up), `db.resolve`,
  `db.detail`, `db.backup.now` (SQLite online backup + `PRAGMA integrity_check` via
  `yamdbctl db verify`, stored in `/var/lib/yamos/backups/dbs/<engine>/<db>/`, recorded in
  `db_backups` + `snapshot` graph nodes with `backs_up` edges), `db.backups.list`, `db.adopt`,
  `db.impact`/`db.sql_impact` (comment/quote-aware destructive SQL classifier: `drop_table`,
  `truncate`, `delete_all`, `alter_drop`; app-table detection on site-linked DBs),
  `db.role_rotate` (coordinated password rotation with secrets rewrite, rolling worker restarts,
  health gate and full rollback), `site.detail` (site + binding chain + worker + db + cert +
  backups + drift aggregate), `site.action` (`maintenance_on/off`, `set_default`,
  `rotate_app_key`, `migrate` dry-run), `site.env_apply`, `apps.get` (enriched site list with
  `urn`, `state`, `db_ownership`, `db_urn`, `published`, `maintenance`, `drift`, `summary`),
  `recovery.list`. New plans/jobs: `site.create` extended with `template`
  (starter/blank/static/custom), `db_ownership` (owned/shared/external/none), `db_name`,
  `db_seed`, `publish_tunnel` (expose + graph.expose steps), `db_exists`/`db_not_found`
  validation; `site.restart`; `db.create`; `db.drop` (external 403, linked 409 `db_linked` /
  `db_owned_by_site`, detach mode, optional safety backup); `db.restore` (sandbox creates a new
  standalone DB labelled `restore preview`; overwrite creates `pre-restore` safety snapshot,
  restores, runs `yamdbctl db verify`, restarts linked workers and health-checks them, with
  `db.restore.rollback` compensation); `db.sql_impact`; `site.link_db` / `site.unlink_db`
  (validate target, rebuild secrets, ensure DB role, rewrite TOML, update graph edges, restart
  worker + health gate, old DB `detach`/`drop` policy); `recovery.restore` (port re-allocation,
  owned DB restore + role recreation, files/secrets/cert/unit/TOML restore, worker start,
  health verify, graph re-register, recovery removal) and `recovery.purge`.
- **Ring-0 `admin_api.c`** — `GET /api/admin/databases` now embeds the unified `databases[]` and
  `engines` summary from `yamstackd` while keeping `catalogs`/`sites`; `db/tables|browse|query`
  accept `db_urn` and resolve engine/path/site/standalone credentials server-side;
  `handle_db_query` runs the SQL impact gate (409 `impact_required` with `app_table`,
  `owner_site`, `plan_hash`, `confirm_phrase`; stale/confirm checks) and takes an automatic
  `pre-ddl` snapshot before confirmed destructive SQL; `apps` list embeds the enriched
  `yamstackd` sites + `summary`; `apps/env` GET returns `protected_keys`, POST rejects edits to
  protected binding keys (`400 protected_binding_key`) and applies changes by restarting the
  worker through `site.env_apply` with rollback on health failure; new routes
  `GET /api/admin/sites/detail`, `POST /api/admin/sites/action|link-db|unlink-db`,
  `GET /api/admin/db/backups|detail`, `POST /api/admin/db/backup|create|adopt|drop|link|unlink|restore|role/rotate-password`,
  `GET /api/admin/recovery`, `POST /api/admin/recovery/restore|purge`. New elevation scopes:
  `db.drop`, `db.restore` (overwrite only), `db.role_rotate`, `site.rotate_app_key`,
  `recovery.purge`; `site.link_db` requires `db.drop` only for `old_policy:"drop"`.
  `POST /api/admin/jobs` starts `pg16d`/`mysqld` before `site.create` when requested.
- **`yamdbctl.c`** — `db verify --file <path>` (`PRAGMA integrity_check` + size) and
  `integrity`/`integrity_ok`/`size_bytes` fields on `db backup`/`db restore` output.
- **Admin UI (`admin_ui.html`)** — `loadApps` rebuilt: summary strip + compact Update/Tunnel
  chips, search/status/engine/ownership/exposure filters, 5-column sites table (runtime, DB
  ownership pill + exact `Open in Studio`, TLS/WAF/YamTunnel, workspace/actions), drift badges,
  collapsible Recently deleted strip (Restore / Purge now). New Site Workspace
  (`/admin/apps?host=…&view=overview|db|env|logs|access|backups|deps`) with binding-chain
  mini-map, live 4 s state polling, deleted-while-open read-only banner, env editor with
  save&amp;apply, per-DB backups/restore, relink/detach, rotate APP_KEY, migrations dry-run,
  publish/unpublish, set-default. New 3-step New Website wizard (`?new=1`) with template cards,
  owned/shared/external/none DB choice, live plan preview and job step timeline. `loadDatabases`
  rebuilt around the unified catalog explorer (owned/shared/standalone/unmanaged + Adopt), header
  card with owner links/backup/delete, guarded SQL execution (`runGuardedSql` uses
  `db.sql_impact` + typed confirmation), per-DB Backups tab (sandbox / overwrite restore),
  Access &amp; Users tab (rotate DB password), Connections tab, read-only SQL session and history.
- **Tests** — `scripts/n5_probe.py` + `make verify-n5` (38 checks).

## Cross-entity lifecycle (Updates, Remote, Docker, Logs, Console)

- **`spid3rwebd.matrix`** — `status` adds `sites[]` (applicability `framework`/`custom`/
  `pinned`, `release_policy`, `release_pin`, `urn`), `update_targets[]`, `prev_upstream`,
  `prev_revision`, `prev_version`, `prev_commit`; `site_applicability` derives `custom` from a
  non-default `app` or explicit policy; `capture_pre_migration_dbs` snapshots target framework
  DBs into `/var/lib/yamos/update-db-backups/<tag>/` before migrate; `repoint_upstream` only
  rewrites framework target manifests; `cmd_rollback` supports `mode=code_and_db` (restores
  per-DB snapshots via `yamdbctl db restore`), repoints to `prev_upstream`, respawns the
  previous backend and restores previous revision identity.
- **`yamstackd.matrix`** — new planner actions `updates.rollback` (checks snapshot
  availability → `409 no_pre_update_snapshot`), `tunnel.disable` / `tunnel.killswitch_on` /
  `tunnel.peer_revoke` (lists affected published sites), `docker.container_stop` (options
  `stop_only` / `stop_and_maintenance`, never executes outside gateway re-auth),
  `tun.host_test`; ops `update.rollback`, `tunnel.action`, `tun.host_test` (updates
  `/var/lib/yamos/host-tests.json`), `docker.container_stop` (reauth_required), `logs.jobs`,
  and RPC ops `graph.orphans`, `deps.list|link|unlink`, `yampod.list|action`,
  `docker.links`. `deps.link` validates source nodes and strict `yam://vm/<host>/<vmid>` URNs
  (VMID-keyed for live migration); `yampod.list` registers `yam://pod/<id>` nodes; job audit
  lines carry `actor=<actor_name>`.
- **`admin_api.c`** — elevation bit 12 `updates.rollback_db`; new routes
  `POST /api/admin/sites/pin`, `GET /api/admin/logs/unified` (tail reader + server-side
  secret redaction, audit read-only), `GET/POST /api/admin/dependencies[/link|unlink]`,
  `GET /api/admin/yampods`, `POST /api/admin/yampods/action` (password+TOTP re-auth for
  exec/remove), `GET /api/admin/connectors/docker/inspect` (env secret masking),
  `GET /api/admin/docker/links`, `GET /api/admin/fs/complete`; `updates/update` writes the
  explicit framework target list before calling `spid3rwebd`; `updates/rollback` supports
  `mode=code_and_db` gated by plan_hash + confirm_text + elevation; tunnel disable /
  kill-switch / revoke return `409 impact_required` with affected published sites unless
  confirmed/forced; `tunnel/hosts/test` accepts `via_job`; `handle_exec_post` supports
  per-session `cwd`, `pwd`/`cd`, relative `ls`/`cat`, `context_site` env loading,
  `read_only` guard, and `async` jobs (`job-exec-…` streamed via `/api/admin/jobs`); `logs`
  clear emits `ADMIN_LOGS` + `ADMIN_KLOG_CLEAR`.
- **`yamweb.matrix`** — access log JSONL records include `urn` derived from the site host.
- **`yamstackctl.c`** — new `/bin/yamstackctl` CLI (graph status/orphans, plan, job
  run/list/status, reconcile now, recovery list/restore, ping) as a tiny freestanding
  C/libyam binary (no Spid3r runtime module) speaking the AF_UNIX daemon protocol with
  byte-identical `plan_hash` and `actor=cli:<uid>` attribution.
- **`admin_ui.html`** — Update Center per-site release bindings table + pin buttons + two-mode
  rollback (`updRollbackDb` via Impact Modal); Remote Access Website Exposure table with
  planner publish/unpublish and impact-guarded disable/kill-switch/revoke + async host test;
  Docker scope banner, linked-sites column, masked Inspect, guarded stop flow and Local
  YamPods section; Logs unified
  timeline (URN chip, source/level/text/time filters, pause-follow pill, JSONL export, detail
  cross-links) preserving `klogPre`/`audPre`; Console context selector, read-only guard,
  async streaming, Tab completion and auto-reconcile.
- **Tests** — `scripts/n6_probe.py` + `make verify-n6` (45 checks).

## Phase N7 — Legacy migration, adoption & drift self-healing at scale

- **`yamstackd.matrix`** — `graph_migration_v1` (meta `migration_state=v1`) scans legacy
  TOMLs/env/sqlite/pg16/mysql DB dirs, mints `s_<8hex>` site IDs, applies conservative
  ownership (`owned`/`legacy_file`, `shared`, `external`, `shared_legacy` worker) and
  records `needs_isolation`; reconciler adds `missing_db_file`, `orphan_unit`,
  `unmanaged_listener`, `legacy_shared_db` findings; new planner actions `site.isolate`
  (ops `isolate.db_clone`/`isolate.secrets`/`isolate.release_old`), `orphan.adopt`,
  `orphan.repair`, `orphan.cleanup` (ops `orphan.cleanup_unit|node|delete_file|cleanup_port`,
  `orphan.backup_file`); `orphans.list` and `site.isolate.preview` RPCs; `site.delete`
  skips worker stop/unit removal for `shared_legacy` sites; `apps.get` accepts
  `offset`/`limit` and returns `total`/`has_more`; `op_snapshot_create` creates 0700/0600
  archives with `env.public`, `archive_meta.json`, verified DB backup integrity; recovery
  restore mints a new DB password and supports `rotate_app_key`.
- **`yamdbctl.c`** — `sqlite_backup_file` falls back to READWRITE open for WAL databases
  without live `-wal/-shm` so pre-delete backups of idle/orphan DBs succeed.
- **`admin_api.c`** — `GET /api/admin/orphans`, `GET /api/admin/sites/isolate/preview`,
  `POST /api/admin/sites/isolate`; `/api/admin/apps` forwards `offset`/`limit` and returns
  pagination fields; `/api/admin/databases` paginates the site list
  (`sites_total`/`sites_offset`/`sites_limit`/`sites_has_more`).
- **`admin_ui.html`** — Orphans & Adoption Center drawer + header "Needs attention" badge,
  banner injection on Overview/Apps/Studio/Storage, isolate legacy site modal with table
  picker (clone selected tables vs fresh DB), legacy banner on Apps, Apps pagination
  Previous/Next, recovery strip verified-ready badges + "Restore + rotate APP_KEY".
- **Tests** — `scripts/n7_probe.py` + `make verify-n7` (24 checks).

## Files

| File | Role |
| --- | --- |
| `src/os/bin/init.c` | PID 1, service table, service manager, syslog, cron |
| `src/os/bin/service_manager.h` | Service API |
| `src/os/services/config/yamos_config.c` | Accounts, hostname, services.conf, net.conf |
| `src/os/apps/authd.c` | Authentication service (present, not auto-started) |
