# Linked lifecycle across Updates, Remote Access, Docker, Proxmox, Logs & Console (Phase N6)

Phase N6 removes the remaining isolated silos in the admin experience: every page that
observes or controls a resource bound to a website or database now consumes and produces
the same graph edges, planner actions and audit trail.

## Update Center — per-site release bindings

- `GET /api/admin/updates/status` (`spid3rwebd status`) is additive: the daemon object now
  carries `sites[]` with `host`, `site_id`, `urn`, `app`, `applicability`
  (`framework` | `custom` | `pinned`), `release_policy`, `release_pin`, `db_driver`,
  `db_name`, plus `update_targets[]`, `prev_upstream`, `prev_revision`.
  - `custom` is derived when the site manifest sets `release_policy = "custom"` or its `app`
    is not the default managed worker `/bin/yamweb-app`.
  - `pinned` is derived from `release_policy = "pinned"`, a `release_pin` field, or a
    `/etc/yamos/release-pins/<site_id>.toml` marker.
- `POST /api/admin/sites/pin` — body `{host|urn, policy:"framework"|"custom"|"pinned", pin?}`
  (40 lowercase hex commit when pinning). Rewrites `release_policy` / `release_pin` in the
  site manifest and manages `/etc/yamos/release-pins/<site_id>.toml`. Audit:
  `ADMIN_SITE_PIN host=… policy=… urn=urn:yamos:site:<sid>`.
- Before every update the gateway writes the explicit framework target list to
  `/var/lib/yamos/update-targets.txt`. `spid3rwebd` then:
  - captures per-DB pre-migration snapshots (`/var/lib/yamos/update-db-backups/<tag>/<db>.db`)
    for framework target sites only and stores them in `state.db_backups`;
  - repoints `upstream` only for framework target sites — custom and pinned manifests are
    never modified;
  - remembers `prev_upstream` / `prev_revision` / `prev_version` / `prev_commit` on switch.
- Rollback:
  - `POST /api/admin/updates/rollback` with no `mode` (or `mode:"code_only"`) keeps the
    legacy synchronous code-only rollback contract (no elevation, no DB restore).
  - `mode:"code_and_db"` requires elevation scope `updates.rollback_db`, a canonical
    `/api/admin/plan {action:"updates.rollback", mode:"code_and_db"}` (confirm phrase
    `ROLLBACK CODE+DB`) and matching `plan_hash` + `confirm_text`. The plan fails with
    `409 no_pre_update_snapshot` when no pre-update per-DB snapshot exists. Execution runs
    through the durable job queue (`update.rollback`), restores only the recorded target DB
    snapshots, repoints framework sites back to the previous generation port, respawns the
    previous backend and restores the previous revision identity.

## Remote Access — website exposure & impact guards

- `GET /api/admin/exposure` already returns per-site `published`, `route` and local route;
  the Remote Access page now leads with a **Website Exposure** table (Local URL, Published
  badge with route id or Offline + tunnel state, Publish/Unpublish via the Impact Modal
  planner jobs `exposure.publish` / `exposure.unpublish`).
- Unpublishing removes only the tunnel route + `exposes` edge. The local worker process and
  the site database are untouched.
- `POST /api/admin/tunnel/disable`, `POST /api/admin/tunnel/killswitch_on` and
  `POST /api/admin/tunnel/revoke` return `409 {code:"impact_required", confirm_phrase,
  affected_sites[]}` when published sites depend on the tunnel and the caller did not pass
  `confirm_text` (matching phrase) or `force:true`. The UI wires these buttons to Impact
  Modal plans (`tunnel.disable`, `tunnel.killswitch_on`, `tunnel.peer_revoke`) that list the
  exact published sites that go offline.
- `POST /api/admin/tunnel/hosts/test` accepts `via_job:true` (or `?via_job=1`) to queue a
  `tun.host_test` job and return `{job_id}` immediately; the legacy synchronous response is
  preserved for probes. The UI polls the job and the Jobs Drawer shows it while running.

## Docker — site links, inspect, guarded stop & Local YamPods

- `GET /api/admin/docker/links?host=<id>` resolves container published ports against site
  upstreams via the graph (`docker.links` orchestrator op). The Docker page renders a scope
  banner (`Remote Docker via YamTunnel · policy allowlist enforced`), a **Linked YamOS sites**
  column, and never renders create/exec/pull/volume/DELETE buttons.
- `GET /api/admin/connectors/docker/inspect?host=<id>&cid=<id>` proxies the policy-allowed
  `/containers/<cid>/json` endpoint and masks environment values whose key contains
  `KEY`, `PASS`, `SECRET`, `TOKEN`, `CREDENTIAL` or `AUTH` (`APP_KEY=***`).
- Stopping a container opens `docker.container_stop` impact plan with radio options
  `Stop only` and `Stop & put linked sites in maintenance`. The actual stop still goes
  through `POST /api/admin/connectors/docker/action` with server-side password+TOTP
  re-authentication (`handle_connector_docker_action` unchanged); the orchestrator step for
  `docker.container_stop` deliberately refuses to execute outside that gateway re-auth path.
- **Local YamPods** (`GET /api/admin/yampods`, `POST /api/admin/yampods/action`) use `yamctl`
  through the orchestrator (`yampod.list`, `yampod.action`). Listed pods are registered as
  `yam://pod/<id>` graph nodes so they can be linked as upstream backends; `exec` and
  `remove` require admin password (+TOTP if enrolled) re-authentication, `logs` is read-only.

## Logs — URN-correlated unified timeline

- `GET /api/admin/logs/unified` merges bounded tails of the kernel log ring, the read-only
  audit chain (`/var/log/audit.yamlog`), `/var/log/yamweb_access.jsonl` (records now include
  `urn` derived from the site host), `/var/log/yamd/journal.jsonl` and the recent job journal
  (`logs.jobs`). Entries carry `{source, ts_ms, level, urn, text}`.
- Secret redaction is applied server-side to every entry: values of keys containing
  `key`/`pass`/`secret`/`token`/`credential`/`auth` and `Bearer` tokens are masked. Adapters
  never write secret values to logs in the first place.
- The audit chain has **no clear/purge endpoint**; `POST /api/admin/logs` accepts only
  `clear` (volatile kernel ring, emits `ADMIN_LOGS` + `ADMIN_KLOG_CLEAR` audit lines) and
  `flush`. Logs filtered by a deleted site's URN keep showing its pre-delete audit events
  after cascade deletion.
- UI: filters (URN chip from `?urn=` deep link, source checkboxes, text, level, time window),
  pause-follow on scroll-up with an "N new entries" pill, `.jsonl` export, row detail with
  cross-links. The existing `#klogPre` / `#audPre` cards and controls are preserved.

## Console — cwd, context, async jobs, completion & reconcile

- `POST /api/admin/exec` extends the legacy `{cmd}` contract with:
  - per-session `cwd` persistence, `pwd`/`cd` built-ins and relative `ls`/`cat` paths;
  - `context_site` (host/urn): switches cwd to the site doc root and passes the site env
    file to the child process without ever printing secrets;
  - `read_only:true` guard (403 `read_only_denied` for mutating binaries/commands);
  - `async:true`: spawns the child into a per-job output file and returns `{job_id}`
    immediately; `GET /api/admin/jobs?job_id=job-exec-…&offset=N` streams incremental
    output until `eof`. `sleep N` is a timer-backed async job that never blocks httpd.
- `GET /api/admin/fs/complete?path=<prefix>` powers Tab filesystem completion.
- UI: context selector (System or any site), site banner, read-only toggle, curated chips
  (including `yamstackctl graph status` / `yamstackctl plan`), async polling, and an
  automatic reconciler run after mutating-looking commands with inline dim
  `[reconcile] …` summary lines.

## yamstackctl — CLI parity

`/bin/yamstackctl` speaks the same AF_UNIX JSON protocol as the gateway:

```
yamstackctl graph status [--json]
yamstackctl graph orphans [--json]
yamstackctl plan <action> <target> [--json] [--option k=v]
yamstackctl job run <action> <target> --yes [--option k=v] [--json]
yamstackctl job list [--json]
yamstackctl job status <job-id> [--json]
yamstackctl reconcile now [--json]
yamstackctl recovery list|restore <urn> --yes [--json]
yamstackctl ping [--json]
```

`plan` calls the exact same `build_plan` function inside `yamstackd`, so `plan_hash` is
byte-identical to `/api/admin/plan` for the same `graph_rev`. `job run` submits to the same
durable queue (cascade rules, pre-delete snapshots) with audit attribution
`actor=cli:<uid>`, and requires `--yes` for actions with a confirmation phrase.

## Phase N7 — Legacy migration, adoption & drift self-healing at scale

- **One-time idempotent migration** (`graph_migration_v1`, meta
  `migration_state=v1`): on first boot after upgrade scans `/etc/yamos/sites/*.toml`,
  secrets/env files (read-only), `/var/lib/sqlite/*.db` and pg16/mysql DB dirs. Legacy
  manifests without `site_id` get a minted `s_<8 hex>` ID. Conservative ownership:
  `sqlite` with the exact `/var/lib/sqlite/<host>.db` path referenced by no other site/env
  → `owned` + `legacy_file=true`; shared sqlite files or `pg16/mysql` pointing at `yamos`
  → `shared`; `ysbase` → `external`; upstream `:9000/:9001` with the default worker →
  `worker_mode=shared_legacy` (shared `urn:yamos:worker:yamweb-app` node, never stopped by
  cascade). Needs-isolation suggestions are stored in the manifest and surfaced on the Apps
  banner. Existing unmanaged DB files become standalone catalog nodes.
- **Isolate legacy site**: `GET /api/admin/sites/isolate/preview?host=` lists source tables
  and mode hints; the UI table picker warns that shared tables may contain other sites' rows
  and offers *Clone selected tables* (filtered clone) or *Fresh empty DB*.
  `POST /api/admin/sites/isolate` / planner `site.isolate` runs `isolate.db_clone`
  (online backup + table filter, or fresh DB, integrity verified), `isolate.secrets`
  (preserves APP_KEY, new DB binding), `manifest.write`, `unit.write`, `worker.start`,
  `health.verify`, `graph.upsert`, `isolate.release_old` (removes old shared edges, marks
  the old DB node `released_by=<host>`). The source database/file is never modified.
- **Orphans & Adoption Center**: `GET /api/admin/orphans` returns reconciler findings
  (`unmanaged_db_file`, `manifest_missing`, `orphan_unit`, `unmanaged_listener`,
  `legacy_shared_db`, `missing_db_file`) each with deterministic actions:
  `orphan.adopt` (standalone or link to a site), `orphan.repair` (recreate missing manifest
  from graph spec, or restore missing owned DB from the latest backup; returns
  `409 no_backup_available` when none exists), `orphan.cleanup` (runtime/unit/port cruft
  without confirmation; data-file deletion requires `delete_data:true` + typed
  `DELETE <name>` confirmation and defaults to a verified pre-delete backup). Accessible
  from the header "Needs attention" button/drawer and via injected banners on Overview,
  Apps, Studio and Storage.
- **Recovery archive hardening**: `op_snapshot_create` creates a `0700` recovery directory
  with `0600` files (`site.toml`, `secrets.env`, `env.public` non-secret config,
  `manifest.json`, `unit.service`, `db.backup`, `archive_meta.json`, doc_root archive, optional
  YamFS CoW snapshot reference). The per-DB backup must pass `integrity_ok` and an independent
  `yamdbctl db verify --file` before `ready:true` is advertised. Restore always mints a NEW
  random DB password for restored pg16/mysql roles (never restores the old password), restores
  `APP_KEY` from the 0600 archive by default, and supports `rotate_app_key:true` to mint a new
  APP_KEY (UI: "Restore + rotate APP_KEY").
- **Scale, concurrency, crash convergence**: `/api/admin/apps?offset=&limit=` (stackd
  `apps.get`) and `/api/admin/databases?offset=&limit=` (site list) are paginated so >32
  sites are never silently hidden (UI pager Previous/Next). Parallel plan/job requests are
  serialized safely by the orchestrator; idempotency keys dedupe concurrent double-submits.
  Hard power-off (`SIGKILL` of QEMU) mid `site.create` and mid `site.delete` converges on the
  next boot via `boot_recover` + reconciler to a valid terminal state (done or rolled_back)
  with no unrecorded orphans and unchanged migrated IDs.
