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

Since Phase 8, `authd` (`src/os/apps/authd.matrix`) owns `/etc/yamos/shadow` via its `YamGraph` capability grant (`YAM_CAP_SHADOW`), and `login`, `sshkey`, and `YamSSH` verify credentials over `auth_channel` using **Argon2id** rather than reading hashes in-process from `passwd`.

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

Since Phase 8 (`P8-3`), `authd` (`src/os/apps/authd.matrix`) is auto-started at
boot and binds `auth_channel`; `/etc/yamos/passwd` is scrubbed (`x:x`), password
hashes and keys live in `/etc/yamos/shadow`, and `login`/`sshkey`/`YamSSH`
authenticate through `authd` IPC rather than reading hashes directly. See
[phase8-zero-trust.md](phase8-zero-trust.md).

## Declarative Ring-3 DAG Supervisor (`/sbin/yamd`) & Cloud Init

Since Phase 10 (`P10-1`, `P10-5`), `/sbin/yamd` (`src/os/apps/yamd.matrix`) provides
declarative Ring-3 TOML unit supervision (`/etc/yamos/services/*.toml`) with
topological DAG startup, socket/timer activation, per-unit cgroup v2 slices,
exponential backoff restarts (`< 200 ms`), and `/var/log/yamd/journal.jsonl`,
alongside `/bin/cloud-init` (EC2 IMDSv2, GCE, NoCloud) and `/bin/yamlog` (`/metrics`).
See [phase10-cloud-ops-yampods.md](phase10-cloud-ops-yampods.md).

## Phase 11 (`1.0.0-LTS`) Cloud Images, Hardening & Soak Tooling

Since Phase 11 (`P11-1`..`P11-4`), `NO_HZ` tickless idle (`lapic-oneshot` under QEMU TCG / `IA32_TSC_DEADLINE` + `kvm-clock` when exposed by KVM), `virtio-rng` ChaCha20 CSPRNG seeding, `/proc/{mounts,hypervisor,timer_stats,entropy}`, `make cloud-images`, `/bin/yam-fuzz`, `/bin/cloud-soak` (`make soak-24h`), `make verify-reproducible`, and `make sbom` are shipped under `YAMOS_VERSION` `"1.0.0-LTS"`.
See [phase11-cloud-certification-lts.md](phase11-cloud-certification-lts.md).

## Files

| File | Role |
| --- | --- |
| `src/os/bin/init.c` | PID 1, service table, service manager, syslog, cron |
| `src/os/bin/service_manager.h` | Service API |
| `src/os/services/config/yamos_config.c` | Accounts, hostname, services.conf, net.conf |
| `src/os/apps/authd.c` | Authentication service (present, not auto-started) |
