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
4. Prints `[INIT] System ready - 8/8 services started`.

## The eight services

Declared in a static table in `init.c`:

| Service | Does |
| --- | --- |
| `net-init` | Brings up eth0 and applies `/etc/yamos/net.conf` |
| `dhcpd` | Requests a lease, applies it, then **exits** |
| `syslog` | Drains the kernel log ring into `/var/log/messages` |
| `cron` | Runs `/etc/yamos/crontab` entries |
| `httpd` | Serves `GET /status` on port 80 |
| `telnetd` | TLS console on port 2323 (plaintext clients refused) |
| `shell` | The console REPL (runs forever) |
| `boot-probes` | Runs the process-ABI and orphan-cleanup probes |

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

`/etc/yamos/passwd`, one record per line:

```
name:salt:hash:uid:gid:home:admin
```

Example from a live volume:

```
root:0ac1d7040f788fd4:2c318fc2e0f8e988...:0:0:/home/root:1
```

| Field | Meaning |
| --- | --- |
| `salt` | 8 hex bytes, per account |
| `hash` | 32 hex bytes |
| `uid`, `gid` | Numeric ids |
| `home` | Home directory, created by `useradd` |
| `admin` | `1` = may run `useradd`/`userdel`/`service` |

**Hashing:** `SHA-256(salt || password)`, then **4096** further SHA-256 rounds
(`YAM_PASS_ITER`). Comparison is constant-time.

This is SHA-256 based rather than a modern KDF (Argon2, scrypt, PBKDF2-HMAC).
4096 rounds is weak by current standards. It is documented as an accepted
trade-off, not hidden — see [known-issues.md](known-issues.md).

`root` is special-cased to uid/gid 0 rather than looked up, so a corrupted
`passwd` file cannot lock out the root identity entirely.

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

## Known layering gap

`login`, `useradd` and `passwd` read `/etc/yamos/passwd` **directly** rather than
through the `authd` service. `authd` exists (`src/os/apps/authd.c`) but is not
auto-started, so the intended IPC boundary is not real yet. This is the most
honest known architectural gap in the tree; see
[known-issues.md](known-issues.md).

## Files

| File | Role |
| --- | --- |
| `src/os/bin/init.c` | PID 1, service table, service manager, syslog, cron |
| `src/os/bin/service_manager.h` | Service API |
| `src/os/services/config/yamos_config.c` | Accounts, hostname, services.conf, net.conf |
| `src/os/apps/authd.c` | Authentication service (present, not auto-started) |
