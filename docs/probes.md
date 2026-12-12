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
python3 scripts/console_probe.py build/probe.log \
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

## `remote_probe.py`

Boots with host forwards, then drives HTTP and the remote console.

```bash
python3 scripts/remote_probe.py build/remote.log
```

| Option | Default |
| --- | --- |
| `--http-port` | 8080 |
| `--telnet-port` | 2323 |
| `--boot-timeout` | 90 s |
| `--cmd` | Commands for the telnet session |
| `--pre` | Commands run on the serial console first |

It checks `/status` (200), `/` (200) and an unknown path (404), opens a telnet
session on 2323, and cross-checks the guest's reported uptime against wall clock
(`ratio ≈ 1.0` is the pass condition).

**It must drain the serial port continuously** (it uses a reader thread). Only
one CPU is scheduled at a time, so a guest blocked writing to an unread COM1
stalls `httpd`/`telnetd` — which presents as a network bug and is not one.

## `shutdown_probe.py`

Boots **without** `-no-shutdown` and asserts QEMU's process exits after
`shutdown`.

```bash
python3 scripts/shutdown_probe.py --log build/shutdown.log
```

| Option | Default |
| --- | --- |
| `--iso` | `build/yamkernel.iso` |
| `--disk` | `build/yamos-fat32.disk` |
| `--boot-timeout` | 90 s |
| `--timeout` | 45 s to wait for exit after the command |
| `--log` | `build/shutdown.log` |

It also prints the ACPI lines it saw, so a failure tells you whether the FADT was
parsed at all. See [acpi.md](acpi.md).

With `-no-shutdown`, a successful poweroff and a hang are indistinguishable —
which is exactly why this probe does not use that flag.

## `verify_fat32.py`

No QEMU. Reads a disk image's BPB and fails if the geometry is not a genuine
FAT32.

```bash
python3 scripts/verify_fat32.py build/yamos-fat32.disk
```

It checks: boot signature, jump byte, power-of-two sector and cluster sizes,
non-zero FAT size and total sectors, that the volume is larger than its own
metadata, and — the one that matters — that the **cluster count exceeds 65525**.
It then cross-checks `BS_FilSysType32`, `BPB_FATSz16 == 0`, `BPB_RootEntCnt == 0`
and `BPB_FSVer32 == 0`.

It runs automatically as part of the `$(DISK_IMG)` make rule, so a bad image
fails the build rather than the boot. Full background in
[filesystem.md](filesystem.md#why-the-volume-is-40-mib).

## Adding a probe

Follow the shape of `shutdown_probe.py`:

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
| `remote_probe.py` | HTTP endpoints, telnet console, uptime sanity |
| `shutdown_probe.py` | ACPI S5 actually powers off |
| `verify_fat32.py` | Disk image is a real FAT32 |
| `test.sh`, `test.ps1` | Assorted local helpers |
