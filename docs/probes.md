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

## `tls_probe.sh`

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

## `irq_probe.py`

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
| `tls_probe.sh` | Port 2323 completes a verified TLS handshake and refuses plaintext |
| `irq_probe.py` | PS/2 keyboard delivers IRQ1 — types `ver` via `sendkey` |
| `shutdown_probe.py` | ACPI S5 actually powers off |
| `verify_fat32.py` | Disk image is a real FAT32 |
| `test.sh`, `test.ps1` | Assorted local helpers |
