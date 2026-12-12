# YamOS — Audited README (`readme2.md`)

This is a **correction audit** of `README.md`, produced by verifying every major
claim against the actual source tree (commit `df90450`, "v0.5.0 development").
Each finding below was checked directly in the code — file paths are given so
you can re-verify.

**Verdict:** most of the README is accurate (roughly 80% of claims verify),
but it contains **one build-breaking omission, a self-contradictory TLS/HTTPS
story, several references to documents that do not exist, and a feature list
that both understates and (in one spot) overstates the tree**.

---

## 1. Claims in README.md that are FALSE or broken

### 1.1 The Quick Start does not work on a fresh clone (critical)

`README.md` says:

```bash
make setup
make iso
make run
```

**This cannot work.** The Makefile hard-links mbedTLS into the kernel:

- `Makefile:31` — `KERNEL_CFLAGS` includes `-Ithird_party/mbedtls/include`
- `Makefile:40-42` — link requires `third_party/mbedtls/library/libmbedcrypto.a`,
  `libmbedx509.a`, `libmbedtls.a`

But:

- `third_party/` **does not exist in the repo** (confirmed) and is
  **gitignored** (`.gitignore`: `third_party/`)
- `make setup` installs nasm/gcc/xorriso/mtools/qemu/ovmf and clones Limine,
  but **never fetches or builds mbedTLS**

A fresh clone therefore fails at the kernel link step. To actually build you
must manually clone mbed TLS (v3.x, PSA crypto is used — `src/net/tls.c`
includes `psa/crypto.h`) into `third_party/mbedtls` and build its static
libraries before `make iso` succeeds.

Also unmentioned: `make iso` needs `xxd` (used at `Makefile:107` to embed
`src/net/certs/isrgrootx1.pem`), which is not in the `make setup` apt list
(it ships with `vim-common`).

### 1.2 The "Documentation" section references 5 files that do not exist

`README.md` lines 222-226 list:

| Claimed file      | Exists? |
| ----------------- | ------- |
| `developer.html`  | ❌ no   |
| `DEBUGGING.md`    | ❌ no   |
| `future_plan.txt` | ❌ no   |
| `implementation_plan.md` | ❌ no |
| `task.md`         | ❌ no   |

What actually exists at the root: `README.md`, `plan.html` (roadmap + market
analysis), `plan.txt` (implementation plan), `CODEX_MEMORY.txt` (agent memory,
gitignored), `Makefile`, `limine.conf`, `linker.ld`, `LICENSE`. Plus
`src/os/README.md` (OS-layer layout — this one is real).

### 1.3 "TLS/HTTPS + certificate store" is listed as missing — it partially exists

The "Not Complete Yet" list says TLS/HTTPS is missing, and the Networking row
says TLS is only a "bounded TLS ClientHello probe". That contradicts the tree:

- `src/net/https.c` (283 lines) — a **real mbedTLS TLS 1.2/1.3 HTTPS GET
  client** running over the kernel TCP stack, with the embedded ISRG Root X1
  trust anchor (`src/net/certs/isrgrootx1.pem`, compiled in via `xxd`)
- `src/net/tls.c` (227 lines) — certificate-store bootstrap + ClientHello probe
- `src/os/services/compositor/wl_browser.c` actually **routes `https://` URLs
  through `https_get()`** (line 1011), handles redirects (line 1033), and its
  title bar reads "YamBrowser OSS · about:yamos · **HTTP/HTTPS** + reader"

Honest wording: HTTPS fetch exists in-tree and is wired into the browser, but
it is a minimal GET-only client without session reuse, full error handling,
or hardening — not "missing", and not "production HTTPS" either.

### 1.4 "Package manager/downloader" is listed as missing — ypkg exists

`src/os/services/ypkg/ypkg.c` (396 lines) is a package installer wired into
`src/os/services/installer/installer.c`, exposed via the Terminal as
`installer status` / `install` / `install kernel-net`, with an HTTPS manifest
path (`/.well-known/yamos/kernel-net.ypkg`). What is genuinely missing is
package signatures, a real package database, and completed install
transactions — the feature is *partial*, not absent.

### 1.5 Version strings are worse than the README admits

README warns "some banners may show older labels". Reality — **three different
old versions inside one boot**:

| Location | String |
| --- | --- |
| `src/kernel/main.c:151` | `YamOS Kernel v0.3.0` |
| `src/kernel/main.c:349` | `YamOS v0.4.0 — BOOT COMPLETE` |
| `src/kernel/shell.c:72` and `:659` | `YamKernel v0.2.0` |
| git commits / README | `v0.5.0 development` |

---

## 2. Claims verified as TRUE

These were spot-checked in the source and hold up:

- **Makefile targets**: `setup`, `iso`, `run`, `run-uefi`, `run-serial`,
  `run-serial-only`, `debug`, `verify-log`, `clean` all exist, with 256M RAM,
  2 CPUs, and `timeout 120s` on verify as described.
- **`scripts/test.ps1` modes**: `run` (default), `serial`, `headless`,
  `verify`, `debug` — all implemented, all routing into WSL Ubuntu.
- **Build outputs**: `yamkernel.elf`, `yamkernel.iso`, `authd.elf`,
  `hello.elf`, `exec-test.elf`, `orphan-test.elf`, `logo.bin`,
  `wallpaper.bin`, `yamos-fat32.disk` — all produced by the Makefile.
- **Limine modules**: `limine.conf` loads `authd.elf`, `hello.elf`,
  `exec-test.elf`, `orphan-test.elf` exactly as claimed.
- **Boot probes**: `src/os/bin/init.c` registers `/bin/hello` but does not
  auto-run it, and runs `boot-probes` (`exec-test` →
  `sched_drain_deferred_reaps()` → `orphan-test`) as documented.
- **Syscall ABI**: `SYS_SELECT=92`, `SYS_FCNTL=93`, `SYS_EXECVE=94`,
  `SYS_SCHED_INFO=47`, `SYS_CHDIR=28`, `SYS_GETCWD=29`, `SYS_OPENAT=82` —
  all match `src/kernel/api/syscall.h`. `SYS_SENDTO`/`SYS_RECVFROM` honestly
  return `-1` (`src/cpu/syscall.c:1238-1239`), matching the README's claim.
- **Terminal commands**: `ls`, `cat`, `mkdir`, `touch`, `rm`, `write`, `cd`,
  `pwd`, `sched`, `installer status`, `install` all present in
  `src/os/services/compositor/wl_terminal.c`.
- **`Ctrl+Shift+Y` bypass**: implemented at
  `src/os/services/compositor/compositor_input.c:449`.
- **Setup persistence**: `/var/lib/yamos/system.pro` path confirmed
  (`compositor.c:41`); 8-account limit confirmed (`YAM_MAX_USERS 8`).
- **BDT clock**: status bar renders "HH:MM:SS BDT" (`compositor_render.c:520`).
- **FAT32 rename = copy-then-unlink**: true — implemented in `sys_rename`
  (`src/fs/vfs.c:1121-1142`), not in `fat32.c` (which has no rename code).
- **SMP**: AP cores boot and park (`src/cpu/smp.c:95`); scheduler is
  single-CPU as stated.
- **Kernel flags**: `YAM_PREEMPTIVE 1`, `YAM_WAYLAND 1`,
  `YAM_DEMO_TASKS 0` in `src/kernel/main.c` — matches README.
- **YamGraph**: `src/nexus/` has `graph.c`, `channel.c`, `capability.c`.
- **Source tree layout**: every path in the README's tree map exists.
- **Assets**: `logo.png`, `owl_wallpaper.jpg`, `wallpaper.png` exist and match
  the Makefile's splash pipeline.

## 3. Subsystems that exist but are thinner than "In-tree" implies

The README's status table says "In-tree" for several small components. They
exist but are minimal — line counts from the tree:

| Component | File | Lines | Reality |
| --- | --- | --- | --- |
| IPC core | `src/ipc/ipc.c` | 19 | Pure scaffolding (README does say so) |
| Audio | `src/drivers/audio/audio.c` | 47 | No real codec/output driver |
| Wi-Fi | `src/drivers/net/iwlwifi.c` | 136 | Stub, no firmware loading |
| Bluetooth | `src/drivers/bluetooth/hci_usb.c` | 113 | Stub transport |
| USB XHCI | `src/drivers/usb/xhci.c` | 275 | Minimal controller path |
| TLS core | `src/net/tls.c` | 227 | Probe + store bootstrap only |

To the README's credit, the "Current Desktop Behavior" section honestly
discloses the Wi-Fi/Bluetooth/audio blockers. The "In-tree" status labels
oversell them slightly.

## 4. Corrected "Not Complete Yet" list

What is *genuinely* missing (verified), after removing the false entries:

- **mbedTLS build integration** — must be provided manually (see §1.1)
- Full TLS session management, certificate validation beyond the single
  embedded root, HTTPS hardening
- Package signatures and completed ypkg install transactions
- Dynamic linker completion, TLS program headers, thread-group teardown,
  full signals, file-backed `mmap`, `epoll`, PTYs/termios, real
  permissions/users, sendto/recvfrom UDP fd semantics (stubs return -1)
- Multi-core scheduling (APs park), bare-metal driver coverage
- Package manager *completion* (ypkg is partial, not absent)

## 5. Real documentation map

| File | What it is |
| --- | --- |
| `README.md` | Original README (contains the inaccuracies above) |
| `readme2.md` | This audit/correction |
| `plan.txt` | Current implementation plan (process ABI, TLS, ypkg, …) |
| `plan.html` | Development roadmap + market analysis |
| `CODEX_MEMORY.txt` | Compact agent-facing project memory (gitignored) |
| `src/os/README.md` | OS-layer layout and app-facing rules |
| `Makefile` | Authoritative build/run/verify reference |

---

*Audit performed against commit `df90450` ("v0.5.0 development"), main branch,
working tree clean. Every claim above is traceable to a named file and line.*
