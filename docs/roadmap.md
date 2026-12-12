# Roadmap

The **server pivot** turned a desktop OS into a headless one. It ran in eight
phases, each with a gate. `plan.html` is the per-phase record with the evidence
behind every checkbox; this page is the summary.

| Phase | What it did | Status |
| --- | --- | --- |
| 0 | Baseline audit, tag `gui-freeze-v0.5` | **done** |
| 1 | Console-first: text shell becomes the primary UI | **done** |
| 2 | Remove the compositor and all GUI apps | **done** |
| 3 | Remove GUI-only drivers, input and boot assets | **done** |
| 4 | Server init, users and config | **done** |
| 5 | Networking CLI | **done** |
| 6 | Packages, logging and persistence | **done** |
| 7 | Remote access | **partial** — A+B done, Stage C open |
| 8 | Docs, version, final verification | **done** (gate met) |

## Phase 7 — the one that is still open

Stage A and B landed in commit `9401cba`:

- `httpd` serving `GET /status` on port 80 from live kernel state.
- `telnetd` bridging port 2323 to the console session.
- `scripts/remote_probe.py` covering both.

**Stage C — TLS on the 2323 listener — is not done.** It needs:

1. Certificate provisioning: a key and self-signed certificate under
   `/etc/yamos`.
2. The `altcp_tls` glue that the `lwip-port` branch would supply.

Until it lands, both listeners are plaintext and port 2323 is an unauthenticated
console. The roadmap keeps Phase 7 open for this reason, and
[known-issues.md](known-issues.md) says so plainly.

## Post-roadmap work

Two adoptions that were not in the original plan, both on branches:

| Branch | What | State |
| --- | --- | --- |
| `fatfs-acpi` | FatFs R0.16 behind the VFS; ACPI FADT + S5 poweroff | Complete and verified, not merged to `main` |
| `lwip-port` | lwIP 2.2.0 alongside the native stack | Stage 1 only — `lwping` uses lwIP, real traffic does not |

Both branch from the same Phase 8 commit and touch `Makefile`,
`src/kernel/shell.c` and `src/kernel/main.c`, so merging both will conflict in
those three files. The intended shape is a stack: FatFs first, then lwIP rebased
on top.

## What "done" meant for Phase 8

The gate was: docs match reality, one version string, verify gate green. It was
met as follows, and this is the standard the rest of the project is held to:

- The only version token any transcript prints is `v0.6.0-server`, three times
  (kernel banner, boot-complete, REPL banner).
- `make verify-log` exits non-zero unless every server assertion holds — it used
  to end in `|| true` and always succeed.
- One uninterrupted session covers boot → login → network → `ypkg` → remote.
- Remaining gaps were written down rather than hidden.

## Next, if you are picking this up

1. Land `fatfs-acpi` on `main` (fast-forward, no conflicts).
2. Finish `lwip-port`: port `https.c` onto `altcp_tls`, then `httpd`/`telnetd`,
   then delete `tcp.c`/`udp.c` and the six `yn_*` call sites.
3. Stage C: certificate provisioning, then TLS on 2323.
4. Fix the AI accelerator's `default:` case to report `JOB_ERROR`.
5. Either implement I2C/SPI or stop printing "ready".
