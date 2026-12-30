# YamOS National Observability, SOC Telemetry & Multi-Tenant Governance

## 1. Telemetry & Exporters (`/bin/yamobsd` + `/proc/metrics`)
`src/kernel/metrics.c` expands `/proc/metrics` with live PMM, PSI, RAS/ECC/AER, TCP, YamFilter DDoS scrubber, storage/NVMe SMART, and `kdump` readiness counters while preserving all existing histogram and trace-ring lines.

`/bin/yamobsd` exposes:
- `yamobsd metrics` — OpenMetrics / Prometheus text covering CPU/syscall, IRQ latency, NUMA, PMM, PSI, RAS/ECC, TCP, YamFilter drops, NVMe SMART, YamFS pools, YamPods, Raft quorum health, YSBASE lag, YamWeb p99, and `kdump`.
- `yamobsd prom-remote-write --host IP --port PORT [--path /api/v1/write]` — Prometheus Remote-Write protobuf wire format (`application/x-protobuf`, `X-Prometheus-Remote-Write-Version: 0.1.0`).
- `yamobsd otlp-export --host IP --port PORT [--path /v1/metrics]` — OpenTelemetry OTLP JSON metrics export with `correlation_id`.
- `yamobsd log-redact --in FILE --out FILE [--rotate-bytes N] [--service NAME]` — centralized secret/PII redaction (`Authorization: Bearer`, `password=`, `passphrase=`, `token=`, `secret=`, `cookie=`, `yam_admin_sid=`, `APP_KEY=`, PEM private keys, 64-hex keys, `nid=`, `ssn=`), structured JSONL output, deterministic rotation (`.1`), and zlib compression (`.1.z`).
- `yamobsd siem-stream --host IP --port PORT --ca FILE --cert FILE --key FILE` — mTLS (`MBEDTLS_SSL_VERIFY_REQUIRED`) streaming of signed `yaudit` hash-chain records and security events with persistent spooling, sequence ACKs, and automatic buffer-and-replay across collector outages (`lost=0`).

## 2. Kernel Crash Dump (`kdump`) & Offline Symbolication
- `src/kernel/kdump.c` binds automatically to the first blank (or already `YAMKDMP1`-tagged) writable non-RAM block device after `vd0` (never overwriting MBR/GPT/FAT32/YamFS disks).
- On `kpanic()` or `kpanic_with_frame()`, a lockless 16 KiB CRC32C-checked `YAMKDMP1` dump (register frame, `CR2`/`CR3`, task name, panic message, up to 16 validated stack frames, and trailing `klog` lines) is flushed one sector at a time to LBA 0.
- Offline symbolication:
  ```sh
  python3 scripts/tools/kdump_symbolicate.py --dump <crash.disk> --elf build/yamkernel.elf --json
  ```

## 3. Multi-Tenant RBAC & Four-Eyes Governance
Roles stored in `/etc/yamos/rbac.conf` (`user:role:ministry:agency:cluster:ed25519_pub_hex`):
- `super_admin` — full national control (default for legacy `root`/`admin` accounts without an RBAC override).
- `security_auditor` — read-only across all views; every mutating POST returns HTTP `403` (`RBAC_READONLY_DENY`).
- `regional_operator` — scoped to assigned `agency`/`ministry`; denied global user/RBAC/feature/power routes.
- `network_admin` — mutating scope restricted to `/api/admin/{net,firewall,exposure,tunnel,reauth}*`.
- `db_admin` — mutating scope restricted to `/api/admin/{db/,reauth}*`.
- `app_deployer` — mutating scope restricted to `/api/admin/{apps,sites,updates,reauth}*`.

Cross-agency requests (`?agency=` or JSON `"agency"`) return HTTP `403` (`RBAC_CROSS_AGENCY_DENY`).

High-blast-radius national operations (`fleet.rollout`, `pki.root_ca_rotate`, `cluster.fence_destroy`, `fw.global_flush`, `db.national_drop`, `audit.export_bundle`) require four-eyes approval via:
- `GET /api/admin/governance/approvals`
- `POST /api/admin/governance/propose`
- `POST /api/admin/governance/approve` (independent operator + Ed25519 signature over `<id>|<action>|<target>|<payload_sha256>`)
- `POST /api/admin/governance/execute` (`403` unapproved, `409` replay)

## 4. WCAG 2.1 AA Accessibility & UTF-8 Localization
`admin_ui.html` provides skip-to-content navigation, `banner`/`navigation`/`main` landmarks, `aria-live="polite"` status announcements, focus-visible outlines, `Intl.DateTimeFormat`/`Intl.NumberFormat` helpers, and embedded UTF-8 catalogs for **English (`en`)**, **বাংলা (`bn`)**, and **العربية (`ar`, RTL)**.

## 5. Incident-Response Playbooks
- **DDoS Playbook (`YamFilterDDoSSpike`):** Inspect `/proc/metrics` `yamfilter` counters, enable prefix drop rules via `/admin/net`, stream `yaudit` chain to SOC.
- **Kdump Playbook (`YamOSKernelCrashDumpCaptured`):** Capture crash disk image, run `kdump_symbolicate.py --elf build/yamkernel.elf`, verify CRC32C, quarantine faulty module/driver.
- **Hardware RAS Playbook (`YamOSEccUncorrectableError`):** Check `/proc/ras`, drain workloads via `yamclusterd`, replace DIMM.

Alert rules live in [soc-alert-rules.yml](../configs/soc-alert-rules.yml).
