# YamOS 1.1 Threat Model

Status: **Phase 0 baseline** (reviewed before feature work starts).
Scope: VMware guest experience, Spid3rWeb auto-update pipeline, YamTunnel gateway to
Docker / Proxmox. Baseline YamOS 1.0.0-LTS controls (YamGraph capabilities, seccomp-lite,
signed boot manifest, Ed25519 keyring, Argon2id + TOTP, hash-chained audit log, mTLS admin,
seccomp-confined services) are assumed and referenced, not re-derived.

## 1. Data flows in scope

1. **Guest → hypervisor**: `yamguestd` publishes hostname / IP / tools status over the
   VMware backdoor RPC (I/O port `0x5658`), receives time and shutdown requests.
2. **YamOS → upstream**: `spid3rwebd` fetches a signed manifest and source tarball from
   `github.com/needyamin/spid3r_web`, verifies, builds, migrates, switches.
3. **Remote admin → YamOS → infra**: a WireGuard peer reaches the YamOS gateway over
   `wg0`; the gateway proxies allowlisted Docker Engine API and Proxmox VE API calls
   to hosts the administrator explicitly added.

## 2. Assets

| Asset | Why it matters |
| --- | --- |
| Boot & update integrity | A forged kernel/module or app update is persistent code execution |
| Admin credentials & sessions | Full control of services, filesystem, exec, power |
| Spid3rWeb `APP_KEY` and database | Session forgery, data loss |
| WireGuard private keys & enrollment tokens | Network entry into the management plane |
| Docker / Proxmox API credentials | Control over containers and VMs outside YamOS |
| Audit log | Only record of who changed what |
| Availability of the guest | Host DoS / noisy-neighbour impact |

## 3. Actors

| Actor | Capability assumed |
| --- | --- |
| A1 LAN attacker | Can reach any port the guest exposes; cannot read guest disk |
| A2 Malicious / compromised upstream | Controls `spid3r_web` `main` branch or a MITM position |
| A3 Stolen credential holder | Has an admin cookie, CSRF token, enrollment token or PVE token |
| A4 Malicious tunnel peer | Valid WireGuard peer, tries to reach hosts beyond its grant |
| A5 Compromised workload | Code running in a container / VM on a connected Docker or Proxmox host |
| A6 Local unprivileged user | Ring-3 user inside YamOS with no capabilities |
| A7 Supply-chain attacker | Tries to get code into build inputs or CI |

## 4. Trust boundaries & assumptions

- **Root of trust**: signed boot manifest + pinned Ed25519 keys in the kernel/keyring.
  The hypervisor and physical host are trusted; a compromised ESXi host is out of scope.
- **Kernel boundary**: YamGraph capability slots + seccomp-lite profiles are the only
  enforcement points for new daemons; both must be present before a daemon may spawn.
- **Clock**: TLS and manifest freshness depend on a sane clock. `yamguestd` host time
  sync is part of the security chain, not just convenience; until synced, certificate
  validation uses the kernel's monotonic clock + build timestamp window.
- **Randomness**: keys come from the kernel CSPRNG (`/dev/urandom`, ChaCha20, `RDRAND`
  guarded by CPUID). QEMU `qemu64` has no `RDRAND`; virtio-rng is the entropy source there.
- **TPM 2.0**: optional. When present, tunnel and update keys are sealed; when absent,
  keys are 0600 files with the same rotation/zeroize rules and a warning in the audit log.

## 5. Abuse cases and controls

Each row names the control that must exist and the phase that owns it. A control is only
"present" when its probe passes.

| ID | Abuse case | Control | Phase | Verified by |
| --- | --- | --- | --- | --- |
| T-01 | Forged `spid3r_web` manifest / tarball | Pin maintainer Ed25519 key; verify signature over canonical manifest (commit SHA + tarball SHA-256); refuse unknown key IDs | 1 | `verify-spid3rweb` tamper suite |
| T-02 | Replay of an older signed manifest (downgrade) | Refuse manifest whose version/commit is not newer than installed; record last-seen commit; audit `UPDATE_VERIFY_FAIL` | 1, 4 | `verify-spid3rweb` replay case |
| T-03 | Malicious upstream code after install | Runs as Ring-3 service under `YAM_PROFILE_UPDATER` + `YAM_SECCOMP_PROFILE_UPDATER` (no shadow, no MMIO, no exec of privileged bins); health-gated switch; snapshot rollback | 4 | `verify-spid3rweb`, `verify-security` |
| T-04 | Docker socket abuse / container escape | Endpoint-allowlisted proxy; deny `exec`, `privileged`, bind mounts, image pull by default; raw `docker.sock` never mounted into a web worker; Ring-3 only | 5 | `verify-tunnel` red-team |
| T-05 | Proxmox token theft / over-privilege | Scoped API token (default `PVEAuditor`, console needs explicit `VM.Console`); token stored 0600, masked in API, revocable; TLS pinned to node cert | 5 | `verify-tunnel`, `verify-admin` |
| T-06 | SSRF from a connector to metadata / link-local | Connector URLs restricted to admin-added hosts; YamFilter denies egress to `169.254.0.0/16`, `fe80::/10`, `::ffff:169.254.169.254`; no arbitrary proxy target from request | 5 | `verify-tunnel` SSRF cases |
| T-07 | Tunnel peer lateral movement | Gateway only — no IP forwarding/NAT; only enabled connector routes; per-route auth + rate limit | 5 | `verify-tunnel` |
| T-08 | Enrollment token replay | 128-bit CSPRNG token, single use, TTL <= 10 min, bound to device name, stored hashed, audit on issue/redeem/fail | 5 | `verify-tunnel` |
| T-09 | Admin session hijack / CSRF / fixation | 256-bit session id, `HttpOnly; SameSite=Strict`, per-session 128-bit CSRF required on every POST, Origin/Host match, session destroyed on login, IP-bound session, 30 min idle TTL | 0 | `verify-admin`, `verify-phase0` |
| T-10 | Admin brute force / flood | 5 failures → 30 s lockout per IP; 150 requests / 10 s per IP; audit `ADMIN_LOCKOUT` | 0 | `verify-admin` lockout case |
| T-11 | VMware backdoor abused as an exec channel | Bounded command set only (version, RPC guestinfo, host time, shutdown); no arbitrary command execution; `guestinfo.yamos.*` config is parsed, never shell-evaluated | 2 | `verify-vmware` |
| T-12 | Secret leakage through guestinfo | Only hostname, IP, OS version, tools status published; secrets never written to guestinfo, cmdline or logs | 2 | `verify-vmware` |
| T-13 | New daemon escapes its sandbox | Capability profile per daemon (least privilege) + sealed seccomp profile with KILL rules on privileged syscalls; `no_new_privs`; profile applied before first syscall | 0 | `verify-phase0`, `verify-security` |
| T-14 | Audit log tampering / gaps | SHA-256 hash chain; append-only file; `yaudit verify --json`; every state change emits an event | 0 | `verify-security` audit chain |
| T-15 | Supply-chain injection into build inputs | New artifacts pinned in `vendor.lock.json`; `check-secrets`; SBOM per release; reproducible builds | 1, 7 | CI gates |
| T-16 | Local unprivileged user reaches control plane | Control-plane syscalls require `uid==0` + capability; `CAP_DENY` / `AUTH_DENY` audited | 0 | `verify-security` |

## 6. Non-goals

- Defending against a compromised hypervisor, ESXi admin or physical DMA attacker.
- Side-channel (timing/cache) attacks between co-resident VMs.
- Full open-vm-tools feature parity (clipboard, drag-and-drop, HGFS).
- Hiding the fact that YamOS is running from the network (it is a server OS).
- Protecting against an administrator who deliberately exfiltrates their own keys.

## 7. Residual risks accepted for 1.1

- Admin dashboard is served over plain HTTP on port 80 for LAN bootstrap; the TLS/mTLS
  paths (`yamweb` :443, `mtls-admin` :8443) are the supported remote transports. The
  threat model treats port 80 as trusted-LAN only and the setup wizard warns when it is
  reachable off-link.
- Without TPM, keys are protected by file permissions and process isolation only.
- Upstream `spid3r_web` has no tagged releases yet; Phase 1's signed-manifest contract
  is a prerequisite for enabling auto-update in production.

## 8. Review checklist (Phase 0 gate)

- [x] Every 1.1 feature has an owning daemon, capability profile and seccomp profile.
- [x] Every new daemon has a least-privilege capability set (no `SHADOW`, no `MMIO`, no `EXEC` unless required).
- [x] Default install adds zero listeners and zero autostart services.
- [x] Admin auth, CSRF, Origin and lockout controls are present and probe-covered.
- [x] Audit events for tunnel, update and guest actions are specified before implementation.
- [x] Non-goals and residual risks written down rather than implied.
