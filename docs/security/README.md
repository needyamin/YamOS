# YamOS 1.1 — Security Documentation

Phase 0 of [`implementation_plan.html`](../../implementation_plan.html) defines the security
contract for the three 1.1 features before any of them ships:

| Feature | Daemon | Profile | Phase |
| --- | --- | --- | --- |
| VMware guest integration | `yamguestd` | `YAM_PROFILE_GUEST` / `YAM_SECCOMP_PROFILE_GUEST` | 2 |
| Spid3rWeb install &amp; auto-update | `spid3rwebd` | `YAM_PROFILE_UPDATER` / `YAM_SECCOMP_PROFILE_UPDATER` | 4 |
| YamTunnel (Docker gateway) | `yamtunnel` | `YAM_PROFILE_TUNNEL` / `YAM_SECCOMP_PROFILE_TUNNEL` | 5 |

## Documents

- [threat-model-1.1.md](threat-model-1.1.md) — assets, actors, trust boundaries, abuse cases and the control that answers each one.
- [key-lifecycle.md](key-lifecycle.md) — every key and secret: where it comes from, where it lives, how it rotates, revokes and is zeroized.
- [audit-events.md](audit-events.md) — the event schema and the required audit events for 1.1.

## Enforcement

Security is not a doc-only promise here. The invariants below are checked mechanically:

- `make verify-phase0` (`scripts/probes/security/security_baseline_probe.py`) runs on every `make verify-security`
  and fails if any profile mapping, default-off rule or admin hardening invariant is missing.
- `make verify-security` (Phase 8 red-team gate) boots QEMU and exercises the admin API,
  seccomp profiles, capability attenuation and the audit chain live.
- `make check-contracts` keeps the kernel and userland syscall headers in sync.

## Default-off rule

No 1.1 feature adds a listener, an autostart service or a network peer on a fresh install.
`spid3rwebd` and `yamtunnel` are **absent from the boot service table** until their phase
lands, and when they do land they start disabled or opt-in. `yamguestd` landed with Phase 2:
PID 1 starts it, but it binds no network listener and stays idle unless the VMware backdoor
answers:

- `yamguestd` — no network listener (VMware backdoor only; `SYS_GUEST_CTL` bounded bridge).
- `spid3rwebd` — timer-driven outbound HTTPS only; no listener.
- `yamtunnel` — **off** until an administrator opts in with a one-time enrollment token;
  the gateway listens on the tunnel interface only, never on the physical NIC.
