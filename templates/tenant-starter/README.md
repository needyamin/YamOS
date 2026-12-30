# Audited Tenant Starter Templates (YamOS)

Templates in this directory provide hardened, policy-compliant starting points for teams and tenants deploying onto YamOS:

- `yampod.manifest` — Declarative multi-zone `YamPods` workload manifest with anti-affinity, strict cgroup v2 CPU/RAM/IO/net limits, and HPA bounds.
- `policy-airgap.conf` — Default Air-Gapped Developer policy preset (`/etc/yamos/features.conf`) allowing local utilities and offline `git bundle` operations while blocking all outbound network tools.
- `deploy-git.sh` — Direct native `git pull` / `git bundle` deployment template using Ed25519 signature verification against `allowed_signers` (zero `.json` manifests).

Always review tenant scope (`tenant=`, `org=`) and obtain four-eyes approval before promoting changes to production clusters.
