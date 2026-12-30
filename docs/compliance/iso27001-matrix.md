# ISO/IEC 27001:2022 Annex A Control Matrix — YamOS

| Control | Requirement | YamOS Implementation | Automated CI Evidence |
|---|---|---|---|
| A.5.15 / A.5.18 | Access control & multi-tenant separation | 6-role RBAC (`/etc/yamos/rbac.conf`), cross-agency HTTP `403`, read-only `security_auditor` | `make verify-rbac-governance` |
| A.5.24–A.5.28 | Incident response & SOC playbooks | `docs/observability-soc-governance.md`, `configs/soc-alert-rules.yml`, `kdump` minidump | `make verify-kdump-siem` |
| A.5.30 | ICT readiness for business continuity | 3-DC Geo-DR (`configs/dr-topology-3dc.conf`), Raft quorum, PR fencing, PITR | `make verify-geo-dr verify-cluster verify-chaos-matrix` |
| A.8.2 / A.8.5 | Privileged access & dual approval | Four-eyes Ed25519 approval (`/api/admin/governance/*`), Argon2id + TOTP, short-lived SSH certs | `make verify-rbac-governance verify-repro-sso` |
| A.8.9 / A.8.19 | Configuration & software integrity | Ed25519 boot module signing, `feature_policy` presets (`production`/`staging`/`airgap_dev`), signed `git pull` / `git bundle` | `make verify-devtools verify-git-updates verify-airgap` |
| A.8.15 / A.8.16 | Logging & monitoring | SHA-256 hash-chained `yaudit` + Merkle checkpoints, `yamobsd` secret/PII redaction, mTLS SIEM replay (`lost=0`) | `make verify-kdump-siem verify-security` |
| A.8.24 | Use of cryptography | mbedTLS 3.6.2 TLS 1.3, AES-256-GCM-SIV, ChaCha20-Poly1305, Ed25519, ML-KEM-768, ML-DSA-65, PKCS#11/KMIP HSM | `make verify-pqc-hsm check-vendor-lock` |
| A.8.28 | Secure coding & supply chain | `-Wall -Wextra -Werror`, GCC `-fanalyzer`, UBSan, fuzzing, SPDX/CycloneDX/OpenVEX/SLSA v1.0 L3, reproducible builds | `make analyze verify-fuzz sbom verify-repro-sso` |
