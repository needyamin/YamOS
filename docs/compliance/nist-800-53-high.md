# NIST SP 800-53 Rev 5 High-Baseline Mapping — YamOS

| Family | Key Controls | YamOS Subsystem | Verification Gate |
|---|---|---|---|
| **AC** (Access Control) | AC-2, AC-3, AC-4, AC-6 | `src/nexus/mac.c`, `src/security/seccomp.c`, RBAC & cross-agency isolation in `admin_api.c`, `feature_policy.c` | `verify-rbac-governance`, `verify-devtools`, `verify-security` |
| **AU** (Audit & Accountability) | AU-2, AU-3, AU-6, AU-9, AU-11 | `src/security/audit.c` (SHA-256 chain + WORM seal + Merkle checkpoint), `/bin/yamobsd siem-stream` | `verify-kdump-siem`, `verify-attestation` |
| **CM** (Configuration Mgmt) | CM-2, CM-3, CM-7 | `yamfleetd` signed GitOps convergence, `production` default lockdown, direct signed `git pull` | `verify-fleet-scale`, `verify-git-updates` |
| **CP** (Contingency Planning) | CP-4, CP-9, CP-10 | `yamfsctl` RAID-Z2/WORM/encrypted send+recv, `yamdbctl` PITR, dual-VM Geo-DR failover | `verify-storage-ha`, `verify-geo-dr`, `verify-chaos-matrix` |
| **IA** (Identification & Auth) | IA-2, IA-5, IA-8 | `authd` Argon2id + TOTP, `yamfleetd --auth-drill` (OIDC/SAML2/FIDO2/PKI X.509/LDAPS/ephemeral SSH cert) | `verify-repro-sso`, `verify-admin` |
| **SC** (System & Comm Protection) | SC-7, SC-8, SC-12, SC-13, SC-28 | `YamFilter` DDoS scrubber, WireGuard, TLS 1.3 mTLS, ML-KEM-768/ML-DSA-65, volume AES-256-GCM-SIV | `verify-pqc-hsm`, `verify-carrier-routing`, `verify-tunnel` |
| **SI** (System & Info Integrity) | SI-2, SI-3, SI-4, SI-7 | `ab_boot.c` canary rollback, `kdump.c` CRC32C crash capture, `check_inline_asm.py`, `analyze` | `verify-fleet-scale`, `verify-kdump-siem`, `analyze` |
| **SR** (Supply Chain Risk) | SR-3, SR-4, SR-6, SR-11 | `vendor.lock.json`, SPDX 2.3 + CycloneDX 1.5 + OpenVEX v0.2.0 + SLSA v1.0 L3, `airgap_bundle.py` | `check-vendor-lock`, `sbom`, `verify-airgap`, `verify-repro-sso` |
