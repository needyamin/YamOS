# Coordinated Vulnerability Disclosure (CVD) & CVE Policy — YamOS

## 1. Scope
Covers the YamOS kernel (`src/`), Ring-3 core daemons (`authd`, `yamssh`, `mtls-admin`, `tls-worker`, `yamrouted`, `yamdnsd`, `yamattestd`), cryptographic core (`src/crypto/`), package manager (`ypkg3`), and official boot/release tooling (`scripts/signing/`, `scripts/release/`).

## 2. Intake & Reporting
- **Encrypted intake:** Security researchers and national CERT partners submit reports encrypted with the published national security team Ed25519/X25519 (and hybrid ML-KEM-768) intake key.
- **Acknowledgement SLA:** Within **24 hours** of receipt (**4 hours** for Critical active exploitation).
- **Triage & CVE assignment:** Confirmed defects receive a canonical advisory ID (`YAMOS-SA-YYYY-NNNN`), CVSS v3.1 score, and affected version/architecture matrix (`x86_64`, `aarch64`, `riscv64`).

## 3. Remediation & Patch SLAs
| Severity | CVSS v3.1 | Target Fix | Emergency Advisory |
| --- | --- | --- | --- |
| Critical | 9.0–10.0 | **48 hours** | Immediate signed bulletin + `ypkg3` hotfix |
| High | 7.0–8.9 | **7 days** | Coordinated disclosure within 14 days |
| Medium | 4.0–6.9 | **30 days** | Included in monthly security rollup |
| Low | 0.1–3.9 | **90 days** | Next scheduled minor release |

## 4. Advisory Signing & Distribution
- Every advisory and emergency patch bundle is signed using the **3-of-5 HSM quorum ceremony** (`scripts/signing/hsm_quorum_ceremony.py`) with dual **Ed25519 + ML-DSA-65 (FIPS 204)** signatures.
- Nodes verify both signatures before installing updates via `ypkg3` / `yam_update_verify_dual_pqc()`.
- All security fixes are accompanied by a regression test added to `make verify-security` or `fuzz/corpus/`.
