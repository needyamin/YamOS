# Common Criteria EAL4+ & Regulator Assurance Map — YamOS

## Target of Evaluation (TOE) Boundary
- **Kernel & Security Core:** `src/kernel/`, `src/security/`, `src/nexus/`, `src/crypto/`, `src/arch/`
- **Network & Storage Isolation:** `src/net/yamfilter/`, `src/net/fabric.c`, `src/fs/yamfs/`
- **Control Plane & Identity:** `src/os/services/httpd/admin_api.c`, `src/os/apps/{authd.matrix,yamfleetd.c,yamobsd.c,yamclusterd.c,yamattestd.c,yampod_sched.c}`

## Independent Third-Party Source Audit Scope
1. Memory safety & Ring-0 purity (`-Wall -Wextra -Werror -fcf-protection=branch -DYAM_LOCKDEP`, 0 `-fanalyzer` warnings, audited inline assembly).
2. Cryptographic implementation review (`src/crypto/`, mbedTLS 3.6.2 pin in `vendor.lock.json`, PQC ML-KEM-768 / ML-DSA-65, HSM PKCS#11/KMIP interface).
3. Authentication, RBAC & four-eyes dual-approval enforcement (`admin_api.c`, `authd.matrix`).
4. Supply-chain reproducibility & boot chain integrity (`modules.manifest`, `sign_boot_modules.py`, `verify_reproducible.py --two-host`).

## DR Audit Report Template
- **Drill Date / Operators (Dual):** `<date> / <op-1>, <op-2>`
- **Scenarios Executed:** Power-loss, fiber cut, asymmetric partition, disk failure/bit-rot, BGP flap, DDoS scrub, HSM failover, split-brain quorum
- **Measured RPO / RTO:** `<RPO_s> / <RTO_s>` (SLA: `<= 5s` / `<= 60s`)
- **Silent Data Corruption Check:** `<sha256_match / fsck_result>`
- **Independent Witness Signature (Ed25519):** `<pending external witness>`
