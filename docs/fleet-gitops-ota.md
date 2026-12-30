# National Fleet Management, Direct Git-Pull Updates, Air-Gapped Supply Chain & Zero-Downtime OTA

This document describes YamOS Phase 6's fleet orchestration, zero-touch
provisioning, sovereign identity, supply chain integrity, A/B ring OTA, and
direct native `git pull` / `git bundle` update architecture.

## 1. Hierarchical Fleet Control Plane (`/bin/yamfleetd`)

- **Hierarchy:** `Ministry -> Agency -> Region -> DC -> Cluster -> Node`
  supporting 10,000–100,000+ nodes behind regional pull-through relays.
- **Transport:** Mutual-TLS (`MBEDTLS_SSL_VERIFY_REQUIRED`) between fleet
  controller, regional relays, and enrolled nodes.
- **Backbone Resilience:** Regional relays cache signed `YAMGITOPS1` bundles
  so nodes continue converging during intermittent national backbone outages.

## 2. Zero-Touch Signed Unattended Provisioning

- Boot template: [pxe-ipxe-uefi-boot.ipxe](../configs/pxe-ipxe-uefi-boot.ipxe).
- `/bin/yaminstall --print-plan <file> --require-signed --pubkey-hex <key>` and
  `--answer <file> --require-signed --pubkey-hex <key>` verify the Ed25519
  `answer_sig=` covering every line of the answer file (hard-rejecting unsigned
  or 1-byte tampered answer files).
- Supports `fleet_url`, `fleet_ministry`, `fleet_agency`, `fleet_region`,
  `tpm_enroll=1`, and `zero_root_password=1` (eliminating static root passwords).

## 3. Declarative GitOps & Atomic A/B Ring OTA

- Desired-state bundles (`YAMGITOPS1`) are Ed25519-signed and converge OS
  config, firewall policy, VRF, package pins, user roles, and service units with
  automatic drift remediation and `SYS_AUDIT_LOG` entries.
- Kernel A/B OTA (`src/os/services/config/ab_boot.c`, `SYS_BOOT_CTL`) rolls out
  across 5 rings (`Canary -> 1% -> 10% -> 50% -> 100%`). Any canary health
  failure triggers automatic slot rollback and halts rollout before any
  production ring is touched.

## 4. Enterprise & Sovereign Identity (`--auth-drill`)

- **OIDC JWT (`EdDSA`)** with issuer/audience/ministry/role/expiry validation
  and tamper rejection.
- **SAML 2.0** signed XML assertions with tamper rejection.
- **FIDO2 / WebAuthn L2** (`rpIdHash`, `UP|UV`, monotonic `signCount`, Ed25519
  signature over `authData || SHA256(clientDataJSON)`).
- **National PKI / Smartcard X.509** client-cert verification via mbedTLS.
- **LDAPS** TLS directory bind (`LDAPv3` BindRequest/BindResponse).
- **Short-lived OpenSSH certificates** (`ssh-ed25519-cert-v01@openssh.com`,
  5-minute TTL, principal-bound, expired/tampered rejected) with static
  passwords disabled in sovereign lockdown.

## 5. Sovereign Supply Chain & Air-Gapped Media Bundles

- `scripts/release/generate_sbom.py` emits Ed25519-signed:
  - **SPDX 2.3** (`yamos-1.1.0.spdx.json` + `.sig`)
  - **CycloneDX 1.5** (`yamos-1.1.0.cdx.json` + `.sig`)
  - **OpenVEX v0.2.0** (`yamos-1.1.0.vex.json` + `.sig`)
  - **SLSA v1.0 Level 3+ Provenance** (`yamos-1.1.0.slsa.intoto.jsonl` + `.sig`)
- `scripts/release/airgap_bundle.py --export` / `--verify` creates and
  verifies signed offline media bundles (`bundle-manifest.json` + `.sig`,
  `ypkg3-repo-index.json`, `sbom/`, `signed-answer.conf`, `demo-app.bundle`).
  Verified offline inside QEMU with `-nic none` via `yamfleetd airgap-import`.
- `scripts/release/verify_reproducible.py --two-host` runs two isolated build
  environments (`builder-alpha` vs `builder-beta`) verifying bit-for-bit
  identical hashes across all 16 release artifacts plus SLSA L3 subject match.

## 6. Direct Native `git pull` & Air-Gapped `git bundle` Updates

Legacy `.json` manifest polling is no longer required for Git-hosted apps:

- **HTTPS / SSH pull:**
  `yamfleetd git-pull --site <id> --repo <https://...|ssh://...> --branch main [--tag <t>] --require-signed 1 --allowed-signers <file> [--db <ysbase_db>]`
  uses native `/bin/yamgit` (over TLS 1.3 or `yamssh`), verifies the embedded
  Ed25519 signature (`YAM-SIG-ED25519:<hex>`) on the tag/commit, stages into
  `/var/www/<id>/releases/<sha>`, takes a pre-migration `YSBASE` backup when
  `--db` is set, and atomically flips `current.sha` / `prev.sha`.
- **Rollback:**
  `yamfleetd git-rollback --site <id> --mode code_only|code_and_db [--db <ysbase_db>]`
- **Offline air-gapped update:**
  `yamfleetd git-bundle-apply --site <id> --bundle <file.bundle> --require-signed 1 --allowed-signers <file>`
  parses standard `# v2 git bundle` headers and unpacks PACK v2 directly into
  `.git/objects` with zero network access.
- **Admin API & UI (`/admin/updates`):**
  Authenticated CSRF-protected routes `/api/admin/updates/git-{status,config,pull,rollback,bundle}`
  power the **Direct Git Pull & Air-Gapped Bundle** panel.
