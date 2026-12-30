# YamOS Operator Manual (Offline Reference)

## Daily Operations
- Verify boot integrity: inspect serial log for `[SEC-BOOT] Ed25519-signed modules.manifest verified`.
- Inspect health & telemetry: `/proc/metrics`, `/proc/ras`, `/proc/yamfs_pools`, or `yamobsd metrics`.
- Manage policy presets: `/admin/features` supports `production`, `staging`, `airgap_dev`, and `developer`.
- Direct Git updates: configure repository URL, branch, and `allowed_signers` in `/admin/updates` or run `yamfleetd git-pull` (zero `.json` manifests).
- Rollbacks: `yamfleetd git-rollback --site <id> --mode code_only|code_and_db`.
- Crash diagnostics: collect `vd1` crash partition image and run `scripts/tools/kdump_symbolicate.py --dump <img.disk> --elf build/yamkernel.elf`.
