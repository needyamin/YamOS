# YamOS Automated Lab Exercises

All labs run offline against `build/yamkernel.iso` inside QEMU:

1. **Lab 1 — Policy Lockdown & Presets:** `make verify-devtools`
2. **Lab 2 — Multi-Node YamPods & Rolling Updates:** `make verify-yampods-multinode`
3. **Lab 3 — ABI Stability Enforcement:** `make verify-abi-compat`
4. **Lab 4 — RBAC & Four-Eyes Cryptography:** `make verify-rbac-governance`
5. **Lab 5 — Crash Dump Forensics & mTLS SIEM Replay:** `make verify-kdump-siem`
6. **Lab 6 — Air-Gapped Git Updates:** `make verify-airgap verify-git-updates`
