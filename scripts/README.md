# YamOS Scripts

Automation, signing, release packaging, host unit tests, and QEMU verification probes organized by domain. All `Makefile` targets remain unchanged and call into these subdirectories directly.

```text
scripts/
├── build/          # Build helpers, corpus generators, FAT32 validation, Spid3r host build
├── signing/        # Ed25519/ECDSA key resolution, boot/runtime/update manifests, UEFI Secure Boot
├── release/        # Cloud images, VMware OVA, publication, SBOM generation, reproducibility checks
├── lib/            # Shared helpers (structured JSON + JUnit XML test reporting)
├── host/           # Host C11 unit harnesses & upstream interop test suites (no QEMU)
└── probes/         # Automated QEMU end-to-end verification probes
    ├── boot/       # Boot log, console, IRQ, memory, storage, HCL, installer, VMware, multi-arch, POSIX, matrix
    ├── security/   # Security baseline, red-team suite, TLS console listener, tunnel, fuzzing
    ├── network/    # Networking, scaling, cloud ops, soak runner, LTS certification
    └── platform/   # Admin dashboard, orchestrator, UI shell, DB Studio, Docker/YamPods, Spid3r, YamGit/SSH, devtools
```

## Directory Guide

| Directory | Files | Purpose |
| --- | --- | --- |
| `scripts/build/` | 5 | `build_spid3r_host.ps1`, `extract_spid3r_conformance.py`, `generate_fuzz_corpus.py`, `verify_fat32.py`, `cloud_soak_reference.matrix` |
| `scripts/signing/` | 6 | `ensure_signing_keys.py`, `sign_boot_modules.py`, `sign_runtime_manifest.py`, `spid3rweb_manifest.py`, `uefi_secureboot.py`, `enroll_ovmf_vars.py` |
| `scripts/release/` | 6 | `build_cloud_images.py`, `build_vmware_ova.py`, `publish_cloud_images.py`, `generate_sbom.py`, `verify_reproducible.py`, `certify_baremetal_hcl.py` |
| `scripts/lib/` | 1 | `test_report.py` — shared JSON and JUnit XML report writer |
| `scripts/host/` | 4 | `tunnel_policy_unit.c`, `update_verify_host.c`, `yamgit_unit_test.py`, `devtools_unit_test.py` |
| `scripts/probes/boot/` | 19 | Boot, console, keyboard IRQ, runtime, SMP, memory, reclaim, framebuffer/shutdown, storage, hardware storage, storage HBA, NIC HCL, RAS/WDT/BMC, installer, VMware, multi-arch smoke, POSIX conformance, service DAG, and hardware matrix probes |
| `scripts/probes/security/` | 6 | Security baseline, red-team suite, TLS console listener, YamTunnel, NTS authenticated time sync, and fuzz probes |
| `scripts/probes/network/` | 5 | Core networking, scale benchmarks, cloud ops, soak runner, and LTS certification probes |
| `scripts/probes/platform/` | 15 | Admin dashboard, orchestrator, bindings policy, unified UI shell, apps & DB Studio, lifecycle integrations, migration resilience, Docker/YamPods, web/DB, Spid3r PAL, Spid3r self-host, Spid3rWeb update, Spid3rWeb QEMU, YamGit/SSH, and devtools probes |

## Conventions

- **Package imports:** Python scripts insert the repository root into `sys.path` and import siblings explicitly via `scripts.<group>.<module>` (for example, `from scripts.lib.test_report import write_reports`).
- **Report filenames:** JSON/JUnit reports emitted into `build/` keep their stable names so `tools/ci/run_gates.py` works unchanged.
- **No direct edits to generated headers:** `ensure_signing_keys.py` and `generate_fuzz_corpus.py` emit generated headers under `build/` or included paths with their current script path recorded.
