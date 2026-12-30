# YamOS Bare-Metal Server HCL Certification Procedure

This document defines the physical silicon certification baseline and Ed25519-signed dossier workflow required before promoting a server model to enterprise production fleets.

## 1. Approved OEM Server Family Baseline Matrix

| OEM Family | Target Platforms | CPU Families | Network / Storage Baseline | Required Firmware Baseline |
| --- | --- | --- | --- | --- |
| **Dell PowerEdge** | R650 / R750 / R660 / R760, R6515 / R7525 | Intel Xeon Scalable (Ice Lake / Sapphire Rapids), AMD EPYC (Milan / Genoa) | `igb`/`ixgbe`/`ice`/`mlx5`/`bnxt`, NVMe Gen4, PERC H755 (`megaraid_sas`) / HBA355i (`mpt3sas`), iDRAC9 (IPMI KCS + Redfish) | UEFI Secure Boot enabled, latest BIOS + microcode, VT-d/AMD-Vi IOMMU on, SR-IOV enabled |
| **HPE ProLiant** | DL360 / DL380 Gen10+/Gen11, DL325 / DL385 Gen11 | Intel Xeon Scalable, AMD EPYC | `ice`/`mlx5`/`bnxt`/`ixgbe`, NVMe Gen4/5, MR416i (`megaraid_sas`) / SR416i (`mpt3sas`), iLO 6 (IPMI + Redfish) | UEFI Secure Boot enabled, TPM 2.0 CRB active, Intel/AMD microcode current |
| **Supermicro / Lenovo** | SYS-120H / SYS-220U / ThinkSystem SR630/SR650 V3 | Intel Xeon Scalable, AMD EPYC | `igb`/`ixgbe`/`ice`/`mlx5`/`bnxt`/`r8125`, NVMe/SAS3, Broadcom 9400/9500 (`mpt3sas`) / 9560 (`megaraid_sas`), IPMI 2.0 + Redfish | UEFI Secure Boot enabled, x2APIC enabled, hardware WDT (`iTCO_wdt` / `sp5100_tco` / `ipmi-wdt`) enabled |

## 2. Automated Pre-Flight & QEMU Preview

```sh
make verify-hcl verify-hw verify-ras verify-storage-hba verify-matrix
python3 scripts/release/certify_baremetal_hcl.py --mode qemu-preview
```

Preview dossiers written to `build/hcl-dossiers/` are explicitly tagged:
`QEMU-EMULATED (NOT BARE-METAL CERTIFIED)`.

## 3. Physical Bare-Metal Certification Steps (Required for Production Sign-Off)

1. Boot signed YamOS ISO via UEFI Secure Boot with TPM 2.0 CRB enabled and early-boot microcode module (`/boot/ucode.bin`).
2. Verify `/bin/hcl-probe` reports `support=0` (zero `identify-only`) and active link at full hardware rate (1/10/25/100/200GbE).
3. Run 72-hour continuous burn-in across Intel Xeon and AMD EPYC servers with sustained NIC line-rate traffic (`iperf`/load-gen) and full NVMe/SAS FIO stress.
4. Run fault-injection gates:
   - ECC/MCE injection (`#MC` vector 18 logs `[RAS-MCE]` and offlines page via `PAGE_FLAG_HWPOISON`).
   - Hardware watchdog reset (arm `iTCO_wdt`/`sp5100_tco`/`ipmi-wdt`, stop petting, confirm clean reset + boot recovery).
   - Real AC power-pull during active NVMe/RAID `YamFS` writes; verify zero silent corruption on remount.
5. Generate and archive the signed bare-metal dossier:

```sh
python3 scripts/release/certify_baremetal_hcl.py \
  --mode bare-metal \
  --oem "Dell" \
  --model "PowerEdge-R760" \
  --cpu "Intel-Xeon-8462Y+" \
  --bios "2.1.6" \
  --bmc "iDRAC9-7.10"
```
