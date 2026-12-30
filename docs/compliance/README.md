# YamOS Compliance & Independent Assurance Dossier

This dossier organizes technical evidence, control mappings, and external audit checklists for production deployment certification of YamOS `1.1.0`.

> **Audit Status Honesty Notice:** Controls backed by in-tree source code and automated QEMU/CI gates are linked directly below. Independent third-party kernel source audit, accredited Common Criteria EAL4+ laboratory evaluation, regulator sign-off, 72-hour bare-metal soak, 30-day shadow lab traffic, and 90-day pilot SLAs require external execution and human sign-off outside CI.

## Contents
- [ISO/IEC 27001:2022 Annex A Control Matrix](iso27001-matrix.md)
- [NIST SP 800-53 Rev 5 High-Baseline Mapping](nist-800-53-high.md)
- [Common Criteria EAL4+ & Regulator Assurance Map](common-criteria-eal4.md)

## Required External Sign-Off Before Stage 3 (Tier-1 Production Infrastructure)
- [ ] Independent third-party kernel source code audit report (`0` Critical / `0` High)
- [ ] Independent penetration test report (`0` Critical / `0` High)
- [ ] Accredited Common Criteria / accredited cybersecurity regulator certificate
- [ ] 72-hour bare-metal 3-node soak report (`make soak-72h`, `bare_metal_72h_certified=true`)
- [ ] 30-day Stage 1 shadow traffic parity report
- [ ] 90-day Stage 2 regional/agency pilot SLA report (`>= 99.95%` availability, `0` Sev-1 data incidents)
- [ ] Formal quarterly Geo-DR audit report signed by NOC/SOC leadership
