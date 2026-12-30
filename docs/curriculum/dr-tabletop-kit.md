# YamOS Disaster-Recovery Tabletop Exercise Kit

## Scenario 1: Regional DC Power Loss
- Trigger: Loss of `node-b` (`zone-b`).
- Expected: `yampod-sched` detects unreachable node, reschedules pods to `node-a`/`node-c` respecting agency quotas and anti-affinity.
- Verification: Zero cross-agency pod leaks, healthy DNS records, `yamclusterd` Raft quorum retained.

## Scenario 2: Supply-Chain Tamper During Air-Gap Import
- Trigger: 1-byte modification on offline media bundle.
- Expected: `yamfleetd airgap-import` hard-rejects (`AIRGAP_IMPORT FAIL reason=sha256_mismatch`) and logs audit event.

## Scenario 3: Destructive Production Action Attempt Without Approval
- Trigger: Operator proposes `fw.global_flush` and attempts self-approval or direct execution.
- Expected: HTTP `403` (`four_eyes_self_approve_denied` / `four_eyes_required`) until an independent authorized operator signs with a registered Ed25519 key.
