# Enterprise Storage, Active-Active Clustering & National Disaster Recovery

This document specifies YamOS Phase 5's sovereign storage, Raft consensus HA,
STONITH fencing, and 3-datacenter Disaster Recovery architecture. Engine
internals for `YSBASE` remain strictly in the `YSBASE` repository; `YamOS`
handles OS-level storage, replication, quorum fencing, encrypted PITR archiving,
and automated failover/recovery orchestration via native pgwire (`:5432`).

Configuration baseline: [dr-topology-3dc.conf](../configs/dr-topology-3dc.conf).

## 1. 3-Datacenter National Reference Topology

| Site | Role | Region / AZ | Raft Voters | RTT / Distance | Replication | Target RPO | Target RTO |
| --- | --- | --- | ---: | --- | --- | ---: | ---: |
| **DC-1** | Primary (Active) | `dhaka-central` / `az-1` | 2 | Local | — | — | — |
| **DC-2** | Metro Sync Standby | `dhaka-north` / `az-2` | 2 | `< 5 ms` RTT | Synchronous encrypted | **0 s** | **<= 15 s** |
| **DC-3** | Geo-DR Standby | `chattogram-dr` / `az-3` | 1 | `> 300 km` (`<= 25 ms` RTT) | Async encrypted (`YAMSEND1` + `YAMPITR1`) | **<= 5 s** | **<= 60 s** |

Total quorum: **5 voters** (quorum = 3). Loss of any single rack, AZ, or node
keeps a live majority quorum with automatic leader election (`< 2s`).

## 2. Hardened `YamFS` Enterprise Storage (`src/fs/yamfs/yamfs.c`, `/bin/yamfsctl`)

- **Pool Layouts:** `mirror` (`RAID-1`), `raidz` (`RAID-5`, 1 parity), `raidz2`
  (`RAID-6`, GF(256) Reed-Solomon `P`+`Q`, survives 2 simultaneous disk
  failures or 2-disk bit-rot), `raidz3` (GF(256) `P`+`Q`+`R`, survives 3
  failures), and `raid10` (striped mirror pairs), up to 8 member devices.
  `yamfs_ctl_arg_t` preserves its fixed 4-slot ABI; members `4..7` travel in
  `SYS_YAMFS_CTL`'s `extra` buffer (`128 B`).
- **Silent Bit-Rot Auto-Repair:** `yamfsctl pool-scrub` runs an extent-CRC32C
  pass (solving 1–2 corrupt data disks simultaneously on `RAID-Z2/Z3` using
  exact GF(256) Vandermonde erasure recovery) followed by a full stripe-parity
  syndrome pass (`S0`, `S1`, `S2`) repairing corrupt data, `P`, `Q`, or `R`.
- **Degraded Writes & Hot-Spare Auto-Rebuild:** `yamfs_raidz_write_blk()`
  reconstructs offline siblings on-the-fly so live writes continue during
  degraded operation. Armed hot spares (`yamfsctl pool-spare <vol> <dev>`)
  automatically rebuild failed slots online when a member goes offline.
- **Per-Agency Quotas:** `yamfsctl quota-set <vol> <prefix> <limit> [reserve]`
  isolates ministries/tenants on shared pools, rejecting over-quota writes with
  `-ENOSPC`.
- **Online `fsck` & WORM Snapshots:** `yamfsctl fsck <vol>` checks superblock
  CRC, B+tree extents, and allocation bitmap consistency online.
  `yamfsctl snap-worm <vol> <snap> <days>` locks snapshots against premature
  rollback (`-EPERM`, audited as `YAMFS_WORM_DENY`).
- **Telemetry:** `/proc/yamfs_pools` reports live mode, member/online counts,
  hot spare, degraded reads, repairs, scrub runs, and errors.

## 3. Encrypted Incremental Replication (`YAMSEND1`)

`yamfsctl send` / `recv` / `recv-tcp` implement authenticated incremental
replication using **mbedTLS ChaCha20-Poly1305 AEAD** (`yam_sha256` key
derivation, unique per-chunk nonce, AAD binding stream ID + record type +
sequence + length):

- Incremental diff via `--base <dir>` emits only changed/added 4 KiB chunks plus
  explicit `DELETE` records.
- Resumable transfers via `.yamfs_recv.ckpt` and `--resume`.
- Token-bucket bandwidth throttling via `--bw-limit-kbps <N>`.
- Any 1-byte tamper in header, ciphertext, tag, or trailer fails Poly1305
  authentication without committing partial corrupt data.

## 4. Native Raft Clustering & STONITH Fencing (`/bin/yamclusterd`)

- **Consensus & Persistence:** 3/5/7-node Raft quorums with atomic SHA-256
  protected persistence (`/var/lib/yamos/cluster/node-<id>.raft` + `fsync` +
  `rename`) for `current_term`, `voted_for`, `commit_index`, and log entries.
- **Mutual-TLS RPC:** Peer Raft RPCs run over TLS with
  `MBEDTLS_SSL_VERIFY_REQUIRED` against `/etc/yamos/admin-ca.crt`.
- **VIP & Epoch Guards:** Minority leaders drop VIP before any majority leader
  claims it (`dup_vip = 0`). Monotonic DB epochs prevent dual-primary writes.
- **Two-Layer STONITH Fencing:**
  1. Redfish HTTPS `POST /redfish/v1/Systems/<node>/Actions/ComputerSystem.Reset`
     with `{"ResetType":"ForceOff"}`.
  2. Kernel block Persistent Reservation preemption (`YAMFS_CTL_FENCE_RESERVE` /
     `block_pr_reserve`), rejecting stale writes from fenced keys with `-EPERM`.

## 5. Sovereign `YSBASE` HA & Encrypted PITR (`/bin/yamdbctl`)

- `yamdbctl ha status --db <db>` — inspects role, epoch, fence state, and SHA-256.
- `yamdbctl ha sync-replicate --db <src> --dst-db <dst> [--dst-host H --dst-port P] --mode sync|async --epoch <E>` — consistent pgwire dump/apply + canonical SHA-256 parity check.
- `yamdbctl ha promote --db <db> --epoch <E> --fence-verified <0|1>` — strictly
  refuses promotion without `--fence-verified 1` or with a stale epoch.
- `yamdbctl pitr archive --db <db> --vault <dir> --key-file <kf> --worm-days <D>` —
  writes mbedTLS ChaCha20-Poly1305 encrypted `YAMPITR1` archive (`0444`) and
  appends to `index.jsonl`.
- `yamdbctl pitr restore-verify --vault <dir> --archive <file> --target-db <db> --key-file <kf>` —
  decrypts (rejecting 1-byte tamper), verifies SHA-256, restores into live
  `YSBASE`, and asserts 100% post-restore digest match.

## 6. Operational Runbooks

### 6.1 Planned Switchover (DC-1 -> DC-2)
1. Quiesce writes at ingress VIP; confirm `yamdbctl ha sync-replicate --mode sync` reports `sha256_match:true`.
2. Advance cluster epoch via `yamclusterd` and confirm old primary released VIP.
3. Run `yamdbctl ha promote --db <db> --epoch <E+1> --fence-verified 1` on DC-2.
4. Shift BGP Anycast / VIP to DC-2 and resume writes; verify `yamdbctl status`.

### 6.2 Catastrophic Primary DC Loss (DC-1 Offline -> DC-3 DR)
1. Confirm DC-1 loss and execute STONITH fencing (`Redfish ForceOff` + `yamfsctl fence-reserve <dev> <new_key> <old_key>`).
2. Verify fencing: `yamfsctl fence-check <dev> <old_key>` must fail (`rc != 0`).
3. On DC-3, promote only with `--fence-verified 1`:
   `yamdbctl ha promote --db <db> --epoch <E+1> --fence-verified 1`.
4. Restore latest immutable encrypted PITR vault archive and verify digest:
   `yamdbctl pitr restore-verify --vault /var/lib/yamos/pitr --archive <file> --target-db <db> --key-file <kf>`.
5. Apply latest encrypted `yamfsctl recv` stream for application files.
6. Confirm measured `RPO <= 5s`, `RTO <= 60s`, and cut over national traffic.

### 6.3 Disk Failure & Silent Bit-Rot Recovery
1. Inspect `/proc/yamfs_pools` and `yamfsctl pool-info /mnt/pool`.
2. Run `yamfsctl pool-scrub /mnt/pool` to detect and auto-heal silent bit-rot.
3. On hard disk failure, verify hot-spare auto-rebuild completed (`online == members`), replace physical disk, and re-arm spare via `yamfsctl pool-spare /mnt/pool <new_dev>`.
4. Run `yamfsctl fsck /mnt/pool` and confirm `errors=0`.

### 6.4 Ransomware Recovery (WORM Snapshot Lock)
1. Attempts to roll back past an active WORM-locked snapshot return `-EPERM` and emit `YAMFS_WORM_DENY` to the Merkle-sealed audit log.
2. Clone a clean pre-incident WORM snapshot (`yamfsctl clone <vol> <worm_snap> <recovery>`) and restore immutable PITR archive into a fresh database.
