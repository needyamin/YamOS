# Carrier-Grade Networking, National Backbone Routing & DDoS Defense

This document summarizes YamOS's dual-stack carrier networking architecture, dynamic routing control plane, zero Ring-0 TLS boundary, sovereign DNSSEC resolver, and multi-site WireGuard transport.

## 1. Datapath: NAPI, Jumbo Mbuf Pool, RPS & Offloads (`src/net/mbuf.{h,c}`, `src/net/net.c`)

- **Fixed-pool zero-copy `net_mbuf_t`:** Supports jumbo MTU 9000 (`NET_MBUF_DATA_SIZE = 9216`), refcounted buffers, headroom/tailroom, `vrf_id`, `vlan_tci`, `s_vlan_tci`, `rss_hash`, and checksum/GSO/GRO flags. Backing 9 KiB pages are lazily allocated on first use.
- **Interrupt-driven NAPI/RPS worker:** `knet_napi_task` is woken by `net_napi_wakeup()` from `net_napi_schedule()` on NIC MSI-X/IRQ events and drains NAPI queues (64-packet budget) and per-CPU RPS rings (`NET_RPS_RING_CAP = 256`) with backpressure drop accounting.
- **Software/Hardware Offloads:** Pure-integer IPv4/TCP **GSO** segmentation (`net_gso_segment_tcp4`) and **GRO** coalescing (`net_gro_coalesce_tcp4`) with recalculated checksums and telemetry exposed at `/proc/net_datapath` and `SYS_NET_CTL(YAM_NET_CTL_DATAPATH_STATS)`.

## 2. L2/L3 Carrier Fabric (`src/net/fabric.{h,c}`)

- **Strict VRF Isolation (`0..31`):** Non-default VRFs never fall back to the default routing table or primary NIC; cross-VRF leak attempts are rejected and counted in `cross_vrf_drops`.
- **IEEE 802.3ad LACP & Active-Backup Bonding (`NET_IF_BOND`):** Real LACPDU (EtherType `0x8809`, subtype `0x01`) TX/RX state machine (`ACTIVE|AGGREGATION|SYNC|COLLECTING|DISTRIBUTING`), L3+L4 hash distribution across active slaves, and automatic failover on single-link cut.
- **IEEE 802.1w RSTP Bridge:** Real BPDU root-bridge election and inferior-path loop blocking (`DISCARDING`).
- **IEEE 802.1ad QinQ Double-Tag VLANs:** Outer S-Tag (`0x88A8`) + inner C-Tag (`0x8100`) push/strip while preserving existing 802.1Q behavior.
- **Policy-Based Routing (PBR) & L3/L4 ECMP:** Match on VRF, prefix, protocol, port, and DSCP; up to 8 equal-cost next-hops per prefix selected via 5-tuple Toeplitz hash with automatic down-link skip.

## 3. Carrier `YamFilter` & Early RX-Ring DDoS Scrubber (`src/net/yamfilter/`)

- **1M+ Concurrent Flow Conntrack:** 64 lock-sharded buckets with lazy-allocated 1,024-slot chunks (`YFW_CT_MAX_CAPACITY = 1,048,576` flows, zero idle boot-RAM overhead).
- **Early RX-Ring DDoS Scrubber (`yamfilter_rx_scrub()`):** Invoked at the top of `ip_receive_if()` and `ipv6_receive_if()` before conntrack/TCP — enforces token-bucket caps on SYN floods (auto-enabling `tcp_set_syncookies_force(true)`), UDP amplification source ports (`53`, `123`, `1900`, `11211`, `389`, `19`), and ICMP/ICMPv6 floods.
- **IPv4/IPv6 Radix-Trie Prefix Sets:** Longest-prefix ASN/geo-prefix match tables (`yfw_trie_insert4/lookup4`, `yfw_trie_insert6/lookup6`).
- **HA Conntrack Sync:** CRC32C-checked binary flow export/import (`yfw_ct_sync_export`, `yfw_ct_sync_import`).
- **Atomic Ruleset Transactions:** Shadow staging + atomic swap + dead-man timeout auto-rollback (`YFW_CTL_BEGIN_TX`..`YFW_CTL_ROLLBACK_TX`).
- Fixed offsets `0..47` of `yam_yfw_rule_t` are preserved for the Spid3r `--profile=kernel` engine (`src/kernel/yamfilter.matrix`).

## 4. Zero Untrusted Ring-0 TLS (`src/net/tls_server.c`, `src/net/https.c`, `src/os/apps/tls_worker.c`)

- **Ring-0 TLS Retired:** `src/net/tls_server.c` contains only safe retired stubs; `src/net/https.c` delegates outbound `https_get()` fetches to Ring-3 `/bin/tls-worker --client`.
- **Automated Contract Gate:** `tools/ci/check_kernel_contracts.py` (`ring0_zero_tls_handshake`) fails CI if any `mbedtls_ssl_handshake(` call appears anywhere in `src/net/*.c`.
- **Hardened Ring-3 `/bin/tls-worker`:** Runs non-root (`uid=1000, gid=1000`), enforces a strict AEAD-only FIPS/national cipher profile (TLS 1.3 AES-256-GCM / ChaCha20-Poly1305; TLS 1.2 ECDHE-GCM / ChaCha20), rotates TLS session tickets automatically with CSPRNG keys (`mbedtls_ssl_ticket_rotate`), loads OCSP stapling responses (`/etc/yamos/ocsp.der`), and seals itself under `SYS_SECCOMP_CTL` (`YAM_SECCOMP_PROFILE_MTLS_ADMIN`) after credential loading.

## 5. Sovereign Dynamic Routing Daemon (`/bin/yamrouted`)

- **BGP-4 (RFC 4271) & MP-BGP IPv6 (RFC 4760):** Real wire-format `OPEN` (4-byte ASN, MP-BGP IPv6 cap `1`, Graceful Restart cap `64`), `UPDATE`, `KEEPALIVE`, best-path selection, and **RPKI ROA validation** (`VALID`/`NOT_FOUND`/`INVALID` — invalid hijacks are hard-rejected).
- **OSPFv2/v3 & Dijkstra SPF:** Computes shortest-path next-hops and installs routes into the kernel FIB via `SYS_NET_CTL`.
- **BFD (RFC 5880):** UDP/3784 control packets (`MinTx=100ms`, `DetectMult=3`, `300ms` failure detection < 1 second).
- **Anycast VIP:** Advertises and withdraws `/32` VIPs on health-check state changes.

## 6. Sovereign DNSSEC-Validating Resolver (`/bin/yamdnsd`, `src/net/dns.c`)

- **DNSSEC (RFC 4034/4035):** Key-tag computation, `DS` SHA-256 digest check, and real `ECDSAP256SHA256` signature verification via mbedTLS (`AD=1 NOERROR` when valid, hard `SERVFAIL` on tampered signatures).
- **Encrypted Upstreams:** DoT (RFC 7858, TLS + 2-byte length prefix) and DoH (RFC 8484, HTTPS POST `/dns-query`, `application/dns-message`) with zero plaintext UDP:53 upstream queries.
- **Policy & Hygiene:** Split-horizon internal agency zones (`*.gov.internal`), positive + negative TTL caching, RPZ blocklists, and RFC 5452 CSPRNG TXID + randomized ephemeral source ports (`16384..60999`) in both `yamdnsd` and `src/net/dns.c`.

## 7. Multi-Site WireGuard Mesh (`src/net/wireguard.{h,c}`)

- Authenticated endpoint roaming: updates peer `(endpoint_ip, endpoint_port)` **only** after ChaCha20-Poly1305 AEAD verification succeeds (`wg_transport_open() == 0`).
- Explicit peer key rotation (`wireguard_ctl_rekey()` / `YAM_NET_CTL_WG_REKEY = 55`) with volatile session-key zeroization and fresh `Noise_IKpsk2` handshake.
- `wg0` binds `vrf_id` to enforce strict per-VRF cryptographic routing boundaries.

## Verification Summary (QEMU / CI)

- `make verify-carrier`: **7/7** passing (`ring0_zero_tls`, `yfw_carrier=0x1f`, `fabric=0x3f`, `live_bgp=1`, `bfd_failover_ms=312`, `0` faults).
- `make verify-dnssec`: **4/4** passing (`dnssec_ad1=1`, `tamper_servfail=1`, `dot=1`, `doh=1`, `plaintext_udp53=0`).
- `make verify-net`: **14/14** passing.
- `make verify-net-scale`: **20/20** passing (incl. two-node NUMA SRAT/SLIT `ok=2` at `1024M` = `512M` x 2).
- `make verify-tls` (`e1000`) & `make verify-tls-virtio` (`virtio-net`): **PASS** (`TLSv1.3` / `TLS_AES_256_GCM_SHA384`).
- `make verify-log`: **PASS** (`15/18` started, `3` skipped, `0` failed, `0` LOCKDEP violations).
- `make verify-posix`: **9/9** passing.
- Static & contract gates: `make analyze` **144/144**, `check_inline_asm.py` **87/87** (`434` statements), `make check-contracts` **8/8** (incl. `ring0_zero_tls_handshake`), `make check-vendor-lock` **4/4**, `make check-secrets` **623/623**.

## Honest Boundary (Pending Physical Hardware)

- **`p3-g3` (bare-metal 10/25GbE traffic-generator benchmark):** Sustained physical line-rate throughput, 1M+ live hardware connections, and real volumetric DDoS flood tests while keeping SSH/HTTPS p99 < 50ms require a physical 10/25GbE lab and traffic generator.
