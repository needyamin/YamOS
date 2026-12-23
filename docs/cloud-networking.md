# Cloud Networking, YamRing & YamFilter

The cloud networking stack upgrades YamOS from a single-CPU polled IPv4 interface (`g_net_iface`) with Ring-0 TLS to a multi-interface, namespace-aware architecture paired with O(1) `epoll`, shared lockless `YamRing` queues, Ring-3 TLS workers, and a Spid3r `--profile=kernel` firewall/conntrack/NAT engine (`YamFilter`).

## Architecture Overview

| Component | Scope & Key Files | Highlights |
| --- | --- | --- |
| **Multi-Interface & NetNS** | `src/net/{net.h,net.c,ip.c,arp.c,icmp.c,udp.c}` | Multi-interface `net_if_t` registry (`lo` `127.0.0.1/8` + NICs synced with `g_net_iface`), network namespaces (`net_ns_*`), LPM routing table (`net_route_*`), L2 bridge + 64-entry MAC FDB (`net_bridge_*`), container `veth` pairs (`net_veth_create_pair`), zero-copy `lo` loopback delivery. |
| **Cloud NIC Drivers** | `src/drivers/net/{virtio_net.c,ena.c,gvnic.c}`, `src/drivers/virtio/virtio_modern.c` | Modern VirtIO 1.2 multi-queue (`VNET_MAX_QUEUES=8`, `VIRTIO_NET_F_MQ`, `CSUM`, `MTU` up to 9000), native AWS ENA (`1d0f:ec20`/`0xEC21`) and Google gVNIC (`1ae0:0042`) PCIe MMIO/AdminQ/MSI-X/TSO/Jumbo drivers + virtual BAR0/DMA selftests (`ena_selftest`, `gvnic_selftest`). |
| **NAPI & Toeplitz RSS** | `src/net/{net.c,net.h}`, `src/drivers/net/*` | Hybrid MSI-X interrupt wakeups + bounded NAPI poll (`NET_NAPI_BUDGET = 64`), `VRING_AVAIL_F_NO_INTERRUPT` masking, and hardware-compatible 40-byte key Toeplitz RSS flow hashing (`net_rss_hash_ipv4`, `net_rss_select_queue`). |
| **High-Scale TCP Stack** | `src/net/tcp.c`, `src/net/net_socket.h` | 131,072-socket chunked slab with lazy RX buffer allocation (`~256B` idle), O(1) 4-tuple hash lookup, RFC 7323 Window Scaling (`WSCALE=7`) + PAWS/Timestamps, SACK blocks, pure-integer CUBIC (`icbrt64`), stateless SipHash SYN cookies, and sharded `SO_REUSEPORT` listeners. |
| **Epoll, YamRing & Sendfile** | `src/fs/poll.{h,c}`, `src/ipc/yamring.{h,c}`, `src/cpu/syscall.c`, `src/os/lib/pal/yam_pal_{net,vfs,yamos}.c`, `spid3r/` | O(1) `epoll` (`131,072` chunked watch slab + doubly-linked ready list), `YamRing` lockless shared SQE/CQE ring (`SYS_YAMRING_{SETUP,ENTER,CTL}` = `132..134`), zero-copy `SYS_SENDFILE` (`135`), and Spid3r `stdlib/yamos.matrix` + `src/stdlib/net.rs` (`yamring_rt` + 7 `yamring_*` natives). |
| **Ring-3 TLS & YamFilter** | `src/kernel/yamfilter.matrix`, `src/net/yamfilter/yamfilter.{h,c}`, `src/os/apps/{tls_worker.c,cli/yfw.matrix}`, `src/os/services/telnetd/telnetd.c` | TLS termination moved out of Ring-0 (`telnetd` listens loopback-only on `127.0.0.1:2324`) into unprivileged Ring-3 `/bin/tls-worker` (`uid=1000`, `gid=1000`, mbedTLS 3.6.2 + `/dev/urandom` + O(1) `epoll` on port `2323`). `YamFilter` runs `--profile=kernel` 5-tuple hash, anti-spoof drop, per-IP token-bucket DDoS rate limiting, stateful conntrack (`4096` entries), and `YamPods` `10.244.0.0/16` NAT masquerade, managed by `/bin/yfw` and kernel `yfw`. |

## Syscalls (`src/kernel/api/syscall.h`)

- `SYS_SETSOCKOPT (123)`, `SYS_GETSOCKOPT (124)`, `SYS_SHUTDOWN (125)`, `SYS_GETSOCKNAME (126)`, `SYS_GETPEERNAME (127)`, `SYS_ACCEPT4 (128)`
- `SYS_EPOLL_CREATE1 (129)`, `SYS_EPOLL_CTL (130)`, `SYS_EPOLL_WAIT (131)`
- `SYS_YAMRING_SETUP (132)`, `SYS_YAMRING_ENTER (133)`, `SYS_YAMRING_CTL (134)`
- `SYS_SENDFILE (135)`, `SYS_NET_CTL (136)`, `SYS_YFW_CTL (137)`

## Verification (`make verify-net`)

`make verify-net` runs inside QEMU (`-device virtio-net-pci,mq=on,vectors=8,csum=on,guest_csum=on`) exercising the native C networking suite, Spid3r YamRing/YamFilter runtime suite, `/bin/yfw --json`, and external `openssl s_client` against Ring-3 `/bin/tls-worker` on port `2323` (`TLSv1.3 TLS_AES_256_GCM_SHA384` + plaintext refusal), achieving `14/14` passing checks with `100,000` concurrent `epoll`-monitored sockets, loopback `SYS_SENDFILE`, SYN cookie enforcement, and `YamFilter` anti-spoof / Pod NAT masquerade / token-bucket flood mitigation.
