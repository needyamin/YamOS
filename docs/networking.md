# Networking

A poll-driven TCP/IP stack written in this tree, on top of either a virtio-net or
an Intel e1000 driver. There is no interrupt-driven RX path: the stack is written
around `net_poll()`, and polling a virtqueue is far cheaper than the interrupt
machinery would be for the traffic this kernel sees.

## Layers

```
   httpd / telnetd / ypkg / ping / dhcpd        (consumers)
  ───────────────────────────────────────────
   http.c · https.c · remote_console.c          (protocol clients/servers)
  ───────────────────────────────────────────
   tcp.c · udp.c · icmp.c · dhcp.c · dns.c      (transport + helpers)
  ───────────────────────────────────────────
   ip.c · arp.c                                 (network + link resolution)
  ───────────────────────────────────────────
   net.c                                        (interface, poll loop, sockets)
  ───────────────────────────────────────────
   net_interface_t: send · poll · link_up       (the seam — no driver is named)
  ───────────────────────────────────────────
   drivers/net/virtio_net.c · drivers/net/e1000.c   (hardware)
```

## The NIC seam

`net_interface_t` in `src/net/net.h` holds `name`, `send`, `poll`, `link_up` and
two optional introspection hooks (`stats`, `status_word`). `net_init()` walks a
probe table — virtio-net first, then e1000 — and the first driver that binds
fills the struct. Everything above it, including `ip link`, `net` and the boot
banner, reads through the struct, so neither driver can be hardcoded by accident
and neither can be reported when it is not the one bound.

Both NICs pass the same gate: `make verify-tls-virtio` and `make verify-tls` run
an identical DHCP → ARP → TCP → TLS → console probe and only differ in the QEMU
`-device` flag.

## The poll loop

`net_poll()` drives everything: it drains the NIC receive ring, dispatches frames
up the stack, and runs protocol timers. Consumers that block — `dhcp`, `dns`,
`https`, `icmp` — call `net_poll()` from inside their wait loops. That is why
the stack works at all without interrupts, and why anything that sleeps instead
of polling simply hangs.

`net_receive()` is the dispatch point: ARP → `arp_input`, IPv4 → `ip_receive`,
which routes ICMP to `icmp_input`, TCP to `tcp_receive`, UDP to `udp_receive`.

### The lock trap

**Never hold `e1000_rx_lock` across `net_receive()`.**

Replying to a frame calls `ip_send()`, which on an ARP cache miss polls and
re-enters `e1000_poll()` — a recursive acquire of a non-recursive spinlock with
interrupts disabled. The kernel hangs silently, with no panic and no output.

`vnet_poll()` has the same recursion shape and solves it differently: it takes no
lock at all, and a depth counter (`VNET_RX_DEPTH`) makes the re-entrant call a
no-op so the outer loop keeps draining the ring. Frames are copied out of the
descriptor and the descriptor is re-posted *before* the frame is handed to
`net_receive()`, so the device never refills a buffer the stack is still
parsing.

Frames are therefore copied into a per-nesting-level scratch buffer, the lock is
released, and dispatch happens unlocked. **A fresh boot has an empty ARP cache,
so the first inbound packet always takes this path** — this is not a rare race.

## TCP

`src/net/tcp.c` is a real state machine: handshake, sequence/ack handling,
retransmission on a fixed 500 ms timer, receive ring with window advertisement,
and FIN handling.

Rules that are load-bearing because breaking them stalls a service:

- **Listeners must not match inbound SYNs as wildcards.** `tcp_find_sock()`
  requires an exact 4-tuple and skips listeners; a wildcard match hands a
  client's SYN to an unrelated connection.
- **A retransmitted SYN must re-send SYN-ACK with the original ISN**, not a new
  one, or the client discards it.
- **`tcp_close()` waits for FIN_WAIT2, not CLOSED.** Waiting for CLOSED stalls
  the HTTP accept loop forever, because the peer's final ACK is never the thing
  you think it is.
- **Segments matching no socket get a RST.** Silence makes clients hang.

`tcp_receive()` must advance `rcv_nxt` only by bytes actually stored, and
advertise real free ring space as the window. An earlier version ACKed bytes it
had dropped and advertised a constant 8192 — downloads truncated silently and
only the digest check noticed.

## Sockets

`src/net/net_socket.h` is the socket layer used by services. Six of its symbols
collide with lwIP, so the native implementations are prefixed `yn_`:

```
yn_tcp_accept  yn_tcp_close  yn_tcp_connect  yn_tcp_recv  yn_udp_bind  yn_udp_sendto
```

If you add a call site, call the `yn_` name. The prefix exists purely to keep
both stacks linkable at once.

`net_tcp_snapshot()` / `net_udp_snapshot()` / `net_sock_state_name()` back the
`netstat` command; bound UDP sockets are deduplicated by port.

## Configuration

`/etc/yamos/net.conf`, read and written by `yam_net_cfg_load/save()` (declared in
`yamos_config.h`, not `net.h`):

```
mode=dhcp|static
address=a.b.c.d/pfx
gateway=a.b.c.d
dns=a.b.c.d
```

Values are in host byte order to match `net_interface_t`. `ip addr set` writes
the file; that is what makes a static address survive a reboot.

## lwIP

There is a `lwip-port` branch that links lwIP 2.2.0 alongside the native stack.
It is **stage 1**: `lwping` drives lwIP, but all real traffic still goes through
`tcp.c`/`udp.c`. It is not merged into `main`.

Two facts from that port worth keeping even if the branch is discarded:

- lwIP objects have **no header dependency tracking** in that branch's Makefile
  rule. Edit `lwipopts.h` without listing it as a prerequisite and stale objects
  cause `undefined reference to lwip_stats`. (First-party objects now do track
  headers via `-MMD`; this branch predates that and was not rebased.)
- `ip4.c` routes `IP_PROTO_ICMP` straight to `icmp_input()`, which **consumes**
  `ICMP_ER` without calling `raw_input()` — contrary to its own comment. A raw
  ICMP PCB therefore never fires; echo replies have to be observed through
  `lwip_stats.mib2.icmpinechoreps`.

## Files

| File | Role |
| --- | --- |
| `src/net/net.c` | Interface state, `net_poll()`, `net_receive()`, socket layer |
| `src/net/arp.c` | ARP cache and resolution |
| `src/net/ip.c` | IPv4 receive/send, fragmentation, protocol dispatch |
| `src/net/icmp.c` | Echo request/reply behind `ping` |
| `src/net/tcp.c` | TCP state machine, listeners, retransmission |
| `src/net/udp.c` | UDP endpoints and callbacks |
| `src/net/dhcp.c` | DHCP client (`dhcpd` service) |
| `src/net/dns.c` | Resolver |
| `src/net/http.c` | Minimal HTTP/1.0 client |
| `src/net/https.c` | HTTPS client over mbed TLS |
| `src/net/tls.c` | Early TLS/certificate scaffolding (superseded by `https.c`) |
| `src/net/yamfilter/yamfilter.c` & `src/kernel/yamfilter.matrix` | YamFilter stateful conntrack (`4096` entries), NAT masquerade, anti-spoof & token-bucket DDoS limiter |
| `src/drivers/net/e1000.c` | Intel e1000 NIC driver, rings, stats |
| `src/drivers/net/virtio_net.c` | Modern VirtIO 1.2 multi-queue NIC driver (`mq=on`, MSI-X, NAPI, Toeplitz RSS, CSUM, jumbo MTU) |
| `src/drivers/net/ena.c` & `src/drivers/net/gvnic.c` | AWS ENA (`1d0f:ec20`) and Google gVNIC (`1ae0:0042`) PCIe MMIO/AdminQ/MSI-X/NAPI drivers + virtual BAR0 selftests |
| `src/fs/poll.c` & `src/ipc/yamring.c` | O(1) `epoll` (`131,072` watch slab) and `YamRing` lockless shared SQE/CQE ring + zero-copy `SYS_SENDFILE` |
| `src/os/apps/tls_worker.c` & `src/os/apps/cli/yfw.matrix` | Unprivileged Ring-3 TLS 1.2/1.3 worker (port `2323` -> `lo:2324`) and Spid3r AOT `yfw` firewall CLI |

See [phase7-cloud-networking.md](phase7-cloud-networking.md) for the Phase 7 architecture and verification details.
