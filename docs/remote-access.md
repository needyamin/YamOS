# Remote Access

Two services make the machine reachable over TCP. Both are **plain text** and
lab-only — there is no TLS on either listener.

| Service | Port | What it does |
| --- | --- | --- |
| `httpd` | 80 | Serves `GET /status` and `GET /`, 404 otherwise |
| `telnetd` | 2323 | Bridges a TCP connection to the console session |

## `httpd`

`src/os/services/httpd/httpd.c` accepts one request at a time, parses only the
request line, and replies with a fixed `Content-Type` and `Content-Length`.

| Path | Response |
| --- | --- |
| `GET /status` | `200`, plain text machine state |
| `GET /` | `200`, a one-line pointer to `/status` |
| anything else | `404` |

`/status` is built from the **same calls the console commands use**, which is the
whole point — the page cannot drift from `mem`, `ip addr` or `service list`:

```
YamOS status
============
uptime_seconds: 12.345
uptime_ms:      12345

memory_total_mb: 256
memory_used_mb:  ...
memory_free_mb:  ...

net_up:     up
net_ip:     10.0.2.15
net_mask:   255.255.255.0
net_gateway:10.0.2.2
net_dns:    10.0.2.3
net_dhcp:   dhcp

services:
  net-init     running
  dhcpd        stopped
  ...
```

Note `dhcpd` legitimately reports `stopped`: the service exits once the lease is
applied, while the address stays configured. That is not a bug and the status
page is not lying.

## `telnetd`

`src/os/services/telnetd/telnetd.c` listens on 2323 and bridges the socket to
the **existing** console session rather than opening a second one. The local
keyboard and the remote client drive the same shell; when the client disconnects
the console is handed back to the local console.

- Idle limit: **10 minutes** (`TELNETD_IDLE_LIMIT_MS`).
- Telnet IAC negotiation bytes are stripped from input; nothing is negotiated
  back.
- `rc_attach()` injects a newline on attach so the shell reprints its prompt —
  without it the remote client sees a blank line and no prompt.

The transport is `src/net/remote_console.c`:

- A transmit ring and a receive ring, each guarded by its own spinlock.
- `kprintf_emit()` mirrors every kernel console write into the transmit ring, so
  the remote client sees exactly what the local console sees — including service
  boot lines.
- The receive ring feeds `console_get_char()`, which is the same mux the PS/2 and
  COM1 paths use.

### The security reality

Port 2323 hands out an **unauthenticated console**. Anyone who can reach the port
gets a root shell unless an account is configured and `login` is used. Do not
expose it to a network you do not control. This is documented as an accepted
trade-off, not an oversight — see [known-issues.md](known-issues.md).

## Trying it

```bash
qemu-system-x86_64 -cdrom build/yamkernel.iso \
  -drive file=build/yamos-fat32.disk,format=raw,if=none,id=vd0 \
  -device virtio-blk-pci,drive=vd0,disable-modern=on \
  -netdev user,id=net0,hostfwd=tcp::8080-:80,hostfwd=tcp::2323-:2323 \
  -device e1000,netdev=net0 -m 256M -serial stdio
```

Then, from the host:

```bash
curl http://localhost:8080/status
nc localhost 2323
```

`scripts/remote_probe.py` automates exactly this and reports what each endpoint
returned, including a cross-check of the guest's reported uptime against wall
clock. See [probes.md](probes.md).

**`remote_probe.py` must drain the serial port continuously.** Only one CPU is
scheduled at a time, so a guest blocked writing to an unread COM1 stalls
`httpd`/`telnetd` — which looks exactly like a network bug and is not one.

## Not done

Phase 7 Stage C: TLS on the 2323 listener. It needs certificate provisioning
under `/etc/yamos` and the `altcp_tls` glue from the `lwip-port` branch. Until
then both listeners stay plaintext, and the roadmap keeps Phase 7 open.
