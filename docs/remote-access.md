# Remote Access

Two services make the machine reachable over TCP.

| Service | Port | Transport | What it does |
| --- | --- | --- | --- |
| `httpd` | 80 | plaintext | Serves `GET /status` and `GET /`, 404 otherwise |
| `telnetd` | 2323 | **TLS** | Bridges a TLS connection to the console session |

`httpd` stays plaintext because it only serves a read-only status page.
`telnetd` was plaintext through stage A and is now TLS-only; see
[tls.md](tls.md) for the certificate path.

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

`src/os/services/telnetd/telnetd.c` listens on 2323, completes a TLS handshake,
and bridges the session to the **existing** console rather than opening a second
one. The local keyboard and the remote client drive the same shell; when the
client disconnects the console is handed back to the local console.

- Transport: TLS 1.2 minimum, server certificate from `/etc/yamos/server.crt`.
- A client that speaks plaintext is rejected at the handshake. There is no
  plaintext fallback; the boot log says `stays PLAINTEXT` only when no
  certificate could be loaded at all.
- Idle limit: **10 minutes** (`TELNETD_IDLE_LIMIT_MS`).
- Telnet IAC negotiation bytes are stripped from input; nothing is negotiated
  back.
- `rc_attach()` injects a newline on attach so the shell reprints its prompt —
  without it the remote client sees a blank line and no prompt.

The console rings live in `src/net/remote_console.c` and no longer know what
they are writing to. They drain through a small transport vtable
(`available`/`recv`/`send`/`peer_closed`) supplied by the listener, so the
plaintext path from stage A and the TLS path share the same ring logic and the
same IAC stripping:

- A transmit ring and a receive ring, each guarded by its own spinlock.
- `kprintf_emit()` mirrors every kernel console write into the transmit ring, so
  the remote client sees exactly what the local console sees — including service
  boot lines.
- The receive ring feeds `console_get_char()`, which is the same mux the PS/2 and
  COM1 paths use.

### The security reality

TLS gives you **confidentiality and a server you can authenticate**. It does not
authenticate the client: there is no client certificate and no login requirement
before the bridge, so anyone who can reach the port and complete a handshake
still gets a root shell unless an account is configured and `login` is used. Do
not expose it to a network you do not control. This is documented as an accepted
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
openssl s_client -connect localhost:2323 \
  -servername yamos.local -CAfile build/net/yamos-server.crt
```

The certificate is generated per build tree, so `-CAfile` points at the one this
image actually serves; `make clean` replaces it. `nc localhost 2323` will now
fail on purpose — the listener wants a handshake.

`scripts/probes/security/tls_console_probe.sh` (via `make verify-tls`) automates exactly this and asserts
the negotiated protocol, the verified subject, a console reply, and that a
plaintext client is refused. `scripts/probes/platform/admin_dashboard_probe.py` (via `make verify-admin`)
covers the HTTP `/`, `/status`, `/admin`, and `/api/admin/*` surface. See
[probes.md](probes.md).

**Serial probes must drain the serial port continuously.** Only one CPU is
scheduled at a time, so a guest blocked writing to an unread COM1 stalls
`httpd`/`telnetd` — which looks exactly like a network bug and is not one.

## TLS termination milestone

Port 2323 speaks TLS and a plaintext client is refused. What remains open in
legacy `telnetd` is **client** authentication — the listener will hand a
console to any peer that completes a handshake, so `login` is the barrier if
enabled (disabled by default in `services.conf`; use `YamSSH` or `mtls-admin`
instead). See [known-issues.md](known-issues.md).
