# TLS

mbed TLS 3.6.2 is linked **into the kernel**, not run as a userspace daemon.
There is no full userspace TLS stack in this tree, and `ypkg` needs to fetch over
HTTPS from inside the kernel's own TCP connection, so the library is a kernel
dependency.

## What is real

`https_get(host, path, out, cap, ...)` in `src/net/https.c` performs a complete
TLS 1.2/1.3 client exchange over the native TCP stack:

- TCP connect through `tcp_connect()`, with `net_poll()` driven from the wait
  loop because there are no NIC interrupts.
- mbed TLS handshake with **peer verification required** (`VERIFY_REQUIRED`).
- The **ISRG Root X1** anchor is compiled into the kernel from
  `src/net/certs/isrgrootx1.pem` (embedded at build time with `xxd`).
- HTTP/1.0 request, response body collected into a caller buffer.

`ypkg update` and `ypkg install` both go through this path, which is what makes
them evidence rather than claims: a package install exercises the ClientHello,
the certificate chain, the encrypted response and the signature gate every time.

## Why the build needs mbed TLS first

The kernel **links** mbed TLS static libraries (`libmbedcrypto`, `libmbedx509`,
`libmbedtls`). Skipping the clone-and-build step fails at the kernel link with
undefined symbols, not at compile time — a confusing error if you have not read
[build.md](build.md).

## The port shims

`src/net/mbedtls_port.c` exists because mbed TLS is built against host glibc but
linked into a `-nostdlib` kernel. It supplies:

| Shim | Why |
| --- | --- |
| `calloc`, `free` | mbed TLS allocation, over the kernel heap |
| `snprintf`, `vsnprintf`, `printf`, `puts`, `putchar` | Routed to `kprintf` |
| `mbedtls_platform_gmtime_r` | Built from the RTC — there is no libc `gmtime` |

Kernel config overrides in `third_party/mbedtls`'s `mbedtls_config.h`: file I/O
off, PSA ITS file storage off, PSA crypto storage off, `PLATFORM_GMTIME_R_ALT`,
`ENTROPY_HARDWARE_ALT`, `NO_PLATFORM_ENTROPY`.

**Entropy comes from the CPU.** `ENTROPY_HARDWARE_ALT` is wired to RDRAND, which
is absent on QEMU's default `qemu64` model — the guard is a CPUID check
(`cfg_cpu_has_rdrand`). Removing that guard produces an Invalid Opcode (#6)
panic, not a graceful failure.

## The TLS server (port 2323 listener)

`src/net/tls_server.c` puts TLS in front of the console listener on port 2323.
It is the same mbed TLS build and the same poll-driven BIO as `https.c` — the
only differences are `MBEDTLS_SSL_IS_SERVER`, an own certificate instead of a
trust anchor, and `MBEDTLS_SSL_VERIFY_NONE` because a console client has no
certificate to present.

It does **not** use lwIP's `altcp_tls`. That was the original plan, but the
native stack is still the one that serves traffic (`lwip-port` is stage 1 only),
and mbed TLS can be driven over any socket: `mbedtls_ssl_set_bio()` points at
`tcp_send`/`tcp_recv`, and the BIO returns `WANT_READ` instead of blocking so the
handshake progresses as the caller pumps `net_poll()`. Reaching for lwIP here
would have meant merging a half-finished stack migration just to use it.

### Certificate provisioning

| Step | Where |
| --- | --- |
| Generate a self-signed RSA-2048 pair with `openssl` | `Makefile`, `$(SERVER_CERT)` |
| Embed it in the kernel with `xxd -i` | `yamos_cert_pem[]` / `yamos_key_pem[]` |
| Seed `/etc/yamos/server.{crt,key}` on first boot | `init_seed_tls_credentials()` |

The pair is generated per build tree rather than committed, because a private
key does not belong in the repository. `make clean` regenerates it.

`/etc/yamos` is what the server actually reads; the embedded pair is only a
seed. Seeding happens **only when the files are absent**, so a certificate an
operator installs themselves survives the next boot. `tls_server_init()` falls
back to the embedded pair if `/etc/yamos` is unreadable and reports which one it
used: `telnetd: TLS ready (credentials: ...)`.

### TLS-only, no silent fallback

Once a certificate loads, a client that speaks plaintext is rejected at the
handshake and its socket is closed — a plaintext fallback would reopen exactly
the hole this stage closes. If **no** certificate can be loaded the listener
still runs (the machine must stay reachable) but logs
`telnetd: no TLS certificate (...) - port 2323 stays PLAINTEXT` every boot.

### Proving it

```bash
make verify-tls          # inside the build container
```

`scripts/probes/security/tls_console_probe.sh` boots with `hostfwd=tcp::2323-:2323`, drives a real
`openssl s_client` handshake against the built certificate, and asserts five
things: the peer verifies, the subject is the expected one, a TLS 1.3 suite is
negotiated, the console answers `ver` through the tunnel, and a plaintext client
gets no console. `verify-log` cannot cover this — it boots without host
forwarding, so nothing ever reaches the port.

## `src/net/tls.c` is now just the PSA bring-up

The file once held a fake anchor table, a hand-rolled ClientHello and a probe
that only proved *some* peer answered. All of that was deleted (2026-12-13,
truth-pass cleanup) — it had zero callers and `https.c`/`tls_server.c` were the real
paths. What is left is `net_tls_init()` (a note explaining the deferral) and
`net_tls_psa_late_init()`, which calls `psa_crypto_init()` from PID 1. That call
is **load-bearing**: `https_get()`, `ypkg` and the 2323 listener all fail with
`PSA_ERROR_BAD_STATE` without it, and it cannot run inside `net_init()` because
the BSP boot stack is not 16-byte aligned (movaps → #GP).

## Files

| File | Role |
| --- | --- |
| `src/net/https.c` | HTTPS GET over mbed TLS + kernel TCP |
| `src/net/tls_server.c` | TLS **server** for the console listener on 2323 |
| `src/net/tls.c` | `psa_crypto_init()` bring-up from PID 1 (nothing else) |
| `src/net/mbedtls_port.c` | libc/OS shims for a glibc-built library |
| `src/net/certs/isrgrootx1.pem` | Trust anchor, embedded via `xxd` |
