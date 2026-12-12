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

## What is not real

`src/net/tls.c` is an earlier scaffold — `cert_store_ready()`,
`tls_service_ready()`, `tls_probe_host()`. It is superseded by `https.c` and is
not the path `ypkg` uses. Treat it as legacy.

**There is no TLS server.** Phase 7 Stage C — putting TLS on the `telnetd`
listener on port 2323 — is not implemented. It needs certificate provisioning
under `/etc/yamos` (key plus self-signed cert) and the `altcp_tls` glue that the
`lwip-port` branch would supply. Until then port 2323 is plaintext and
unauthenticated; see [remote-access.md](remote-access.md).

## Files

| File | Role |
| --- | --- |
| `src/net/https.c` | HTTPS GET over mbed TLS + kernel TCP |
| `src/net/tls.c` | Legacy scaffold (not used by `ypkg`) |
| `src/net/mbedtls_port.c` | libc/OS shims for a glibc-built library |
| `src/net/certs/isrgrootx1.pem` | Trust anchor, embedded via `xxd` |
