# Spid3r Web Hosting Engine (`YamWeb`) & Full Native Database Stack

YamOS serves web and database workloads with multi-worker Ring-3 Spid3r AOT `YamWeb` (`HTTP/1.1`, `HTTP/2`, `TLS 1.3`, `WebSocket`, `SSE`, `FastCGI`, `RFC 8555 ACMEv2`, zero-downtime `SCM_RIGHTS` rolling reloads) backed by native `SQLite 3`, `PostgreSQL 16` (`pg16d`), and `MySQL 8.4` (`mysqld`), all persistent on NVMe `YamFS` with O(1) point-in-time CoW snapshot backups and rollbacks.

## Architecture Overview

| Component | Key Files | Implemented Behaviour |
| --- | --- | --- |
| **HTTP/2 & TLS 1.3 Worker** | `src/os/apps/yamweb.matrix`, `src/os/lib/pal/yam_pal_p9.c`, `src/fs/poll.c`, `src/cpu/syscall.c` | Multi-worker Ring-3 Spid3r AOT `/bin/yamweb` listening on TCP `8080` (`HTTP`) and `443` (`HTTPS`) with `SO_REUSEPORT` + `epoll`/`YamRing`, `HTTP/1.1` keep-alive, `HTTP/2` binary multiplexed streams + HPACK + `SETTINGS`/`PING` ACKs, static ETag (`304 Not Modified`), `gzip` content-encoding, L7 reverse-proxy load balancer (non-blocking upstream connect/read), and fixed `EPOLL_CTL_DEL` multi-worker cleanup + `fd_alloc_from(..., 3)` stdio FD reservation. |
| **ACMEv2 & SNI Hot-Reload** | `src/os/apps/yamweb.matrix`, `src/os/lib/pal/yam_pal_p9.c` | Embedded RFC 8555 `ACMEv2` ES256 client supporting `http-01` (`/.well-known/acme-challenge/`), `tls-alpn-01` (`acme-tls/1` with ephemeral ECDSA P-256 self-signed cert carrying critical `1.3.6.1.5.5.7.1.31` OID parsed via `mbedtls_x509_crt_parse_der_with_ext_cb`), `dns-01`, OCSP stapling metadata, and cross-worker atomic SNI certificate hot-reload over shared memory. |
| **Supervision, FastCGI & WS/SSE** | `src/os/apps/yamweb.matrix`, `src/os/apps/yamweb_app.matrix`, `src/sched/sched.c`, `src/ipc/pipe.c` | Pre-fork worker supervision with `SCM_RIGHTS` FD passing (`sendmsg`/`recvmsg`), `DRAIN` handshake removing drained `ctl_fd` and listeners cleanly, `/bin/yamweb-app` (`web_app()` + `db_pool()`) on HTTP `:9001` & FastCGI `:9000`, RFC 6455 WebSocket upgrade/frame echo (`/ws`), and `text/event-stream` SSE (`/events`); `sched_exit_current()` closes open FDs before zombie transition so `pipe_read` observes EOF cleanly before `waitpid`. |
| **Native Databases (`PG16`, `MySQL 8.4`, `SQLite 3`)** | `src/os/services/pg16d/pg16d.c`, `src/os/services/mysqld/mysqld.c`, `third_party/sqlite3/`, `src/os/lib/sqlite3/yam_sqlite3.c`, `src/mem/vmm.c`, `src/os/apps/yamfsctl.c` | Native `SQLite 3.45.2` amalgamation (WAL + PAL VFS bindings), `/bin/pg16d` (`PostgreSQL 16.4` v3 wire protocol on `:5432` with `2 MiB` hugepage `SYS_SHM_CTL` buffers + `fsync`), `/bin/mysqld` (`MySQL 8.4.3-YamOS` binary wire protocol on `:3306` with `2 MiB` hugepage buffer pool + ACID table engine), `/bin/yamfsctl`, and integrated `DbPool` ACID transactions across all three engines over NVMe `/mnt/yamfs`. |
| **Control Plane (`yamwebctl`)** | `src/os/apps/cli/yamwebctl.matrix` | `/bin/yamwebctl` control plane managing declarative `/etc/yamos/sites/*.toml` virtual hosts, cgroup v2 site bindings, WAF (`UNION SELECT`/`<script`/`..`) & `/metrics` OpenMetrics counters, buffered structured JSON access logs (`/var/log/yamweb_access.jsonl`), DB status probes (`db status --json`), and `YamFS` PIT `snapshot`/`rollback`. |

## Verification (`make verify-web`)

`make verify-web` passes `13/13` end-to-end checks under QEMU SMP (`-smp 4`, NVMe + VirtIO-blk + VirtIO-net-mq) verifying:
- Clean boot, `/bin/yamfs mkfs nvme0n1` -> `/mnt/yamfs`, and service startup (`pg16d`, `mysqld`, `yamweb-app`, `yamweb`).
- Native Spid3r web & database integration suite (`sqlite=WAL`, `pg16=ACID+HUGE`, `mysql84=ACID+HUGE`, `shm=2M+fork`, `scm_rights=OK`, `acme_es256=OK`).
- `/bin/yamwebctl` site provisioning, `/etc/yamos/sites/*.toml` listing, and `db status --json` across PG16, MySQL 8.4, and SQLite 3.
- HTTP/1.1 static ETag `304`, `gzip` compression, WAF `403`, OpenMetrics `/metrics`, and structured `/var/log/yamweb_access.jsonl`.
- TLS 1.3 + ALPN `h2` binary multiplexed streams + `SETTINGS`/`PING` ACKs + `/api/health`.
- L7 reverse-proxy ACID transactions across PG16 + MySQL 8.4 + SQLite 3 (`/api/tx`), FastCGI (`/fcgi/test`), SSE (`/events`), and RFC 6455 WebSocket (`/ws`).
- RFC 8555 ACMEv2 (`http-01` + `tls-alpn-01`) certificate issuance and verified SNI TLS chain rotation (`Verify return code: 0 (ok)`).
- Zero-downtime rolling reload (`ok=36 errs=0 gens=['1', '2'] rps=36.5 (QEMU TCG)`) and `YamFS` point-in-time `snapshot`/`rollback` with post-rollback ACID transaction verification (`200`).
