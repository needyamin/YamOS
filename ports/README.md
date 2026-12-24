<p><img src="../docs/assets/yamos-logo-256.png" alt="YamOS Logo" width="52"></p>

# YamOS Focused musl-Grade POSIX DB Porting Layer (`ports/`)

This directory documents and tests the focused musl-grade POSIX C/C++ runtime
surface in `src/os/lib/libc/` and `src/os/lib/ldso/` used to run real database
engines (PostgreSQL 16, MySQL 8.4, SQLite 3.46.1) on YamOS without glibc or a
full Linux ABI layer.

## Supported Surface

| Area | Implemented APIs | Target |
|---|---|---|
| Dynamic linking | `dlopen`, `dlclose`, `dlsym`, `dlerror`, `dladdr`, `dladdr1` | `src/os/lib/ldso/ldso.c`, `libc/dlfcn.{h,c}` |
| Locale / C.UTF-8 | `setlocale`, `localeconv`, `newlocale`, `duplocale`, `freelocale`, `uselocale`, `nl_langinfo`, `nl_langinfo_l` | `libc/locale.h`, `libc/langinfo.h`, `libc/posix.c` |
| Positional & vectored I/O | `pread`, `pwrite`, `readv`, `writev`, `preadv`, `pwritev`, `truncate`, `ftruncate`, `fsync`, `fdatasync` | `libc/unistd.h`, `libc/sys/uio.h`, `libc/posix.c` |
| Shared memory & sync | `shmget`, `shmat`, `shmdt`, `shmctl`, `mmap(MAP_SHARED)`, `msync(MS_SYNC)` | `libc/sys/mman.h`, `libc/posix.c` |
| Host / UTS identity | `uname`, `gethostname`, `sethostname` (UTS namespace scoped) | `libc/sys/utsname.h`, `libc/posix.c` |
| Concurrency | `pthread_*` (TLS Variant II + futex), `fork`, `waitpid`, `epoll` | `libc/pthread.c`, `ldso/ldso.c` |

## Cross-Building Database Engines (`x86_64-unknown-yamos`)

1. Build the YamOS C sysroot and dynamic `libc.so`:
   ```sh
   make build/libc.so build/ld-yamos.so sysroot-pal
   ```
2. Compile PIC/PIE PostgreSQL 16 or MySQL 8.4 C translation units using:
   - `-ffreestanding -fPIE -Isrc/os/lib/libc -Isrc/os/lib -Isrc/include -Isrc`
   - Link dynamic binaries against `-Lbuild -lc -Wl,-dynamic-linker,/lib/ld-yamos.so -Wl,--hash-style=both`
   - For YamOS's built-in wire-compatible daemons + SQLite WAL engine, see
     `src/os/services/pg16d/pg16d.c` and `src/os/services/mysqld/mysqld.c`.

## Conformance Binary (`/bin/db-posix-test`)

`ports/db_posix_test.c` builds as a PIE dynamic ELF linked against `libc.so`,
`libsqlite3.a`, and `/lib/ld-yamos.so`. It can run both directly on the YamOS
host and inside an isolated YamPod (`yamctl run ... -- /bin/db-posix-test --dir /tmp`).
