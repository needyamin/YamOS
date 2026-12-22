# Cloud Ops, `yamd`, `YamPods`, Focused DB POSIX Runtime & `cloud-init`

The cloud operations stack delivers operational readiness on top of YamOS's kernel, storage (`YamFS`), networking (`YamFilter`/`virtio-net`), and zero-trust (`YamGraph`) layers.

## Subsystems & Binaries

| Deliverable | Binary / Module | Key Implementation Details |
| --- | --- | --- |
| `P10-1` DAG Service Manager | `/sbin/yamd` (`src/os/apps/yamd.matrix`) | Parses `/etc/yamos/services/*.toml` (`service`, `socket`, `timer`), topological DAG sort via `after = "..."`, pre-binds socket-activation listeners (`FD 3` / `LISTEN_FDS=1`), per-unit `cgroup v2` slices, watchdog backoff restart `< 200 ms`, atomic `O_APPEND` JSON journal (`/var/log/yamd/journal.jsonl`), `status` / `journal` / `kill` / `stop-all`. |
| `P10-2` Package & A/B OTA | `/bin/ypkg3` (`src/os/apps/cli/ypkg3.matrix`), `src/os/services/config/ab_boot.{h,c}` | Deterministic SAT/constraint dependency solver (`spider.lock`, conflict detection), RFC 8032 Ed25519 signature + SHA-256 verification before writing bytes (`src/crypto/ed25519.c`), HTTP/local repository install under `/etc/yamos/ypkg`, and atomic `YamFS` A/B boot environments (`SYS_BOOT_CTL`) with unattended `YAMFS_CTL_SNAP_ROLLBACK` on boot health failure. |
| `P10-3` Daemonless `YamPods` | `/bin/yamctl` (`src/os/apps/cli/yamctl.matrix`), `src/nexus/ns.{h,c}` | Kernel namespaces (`SYS_NS_CTL`: `YAM_NS_CLONE_PID`, `MNT`, `NET`, `IPC`, `UTS`, `USER`), strict chroot jailing (`task_t.root_dir`) in `vfs_resolve_path`, `podbr0` + `veth` bridged pod IPs, per-namespace `vpid`, scoped SysV SHM (`ipc_ns_id`), isolated UTS hostnames, `cgroup v2` limits, `YamGraph` cap drops (`YAM_CAP_SHADOW | YAM_CAP_MMIO`), `YamFS` CoW snapshots (`image build`, `run`, `ps`, `exec`, `logs`, `rm`). |
| `P10-4` Focused DB POSIX SDK | `src/os/lib/libc/`, `src/os/lib/ldso/ldso.c`, `ports/db_posix_test.c`, `ports/README.md` | Real `dladdr()`/`dladdr1()` in `ld-yamos.so`, `locale_t`/`newlocale`/`uselocale`/`setlocale("C.UTF-8")`/`nl_langinfo_l`, atomic `SYS_PREAD64`/`SYS_PWRITE64` + vectored `readv`/`writev`/`preadv`/`pwritev`/`truncate`, `SYS_MSYNC` + shared `MAP_SHARED` CoW fault handling across `fork()`, `SYS_UNAME`/`gethostname`/`sethostname`, and PIE dynamic `/bin/db-posix-test` with SQLite 3.46.1. |
| `P10-5` Cloud-Init, `ysh`, `yamlog` | `/bin/cloud-init`, `/bin/ysh`, `/bin/yamlog` | `cloud-init` (`src/os/apps/cloud_init.matrix`) provisioning hostname + `/etc/yamos/authorized_keys` + net config from EC2 IMDSv2 (`PUT /latest/api/token`), GCE (`Metadata-Flavor: Google`), and Proxmox/KVM NoCloud; Ring-3 POSIX pipeline shell `ysh` (`src/os/apps/cli/ysh.matrix`); JSON log aggregator & Prometheus `/metrics` server `yamlog` (`src/os/apps/cli/yamlog.matrix`). |
| `P10-GATE` Automated Verification | `scripts/p10_probe.py` (`make verify-p10`) | 2-boot QEMU SMP (`-smp 4`, NVMe + VirtIO-blk + VirtIO-net-mq) suite verifying all 6 cloud-ops milestones, real HTTP EC2/GCE/`ypkg3` repo servers, `/bin/db-posix-test` on host & inside `YamPod`, and real QEMU reboot verifying `YamFS` A/B rollback. |

## Kernel Syscalls & Fixes for Containers & DB POSIX

- **Syscalls (`146..151`)**: `SYS_NS_CTL=146`, `SYS_PREAD64=147`, `SYS_PWRITE64=148`, `SYS_MSYNC=149`, `SYS_UNAME=150`, `SYS_BOOT_CTL=151`.
- **Chroot-safe `f->path` statting (`src/fs/vfs.c`)**: Added `sys_stat_abs()` / `sys_stat_abs_unlocked()` for `sys_fstat()`, `vfs_file_get_for_mmap()`, `vfs_write_at_offset()`, and `vfs_file_identity()` so host-canonical open file paths are not double-prefixed by `root_dir` inside jailed `YamPods`.
- **PID namespace `fork()` / `waitpid()` / `kill()` (`src/sched/sched.{h,c}`)**: `sys_fork()` returns `child->vpid` inside `pid_ns_id > 0` matching `sched_waitpid()` and `sys_kill()`.
- **`kmalloc(4096)` heap bucket refill (`src/mem/heap.c`)**: Sized `page_alloc` to hold `align_up(stride * 4, PAGE_SIZE)` when `stride > PAGE_SIZE`, eliminating 4 KiB slab refill leaks.
- **Fatal signal teardown (`src/cpu/syscall.c`, `src/net/tcp.c`, `src/sched/sched.c`)**: Dedicated `task_t.reap_next` (separate from `sleep_head` `wait_next`), `sched_remove_sleep_waiter()` on signal wake/exit, `tcp_accept()` signal check, and scheduler yield loop after `sched_exit_current(128 + sig)`.
- **`MAP_SHARED` fork CoW (`src/mem/vmm.c`)**: Faulting a shared write promotes the shared pagecache page in-place instead of breaking sharing into a private copy.
