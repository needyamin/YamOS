#include "kernel/api/syscall.h"
#include <yamos_version.h>
#include "msr.h"
#include "percpu.h"
#include "security.h"
#include "security/feature_policy.h"
#include "gdt.h"
#include "apic.h"
#include "sched/sched.h"
#include "sched/cgroup.h"
#include "sched/wait.h"
#include "lib/kprintf.h"
#include "lib/string.h"
#include "drivers/serial/serial.h"
#include "drivers/timer/pit.h"
#include "drivers/input/keyboard.h"
#include "net/remote_console.h"
#include "os/services/config/yamos_config.h"
#include "fs/vfs.h"
#include "fs/elf.h"
#include "fs/poll.h"
#include "mem/pmm.h"
#include "mem/vmm.h"
#include "mem/oom.h"
#include "mem/slab.h"
#include "mem/reclaim.h"
#include "mem/swap.h"
#include "drivers/block/block.h"
#include "drivers/block/zram.h"
#include "drivers/block/ahci.h"
#include "drivers/block/nvme.h"
#include "drivers/bmc/ipmi.h"
#include "drivers/watchdog/wdt.h"
#include "arch/x86_64/ras.h"
#include "drivers/usb/xhci.h"
#include "cpu/acpi.h"
#include "drivers/bus/i2c.h"
#include "drivers/bus/spi.h"
#include "drivers/bus/gpio.h"
#include "fs/ext4/ext4.h"
#include "ipc/pipe.h"
#include "ipc/yamring.h"
#include "drivers/bus/pci.h"
#include "drivers/net/ena.h"
#include "drivers/net/gvnic.h"
#include "nexus/channel.h"
#include "nexus/graph.h"
#include "nexus/ns.h"
#include "cpu/smp.h"
#include "cpu/tsc.h"
#include "cpu/cpuid.h"
#include "os/services/installer/installer.h"
#include "os/services/app_registry/app_registry.h"
#include "os/services/config/ab_boot.h"
#include "os/bin/service_manager.h"
#include "drivers/vmware/backdoor.h"
#include "cpu/power.h"
#include "net/net.h"
#include "net/ipv6.h"
#include "net/wireguard.h"
#include "kernel/metrics.h"
#include "net/net_socket.h"
#include "mem/heap.h"
#include "security/keyring.h"
#include "security/seccomp.h"
#include "nexus/mac.h"
#include "security/audit.h"
#include "drivers/crypto/tpm2.h"
#include "drivers/video/framebuffer.h"
#include "os/dev/pty.h"
#include "fs/inotify.h"
#include "sched/pidfd.h"

extern void syscall_entry(void);   /* in syscall.asm */
extern i64  uaccess_copy_safe(void *dst, const void *src, u64 len, u64 *fixup_slot, int use_smap);

static bool syscall_require_cap(yam_cap_slot_t slot, yam_perm_t need, const char *op) {
    task_t *cur = this_cpu()->current;
    if (yamgraph_task_check_cap(cur, slot, need)) return true;
    u64 pid = cur ? cur->id : 0ULL;
    u32 uid = cur ? cur->uid : 0u;
    kprintf_color(0xFFFF5555,
                  "[SEC-AUDIT] cap_deny op=%s slot=%u need=0x%x pid=%lu uid=%u\n",
                  op ? op : "?", (unsigned)slot, (unsigned)need, pid, uid);
    audit_log("CAP_DENY", pid, uid, op ? op : "syscall");
    return false;
}

/* : Control-plane authorization.
 * Mutating kernel control-plane opcodes require uid==0 AND the relevant
 * YamGraph capability; every denial is recorded in the audit hash chain. */
static bool syscall_require_root_cap(yam_cap_slot_t slot, yam_perm_t need, const char *op) {
    task_t *cur = this_cpu()->current;
    if (!cur) return false;
    if (cur->uid != 0) {
        kprintf_color(0xFFFF5555,
                      "[SEC-AUDIT] auth_deny op=%s reason=uid pid=%lu uid=%u\n",
                      op ? op : "?", cur->id, cur->uid);
        char msg[128];
        ksnprintf(msg, sizeof(msg), "op=%s reason=uid", op ? op : "control-plane");
        audit_log("AUTH_DENY", cur->id, cur->uid, msg);
        return false;
    }
    return syscall_require_cap(slot, need, op);
}

#define YAM_AT_FDCWD (-100)
#define YAM_AT_REMOVEDIR 0x200
#define YAM_F_GETFD 1
#define YAM_F_SETFD 2
#define YAM_FD_CLOEXEC 1

static u64 *syscall_current_pml4(void) {
    task_t *t = this_cpu()->current;
    if (t && t->mm && t->mm->pml4) return t->mm->pml4;

    u64 cr3 = 0;
    __asm__ volatile("mov %%cr3, %0" : "=r"(cr3));
    return (u64 *)vmm_phys_to_virt(cr3 & 0x000FFFFFFFFFF000ULL);
}

void syscall_init(void) {
    u64 ktop = gdt_get_kernel_stack(percpu_current_id());
    percpu_set_kernel_rsp(ktop);
    wrmsr(MSR_EFER, rdmsr(MSR_EFER) | EFER_SCE);
    wrmsr(MSR_STAR, ((u64)0x10 << 48) | ((u64)0x08 << 32));
    wrmsr(MSR_LSTAR, (u64)syscall_entry);
    wrmsr(MSR_SFMASK, 0x700);

    kprintf_color(0xFF00FF88, "[SYSCALL] cpu=%u entry=%p kstack=0x%lx STAR=0x%lx\n",
                  percpu_current_id(), (void *)syscall_entry, ktop, rdmsr(MSR_STAR));
}

/* ---- Individual syscall handlers ---- */

static i64 copy_to_user(u64 uout, const void *src, usize len);
static i64 copy_from_user(void *dst, u64 usrc, usize len);

static i64 sys_write_serial(u64 fd, u64 ubuf, u64 len) {
    (void)fd;
    if (!ubuf || len == 0) return 0;
    if (len > 4096) len = 4096;
    char kbuf[256];
    u64 done = 0;
    while (done < len) {
        usize chunk = (usize)(len - done);
        if (chunk > sizeof(kbuf)) chunk = sizeof(kbuf);
        if (copy_from_user(kbuf, ubuf + done, chunk) != 0) {
            return done > 0 ? (i64)done : -14;
        }
        serial_write_raw_n(kbuf, chunk);
        done += chunk;
    }
    return (i64)done;
}

static i64 sys_getpid(void) {
    task_t *cur = this_cpu()->current;
    return (cur->pid_ns_id > 0 && cur->vpid > 0) ? (i64)cur->vpid : (i64)cur->id;
}
static i64 sys_getppid(void) {
    task_t *t = this_cpu()->current;
    if (!t->parent) return 0;
    if (t->pid_ns_id > 0) {
        return (t->parent->pid_ns_id == t->pid_ns_id) ? (i64)t->parent->vpid : 0;
    }
    return (i64)t->parent->id;
}
static i64 sys_yield(void) { sched_yield(); return 0; }
static i64 sys_sleepms(u64 ms) { task_sleep_ms(ms); return 0; }

static i64 sys_exit(u64 code) {
    task_t *t = this_cpu()->current;
    static u32 exit_log_cnt = 0;
    if (__atomic_fetch_add(&exit_log_cnt, 1, __ATOMIC_RELAXED) < 24) {
        kprintf_bg_color(0xFFFF8833, "[SYS] task '%s' exit(%lu)\n", t->name, code);
    }
    sched_exit_current((i32)code);
    for (;;) {
        sched_yield();
        __asm__ volatile ("hlt");
    }
    __builtin_unreachable();
}

static i64 sys_clock_gettime(int clk_id, u64 utp) {
    if (!utp) {
        return (i64)(clock_monotonic_ns() / 1000000ULL);
    }
    u64 ns = 0;
    if (clk_id == YAM_CLOCK_MONOTONIC) {
        ns = clock_monotonic_ns();
    } else if (clk_id == YAM_CLOCK_REALTIME) {
        ns = clock_realtime_ns();
    } else {
        return -1;
    }
    yam_timespec_t ts;
    ts.tv_sec = (i64)(ns / 1000000000ULL);
    ts.tv_nsec = (i64)(ns % 1000000000ULL);
    return copy_to_user(utp, &ts, sizeof(ts));
}

static i64 sys_getrusage(u64 uout) {
    if (!uout) return -1;
    task_t *t = this_cpu()->current;
    yam_rusage_t ru;
    memset(&ru, 0, sizeof(ru));
    ru.pid = t ? t->id : 0;
    ru.ppid = (t && t->parent) ? t->parent->id : 0;
    ru.ticks = t ? t->ticks : 0;
    ru.utime = t ? t->utime : 0;
    ru.stime = t ? t->stime : 0;
    ru.voluntary_switches = t ? t->vol_switches : 0;
    ru.involuntary_switches = t ? t->invol_switches : 0;
    ru.start_tick = t ? t->start_tick : 0;
    ru.rss_pages = t ? t->rss_pages : 0;
    ru.nice = t ? t->nice : 0;
    ru.cpu = t ? t->cpu : 0;
    ru.affinity = t ? t->cpu_affinity : 1;

    return copy_to_user(uout, &ru, sizeof(ru));
}

static i64 sys_sched_setaffinity(u64 mask) {
    task_t *t = this_cpu()->current;
    if (!t || mask == 0) return -1;

    u64 allowed = 0;
    u32 sched_cpus = smp_sched_cpu_count();
    if (sched_cpus == 0) sched_cpus = 1;
    if (sched_cpus >= 64) allowed = ~0ULL;
    else allowed = (1ULL << sched_cpus) - 1ULL;

    u64 effective = mask & allowed;
    if (!effective) effective = 1;
    if (effective != mask) {
        kprintf("[SCHED] affinity clamp task='%s' requested=0x%lx effective=0x%lx sched_cpus=%u detected=%u\n",
                t->name, mask, effective, sched_cpus, smp_cpu_count());
    }
    sched_set_affinity(t, effective);
    return 0;
}

static i64 sys_sched_getaffinity(void) {
    task_t *t = this_cpu()->current;
    return t ? (i64)sched_get_affinity(t) : -1;
}

static i64 sys_sched_info(u64 uout) {
    if (!uout) return -1;
    sched_info_t info;
    sched_get_info(&info);

    yam_sched_info_t out;
    memset(&out, 0, sizeof(out));
    out.detected_cpus = info.detected_cpus;
    out.schedulable_cpus = info.schedulable_cpus;
    out.total_tasks = info.total_tasks;
    out.ready_tasks = info.ready_tasks;
    out.blocked_tasks = info.blocked_tasks;
    out.running_tasks = info.running_tasks;
    out.total_switches = info.total_switches;
    out.ticks = info.ticks;
    for (u32 i = 0; i < 16 && i < MAX_CPUS; i++) {
        out.rq_load[i] = info.rq_load[i];
        out.rq_ready[i] = info.rq_ready[i];
    }
    out.x2apic_enabled = info.x2apic_enabled;
    out.pcid_enabled = info.pcid_enabled;
    out.lifetime_tasks_created = info.lifetime_tasks_created;
    out.lifetime_processes_forked = info.lifetime_processes_forked;
    out.lifetime_threads_created = info.lifetime_threads_created;
    out.lifetime_tasks_reaped = info.lifetime_tasks_reaped;
    out.lifetime_task_objects_freed = info.lifetime_task_objects_freed;
    out.lifetime_kernel_stacks_freed = info.lifetime_kernel_stacks_freed;
    out.lifetime_user_pml4s_destroyed = info.lifetime_user_pml4s_destroyed;
    out.lifetime_vma_lists_destroyed = info.lifetime_vma_lists_destroyed;
    out.lifetime_fd_tables_closed = info.lifetime_fd_tables_closed;
    out.lifetime_graph_nodes_destroyed = info.lifetime_graph_nodes_destroyed;
    out.lifetime_orphans_detached = info.lifetime_orphans_detached;
    out.lifetime_detached_tasks_reaped = info.lifetime_detached_tasks_reaped;

    return copy_to_user(uout, &out, sizeof(out));
}

static char g_clipboard[1024];
static u32 g_clipboard_len = 0;

static i64 sys_clipboard_set(u64 utext, u32 len) {
    if (!utext) return -1;
    if (len >= sizeof(g_clipboard)) len = sizeof(g_clipboard) - 1;
    if (len > 0 && copy_from_user(g_clipboard, utext, len) != 0) return -14;

    g_clipboard[len] = '\0';
    g_clipboard_len = len;
    kprintf("[CLIPBOARD] set len=%u text='%s'\n", g_clipboard_len, g_clipboard);
    return (i64)g_clipboard_len;
}

static i64 sys_clipboard_get(u64 uout, u32 cap) {
    if (!uout || cap == 0) return -1;
    u32 n = g_clipboard_len;
    if (n >= cap) n = cap - 1;
    char z = '\0';
    if (n > 0 && copy_to_user(uout, g_clipboard, n) != 0) return -14;
    if (copy_to_user(uout + n, &z, 1) != 0) return -14;
    return (i64)n;
}

/* ---- : checked user-memory helpers ------------------------- */
#define USER_ADDR_LIMIT 0x0000800000000000ULL

static bool user_range_ok(u64 addr, usize len) {
    if (len == 0) return true;
    if (!addr || addr < 0x1000ULL || addr >= USER_ADDR_LIMIT) return false;
    if ((u64)len > USER_ADDR_LIMIT - addr) return false;
    return true;
}

static bool user_mul_ok(usize a, usize b, usize *out) {
    if (a != 0 && b > (usize)-1 / a) return false;
    if (out) *out = a * b;
    return true;
}

static bool user_array_ok(u64 base, usize count, usize elem_size) {
    usize bytes = 0;
    if (count == 0) return true;
    if (!user_mul_ok(count, elem_size, &bytes)) return false;
    return user_range_ok(base, bytes);
}

static bool user_size_add_ok(usize *acc, usize add, usize max) {
    if (!acc || *acc > max || add > max - *acc) return false;
    *acc += add;
    return true;
}

static i64 copy_user_str_checked(char *dst, usize cap, u64 usrc) {
    if (!dst || cap == 0) return -22; /* -EINVAL */
    dst[0] = 0;
    if (!usrc) return -14; /* -EFAULT */
    int use_smap = ((read_cr4() & CR4_SMAP) != 0) ? 1 : 0;
    for (usize i = 0; i < cap; i++) {
        if (!user_range_ok(usrc + i, 1)) { dst[0] = 0; return -14; }
        char ch = 0;
        if (percpu_is_ready()) {
            if (uaccess_copy_safe(&ch, (const void *)(usrc + i), 1,
                                  &this_cpu()->uaccess_fixup_rip, use_smap) != 0) {
                dst[0] = 0;
                return -14;
            }
        } else {
            if (use_smap) __asm__ volatile ("stac");
            ch = *(const volatile char *)(uintptr_t)(usrc + i);
            if (use_smap) __asm__ volatile ("clac");
        }
        dst[i] = ch;
        if (ch == 0) return 0;
    }
    dst[0] = 0;
    return -36; /* -ENAMETOOLONG */
}

static i64 copy_installer_status_to_user(u64 uout, const yam_installer_status_t *st, i64 rc) {
    if (!uout || !st) return -1;
    if (copy_to_user(uout, st, sizeof(*st)) != 0) return -14;
    return rc;
}

static i64 sys_installer_status(u64 upackage, u64 uout) {
    char package[32];
    yam_installer_status_t st;
    i64 crc = copy_user_str_checked(package, sizeof(package), upackage);
    if (crc < 0) return crc;
    i64 rc = installer_status(package, &st);
    return copy_installer_status_to_user(uout, &st, rc);
}

static i64 sys_installer_request(u64 upackage, u64 uout) {
    char package[32];
    yam_installer_status_t st;
    i64 crc = copy_user_str_checked(package, sizeof(package), upackage);
    if (crc < 0) return crc;
    i64 rc = installer_request(package, &st);
    return copy_installer_status_to_user(uout, &st, rc);
}

static i64 sys_readdir_user(u64 upath, u32 index, u64 uout) {
    char path[256];
    vfs_dirent_t dent;
    yam_dirent_t out;

    i64 crc = copy_user_str_checked(path, sizeof(path), upath);
    if (crc < 0) return crc;
    if (!path[0] || !uout) return -1;
    if (sys_readdir(path, index, &dent) < 0) return -1;

    memset(&out, 0, sizeof(out));
    strncpy(out.name, dent.name, sizeof(out.name) - 1);
    out.size = dent.size;
    out.is_dir = dent.is_dir ? 1 : 0;
    return copy_to_user(uout, &out, sizeof(out));
}

static i64 sys_stat_user(u64 upath, u64 uout) {
    char path[256];
    yam_stat_t st;
    i64 crc = copy_user_str_checked(path, sizeof(path), upath);
    if (crc < 0) return crc;
    if (!path[0]) return -ENOENT;
    if (!uout) return -EFAULT;
    i64 rc = sys_stat(path, &st);
    if (rc < 0) return rc < -1 ? rc : -ENOENT;
    if (copy_to_user(uout, &st, sizeof(st)) != 0) return -EFAULT;
    return 0;
}

static i64 sys_fstat_user(int fd, u64 uout) {
    yam_stat_t st;
    if (!uout) return -EFAULT;
    i64 rc = sys_fstat(fd, &st);
    if (rc < 0) return rc < -1 ? rc : -EBADF;
    if (copy_to_user(uout, &st, sizeof(st)) != 0) return -EFAULT;
    return 0;
}

static i64 sys_unlink_user(u64 upath) {
    char path[256];
    i64 crc = copy_user_str_checked(path, sizeof(path), upath);
    if (crc < 0) return crc;
    if (!path[0]) return -1;
    return sys_unlink(path);
}

static i64 sys_rename_user(u64 uold, u64 unew) {
    char oldpath[256];
    char newpath[256];
    i64 crc = copy_user_str_checked(oldpath, sizeof(oldpath), uold);
    if (crc < 0) return crc;
    crc = copy_user_str_checked(newpath, sizeof(newpath), unew);
    if (crc < 0) return crc;
    if (!oldpath[0] || !newpath[0]) return -1;
    return sys_rename(oldpath, newpath);
}

static i64 resolve_at_path(int dirfd, u64 upath, char *out, usize cap) {
    char path[256];
    i64 crc = copy_user_str_checked(path, sizeof(path), upath);
    if (crc < 0) return crc;
    if (!path[0] || !out || cap == 0) return -1;
    if (path[0] == '/' || dirfd == YAM_AT_FDCWD) {
        strncpy(out, path, cap - 1);
        out[cap - 1] = 0;
        return 0;
    }

    file_t *dir = fd_get(dirfd);
    if (!dir || dir->mount_idx < 0) return -1;
    yam_stat_t st;
    if (sys_stat(dir->path, &st) < 0 || (st.mode & YAM_S_IFMT) != YAM_S_IFDIR) return -1;
    if (strcmp(dir->path, "/") == 0) ksnprintf(out, cap, "/%s", path);
    else ksnprintf(out, cap, "%s/%s", dir->path, path);
    return 0;
}

static i64 sys_openat_user(int dirfd, u64 upath, u32 flags) {
    char path[256];
    i64 rc = resolve_at_path(dirfd, upath, path, sizeof(path));
    if (rc < 0) return rc;
    return sys_open(path, flags);
}

static i64 sys_fstatat_user(int dirfd, u64 upath, u64 uout, int flags) {
    (void)flags;
    char path[256];
    yam_stat_t st;
    i64 rc = resolve_at_path(dirfd, upath, path, sizeof(path));
    if (rc < 0) return rc;
    if (!uout) return -1;
    if (sys_stat(path, &st) < 0) return -1;
    return copy_to_user(uout, &st, sizeof(st));
}

static i64 sys_mkdirat_user(int dirfd, u64 upath, u32 mode) {
    char path[256];
    i64 rc = resolve_at_path(dirfd, upath, path, sizeof(path));
    if (rc < 0) return rc;
    return sys_mkdir(path, mode);
}

static i64 sys_unlinkat_user(int dirfd, u64 upath, int flags) {
    if (flags & YAM_AT_REMOVEDIR) return -1;
    char path[256];
    i64 rc = resolve_at_path(dirfd, upath, path, sizeof(path));
    if (rc < 0) return rc;
    return sys_unlink(path);
}

static i64 sys_renameat_user(int olddirfd, u64 uold, int newdirfd, u64 unew) {
    char oldpath[256];
    char newpath[256];
    i64 rc = resolve_at_path(olddirfd, uold, oldpath, sizeof(oldpath));
    if (rc < 0) return rc;
    rc = resolve_at_path(newdirfd, unew, newpath, sizeof(newpath));
    if (rc < 0) return rc;
    return sys_rename(oldpath, newpath);
}

static i64 sys_open_user(u64 upath, u32 flags) {
    char path[256];
    i64 crc = copy_user_str_checked(path, sizeof(path), upath);
    if (crc < 0) return crc;
    if (!path[0]) return -1;
    return sys_open(path, flags);
}

static i64 sys_mkdir_user(u64 upath, u32 mode) {
    char path[256];
    i64 crc = copy_user_str_checked(path, sizeof(path), upath);
    if (crc < 0) return crc;
    if (!path[0]) return -1;
    return sys_mkdir(path, mode);
}

static i64 sys_chdir_user(u64 upath) {
    char path[256];
    i64 crc = copy_user_str_checked(path, sizeof(path), upath);
    if (crc < 0) return crc;
    if (!path[0]) return -1;
    return sys_chdir(path);
}

static i64 sys_getcwd_user(u64 uout, usize size) {
    char cwd[256];
    isize n = sys_getcwd(cwd, sizeof(cwd));
    if (!uout) return -14;
    if (n < 0 || size == 0) return -1;
    if ((usize)n + 1 > size) return -1;
    return copy_to_user(uout, cwd, (usize)n + 1) == 0 ? n : -14;
}

static void free_user_string_vector(char **argv, int argc) {
    if (!argv) return;
    for (int i = 0; i < argc; i++) {
        if (argv[i]) kfree(argv[i]);
    }
}

static i64 copy_user_string_vector(u64 uargv, const char *fallback,
                                   char **argv, int max_argc, int *argc_out) {
    if (argc_out) *argc_out = 0;
    if (!argv || max_argc <= 0) return -22;
    memset(argv, 0, (usize)max_argc * sizeof(char *));
    if (!uargv) {
        if (!fallback) return 0;
        argv[0] = (char *)kmalloc(256);
        if (!argv[0]) return -12;
        strncpy(argv[0], fallback, 255);
        argv[0][255] = 0;
        if (argc_out) *argc_out = 1;
        return 0;
    }

    int argc = 0;
    for (;;) {
        u64 slot = uargv + (u64)argc * sizeof(u64);
        if (!user_range_ok(slot, sizeof(u64))) {
            free_user_string_vector(argv, argc);
            return -14;
        }
        u64 uptr = 0;
        if (copy_from_user(&uptr, slot, sizeof(u64)) != 0) {
            free_user_string_vector(argv, argc);
            return -14;
        }
        if (!uptr) break;
        if (argc >= max_argc) {
            free_user_string_vector(argv, argc);
            return -7; /* -E2BIG */
        }
        argv[argc] = (char *)kmalloc(256);
        if (!argv[argc]) {
            free_user_string_vector(argv, argc);
            return -12;
        }
        i64 crc = copy_user_str_checked(argv[argc], 256, uptr);
        if (crc < 0) {
            free_user_string_vector(argv, argc + 1);
            return crc;
        }
        argc++;
    }
    if (argc == 0) {
        if (!fallback) return 0;
        argv[0] = (char *)kmalloc(256);
        if (!argv[0]) return -12;
        strncpy(argv[0], fallback, 255);
        argv[0][255] = 0;
        argc = 1;
    }
    if (argc_out) *argc_out = argc;
    return 0;
}

static i64 sys_execve_user(u64 upath, u64 uargv, u64 uenvp) {
    if (!syscall_require_cap(YAM_CAP_PROC, YAM_PERM_EXEC, "execve")) return -1;
    char path[256];
    char *argv[16];
    char *envp[16];
    int argc = 0, envc = 0;
    i64 rc = copy_user_str_checked(path, sizeof(path), upath);
    if (rc < 0) return rc;
    if (!path[0]) return -1;
    rc = copy_user_string_vector(uargv, path, argv, 16, &argc);
    if (rc < 0) return rc;
    rc = copy_user_string_vector(uenvp, NULL, envp, 16, &envc);
    if (rc < 0) {
        free_user_string_vector(argv, argc);
        return rc;
    }
    rc = elf_exec_resolved_argv_envp(path, argc,
                                     (const char *const *)argv,
                                     envc > 0 ? (const char *const *)envp : NULL);
    free_user_string_vector(argv, argc);
    free_user_string_vector(envp, envc);
    return rc;
}

static i64 sys_spawn_user(u64 upath, u64 uargv, u64 uenvp) {
    if (!syscall_require_cap(YAM_CAP_PROC, YAM_PERM_EXEC, "spawn")) return -1;
    char path[256];
    char *argv[16];
    char *envp[16];
    int argc = 0, envc = 0;
    i64 rc = copy_user_str_checked(path, sizeof(path), upath);
    if (rc < 0) return rc;
    if (!path[0]) return -1;
    rc = copy_user_string_vector(uargv, path, argv, 16, &argc);
    if (rc < 0) return rc;
    rc = copy_user_string_vector(uenvp, NULL, envp, 16, &envc);
    if (rc < 0) {
        free_user_string_vector(argv, argc);
        return rc;
    }
    i64 pid = elf_spawn_resolved_argv_envp(path, argc,
                                           (const char *const *)argv,
                                           envc > 0 ? (const char *const *)envp : NULL);
    free_user_string_vector(argv, argc);
    free_user_string_vector(envp, envc);
    return pid;
}

static i64 sys_waitpid_user(i64 pid, u64 ustatus, u32 options) {
    i32 kstatus = 0;
    i64 waited = sched_waitpid(pid, ustatus ? &kstatus : NULL, options);
    if (waited <= 0) return waited;
    if (ustatus && copy_to_user(ustatus, &kstatus, sizeof(kstatus)) < 0) return -1;
    return waited;
}

static i64 sys_waitid_user(int idtype, u64 id, u64 uinfo, u32 options) {
    yam_waitid_info_t kinfo;
    memset(&kinfo, 0, sizeof(kinfo));
    i64 rc = sched_waitid(idtype, id, uinfo ? &kinfo : NULL, options);
    if (rc < 0) return rc;
    if (uinfo && copy_to_user(uinfo, &kinfo, sizeof(kinfo)) < 0) return -14;
    return 0;
}

static i64 sys_clock_settime_user(int clk_id, u64 uarg, u32 op) {
    task_t *cur = sched_current();
    u64 pid = cur ? cur->id : 0ULL;
    u32 uid = cur ? cur->uid : 0u;

    if (op == YAM_CLOCK_GET_ADJTIMEX) {
        if (!uarg) return -EINVAL;
        yam_timex_t tx;
        memset(&tx, 0, sizeof(tx));
        u32 synced = 0, stratum = 16, leap = 0;
        i64 offset_us = 0, slew_ppm = 0;
        u64 alerts = 0;
        clock_ntp_get_state(&synced, &stratum, &offset_us, &slew_ppm, &leap, &alerts);
        tx.synced = synced;
        tx.stratum = stratum;
        tx.offset_ns = offset_us * 1000LL;
        tx.freq_ppm = slew_ppm;
        tx.leap_indicator = leap;
        tx.drift_alerts = alerts;
        return copy_to_user(uarg, &tx, sizeof(tx)) == 0 ? 0 : -14;
    }

    if (uid != 0 || (cur && !yamgraph_task_check_cap(cur, YAM_CAP_TIME, YAM_PERM_WRITE))) {
        audit_log("CLOCK_SET_DENY", pid, uid, "clock_settime denied (uid!=0 or missing cap:time)");
        return -EPERM;
    }
    if (clk_id != YAM_CLOCK_REALTIME) return -EINVAL;
    if (!uarg) return -EINVAL;

    if (op == YAM_CLOCK_SET_STEP) {
        yam_timespec_t ts;
        if (copy_from_user(&ts, uarg, sizeof(ts)) != 0) return -14;
        if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000LL) return -EINVAL;
        u64 epoch_ns = (u64)ts.tv_sec * 1000000000ULL + (u64)ts.tv_nsec;
        clock_realtime_set_ns(epoch_ns, true);
        audit_log("CLOCK_SET_OK", pid, uid, "realtime clock stepped");
        return 0;
    }

    if (op == YAM_CLOCK_SET_SLEW || op == YAM_CLOCK_SET_ADJTIMEX) {
        yam_timex_t tx;
        if (copy_from_user(&tx, uarg, sizeof(tx)) != 0) return -14;
        i64 clamped_ppm = tx.freq_ppm;
        u64 alert_inc = 0;
        if (clamped_ppm > 500) { clamped_ppm = 500; alert_inc = 1; }
        else if (clamped_ppm < -500) { clamped_ppm = -500; alert_inc = 1; }
        if (tx.drift_alert_ppm > 0) {
            i64 mag = tx.freq_ppm < 0 ? -tx.freq_ppm : tx.freq_ppm;
            if (mag > tx.drift_alert_ppm) alert_inc = 1;
        }
        if (alert_inc) {
            audit_log("NTP_DRIFT_ALERT", pid, uid, "clock frequency slew exceeded drift threshold");
        }
        bool synced = (tx.synced != 0u) || (tx.stratum > 0u && tx.stratum < 16u);
        clock_ntp_set_state(tx.offset_ns, clamped_ppm, tx.stratum, tx.leap_indicator, synced, alert_inc);
        u32 o_sync = 0, o_str = 16, o_leap = 0;
        i64 o_off_us = 0, o_slew = 0;
        u64 o_alerts = 0;
        clock_ntp_get_state(&o_sync, &o_str, &o_off_us, &o_slew, &o_leap, &o_alerts);
        tx.synced = o_sync;
        tx.stratum = o_str;
        tx.freq_ppm = o_slew;
        tx.leap_indicator = o_leap;
        tx.drift_alerts = o_alerts;
        if (copy_to_user(uarg, &tx, sizeof(tx)) != 0) return -14;
        audit_log("CLOCK_SET_OK", pid, uid, "realtime clock slewed via adjtimex");
        return 0;
    }
    return -EINVAL;
}

static i64 sys_statvfs_user(u64 upath, u64 uout) {
    if (!uout) return -EINVAL;
    char path[256];
    i64 crc = copy_user_str_checked(path, sizeof(path), upath);
    if (crc < 0) return crc;
    yam_statvfs_t ksv;
    memset(&ksv, 0, sizeof(ksv));
    int rc = sys_statvfs(path, &ksv);
    if (rc < 0) return rc;
    return copy_to_user(uout, &ksv, sizeof(ksv)) == 0 ? 0 : -14;
}

static i64 sys_utimensat_user(int dirfd, u64 upath, u64 utimes, int flags) {
    char path[256];
    const char *kpath = NULL;
    if (upath) {
        i64 crc = copy_user_str_checked(path, sizeof(path), upath);
        if (crc < 0) return crc;
        kpath = path;
    }
    yam_timespec_t kt[2];
    const yam_timespec_t *ktp = NULL;
    if (utimes) {
        if (copy_from_user(kt, utimes, sizeof(kt)) != 0) return -14;
        ktp = kt;
    }
    return sys_utimensat(dirfd, kpath, ktp, flags);
}

static i64 sys_mkfifo_user(u64 upath, u32 mode) {
    char path[256];
    i64 crc = copy_user_str_checked(path, sizeof(path), upath);
    if (crc < 0) return crc;
    return sys_mkfifo(path, mode);
}

static i64 copy_to_user(u64 uout, const void *src, usize len) {
    if (!uout || !src || len == 0) return -1;
    if (uout < 0x1000ULL || uout + len <= uout || uout + len > 0x0000800000000000ULL) return -14;
    int use_smap = ((read_cr4() & CR4_SMAP) != 0) ? 1 : 0;
    if (percpu_is_ready()) {
        return uaccess_copy_safe((void *)uout, src, (u64)len, &this_cpu()->uaccess_fixup_rip, use_smap);
    }
    if (use_smap) __asm__ volatile ("stac");
    memcpy((void *)uout, src, len);
    if (use_smap) __asm__ volatile ("clac");
    return 0;
}

static i64 copy_from_user(void *dst, u64 usrc, usize len) {
    if (!dst || !usrc || len == 0) return -1;
    if (usrc < 0x1000ULL || usrc + len <= usrc || usrc + len > 0x0000800000000000ULL) return -14;
    int use_smap = ((read_cr4() & CR4_SMAP) != 0) ? 1 : 0;
    if (percpu_is_ready()) {
        return uaccess_copy_safe(dst, (const void *)usrc, (u64)len, &this_cpu()->uaccess_fixup_rip, use_smap);
    }
    if (use_smap) __asm__ volatile ("stac");
    memcpy(dst, (const void *)usrc, len);
    if (use_smap) __asm__ volatile ("clac");
    return 0;
}

static i64 sys_pipe_user(u64 upipe) {
    if (!upipe) return -EFAULT;
    int kfds[2] = {-1, -1};
    int rc = sys_pipe(kfds);
    if (rc < 0) return rc;
    if (copy_to_user(upipe, kfds, sizeof(kfds)) < 0) {
        sys_close(kfds[0]);
        sys_close(kfds[1]);
        return -EFAULT;
    }
    return 0;
}

#define SYS_IO_BOUNCE_MAX 65536u

static i64 sys_read_user(int fd, u64 ubuf, usize count) {
    if (count == 0) return sys_read(fd, NULL, 0);
    if (!ubuf || ubuf < 0x1000ULL || ubuf + count <= ubuf ||
        ubuf + count > 0x0000800000000000ULL) {
        return -14;
    }

    usize want = count > SYS_IO_BOUNCE_MAX ? SYS_IO_BOUNCE_MAX : count;
    u8 ksmall[1024];
    u8 *kbuf = want <= sizeof(ksmall) ? ksmall : (u8 *)kmalloc(want);
    if (!kbuf) return -12;

    isize n = sys_read(fd, kbuf, want);
    if (n > 0) {
        if (fd >= 3) {
            task_t *cur = this_cpu()->current;
            if (cur && cur->cgroup && cur->cgroup->io_max_bps > 0) {
                cgroup_charge_io(cur->cgroup, (u64)n);
            }
        }
        if (copy_to_user(ubuf, kbuf, (usize)n) != 0) {
            if (kbuf != ksmall) kfree(kbuf);
            return -14;
        }
    }
    if (kbuf != ksmall) kfree(kbuf);
    return (i64)n;
}

static i64 sys_write_user(int fd, u64 ubuf, usize count) {
    if (count == 0) return sys_write(fd, NULL, 0);
    if (!ubuf || ubuf < 0x1000ULL || ubuf + count <= ubuf ||
        ubuf + count > 0x0000800000000000ULL) {
        return -14;
    }

    usize cap = count > SYS_IO_BOUNCE_MAX ? SYS_IO_BOUNCE_MAX : count;
    u8 ksmall[1024];
    u8 *kbuf = cap <= sizeof(ksmall) ? ksmall : (u8 *)kmalloc(cap);
    if (!kbuf) return -12;

    usize done = 0;
    while (done < count) {
        usize want = count - done;
        if (want > cap) want = cap;
        if (copy_from_user(kbuf, ubuf + done, want) != 0) {
            if (kbuf != ksmall) kfree(kbuf);
            return done > 0 ? (i64)done : -14;
        }
        isize n = sys_write(fd, kbuf, want);
        if (n <= 0) {
            if (kbuf != ksmall) kfree(kbuf);
            return done > 0 ? (i64)done : (i64)n;
        }
        if (fd >= 3) {
            task_t *cur = this_cpu()->current;
            if (cur && cur->cgroup && cur->cgroup->io_max_bps > 0) {
                cgroup_charge_io(cur->cgroup, (u64)n);
            }
        }
        done += (usize)n;
        if ((usize)n < want) break;
    }
    if (kbuf != ksmall) kfree(kbuf);
    return (i64)done;
}

static i64 sys_getrlimit_user(int resource, u64 u_rlim) {
    if (!u_rlim) return -1;
    yam_rlimit_t rlim;
    memset(&rlim, 0, sizeof(rlim));
    task_t *cur = this_cpu()->current;
    if (resource == YAM_RLIMIT_NOFILE) {
        if (files_get_rlimit(cur, &rlim.rlim_cur, &rlim.rlim_max) < 0) return -1;
    } else if (cur && cur->mm &&
               vmm_mm_get_rlimit(cur->mm, resource, &rlim.rlim_cur, &rlim.rlim_max)) {
        /* filled by vmm */
    } else {
        rlim.rlim_cur = 0;
        rlim.rlim_max = ~0ULL;
    }
    return copy_to_user(u_rlim, &rlim, sizeof(rlim));
}

static i64 sys_setrlimit_user(int resource, u64 u_rlim) {
    if (!u_rlim) return -1;
    yam_rlimit_t rlim;
    if (copy_from_user(&rlim, u_rlim, sizeof(rlim)) != 0) return -14;
    task_t *cur = this_cpu()->current;
    if (resource == YAM_RLIMIT_NOFILE) {
        return files_set_rlimit(cur, rlim.rlim_cur, rlim.rlim_max);
    }
    if (cur && cur->mm && vmm_mm_set_rlimit(cur->mm, resource, rlim.rlim_cur, rlim.rlim_max)) {
        return 0;
    }
    return -22;
}

static i64 sys_arch_prctl(int code, u64 addr) {
    task_t *cur = this_cpu()->current;
    if (!cur) return -1;
    if (code == YAM_ARCH_SET_FS) {
        if (addr >= 0x0000800000000000ULL) return -14;
        cur->tls_base = addr;
        wrmsr(MSR_FS_BASE, addr);
        return 0;
    }
    if (code == YAM_ARCH_GET_FS) {
        return copy_to_user(addr, &cur->tls_base, sizeof(u64));
    }
    return -22;
}

static i64 sys_os_info(u64 uout) {
    yam_os_info_t info;
    memset(&info, 0, sizeof(info));
    info.abi_version = YAM_ABI_VERSION;
    info.syscall_max = SYS_MAX;
    info.page_size = PAGE_SIZE;
    info.pointer_bits = 64;
    info.cpu_count = smp_cpu_count();
    info.flags = YAM_OS_FLAG_PREEMPTIVE |
                 YAM_OS_FLAG_GRAPH_IPC |
                 YAM_OS_FLAG_GUI_COMPOSITOR |
                 YAM_OS_FLAG_DRIVER_SYSCALLS |
                 YAM_OS_FLAG_NETWORK_STACK |
                 YAM_OS_FLAG_INSTALLER_SERVICE |
                 YAM_OS_FLAG_SOCKET_ABI |
                 YAM_OS_FLAG_VFS_SPAWN |
                 YAM_OS_FLAG_THREADS |
                 YAM_OS_FLAG_NONBLOCK_IO |
                 YAM_OS_FLAG_PTHREAD_ABI |
                 YAM_OS_FLAG_SIGNALS |
                 YAM_OS_FLAG_YAM_EXTENSION;
    strncpy(info.os_name, YAM_OS_NAME, sizeof(info.os_name) - 1);
    strncpy(info.kernel_name, YAM_KERNEL_NAME, sizeof(info.kernel_name) - 1);
    return copy_to_user(uout, &info, sizeof(info));
}

static i64 sys_app_register(u64 umanifest) {
    if (!umanifest) return -1;
    yam_app_manifest_t manifest;
    if (copy_from_user(&manifest, umanifest, sizeof(manifest)) != 0) return -14;

    manifest.name[sizeof(manifest.name) - 1] = 0;
    manifest.publisher[sizeof(manifest.publisher) - 1] = 0;
    manifest.version[sizeof(manifest.version) - 1] = 0;
    manifest.description[sizeof(manifest.description) - 1] = 0;
    return app_registry_register(this_cpu()->current, &manifest);
}

static i64 sys_app_query(u32 index, u64 uout) {
    yam_app_record_t record;
    i64 rc = app_registry_query(index, &record);
    if (rc < 0) return rc;
    return copy_to_user(uout, &record, sizeof(record));
}

typedef struct {
    int domain;
    int type;
    int proto;
    int tcp_fd;
    int udp_fd;
    u16 bound_port;
    bool listening;
    bool nonblocking;
    int so_error;
} yam_socket_file_t;

static isize socket_read(file_t *file, void *buf, usize count) {
    yam_socket_file_t *sock = (yam_socket_file_t *)file->private_data;
    if (!sock || !buf || count == 0) return -1;
    if (sock->type == SOCK_STREAM && sock->tcp_fd >= 0) {
        return tcp_recv(sock->tcp_fd, buf, count);
    }
    if (sock->type == SOCK_DGRAM && sock->udp_fd >= 0) {
        if (sock->domain == AF_INET6)
            return udp_recvfrom_v6(sock->udp_fd, buf, count, NULL, NULL, sock->nonblocking);
        return udp_recvfrom(sock->udp_fd, buf, count, NULL, NULL, sock->nonblocking);
    }
    return -1;
}

static isize socket_write(file_t *file, const void *buf, usize count) {
    yam_socket_file_t *sock = (yam_socket_file_t *)file->private_data;
    if (!sock || !buf || count == 0) return -1;
    if (sock->type != SOCK_STREAM || sock->tcp_fd < 0) return -1;
    return tcp_send(sock->tcp_fd, buf, count);
}

static int socket_poll(file_t *file) {
    yam_socket_file_t *sock = (yam_socket_file_t *)file->private_data;
    if (!sock) return 0;
    if (sock->type == SOCK_STREAM && sock->tcp_fd >= 0) {
        return tcp_poll_events(sock->tcp_fd);
    }
    if (sock->type == SOCK_DGRAM && sock->udp_fd >= 0) {
        int ev = POLLOUT;
        if (udp_available(sock->udp_fd) > 0) ev |= POLLIN;
        return ev;
    }
    return 0;
}

static u64 g_sock_allocs = 0;
static u64 g_sock_frees = 0;

void socket_get_object_stats(u64 *allocs, u64 *frees) {
    if (allocs) *allocs = __atomic_load_n(&g_sock_allocs, __ATOMIC_RELAXED);
    if (frees)  *frees  = __atomic_load_n(&g_sock_frees, __ATOMIC_RELAXED);
}

static int socket_close(file_t *file) {
    yam_socket_file_t *sock = (yam_socket_file_t *)file->private_data;
    if (sock) {
        if (sock->tcp_fd >= 0) {
            epoll_unregister_tcp_file(sock->tcp_fd);
            tcp_close(sock->tcp_fd);
        }
        if (sock->udp_fd >= 0) udp_close(sock->udp_fd);
        kfree(sock);
        file->private_data = NULL;
        __atomic_fetch_add(&g_sock_frees, 1, __ATOMIC_RELAXED);
    }
    return 0;
}

static file_operations_t socket_fops = {
    .read = socket_read,
    .write = socket_write,
    .mmap = NULL,
    .poll = socket_poll,
    .close = socket_close,
};

int socket_file_tcp_fd(file_t *f) {
    if (!f || f->fops != &socket_fops || !f->private_data) return -1;
    yam_socket_file_t *sock = (yam_socket_file_t *)f->private_data;
    return (sock->type == SOCK_STREAM) ? sock->tcp_fd : -1;
}

static int socket_wrap_fd(int tcp_fd, int udp_fd, int domain, int type, int proto,
                          u16 bound_port, bool listening, bool nonblock, bool cloexec) {
    yam_socket_file_t *sock = (yam_socket_file_t *)kmalloc(sizeof(*sock));
    if (!sock) {
        if (tcp_fd >= 0) tcp_close(tcp_fd);
        if (udp_fd >= 0) udp_close(udp_fd);
        return -1;
    }
    memset(sock, 0, sizeof(*sock));
    __atomic_fetch_add(&g_sock_allocs, 1, __ATOMIC_RELAXED);
    sock->domain = domain;
    sock->type = type;
    sock->proto = proto;
    sock->tcp_fd = tcp_fd;
    sock->udp_fd = udp_fd;
    sock->bound_port = bound_port;
    sock->listening = listening;
    sock->nonblocking = nonblock;

    file_t *f = vfs_file_alloc();
    if (!f) {
        if (tcp_fd >= 0) tcp_close(tcp_fd);
        if (udp_fd >= 0) udp_close(udp_fd);
        kfree(sock);
        __atomic_fetch_add(&g_sock_frees, 1, __ATOMIC_RELAXED);
        return -1;
    }
    f->fops = &socket_fops;
    f->private_data = sock;
    f->ref_count = 1;
    f->mount_idx = -1;
    f->fd_cap_slot = YAM_CAP_NET;
    f->fd_cap_perms = yamgraph_task_get_caps(sched_current(), YAM_CAP_NET);
    f->fd_cap_epoch = yamgraph_cap_epoch();
    strncpy(f->path, (type == SOCK_DGRAM) ? "socket:[udp]" : "socket:[tcp]", sizeof(f->path) - 1);

    int fd = fd_alloc(f);
    if (fd < 0) {
        vfs_file_release(f);
        return -EMFILE;
    }
    if (tcp_fd >= 0) epoll_register_tcp_file(tcp_fd, f);
    if (cloexec) fd_set_flags(fd, YAM_FD_CLOEXEC);
    return fd;
}

int socket_wrap_tcp_fd_public(int tcp_fd, bool nonblock) {
    return socket_wrap_fd(tcp_fd, -1, AF_INET, SOCK_STREAM, IPPROTO_TCP, 0, false, nonblock, false);
}

/* ---- Filesystem-named AF_UNIX stream sockets (YamTunnel Docker connector) ---- */
#define UNIXP_BUF_CAP  16384u
#define UNIXP_MAX_LST  32
#define UNIXP_BACKLOG  16

typedef struct {
    u8  data[UNIXP_BUF_CAP];
    u32 head;
    u32 tail;
    bool closed;
} unixp_ring_t;

typedef struct {
    spinlock_t lock;
    int refs;
    unixp_ring_t ring[2]; /* ring[i] is read by end i, written by end 1-i */
} unixp_pair_t;

typedef struct unixp_listener {
    bool active;
    char path[108];
    spinlock_t lock;
    unixp_pair_t *pend[UNIXP_BACKLOG];
    int head;
    int count;
    u64 owner_pid;   /* task that bound the socket; 0 = unowned */
    u32 gen;         /* bumped on every (re)bind so stale handles cannot clear a new owner */
} unixp_listener_t;

typedef struct {
    unixp_pair_t *pair;
    int idx;
    bool nonblock;
    unixp_listener_t *lst;
    u32 lst_gen;
} unixp_handle_t;

static unixp_listener_t g_unixp_lsts[UNIXP_MAX_LST];
static spinlock_t g_unixp_reg_lock = SPINLOCK_INIT;

static file_operations_t unixp_fops; /* forward */

static void unixp_pair_get(unixp_pair_t *p) {
    if (p) __atomic_add_fetch(&p->refs, 1, __ATOMIC_RELAXED);
}

static void unixp_pair_put(unixp_pair_t *p) {
    if (!p) return;
    if (__atomic_sub_fetch(&p->refs, 1, __ATOMIC_RELAXED) == 0) kfree(p);
}

static unixp_pair_t *unixp_pair_alloc(void) {
    unixp_pair_t *p = (unixp_pair_t *)kmalloc(sizeof(*p));
    if (!p) return NULL;
    memset(p, 0, sizeof(*p));
    p->refs = 2; /* one per endpoint */
    spin_init_ranked(&p->lock, LOCK_RANK_PIPE, "unixp");
    return p;
}

static isize unixp_read(file_t *file, void *buf, usize count) {
    unixp_handle_t *h = (unixp_handle_t *)file->private_data;
    if (!h || !h->pair || !buf || count == 0) return -EINVAL;
    for (;;) {
        u64 f = spin_lock_irqsave(&h->pair->lock);
        unixp_ring_t *me = &h->pair->ring[h->idx];
        unixp_ring_t *peer = &h->pair->ring[1 - h->idx];
        usize used = (usize)((me->tail - me->head) % UNIXP_BUF_CAP);
        if (used > 0) {
            usize r = count < used ? count : used;
            for (usize i = 0; i < r; i++) ((u8 *)buf)[i] = me->data[(me->head + i) % UNIXP_BUF_CAP];
            me->head = (me->head + (u32)r) % UNIXP_BUF_CAP;
            spin_unlock_irqrestore(&h->pair->lock, f);
            return (isize)r;
        }
        if (peer->closed) {
            spin_unlock_irqrestore(&h->pair->lock, f);
            return 0;
        }
        bool nb = h->nonblock;
        spin_unlock_irqrestore(&h->pair->lock, f);
        if (nb) return -EAGAIN;
        sched_yield();
    }
}

static isize unixp_write(file_t *file, const void *buf, usize count) {
    unixp_handle_t *h = (unixp_handle_t *)file->private_data;
    if (!h || !h->pair || !buf || count == 0) return -EINVAL;
    u64 f = spin_lock_irqsave(&h->pair->lock);
    unixp_ring_t *dst = &h->pair->ring[1 - h->idx];
    if (dst->closed) {
        spin_unlock_irqrestore(&h->pair->lock, f);
        return -32; /* EPIPE */
    }
    usize used = (usize)((dst->tail - dst->head) % UNIXP_BUF_CAP);
    usize avail = UNIXP_BUF_CAP - 1u - used;
    usize w = count < avail ? count : avail;
    for (usize i = 0; i < w; i++) dst->data[(dst->tail + i) % UNIXP_BUF_CAP] = ((const u8 *)buf)[i];
    dst->tail = (dst->tail + (u32)w) % UNIXP_BUF_CAP;
    spin_unlock_irqrestore(&h->pair->lock, f);
    return w > 0 ? (isize)w : -EAGAIN;
}

static int unixp_poll(file_t *file) {
    unixp_handle_t *h = (unixp_handle_t *)file->private_data;
    if (!h) return 0;
    if (h->lst) {
        u64 f = spin_lock_irqsave(&h->lst->lock);
        int ev = h->lst->count > 0 ? POLLIN : 0;
        spin_unlock_irqrestore(&h->lst->lock, f);
        return ev;
    }
    if (!h->pair) return 0;
    u64 f = spin_lock_irqsave(&h->pair->lock);
    unixp_ring_t *me = &h->pair->ring[h->idx];
    unixp_ring_t *peer = &h->pair->ring[1 - h->idx];
    int ev = 0;
    if (me->head != me->tail || peer->closed) ev |= POLLIN;
    if (!peer->closed) {
        usize used = (usize)((peer->tail - peer->head) % UNIXP_BUF_CAP);
        if (used < UNIXP_BUF_CAP - 1u) ev |= POLLOUT;
    }
    spin_unlock_irqrestore(&h->pair->lock, f);
    return ev;
}

static int unixp_close(file_t *file) {
    unixp_handle_t *h = (unixp_handle_t *)file->private_data;
    if (!h) return 0;
    if (h->pair) {
        u64 f = spin_lock_irqsave(&h->pair->lock);
        h->pair->ring[h->idx].closed = true;
        spin_unlock_irqrestore(&h->pair->lock, f);
        unixp_pair_put(h->pair);
        h->pair = NULL;
    }
    if (h->lst) {
        u64 f = spin_lock_irqsave(&g_unixp_reg_lock);
        /* Only the binding generation that owns the slot may release it. A
         * forked child that inherited the fd and outlives the binder must not
         * deactivate a listener that a restarted daemon has since rebound. */
        if (h->lst_gen == h->lst->gen) h->lst->active = false;
        spin_unlock_irqrestore(&g_unixp_reg_lock, f);
        h->lst = NULL;
    }
    kfree(h);
    file->private_data = NULL;
    return 0;
}

static file_operations_t unixp_fops = {
    .read = unixp_read, .write = unixp_write, .mmap = NULL,
    .poll = unixp_poll, .close = unixp_close,
};

static int unixp_wrap_fd(unixp_pair_t *pair, int idx, bool nonblock, bool cloexec) {
    unixp_handle_t *h = (unixp_handle_t *)kmalloc(sizeof(*h));
    if (!h) return -ENOMEM;
    memset(h, 0, sizeof(*h));
    h->pair = pair;
    h->idx = idx;
    h->nonblock = nonblock;
    file_t *f = vfs_file_alloc();
    if (!f) { kfree(h); return -ENOMEM; }
    f->fops = &unixp_fops;
    f->private_data = h;
    f->ref_count = 1;
    f->mount_idx = -1;
    f->fd_cap_slot = YAM_CAP_NET;
    f->fd_cap_perms = yamgraph_task_get_caps(sched_current(), YAM_CAP_NET);
    f->fd_cap_epoch = yamgraph_cap_epoch();
    strncpy(f->path, "socket:[unixp]", sizeof(f->path) - 1);
    int fd = fd_alloc(f);
    if (fd < 0) { vfs_file_release(f); return -EMFILE; }
    if (cloexec) fd_set_flags(fd, YAM_FD_CLOEXEC);
    return fd;
}

static i64 unixp_sockaddr_path(u64 uaddr, u32 len, char out[108]) {
    if (!uaddr || len < 4) return -EINVAL;
    struct { u16 family; char path[108]; } sa;
    memset(&sa, 0, sizeof(sa));
    usize cp = len < sizeof(sa) ? len : sizeof(sa);
    if (copy_from_user(&sa, uaddr, cp) != 0) return -14;
    if (sa.family != AF_UNIX) return -EINVAL;
    sa.path[107] = 0;
    if (sa.path[0] != '/') return -EINVAL;
    int n = 0;
    while (sa.path[n]) n++;
    if (n < 2 || n > 107) return -EINVAL;
    memcpy(out, sa.path, (usize)n + 1u);
    return 0;
}

static i64 unixp_bind(int fd, u64 uaddr, u32 len) {
    file_t *f = fd_get(fd);
    unixp_handle_t *h = (unixp_handle_t *)f->private_data;
    if (!h) return -EINVAL;
    char path[108];
    i64 pr = unixp_sockaddr_path(uaddr, len, path);
    if (pr < 0) return pr;

    /* A crashed/restarted daemon can leave its listener slot registered when
     * a forked child still holds a cloned fd. If the binding task is gone the
     * slot is stale: reclaim it so the supervised restart can bind again. */
    unixp_pair_t *stale[UNIXP_BACKLOG];
    int nstale = 0;
    for (int attempt = 0; attempt < 4; attempt++) {
        int conflict = -1;
        u64 owner = 0;
        u64 g = spin_lock_irqsave(&g_unixp_reg_lock);
        for (int i = 0; i < UNIXP_MAX_LST; i++) {
            if (g_unixp_lsts[i].active && strcmp(g_unixp_lsts[i].path, path) == 0) {
                conflict = i;
                owner = g_unixp_lsts[conflict].owner_pid;
                break;
            }
        }
        spin_unlock_irqrestore(&g_unixp_reg_lock, g);
        if (conflict < 0) break;
        bool alive = false;
        if (owner) {
            task_t *t = sched_find_task_by_pid(owner);
            alive = (t != NULL && t->state != TASK_ZOMBIE && t->state != TASK_DEAD);
        }
        if (alive) return -EADDRINUSE;
        g = spin_lock_irqsave(&g_unixp_reg_lock);
        if (g_unixp_lsts[conflict].active && g_unixp_lsts[conflict].owner_pid == owner &&
            strcmp(g_unixp_lsts[conflict].path, path) == 0) {
            unixp_listener_t *sl = &g_unixp_lsts[conflict];
            for (int i = 0; i < UNIXP_BACKLOG; i++) {
                if (sl->pend[i] && nstale < UNIXP_BACKLOG) stale[nstale++] = sl->pend[i];
                sl->pend[i] = NULL;
            }
            sl->head = 0;
            sl->count = 0;
            sl->active = false;
            sl->gen++;
        }
        spin_unlock_irqrestore(&g_unixp_reg_lock, g);
    }
    for (int i = 0; i < nstale; i++) {
        unixp_pair_put(stale[i]); /* queued end1 ref */
        unixp_pair_put(stale[i]); /* queue ref */
    }

    unixp_listener_t *slot = NULL;
    u32 new_gen = 0;
    u64 g = spin_lock_irqsave(&g_unixp_reg_lock);
    for (int i = 0; i < UNIXP_MAX_LST; i++) {
        if (!g_unixp_lsts[i].active) { slot = &g_unixp_lsts[i]; break; }
    }
    if (slot) {
        memset(slot->pend, 0, sizeof(slot->pend));
        slot->head = 0; slot->count = 0;
        strncpy(slot->path, path, sizeof(slot->path) - 1);
        slot->path[sizeof(slot->path) - 1] = 0;
        spin_init_ranked(&slot->lock, LOCK_RANK_PIPE, "unixpl");
        slot->gen++;
        new_gen = slot->gen;
        task_t *cur = sched_current();
        slot->owner_pid = cur ? cur->id : 0;
        slot->active = true;
    }
    if (slot && h->lst && h->lst != slot && h->lst_gen == h->lst->gen) h->lst->active = false;
    spin_unlock_irqrestore(&g_unixp_reg_lock, g);
    if (!slot) return -ENOSPC;
    h->lst = slot;
    h->lst_gen = new_gen;
    return 0;
}

static i64 unixp_connect(int fd, u64 uaddr, u32 len) {
    file_t *f = fd_get(fd);
    unixp_handle_t *h = (unixp_handle_t *)f->private_data;
    if (!h) return -EINVAL;
    if (h->pair) return -EISCONN;
    char path[108];
    i64 pr = unixp_sockaddr_path(uaddr, len, path);
    if (pr < 0) return pr;

    unixp_listener_t *lst = NULL;
    u64 g = spin_lock_irqsave(&g_unixp_reg_lock);
    for (int i = 0; i < UNIXP_MAX_LST; i++) {
        if (g_unixp_lsts[i].active && strcmp(g_unixp_lsts[i].path, path) == 0) {
            lst = &g_unixp_lsts[i];
            break;
        }
    }
    spin_unlock_irqrestore(&g_unixp_reg_lock, g);
    if (!lst) return -ENOENT;

    unixp_pair_t *pair = unixp_pair_alloc();
    if (!pair) return -ENOMEM;
    unixp_pair_get(pair); /* extra ref held by pending queue until accepted */

    u64 f2 = spin_lock_irqsave(&lst->lock);
    if (lst->count >= UNIXP_BACKLOG) {
        spin_unlock_irqrestore(&lst->lock, f2);
        unixp_pair_put(pair); /* queue ref */
        unixp_pair_put(pair); /* end1 ref */
        unixp_pair_put(pair); /* end0 ref */
        return -ECONNREFUSED;
    }
    int idx = (lst->head + lst->count) % UNIXP_BACKLOG;
    lst->pend[idx] = pair;
    lst->count++;
    spin_unlock_irqrestore(&lst->lock, f2);

    h->pair = pair;
    h->idx = 0;
    return 0;
}

static i64 unixp_accept(int fd, int flags) {
    file_t *f = fd_get(fd);
    unixp_handle_t *h = (unixp_handle_t *)f->private_data;
    if (!h || !h->lst || !h->lst->active || h->lst_gen != h->lst->gen) return -EINVAL;
    unixp_listener_t *lst = h->lst;
    bool nb = h->nonblock || ((flags & SOCK_NONBLOCK) != 0);
    for (;;) {
        u64 g = spin_lock_irqsave(&lst->lock);
        if (lst->count > 0) {
            unixp_pair_t *p = lst->pend[lst->head];
            lst->pend[lst->head] = NULL;
            lst->head = (lst->head + 1) % UNIXP_BACKLOG;
            lst->count--;
            spin_unlock_irqrestore(&lst->lock, g);
            /* p has 3 refs: end0(ours), end1(server), queue. Drop queue ref on wrap. */
            int afd = unixp_wrap_fd(p, 1, (flags & SOCK_NONBLOCK) != 0, (flags & SOCK_CLOEXEC) != 0);
            unixp_pair_put(p); /* drop queue ref */
            if (afd < 0) {
                u64 pf = spin_lock_irqsave(&p->lock);
                p->ring[1].closed = true;
                spin_unlock_irqrestore(&p->lock, pf);
                unixp_pair_put(p); /* end1 */
            }
            return afd;
        }
        spin_unlock_irqrestore(&lst->lock, g);
        if (nb) return -EAGAIN;
        sched_yield();
    }
}

/* Ring-0 one-shot AF_UNIX request/response helper.
 * Connects directly to a registered unixp listener (bypassing fd/user copy
 * layers) and returns the bytes the server wrote before closing, bounded by
 * cap and timeout_ms. Used by admin_api.c to reach /run/yamos/stackd.sock. */
i64 yam_kunix_request(const char *path, const char *req, usize reqlen,
                      char *resp, usize cap, u32 timeout_ms) {
    if (!path || !path[0] || !req || !resp || cap == 0) return -EINVAL;
    if (reqlen == 0) reqlen = strlen(req);
    if (reqlen == 0) return -EINVAL;

    unixp_listener_t *lst = NULL;
    u64 g = spin_lock_irqsave(&g_unixp_reg_lock);
    for (int i = 0; i < UNIXP_MAX_LST; i++) {
        if (g_unixp_lsts[i].active && strcmp(g_unixp_lsts[i].path, path) == 0) {
            lst = &g_unixp_lsts[i];
            break;
        }
    }
    spin_unlock_irqrestore(&g_unixp_reg_lock, g);
    if (!lst) return -ENOENT;

    unixp_pair_t *pair = unixp_pair_alloc();
    if (!pair) return -ENOMEM;
    unixp_pair_get(pair); /* queue ref dropped by unixp_accept */
    u64 f2 = spin_lock_irqsave(&lst->lock);
    if (lst->count >= UNIXP_BACKLOG) {
        spin_unlock_irqrestore(&lst->lock, f2);
        unixp_pair_put(pair); /* queue ref */
        unixp_pair_put(pair); /* end1 ref */
        unixp_pair_put(pair); /* end0 ref */
        return -ECONNREFUSED;
    }
    int qidx = (lst->head + lst->count) % UNIXP_BACKLOG;
    lst->pend[qidx] = pair;
    lst->count++;
    spin_unlock_irqrestore(&lst->lock, f2);

    /* Client is end 0: write into ring[1], read from ring[0]. */
    u64 fw = spin_lock_irqsave(&pair->lock);
    {
        unixp_ring_t *dst = &pair->ring[1];
        usize used = (usize)((dst->tail - dst->head) % UNIXP_BUF_CAP);
        usize avail = UNIXP_BUF_CAP - 1u - used;
        usize w = reqlen < avail ? reqlen : avail;
        for (usize i = 0; i < w; i++)
            dst->data[(dst->tail + i) % UNIXP_BUF_CAP] = ((const u8 *)req)[i];
        dst->tail = (dst->tail + (u32)w) % UNIXP_BUF_CAP;
    }
    spin_unlock_irqrestore(&pair->lock, fw);

    usize tot = 0;
    u64 deadline = pit_uptime_ms() + (u64)(timeout_ms ? timeout_ms : 1500u);
    for (;;) {
        bool peer_closed = false;
        u64 fr = spin_lock_irqsave(&pair->lock);
        unixp_ring_t *me = &pair->ring[0];
        unixp_ring_t *peer = &pair->ring[1];
        usize used = (usize)((me->tail - me->head) % UNIXP_BUF_CAP);
        while (used > 0 && tot + 1u < cap) {
            resp[tot++] = (char)me->data[me->head];
            me->head = (me->head + 1u) % UNIXP_BUF_CAP;
            used--;
        }
        peer_closed = peer->closed;
        spin_unlock_irqrestore(&pair->lock, fr);
        if (tot + 1u >= cap) break;
        if (peer_closed) break;
        if (pit_uptime_ms() >= deadline) break;
        sched_yield();
    }
    resp[tot] = '\0';
    {
        u64 fc = spin_lock_irqsave(&pair->lock);
        pair->ring[0].closed = true;
        spin_unlock_irqrestore(&pair->lock, fc);
        unixp_pair_put(pair); /* our client-end reference */
    }
    return (i64)tot;
}

static i64 sys_socket_user(int domain, int type, int proto) {
    if (domain == AF_UNIX) {
        if (!syscall_require_cap(YAM_CAP_NET, YAM_PERM_CREATE | YAM_PERM_READ, "socket_unix")) return -1;
        bool nb = (type & SOCK_NONBLOCK) != 0;
        bool ce = (type & SOCK_CLOEXEC) != 0;
        int base = type & ~(SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (base != SOCK_STREAM || proto != 0) return -1;
        unixp_handle_t *h = (unixp_handle_t *)kmalloc(sizeof(*h));
        if (!h) return -1;
        memset(h, 0, sizeof(*h));
        h->nonblock = nb;
        file_t *f = vfs_file_alloc();
        if (!f) { kfree(h); return -1; }
        f->fops = &unixp_fops;
        f->private_data = h;
        f->ref_count = 1;
        f->mount_idx = -1;
        f->fd_cap_slot = YAM_CAP_NET;
        f->fd_cap_perms = yamgraph_task_get_caps(sched_current(), YAM_CAP_NET);
        f->fd_cap_epoch = yamgraph_cap_epoch();
        strncpy(f->path, "socket:[unixp]", sizeof(f->path) - 1);
        int fd = fd_alloc(f);
        if (fd < 0) { vfs_file_release(f); return -1; }
        if (ce) fd_set_flags(fd, YAM_FD_CLOEXEC);
        return fd;
    }
    if (!syscall_require_cap(YAM_CAP_NET, YAM_PERM_CREATE | YAM_PERM_READ, "socket")) return -1;
    if (domain != AF_INET && domain != AF_INET6) return -1;
    bool nonblock = (type & SOCK_NONBLOCK) != 0;
    bool cloexec  = (type & SOCK_CLOEXEC) != 0;
    int base_type = type & ~(SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (base_type == SOCK_STREAM) {
        if (proto != 0 && proto != IPPROTO_TCP) return -1;
        int tcpfd = (domain == AF_INET6) ? tcp_socket_v6() : tcp_socket();
        if (tcpfd < 0) return -1;
        if (nonblock) tcp_set_nonblock(tcpfd, true);
        return socket_wrap_fd(tcpfd, -1, domain, SOCK_STREAM, IPPROTO_TCP, 0, false, nonblock, cloexec);
    }
    if (base_type == SOCK_DGRAM) {
        if (proto != 0 && proto != IPPROTO_UDP) return -1;
        int udpfd = (domain == AF_INET6) ? udp_socket_v6() : udp_socket();
        if (udpfd < 0) return -1;
        if (nonblock) udp_set_nonblock(udpfd, true);
        return socket_wrap_fd(-1, udpfd, domain, SOCK_DGRAM, IPPROTO_UDP, 0, false, nonblock, cloexec);
    }
    return -1;
}

static i64 copy_sockaddr_in_from_user(u64 uaddr, u32 len, sockaddr_in_t *out) {
    if (!uaddr || !out || len < sizeof(sockaddr_in_t)) return -1;
    if (copy_from_user(out, uaddr, sizeof(*out)) != 0) return -14;
    if (out->sin_family != AF_INET) return -1;
    return 0;
}

static i64 copy_sockaddr_in_to_user(u64 uaddr, u64 ulen, u32 ip_host, u16 port_host) {
    if (!uaddr || !ulen) return 0;
    u32 cap = 0;
    if (copy_from_user(&cap, ulen, sizeof(cap)) != 0) return -14;
    sockaddr_in_t sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port_host);
    sa.sin_addr.s_addr = htonl(ip_host);
    u32 copy_n = cap < sizeof(sa) ? cap : (u32)sizeof(sa);
    if (copy_n > 0 && copy_to_user(uaddr, &sa, copy_n) != 0) return -14;
    u32 actual = (u32)sizeof(sa);
    if (copy_to_user(ulen, &actual, sizeof(actual)) != 0) return -14;
    return 0;
}

static i64 copy_sockaddr6_from_user(u64 uaddr, u32 len, sockaddr_in6_t *out) {
    if (!uaddr || !out || len < sizeof(sockaddr_in6_t)) return -1;
    if (copy_from_user(out, uaddr, sizeof(*out)) != 0) return -14;
    if (out->sin6_family != AF_INET6) return -1;
    return 0;
}

static i64 copy_sockaddr6_to_user(u64 uaddr, u64 ulen, const u8 ip6[16], u16 port_host) {
    if (!uaddr || !ulen) return 0;
    u32 cap = 0;
    if (copy_from_user(&cap, ulen, sizeof(cap)) != 0) return -14;
    sockaddr_in6_t sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin6_family = AF_INET6;
    sa.sin6_port = htons(port_host);
    if (ip6) memcpy(sa.sin6_addr, ip6, 16);
    u32 copy_n = cap < sizeof(sa) ? cap : (u32)sizeof(sa);
    if (copy_n > 0 && copy_to_user(uaddr, &sa, copy_n) != 0) return -14;
    u32 actual = (u32)sizeof(sa);
    if (copy_to_user(ulen, &actual, sizeof(actual)) != 0) return -14;
    return 0;
}

static i64 sys_bind_user(int fd, u64 uaddr, u32 len) {
    if (!syscall_require_cap(YAM_CAP_NET, YAM_PERM_WRITE, "bind")) return -1;
    file_t *f = fd_get(fd);
    if (f && f->fops == &unixp_fops) return unixp_bind(fd, uaddr, len);
    if (!f || f->fops != &socket_fops) return -1;
    yam_socket_file_t *sock = (yam_socket_file_t *)f->private_data;
    if (!sock) return -1;
    if (sock->domain == AF_INET6) {
        sockaddr_in6_t addr6;
        if (copy_sockaddr6_from_user(uaddr, len, &addr6) < 0) return -1;
        u16 port = ntohs(addr6.sin6_port);
        sock->bound_port = port;
        if (sock->type == SOCK_STREAM && sock->tcp_fd >= 0)
            return tcp_bind_v6(sock->tcp_fd, addr6.sin6_addr, port);
        if (sock->type == SOCK_DGRAM && sock->udp_fd >= 0)
            return udp_bind_v6(sock->udp_fd, addr6.sin6_addr, port);
        return 0;
    }
    sockaddr_in_t addr;
    if (copy_sockaddr_in_from_user(uaddr, len, &addr) < 0) return -1;
    u16 port = ntohs(addr.sin_port);
    u32 ip   = ntohl(addr.sin_addr.s_addr);
    sock->bound_port = port;
    if (sock->type == SOCK_STREAM && sock->tcp_fd >= 0) {
        return tcp_bind(sock->tcp_fd, ip, port);
    }
    if (sock->type == SOCK_DGRAM && sock->udp_fd >= 0) {
        return udp_bind(sock->udp_fd, port);
    }
    return 0;
}

static i64 sys_connect_user(int fd, u64 uaddr, u32 len) {
    if (!syscall_require_cap(YAM_CAP_NET, YAM_PERM_WRITE, "connect")) return -1;
    file_t *f = fd_get(fd);
    if (f && f->fops == &unixp_fops) return unixp_connect(fd, uaddr, len);
    if (!f || f->fops != &socket_fops) return -1;
    yam_socket_file_t *sock = (yam_socket_file_t *)f->private_data;
    if (!sock || sock->type != SOCK_STREAM) return -1;
    int rc;
    if (sock->domain == AF_INET6) {
        sockaddr_in6_t addr6;
        if (copy_sockaddr6_from_user(uaddr, len, &addr6) < 0) return -1;
        rc = tcp_connect_v6(sock->tcp_fd, addr6.sin6_addr, ntohs(addr6.sin6_port));
    } else {
        sockaddr_in_t addr;
        if (copy_sockaddr_in_from_user(uaddr, len, &addr) < 0) return -1;
        u32 ip = ntohl(addr.sin_addr.s_addr);
        u16 port = ntohs(addr.sin_port);
        rc = tcp_connect(sock->tcp_fd, ip, port);
    }
    if (rc < 0 && rc != -EINPROGRESS) sock->so_error = -rc;
    else sock->so_error = 0;
    return rc;
}

static i64 sys_listen_user(int fd, int backlog) {
    if (!syscall_require_cap(YAM_CAP_NET, YAM_PERM_WRITE, "listen")) return -1;
    (void)backlog;
    file_t *f = fd_get(fd);
    if (f && f->fops == &unixp_fops) return 0;
    if (!f || f->fops != &socket_fops) return -1;
    yam_socket_file_t *sock = (yam_socket_file_t *)f->private_data;
    if (!sock || sock->type != SOCK_STREAM || sock->bound_port == 0) return -1;
    int rc = (sock->domain == AF_INET6)
                  ? tcp_listen_v6(sock->tcp_fd, sock->bound_port)
                  : tcp_listen(sock->tcp_fd, sock->bound_port);
    if (rc == 0) sock->listening = true;
    return rc;
}

static i64 sys_accept4_user(int fd, u64 uaddr, u64 ulen, int flags) {
    file_t *f = fd_get(fd);
    if (f && f->fops == &unixp_fops) {
        if (!syscall_require_cap(YAM_CAP_IPC, YAM_PERM_READ, "accept")) return -1;
        return unixp_accept(fd, flags);
    }
    if (!syscall_require_cap(YAM_CAP_NET, YAM_PERM_READ, "accept")) return -1;
    if (!f || f->fops != &socket_fops) return -1;
    yam_socket_file_t *sock = (yam_socket_file_t *)f->private_data;
    if (!sock || !sock->listening) return -1;
    int client_tcp = tcp_accept(sock->tcp_fd);
    if (client_tcp < 0) return client_tcp;
    bool nb = sock->nonblocking || ((flags & SOCK_NONBLOCK) != 0);
    bool ce = (flags & SOCK_CLOEXEC) != 0;
    if (nb) tcp_set_nonblock(client_tcp, true);
    int client_fd = socket_wrap_fd(client_tcp, -1, sock->domain, sock->type, sock->proto, 0, false, nb, ce);
    if (client_fd >= 0 && uaddr && ulen) {
        if (sock->domain == AF_INET6) {
            u8 pip6[16]; u16 pport = 0;
            if (tcp_get_peer_v6(client_tcp, pip6, &pport) == 0)
                (void)copy_sockaddr6_to_user(uaddr, ulen, pip6, pport);
        } else {
            u32 pip = 0; u16 pport = 0;
            if (tcp_get_peer(client_tcp, &pip, &pport) == 0) {
                (void)copy_sockaddr_in_to_user(uaddr, ulen, pip, pport);
            }
        }
    }
    return client_fd;
}

static i64 sys_accept_user(int fd, u64 uaddr, u64 ulen) {
    return sys_accept4_user(fd, uaddr, ulen, 0);
}

static i64 sys_sendto_user(int fd, u64 ubuf, usize len, int flags, u64 uaddr, u32 alen) {
    file_t *f = fd_get(fd);
    if (f && f->fops == &unixp_fops) {
        if (!syscall_require_cap(YAM_CAP_IPC, YAM_PERM_WRITE, "sendto")) return -1;
        u8 kbuf[4096];
        if (!ubuf || len == 0) return -EINVAL;
        usize chunk = len < sizeof(kbuf) ? len : sizeof(kbuf);
        if (copy_from_user(kbuf, ubuf, chunk) != 0) return -14;
        return (i64)unixp_write(f, kbuf, chunk);
    }
    if (!syscall_require_cap(YAM_CAP_NET, YAM_PERM_WRITE, "sendto")) return -1;
    if (!f || f->fops != &socket_fops) return -EBADF;
    yam_socket_file_t *sock = (yam_socket_file_t *)f->private_data;
    if (!sock || !ubuf) return -EINVAL;
    if (sock->type == SOCK_STREAM) {
        u8 kbuf[4096];
        usize sent = 0;
        while (sent < len) {
            usize chunk = len - sent;
            if (chunk > sizeof(kbuf)) chunk = sizeof(kbuf);
            if (copy_from_user(kbuf, ubuf + sent, chunk) != 0) {
                return sent ? (i64)sent : -14;
            }
            isize w = socket_write(f, kbuf, chunk);
            if (w <= 0) return sent ? (i64)sent : (i64)w;
            sent += (usize)w;
            if ((usize)w < chunk) break;
        }
        return (i64)sent;
    }
    if (sock->type != SOCK_DGRAM || sock->udp_fd < 0) return -EINVAL;

    u8 kbuf[4096];
    usize n = len > sizeof(kbuf) ? sizeof(kbuf) : len;
    if (sock->domain == AF_INET6) {
        sockaddr_in6_t addr6;
        if (copy_sockaddr6_from_user(uaddr, alen, &addr6) < 0) return -EINVAL;
        if (n > 0 && copy_from_user(kbuf, ubuf, n) != 0) return -14;
        (void)flags;
        return udp_sendto_v6(sock->udp_fd, kbuf, n, addr6.sin6_addr, ntohs(addr6.sin6_port));
    }
    sockaddr_in_t addr;
    if (copy_sockaddr_in_from_user(uaddr, alen, &addr) < 0) return -EINVAL;
    if (n > 0 && copy_from_user(kbuf, ubuf, n) != 0) return -14;
    (void)flags;
    return udp_sendto(sock->udp_fd, kbuf, n, ntohl(addr.sin_addr.s_addr), ntohs(addr.sin_port));
}

static i64 sys_recvfrom_user(int fd, u64 ubuf, usize len, int flags, u64 uaddr, u64 ulen) {
    file_t *f = fd_get(fd);
    if (f && f->fops == &unixp_fops) {
        if (!syscall_require_cap(YAM_CAP_IPC, YAM_PERM_READ, "recvfrom")) return -1;
        u8 kbuf[4096];
        usize chunk = len < sizeof(kbuf) ? len : sizeof(kbuf);
        isize r = unixp_read(f, kbuf, chunk);
        if (r > 0 && copy_to_user(ubuf, kbuf, (usize)r) != 0) return -14;
        return (i64)r;
    }
    if (!syscall_require_cap(YAM_CAP_NET, YAM_PERM_READ, "recvfrom")) return -1;
    if (!f || f->fops != &socket_fops) return -EBADF;
    yam_socket_file_t *sock = (yam_socket_file_t *)f->private_data;
    if (!sock || !ubuf) return -EINVAL;
    if (sock->type == SOCK_STREAM) {
        u8 kbuf[4096];
        usize want = len > sizeof(kbuf) ? sizeof(kbuf) : len;
        isize rc;
        if ((flags & 2 /* MSG_PEEK */) != 0 && sock->tcp_fd >= 0) {
            rc = (isize)tcp_recv_peek(sock->tcp_fd, kbuf, want);
        } else {
            rc = socket_read(f, kbuf, want);
        }
        if (rc > 0) {
            if (copy_to_user(ubuf, kbuf, (usize)rc) != 0) return -14;
        }
        return rc;
    }
    if (sock->type != SOCK_DGRAM || sock->udp_fd < 0) return -EINVAL;

    u8 kbuf[4096];
    usize want = len > sizeof(kbuf) ? sizeof(kbuf) : len;
    bool nb = sock->nonblocking || ((flags & MSG_DONTWAIT) != 0);
    if (sock->domain == AF_INET6) {
        u8 sip6[16]; u16 sport = 0;
        int rc6 = udp_recvfrom_v6(sock->udp_fd, kbuf, want, sip6, &sport, nb);
        if (rc6 > 0) {
            if (copy_to_user(ubuf, kbuf, (usize)rc6) != 0) return -14;
            if (uaddr && ulen) (void)copy_sockaddr6_to_user(uaddr, ulen, sip6, sport);
        }
        return rc6;
    }
    u32 sip = 0; u16 sport = 0;
    int rc = udp_recvfrom(sock->udp_fd, kbuf, want, &sip, &sport, nb);
    if (rc > 0) {
        if (copy_to_user(ubuf, kbuf, (usize)rc) != 0) return -14;
        if (uaddr && ulen) (void)copy_sockaddr_in_to_user(uaddr, ulen, sip, sport);
    }
    return rc;
}

static i64 sys_setsockopt_user(int fd, int level, int optname, u64 uval, u32 optlen) {
    file_t *f = fd_get(fd);
    if (!f || f->fops != &socket_fops) return -EBADF;
    yam_socket_file_t *sock = (yam_socket_file_t *)f->private_data;
    if (!sock) return 0;
    if (sock->type == SOCK_DGRAM && sock->udp_fd >= 0) {
        int uval_i = 0;
        if (uval && optlen >= sizeof(int)) {
            if (copy_from_user(&uval_i, uval, sizeof(uval_i)) != 0) return -14;
        }
        if (level == SOL_SOCKET) {
            if (optname == SO_RCVBUF) return udp_set_bufsize(sock->udp_fd, false, (u32)uval_i);
            if (optname == SO_SNDBUF) return udp_set_bufsize(sock->udp_fd, true, (u32)uval_i);
        }
        return 0;
    }
    if (sock->tcp_fd < 0) return 0;
    /* TCP_CONGESTION takes a string ("cubic" / "bbr2"). */
    if (level == IPPROTO_TCP && optname == TCP_CONGESTION) {
        if (!uval || optlen == 0 || optlen > 16u) return -EINVAL;
        char name[16];
        memset(name, 0, sizeof(name));
        u32 n = optlen < sizeof(name) - 1 ? optlen : (u32)(sizeof(name) - 1);
        if (copy_from_user(name, uval, n) != 0) return -14;
        name[n] = '\0';
        return tcp_set_congestion(sock->tcp_fd, name);
    }
    int val = 0;
    if (uval && optlen >= sizeof(int)) {
        if (copy_from_user(&val, uval, sizeof(val)) != 0) return -14;
    }
    if (level == SOL_SOCKET) {
        if (optname == SO_REUSEPORT) { tcp_set_reuseport(sock->tcp_fd, val != 0); return 0; }
        if (optname == SO_REUSEADDR) { tcp_set_reuseaddr(sock->tcp_fd, val != 0); return 0; }
        if (optname == SO_RCVBUF)    { return tcp_set_bufsize(sock->tcp_fd, false, (u32)val); }
        if (optname == SO_SNDBUF)    { return tcp_set_bufsize(sock->tcp_fd, true, (u32)val); }
        if (optname == SO_RCVTIMEO || optname == SO_RCVTIMEO_NEW) {
            if (uval && optlen >= 16u) {
                struct { i64 tv_sec; i64 tv_usec; } tv = {0, 0};
                if (copy_from_user(&tv, uval, sizeof(tv)) != 0) return -14;
                if (tv.tv_sec < 0 || tv.tv_usec < 0) return -EINVAL;
                u64 ms = (u64)tv.tv_sec * 1000ULL + (u64)(tv.tv_usec / 1000LL);
                if (ms == 0 && (tv.tv_sec > 0 || tv.tv_usec > 0)) ms = 1ULL;
                tcp_set_rcv_timeout(sock->tcp_fd, ms);
            }
            return 0;
        }
        return 0;
    }
    if (level == IPPROTO_TCP && optname == TCP_NODELAY) {
        tcp_set_nodelay(sock->tcp_fd, val != 0);
        return 0;
    }
    return 0;
}

static i64 sys_getsockopt_user(int fd, int level, int optname, u64 uval, u64 ulen) {
    file_t *f = fd_get(fd);
    if (!f || f->fops != &socket_fops) return -EBADF;
    yam_socket_file_t *sock = (yam_socket_file_t *)f->private_data;
    if (!sock) return -EBADF;
    if (level == IPPROTO_TCP && (optname == TCP_CONGESTION || optname == TCP_CC_INFO) &&
        sock->tcp_fd >= 0) {
        if (!uval || !ulen) return -EINVAL;
        u32 cap = 0;
        if (copy_from_user(&cap, ulen, sizeof(cap)) != 0) return -14;
        if (optname == TCP_CONGESTION) {
            char name[16];
            if (tcp_get_congestion(sock->tcp_fd, name, sizeof(name)) < 0) return -EBADF;
            u32 n = (u32)strlen(name) + 1u;
            if (n > cap) n = cap;
            if (n > 0 && copy_to_user(uval, name, n) != 0) return -14;
            u32 actual = (u32)strlen(name) + 1u;
            if (copy_to_user(ulen, &actual, sizeof(actual)) != 0) return -14;
            return 0;
        }
        tcp_cc_info_t info;
        if (tcp_get_cc_info(sock->tcp_fd, &info) < 0) return -EBADF;
        if (cap < sizeof(info)) return -EINVAL;
        if (copy_to_user(uval, &info, sizeof(info)) != 0) return -14;
        u32 actual = (u32)sizeof(info);
        if (copy_to_user(ulen, &actual, sizeof(actual)) != 0) return -14;
        return 0;
    }
    int val = 0;
    if (level == SOL_SOCKET && optname == SO_ERROR) {
        val = sock->so_error;
        sock->so_error = 0;
    }
    if (uval && ulen) {
        u32 cap = 0;
        if (copy_from_user(&cap, ulen, sizeof(cap)) != 0) return -14;
        if (cap >= sizeof(int)) {
            if (copy_to_user(uval, &val, sizeof(val)) != 0) return -14;
            u32 four = sizeof(int);
            (void)copy_to_user(ulen, &four, sizeof(four));
        }
    }
    return 0;
}

static i64 sys_shutdown_user(int fd, int how) {
    file_t *f = fd_get(fd);
    if (!f || f->fops != &socket_fops) return -EBADF;
    yam_socket_file_t *sock = (yam_socket_file_t *)f->private_data;
    if (!sock || sock->tcp_fd < 0) return 0;
    return tcp_shutdown(sock->tcp_fd, how);
}

static i64 sys_getsockname_user(int fd, u64 uaddr, u64 ulen) {
    file_t *f = fd_get(fd);
    if (!f || f->fops != &socket_fops) return -EBADF;
    yam_socket_file_t *sock = (yam_socket_file_t *)f->private_data;
    if (!sock) return -EBADF;
    if (sock->domain == AF_INET6) {
        u8 lip6[16]; memset(lip6, 0, sizeof(lip6));
        u16 lport = sock->bound_port;
        if (sock->tcp_fd >= 0) (void)tcp_get_local_v6(sock->tcp_fd, lip6, &lport);
        return copy_sockaddr6_to_user(uaddr, ulen, lip6, lport);
    }
    u32 lip = 0; u16 lport = sock->bound_port;
    if (sock->tcp_fd >= 0) (void)tcp_get_local(sock->tcp_fd, &lip, &lport);
    return copy_sockaddr_in_to_user(uaddr, ulen, lip, lport);
}

static i64 sys_getpeername_user(int fd, u64 uaddr, u64 ulen) {
    file_t *f = fd_get(fd);
    if (!f || f->fops != &socket_fops) return -EBADF;
    yam_socket_file_t *sock = (yam_socket_file_t *)f->private_data;
    if (!sock || sock->tcp_fd < 0) return -ENOTCONN;
    if (sock->domain == AF_INET6) {
        u8 pip6[16]; u16 pport = 0;
        if (tcp_get_peer_v6(sock->tcp_fd, pip6, &pport) != 0) return -ENOTCONN;
        bool any = false;
        for (int i = 0; i < 16; i++) if (pip6[i]) any = true;
        if (!any) return -ENOTCONN;
        return copy_sockaddr6_to_user(uaddr, ulen, pip6, pport);
    }
    u32 pip = 0; u16 pport = 0;
    if (tcp_get_peer(sock->tcp_fd, &pip, &pport) != 0 || pip == 0) return -ENOTCONN;
    return copy_sockaddr_in_to_user(uaddr, ulen, pip, pport);
}

static i64 sys_metrics_ctl_user(u32 op, u64 uarg) {
    yam_metrics_ctl_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    if (uarg && copy_from_user(&arg, uarg, sizeof(arg)) != 0) return -14;
    i64 rc = -EOPNOTSUPP;
    switch (op) {
        case YAM_METRICS_CTL_SELFTEST: {
            u64 mask = 0, s = 0, v = 0, i = 0, t = 0;
            rc = metrics_selftest(&mask, &s, &v, &i, &t);
            arg.out1 = mask; arg.out2 = s; arg.out3 = v; arg.out4 = i; arg.out5 = t;
            break;
        }
        case YAM_METRICS_CTL_RESET:
            metrics_reset();
            rc = 0;
            break;
        case YAM_METRICS_CTL_TRACE:
            metrics_trace((u16)arg.kind, arg.arg, arg.value);
            rc = 0;
            break;
        case YAM_METRICS_CTL_INFO: {
            metrics_hist_t sh, vh, ih;
            u64 tt = 0; u32 th = 0;
            metrics_get(&sh, &vh, &ih, &tt, &th);
            arg.out1 = sh.count; arg.out2 = vh.count; arg.out3 = ih.count;
            arg.out4 = tt; arg.out5 = th;
            u64 bchk = 0, bmig = 0;
            sched_get_balance_stats(&bchk, &bmig);
            arg.out6 = bmig;
            rc = 0;
            break;
        }
        case YAM_METRICS_CTL_LA57: {
            u32 cap = 0, act = 0;
            vmm_la57_info(&cap, &act);
            u64 info = 0;
            rc = vmm_la57_selftest(&info);
            arg.out1 = cap; arg.out2 = act; arg.out3 = info;
            break;
        }
        case YAM_METRICS_CTL_NUMA: {
            u64 nodes = 0, memmb = 0;
            rc = acpi_numa_selftest(&nodes, &memmb);
            u64 pages = 0, ok = 0;
            int rc2 = pmm_numa_selftest(&pages, &ok);
            arg.out1 = nodes; arg.out2 = memmb; arg.out3 = pages; arg.out4 = ok;
            if (rc == 0) rc = rc2;
            break;
        }
        default:
            break;
    }
    if (uarg && copy_to_user(uarg, &arg, sizeof(arg)) != 0) return -14;
    return rc;
}

static i64 sys_net_ctl_user(u32 op, u64 uarg) {
    task_t *cur = this_cpu()->current;
    if (cur && cur->seccomp.active && cur->seccomp.profile == YAM_SECCOMP_PROFILE_TUNNEL) {
        switch (op) {
            case YAM_NET_CTL_WG_CONFIG:
            case YAM_NET_CTL_WG_ADD_PEER:
            case YAM_NET_CTL_WG_DEL_PEER:
            case YAM_NET_CTL_WG_DISABLE:
            case YAM_NET_CTL_WG_HANDSHAKE:
            case YAM_NET_CTL_WG_PEER_STATUS:
            case YAM_NET_CTL_WG_STATS:
            case YAM_NET_CTL_WG_SELFTEST:
            case YAM_NET_CTL_WG_LOOPBACK_TEST:
                break;
            default:
                audit_log("SECCOMP_DENY", cur->id, cur->uid, "tunnel net_ctl non-wg op denied");
                return -EPERM;
        }
    }

    yam_net_ctl_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    if (uarg && copy_from_user(&arg, uarg, sizeof(arg)) != 0) return -14;
    arg.name[sizeof(arg.name) - 1] = '\0';
    arg.name2[sizeof(arg.name2) - 1] = '\0';

    i64 rc = -EOPNOTSUPP;
    switch (op) {
        case YAM_NET_CTL_IF_COUNT: {
            net_if_t ifs[NET_MAX_IFACES];
            int cnt = net_if_snapshot(ifs, NET_MAX_IFACES);
            arg.out1 = (u64)cnt;
            rc = cnt;
            break;
        }
        case YAM_NET_CTL_IF_GET: {
            net_if_t ifs[NET_MAX_IFACES];
            int cnt = net_if_snapshot(ifs, NET_MAX_IFACES);
            if ((int)arg.u1 < cnt) {
                const net_if_t *ni = &ifs[arg.u1];
                strncpy(arg.name, ni->name, sizeof(arg.name) - 1);
                arg.out1 = ni->id;
                arg.out2 = ni->ip_addr;
                arg.out3 = ni->netmask;
                arg.out4 = ni->gateway;
                arg.out5 = ni->mtu;
                arg.out6 = ni->ns_id;
                arg.out7 = ni->rx_packets;
                arg.out8 = ni->tx_packets;
                rc = 0;
            } else {
                rc = -ENOENT;
            }
            break;
        }
        case YAM_NET_CTL_ROUTE_ADD:
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_WRITE, "net_ctl_route_add")) {
                rc = -EPERM;
                break;
            }
            rc = net_route_add(arg.u5, arg.u1, (u8)arg.u2, arg.u3, arg.u4, 10);
            break;
        case YAM_NET_CTL_ROUTE_DEL:
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_WRITE, "net_ctl_route_del")) {
                rc = -EPERM;
                break;
            }
            rc = net_route_del(arg.u5, arg.u1, (u8)arg.u2);
            break;
        case YAM_NET_CTL_BRIDGE_CREATE:
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_CREATE, "net_ctl_bridge_create")) {
                rc = -EPERM;
                break;
            }
            rc = net_bridge_create(arg.name, arg.u3, arg.u1, (u8)arg.u2);
            arg.out1 = (u64)(rc > 0 ? rc : 0);
            break;
        case YAM_NET_CTL_BRIDGE_ADD_PORT:
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_WRITE, "net_ctl_bridge_add_port")) {
                rc = -EPERM;
                break;
            }
            rc = net_bridge_add_port(arg.u1, arg.u2);
            break;
        case YAM_NET_CTL_VETH_PAIR:
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_CREATE, "net_ctl_veth_pair")) {
                rc = -EPERM;
                break;
            }
            rc = net_veth_create_pair(arg.name, arg.u5, arg.u1, (u8)arg.u2,
                                      arg.name2, arg.u6, arg.u3, (u8)arg.u4);
            if (rc > 0) {
                net_if_t *pa = net_if_by_id((u32)rc);
                arg.out1 = (u64)rc;
                arg.out2 = pa ? pa->peer_if_id : 0;
            }
            break;
        case YAM_NET_CTL_NETNS_CREATE:
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_CREATE, "net_ctl_netns_create")) {
                rc = -EPERM;
                break;
            }
            rc = net_ns_create(arg.name);
            arg.out1 = (u64)(rc >= 0 ? rc : 0);
            break;
        case YAM_NET_CTL_NETNS_ENTER: {
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_WRITE, "net_ctl_netns_enter")) {
                rc = -EPERM;
                break;
            }
            task_t *cur = sched_current();
            if (cur) {
                cur->net_ns_id = arg.u1;
                rc = 0;
            }
            break;
        }
        case YAM_NET_CTL_ENA_SELFTEST: {
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_WRITE, "net_ctl_ena_selftest")) {
                rc = -EPERM;
                break;
            }
            u32 mv = 0, rxp = 0, txp = 0;
            rc = ena_selftest((u16)arg.u1, (u16)arg.u2, &mv, &rxp, &txp);
            arg.out1 = mv; arg.out2 = rxp; arg.out3 = txp;
            break;
        }
        case YAM_NET_CTL_GVNIC_SELFTEST: {
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_WRITE, "net_ctl_gvnic_selftest")) {
                rc = -EPERM;
                break;
            }
            u32 mv = 0, rxp = 0, txp = 0;
            rc = gvnic_selftest((u16)arg.u1, (u16)arg.u2, &mv, &rxp, &txp);
            arg.out1 = mv; arg.out2 = rxp; arg.out3 = txp;
            break;
        }
        case YAM_NET_CTL_TCP_STATS: {
            tcp_stats_t ts;
            tcp_get_stats(&ts);
            arg.out1 = ts.active_sockets;
            arg.out2 = ts.established_sockets;
            arg.out3 = ts.listen_sockets;
            arg.out4 = ts.syncookies_sent;
            arg.out5 = ts.syncookies_verified;
            arg.out6 = ts.reuseport_dispatches;
            arg.out7 = ts.sack_retransmits;
            arg.out8 = ts.cubic_adjusts;
            rc = 0;
            break;
        }
        case YAM_NET_CTL_SYNCOOKIE_FORCE:
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_WRITE, "net_ctl_syncookie_force")) {
                rc = -EPERM;
                break;
            }
            tcp_set_syncookies_force(arg.u1 != 0);
            arg.out1 = tcp_get_syncookies_force() ? 1 : 0;
            rc = 0;
            break;
        case YAM_NET_CTL_RSS_HASH:
            arg.out1 = net_rss_hash_ipv4(arg.u1, arg.u2, (u16)arg.u3, (u16)arg.u4, (u8)arg.u5);
            rc = 0;
            break;
        case YAM_NET_CTL_NAPI_STATS: {
            net_napi_t napis[16];
            int nc = net_napi_stats(napis, 16);
            u64 irqs = 0, polls = 0, pkts = 0, exh = 0;
            for (int i = 0; i < nc; i++) {
                irqs += napis[i].irq_count;
                polls += napis[i].poll_count;
                pkts += napis[i].rx_packets;
                exh += napis[i].budget_exhausted;
            }
            arg.out1 = (u64)nc;
            arg.out2 = irqs;
            arg.out3 = polls;
            arg.out4 = pkts;
            arg.out5 = exh;
            rc = nc;
            break;
        }
        case YAM_NET_CTL_LO_PING:
            rc = icmp_ping(arg.u1 ? arg.u1 : 0x7F000001u, (u16)(arg.u2 ? arg.u2 : 1), 200);
            break;
        case YAM_NET_CTL_IF_SET_ADDR:
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_WRITE, "net_ctl_if_set_addr")) {
                rc = -EPERM;
                break;
            }
            rc = net_if_set_addr(arg.u1, arg.u2, (u8)arg.u3, arg.u4);
            break;
        case YAM_NET_CTL_FUZZ_PARSER: {
            /* feed a corpus packet into the TCP option / DNS / DHCP
             * parsers. u1=kind (1=tcp,2=dns,3=dhcp), u2=user ptr, u3=len. */
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_WRITE, "net_ctl_fuzz_parser")) {
                rc = -EPERM;
                break;
            }
            if (!arg.u2 || arg.u3 == 0 || arg.u3 > 2048) {
                rc = -EINVAL;
                break;
            }
            u8 fuzz_buf[2048];
            if (copy_from_user(fuzz_buf, (u64)arg.u2, (usize)arg.u3) != 0) {
                rc = -EFAULT;
                break;
            }
            if (arg.u1 == 1u)      rc = tcp_fuzz_options(fuzz_buf, (usize)arg.u3);
            else if (arg.u1 == 2u) rc = dns_fuzz_packet(fuzz_buf, (usize)arg.u3);
            else if (arg.u1 == 3u) rc = dhcp_fuzz_packet(fuzz_buf, (usize)arg.u3);
            else                   rc = -EINVAL;
            break;
        }
        case YAM_NET_CTL_VLAN_CREATE: {
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_CREATE, "net_ctl_vlan_create")) {
                rc = -EPERM;
                break;
            }
            u32 parent_id = arg.u3;
            if (parent_id == 0) {
                net_if_t *p = net_if_by_name(arg.name);
                if (!p) { rc = -ENODEV; break; }
                parent_id = p->id;
            }
            int vid = net_vlan_create(parent_id, (u16)arg.u1, arg.name2[0] ? arg.name2 : NULL);
            rc = vid;
            if (vid > 0) arg.out1 = (u64)vid;
            break;
        }
        case YAM_NET_CTL_VLAN_DEL:
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_WRITE, "net_ctl_vlan_del")) {
                rc = -EPERM;
                break;
            }
            rc = net_vlan_delete(arg.u1);
            break;
        case YAM_NET_CTL_VLAN_SELFTEST: {
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_WRITE, "net_ctl_vlan_selftest")) {
                rc = -EPERM;
                break;
            }
            u64 tx = 0, rx = 0, drops = 0;
            rc = net_vlan_selftest(&tx, &rx, &drops);
            arg.out1 = tx; arg.out2 = rx; arg.out3 = drops;
            break;
        }
        case YAM_NET_CTL_VLAN_STATS:
            net_vlan_get_stats(&arg.out1, &arg.out2, &arg.out3);
            rc = 0;
            break;
        case YAM_NET_CTL_VLAN_LIST: {
            net_if_t ifs[NET_MAX_IFACES];
            int cnt = net_if_snapshot(ifs, NET_MAX_IFACES);
            int idx = 0, found = 0;
            for (int i = 0; i < cnt; i++) {
                if (ifs[i].kind != NET_IF_VLAN) continue;
                if (idx == (int)arg.u1) {
                    strncpy(arg.name, ifs[i].name, sizeof(arg.name) - 1);
                    arg.out1 = ifs[i].id;
                    arg.out2 = ifs[i].parent_if_id;
                    arg.out3 = ifs[i].vlan_id;
                    arg.out4 = ifs[i].ip_addr;
                    arg.out5 = ifs[i].rx_packets;
                    arg.out6 = ifs[i].tx_packets;
                    found = 1;
                    break;
                }
                idx++;
            }
            rc = found ? 0 : -ENOENT;
            break;
        }
        case YAM_NET_CTL_TCP_CC: {
            /* u1: 0=get default + stats, 1=set default (arg.name), 2=BBR/CUBIC selftest */
            if (arg.u1 == 0u) {
                tcp_stats_t ts;
                tcp_get_stats(&ts);
                strncpy(arg.name, tcp_default_congestion_name(), sizeof(arg.name) - 1);
                arg.out1 = (u64)tcp_default_congestion_id();
                arg.out2 = ts.active_sockets;
                arg.out3 = ts.established_sockets;
                arg.out4 = ts.bbr_adjusts;
                arg.out5 = ts.cubic_adjusts;
                arg.out6 = ts.cc_switches;
                rc = 0;
            } else if (arg.u1 == 1u) {
                if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_WRITE, "net_ctl_tcp_cc_set")) {
                    rc = -EPERM;
                    break;
                }
                int prev = tcp_default_congestion_id();
                rc = tcp_set_default_congestion(arg.name);
                arg.out1 = (u64)tcp_default_congestion_id();
                arg.out2 = (u64)prev;
            } else if (arg.u1 == 2u) {
                if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_WRITE, "net_ctl_tcp_cc_selftest")) {
                    rc = -EPERM;
                    break;
                }
                u64 cwnd = 0, pacing = 0, bw = 0, mode = 0;
                rc = tcp_cc_selftest(&cwnd, &pacing, &bw, &mode);
                arg.out1 = cwnd; arg.out2 = pacing; arg.out3 = bw; arg.out4 = mode;
            } else {
                rc = -EINVAL;
            }
            break;
        }
        case YAM_NET_CTL_IPV6_ADDR_ADD: {
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_WRITE, "net_ctl_ipv6_addr_add")) {
                rc = -EPERM;
                break;
            }
            u8 a6[16];
            if (!ipv6_addr_parse(arg.name, a6)) { rc = -EINVAL; break; }
            rc = ipv6_if_add_addr(arg.u1, a6, (u8)(arg.u2 ? arg.u2 : 64), arg.u3 != 0);
            break;
        }
        case YAM_NET_CTL_IPV6_ADDR_GET: {
            u8 a6[16]; u8 plen = 0;
            if (ipv6_if_get_addr(arg.u1, a6, &plen) == 0) {
                memcpy(arg.addr, a6, 16);
                ipv6_addr_format(a6, arg.outstr, sizeof(arg.outstr));
                arg.out1 = plen;
                rc = 0;
            } else {
                rc = -ENOENT;
            }
            break;
        }
        case YAM_NET_CTL_IPV6_PING: {
            u8 dst6[16];
            if (!ipv6_addr_parse(arg.name, dst6)) { rc = -EINVAL; break; }
            rc = ipv6_ping(dst6, (u16)(arg.u2 ? arg.u2 : 1), arg.u3 ? (u32)arg.u3 : 1000u);
            break;
        }
        case YAM_NET_CTL_IPV6_SELFTEST: {
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_WRITE, "net_ctl_ipv6_selftest")) {
                rc = -EPERM;
                break;
            }
            u64 mask = 0, slaac = 0, dhcp = 0, dns = 0;
            rc = ipv6_selftest(&mask, &slaac, &dhcp, &dns);
            arg.out1 = mask; arg.out2 = slaac; arg.out3 = dhcp; arg.out4 = dns;
            break;
        }
        case YAM_NET_CTL_IPV6_NDP_COUNT:
            arg.out1 = (u64)ipv6_ndp_count();
            rc = 0;
            break;
        case YAM_NET_CTL_IPV6_ROUTE_ADD: {
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_WRITE, "net_ctl_ipv6_route_add")) {
                rc = -EPERM;
                break;
            }
            u8 gw6[16];
            if (!ipv6_addr_parse(arg.name, gw6)) { rc = -EINVAL; break; }
            rc = ipv6_route_add_default(arg.u2, gw6, arg.u1);
            break;
        }
        case YAM_NET_CTL_WG_CONFIG:
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_WRITE, "net_ctl_wg_config")) {
                rc = -EPERM;
                break;
            }
            rc = wireguard_ctl_config(arg.wg_privkey, (u16)arg.u1, arg.u2, (u8)arg.u3, arg.u4, (u32)arg.wg_flags);
            arg.out1 = (u64)(rc > 0 ? rc : 0);
            break;
        case YAM_NET_CTL_WG_DEL_PEER:
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_WRITE, "net_ctl_wg_del_peer")) {
                rc = -EPERM;
                break;
            }
            rc = wireguard_ctl_del_peer(arg.wg_peer);
            break;
        case YAM_NET_CTL_WG_DISABLE:
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_WRITE, "net_ctl_wg_disable")) {
                rc = -EPERM;
                break;
            }
            rc = wireguard_ctl_disable();
            break;
        case YAM_NET_CTL_WG_ADD_PEER:
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_WRITE, "net_ctl_wg_add_peer")) {
                rc = -EPERM;
                break;
            }
            rc = wireguard_ctl_add_peer(arg.wg_peer, arg.wg_psk, arg.wg_allowed_ip,
                                        arg.wg_allowed_mask, arg.wg_endpoint_ip,
                                        arg.wg_endpoint_port, arg.u1);
            break;
        case YAM_NET_CTL_WG_HANDSHAKE: {
            u64 li = 0, ri = 0;
            rc = wireguard_ctl_handshake(arg.wg_peer, &li, &ri);
            arg.out1 = li; arg.out2 = ri;
            break;
        }
        case YAM_NET_CTL_WG_SELFTEST: {
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_WRITE, "net_ctl_wg_selftest")) {
                rc = -EPERM;
                break;
            }
            u64 mask = 0, x = 0, b = 0, hs = 0, tr = 0, rp = 0;
            rc = wireguard_selftest(&mask, &x, &b, &hs, &tr, &rp);
            arg.out1 = mask; arg.out2 = x; arg.out3 = b;
            arg.out4 = hs; arg.out5 = tr; arg.out6 = rp;
            break;
        }
        case YAM_NET_CTL_WG_LOOPBACK_TEST: {
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_WRITE, "net_ctl_wg_loopback_test")) {
                rc = -EPERM;
                break;
            }
            u64 est = 0, rok = 0;
            rc = wireguard_loopback_test(&est, &rok);
            arg.out1 = est; arg.out2 = rok;
            break;
        }
        case YAM_NET_CTL_WG_PEER_STATUS:
            rc = wireguard_ctl_peer_status(arg.wg_peer);
            arg.out1 = (rc >= 0) ? (u64)rc : 0;
            arg.out2 = (rc >= 0) ? wireguard_ctl_peer_last_hs_age(arg.wg_peer) : 0;
            break;
        case YAM_NET_CTL_WG_STATS: {
            u64 en = 0, np = 0, txp = 0, rxp = 0, txb = 0, rxb = 0, drops = 0, hs = 0;
            wireguard_ctl_stats(&en, &np, &txp, &rxp, &txb, &rxb, &drops, &hs);
            arg.out1 = en; arg.out2 = np; arg.out3 = txp; arg.out4 = rxp;
            arg.out5 = txb; arg.out6 = rxb; arg.out7 = drops; arg.out8 = hs;
            rc = 0;
            break;
        }
        case YAM_NET_CTL_IPV6_DHCP_START:
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_WRITE, "net_ctl_ipv6_dhcp_start")) {
                rc = -EPERM;
                break;
            }
            rc = ipv6_dhcpv6_start(arg.u1);
            arg.out1 = (u64)ipv6_dhcpv6_state();
            break;
        case YAM_NET_CTL_HCL_COUNT:
            arg.out1 = (u64)net_hcl_count();
            rc = 0;
            break;
        case YAM_NET_CTL_HCL_GET: {
            net_hcl_info_t hi;
            if (net_hcl_get(arg.u1, &hi) != 0) { rc = -ENOENT; break; }
            strncpy(arg.name, hi.name, sizeof(arg.name) - 1);
            strncpy(arg.outstr, hi.devices, sizeof(arg.outstr) - 1);
            memcpy(arg.addr, hi.mac, 6);
            arg.out1 = hi.vendor;
            arg.out2 = hi.speed_mbps;
            arg.out3 = hi.max_queues;
            arg.out4 = hi.bound;
            arg.out5 = hi.link_up;
            arg.out6 = hi.rx_queues;
            arg.out7 = hi.tx_queues;
            arg.out8 = hi.support;
            rc = 0;
            break;
        }
        case YAM_NET_CTL_DNS_RESOLVE: {
            if (!syscall_require_cap(YAM_CAP_NET, YAM_PERM_READ, "net_ctl_dns_resolve")) {
                rc = -EPERM;
                break;
            }
            if (!feature_policy_is_enabled(YAM_FEAT_DEV_DNS_LOOKUP)) {
                task_t *fcur = this_cpu()->current;
                audit_log("FEATURE_POLICY_DENY", fcur ? fcur->id : 0, fcur ? fcur->uid : 0,
                          "feature=dev_dns_lookup");
                rc = -EACCES;
                break;
            }
            if (arg.out1 == 0 || arg.u1 == 0 || arg.u1 > 253u) {
                rc = -EINVAL;
                break;
            }
            char host[256];
            memset(host, 0, sizeof(host));
            if (copy_from_user(host, arg.out1, (usize)arg.u1) != 0) {
                rc = -14;
                break;
            }
            host[arg.u1] = '\0';
            u32 ip_ho = 0;
            if (dns_resolve(host, &ip_ho) != 0 || ip_ho == 0) {
                rc = -ENOENT;
                break;
            }
            arg.out2 = (u64)ip_ho;
            ksnprintf(arg.outstr, sizeof(arg.outstr), "%u.%u.%u.%u",
                      (ip_ho >> 24) & 0xFFu, (ip_ho >> 16) & 0xFFu,
                      (ip_ho >> 8) & 0xFFu, ip_ho & 0xFFu);
            rc = 0;
            break;
        }
        case YAM_NET_CTL_FEATURE_GET:
            arg.out1 = feature_policy_get_mask();
            rc = 0;
            break;
        case YAM_NET_CTL_DATAPATH_STATS: {
            extern void net_datapath_get_stats(void *out);
            extern int net_datapath_selftest(void);
            typedef struct {
                u64 rx_allocs, rx_frees, alloc_fails, rps_enqueued, rps_drained;
                u64 rps_drops, backpressure_drops, gso_segs, gro_merges;
                u64 jumbo_frames, csum_offload_tx, csum_offload_rx;
                u32 pool_cap, pool_used, max_mtu;
            } dp_st_t;
            dp_st_t ds;
            memset(&ds, 0, sizeof(ds));
            net_datapath_get_stats(&ds);
            arg.out1 = ds.pool_cap;
            arg.out2 = ds.max_mtu;
            arg.out3 = ds.gso_segs;
            arg.out4 = ds.gro_merges;
            arg.out5 = ds.jumbo_frames;
            arg.out6 = ds.backpressure_drops;
            arg.out7 = ds.rps_enqueued;
            arg.out8 = (u64)(net_datapath_selftest() == 0 ? 1 : 0);
            rc = 0;
            break;
        }
        case YAM_NET_CTL_VRF_CREATE:
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_CREATE, "net_ctl_vrf_create")) { rc = -EPERM; break; }
            { extern int net_vrf_create(const char *); rc = net_vrf_create(arg.name); arg.out1 = (u64)(rc >= 0 ? rc : 0); }
            break;
        case YAM_NET_CTL_IF_SET_VRF:
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_WRITE, "net_ctl_if_set_vrf")) { rc = -EPERM; break; }
            { extern int net_if_set_vrf(u32, u32); rc = net_if_set_vrf(arg.u1, arg.u2); }
            break;
        case YAM_NET_CTL_BOND_CREATE:
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_CREATE, "net_ctl_bond_create")) { rc = -EPERM; break; }
            { extern int net_bond_create(const char *, u32, u32, u32, u8); rc = net_bond_create(arg.name, arg.u1, arg.u2, arg.u3, (u8)arg.u4); arg.out1 = (u64)(rc > 0 ? rc : 0); }
            break;
        case YAM_NET_CTL_BOND_ADD_SLAVE:
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_WRITE, "net_ctl_bond_add_slave")) { rc = -EPERM; break; }
            { extern int net_bond_add_slave(u32, u32); rc = net_bond_add_slave(arg.u1, arg.u2); }
            break;
        case YAM_NET_CTL_BOND_SET_LINK:
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_WRITE, "net_ctl_bond_set_link")) { rc = -EPERM; break; }
            { extern int net_bond_set_slave_link(u32, u32, bool); rc = net_bond_set_slave_link(arg.u1, arg.u2, arg.u3 != 0); }
            break;
        case YAM_NET_CTL_QINQ_CREATE:
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_CREATE, "net_ctl_qinq_create")) { rc = -EPERM; break; }
            { extern int net_vlan_create_qinq(u32, u16, u16, const char *); rc = net_vlan_create_qinq(arg.u1, (u16)arg.u2, (u16)arg.u3, arg.name[0] ? arg.name : NULL); arg.out1 = (u64)(rc > 0 ? rc : 0); }
            break;
        case YAM_NET_CTL_PBR_ADD:
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_WRITE, "net_ctl_pbr_add")) { rc = -EPERM; break; }
            { extern int net_pbr_add(u32, u32, u32, u32, u32, u8, u16, u8, u32, u32, u32); rc = net_pbr_add(arg.u1, arg.u2, arg.u3, arg.u4, 0, (u8)arg.u5, (u16)arg.u6, 0, arg.wg_allowed_ip, arg.wg_allowed_mask, arg.wg_endpoint_ip); }
            break;
        case YAM_NET_CTL_ECMP_ADD:
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_WRITE, "net_ctl_ecmp_add")) { rc = -EPERM; break; }
            { extern int net_ecmp_add(u32, u32, u8, u32, u32); rc = net_ecmp_add(arg.u1, arg.u2, (u8)arg.u3, arg.u4, arg.u5); }
            break;
        case YAM_NET_CTL_FABRIC_SELFTEST: {
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_WRITE, "net_ctl_fabric_selftest")) { rc = -EPERM; break; }
            extern int net_fabric_selftest(u64 *, u64 *, u64 *, u64 *, u64 *);
            u64 m = 0, lc = 0, vd = 0, fo = 0, ec = 0;
            rc = net_fabric_selftest(&m, &lc, &vd, &fo, &ec);
            arg.out1 = m; arg.out2 = lc; arg.out3 = vd; arg.out4 = fo; arg.out5 = ec;
            break;
        }
        case YAM_NET_CTL_WG_REKEY: {
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_WRITE, "net_ctl_wg_rekey")) { rc = -EPERM; break; }
            extern int wireguard_ctl_rekey(const u8 pubkey[32]);
            rc = wireguard_ctl_rekey(arg.wg_peer);
            break;
        }
        case YAM_NET_CTL_WG_PQC_TEST: {
            if (!syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_WRITE, "net_ctl_wg_pqc_test")) { rc = -EPERM; break; }
            extern int wireguard_pqc_hybrid_selftest(void);
            rc = wireguard_pqc_hybrid_selftest();
            arg.out1 = (rc == 0) ? 1u : 0u;
            break;
        }
        default:
            break;
    }

    if (uarg && copy_to_user(uarg, &arg, sizeof(arg)) != 0) return -14;
    return rc;
}

extern i64 sys_yfw_ctl_user(u32 op, u64 uarg, u64 uextra, usize extra_len);

/* : firewall control-plane authorization. */
static i64 sys_yfw_ctl_gated(u32 op, u64 uarg, u64 uextra, usize extra_len) {
    if (op < YFW_CTL_ADD_RULE || op > YFW_CTL_CARRIER_SELFTEST) return -EOPNOTSUPP;
    task_t *cur = this_cpu()->current;
    if (cur && cur->seccomp.active && cur->seccomp.profile == YAM_SECCOMP_PROFILE_TUNNEL) {
        if (op != YFW_CTL_ADD_RULE && op != YFW_CTL_DEL_RULE && op != YFW_CTL_TEST_PKT) {
            audit_log("SECCOMP_DENY", cur->id, cur->uid, "tunnel yfw_ctl op denied");
            return -EPERM;
        }
    }
    bool mutating = (op == YFW_CTL_ADD_RULE || op == YFW_CTL_DEL_RULE ||
                     op == YFW_CTL_FLUSH || op == YFW_CTL_SET_NAT_IF ||
                     op == YFW_CTL_BEGIN_TX || op == YFW_CTL_COMMIT_TX ||
                     op == YFW_CTL_CONFIRM_TX || op == YFW_CTL_ROLLBACK_TX ||
                     op == YFW_CTL_TRIE_ADD || op == YFW_CTL_SCRUB_CONFIG);
    if (mutating &&
        !syscall_require_root_cap(YAM_CAP_NET, YAM_PERM_WRITE, "yfw_ctl")) {
        return -EPERM;
    }
    i64 rc = sys_yfw_ctl_user(op, uarg, uextra, extra_len);
    if (mutating && rc >= 0) {
        audit_log("YFW_CTL", cur ? cur->id : 0ULL, cur ? cur->uid : 0u, "firewall mutation");
    }
    return rc;
}

/* ---- fcntl: get/set file descriptor flags ---- */
static i64 sys_fcntl_user(int fd, int cmd, u64 arg) {
    file_t *f = fd_get(fd);
    if (!f) return -1;
    if (cmd == YAM_F_GETFD) {
        return fd_get_flags(fd);
    }
    if (cmd == YAM_F_SETFD) {
        return fd_set_flags(fd, (u32)(arg & YAM_FD_CLOEXEC));
    }
    if (cmd == F_GETFL) {
        int flags = 0;
        if (f->fops == &socket_fops) {
            yam_socket_file_t *sock = (yam_socket_file_t *)f->private_data;
            if (sock && sock->tcp_fd >= 0 && tcp_is_nonblock(sock->tcp_fd))
                flags |= O_NONBLOCK;
        }
        return flags;
    }
    if (cmd == F_SETFL) {
        if (f->fops == &socket_fops) {
            yam_socket_file_t *sock = (yam_socket_file_t *)f->private_data;
            if (sock && sock->tcp_fd >= 0) {
                bool nonblock = (arg & O_NONBLOCK) != 0;
                tcp_set_nonblock(sock->tcp_fd, nonblock);
                sock->nonblocking = nonblock;
            }
        }
        return 0;
    }
    if (cmd == YAM_F_GETLK || cmd == YAM_F_SETLK || cmd == YAM_F_SETLKW) {
        yam_flock_t fl;
        if (copy_from_user(&fl, arg, sizeof(fl)) != 0) return -14;
        int rc = vfs_fcntl_flock(fd, cmd, &fl);
        if (rc == 0 && cmd == YAM_F_GETLK) {
            if (copy_to_user(arg, &fl, sizeof(fl)) != 0) return -14;
        }
        return rc;
    }
    return -1;
}

static i64 sys_symlink_user(u64 utarget, u64 ulinkpath) {
    char target[256], linkpath[256];
    i64 rc = copy_user_str_checked(target, sizeof(target), utarget);
    if (rc < 0) return rc;
    rc = copy_user_str_checked(linkpath, sizeof(linkpath), ulinkpath);
    if (rc < 0) return rc;
    return sys_symlink(target, linkpath);
}

static i64 sys_readlink_user(u64 upath, u64 ubuf, usize bufsiz) {
    char path[256], kbuf[256];
    i64 rc = copy_user_str_checked(path, sizeof(path), upath);
    if (rc < 0) return rc;
    if (!path[0] || !ubuf || bufsiz == 0) return -1;
    usize cap = bufsiz < sizeof(kbuf) ? bufsiz : sizeof(kbuf);
    isize n = sys_readlink(path, kbuf, cap);
    if (n < 0) return -1;
    usize copy_n = ((usize)n < cap) ? (usize)n : cap;
    if (copy_to_user(ubuf, kbuf, copy_n) != 0) return -14;
    return n;
}

static i64 sys_link_user(u64 uold, u64 unew) {
    char oldp[256], newp[256];
    i64 rc = copy_user_str_checked(oldp, sizeof(oldp), uold);
    if (rc < 0) return rc;
    rc = copy_user_str_checked(newp, sizeof(newp), unew);
    if (rc < 0) return rc;
    return sys_link(oldp, newp);
}

static i64 sys_chmod_user(u64 upath, u32 mode) {
    char path[256];
    i64 rc = copy_user_str_checked(path, sizeof(path), upath);
    if (rc < 0) return rc;
    return sys_chmod(path, mode);
}

static i64 sys_chown_user(u64 upath, u32 uid, u32 gid) {
    char path[256];
    i64 rc = copy_user_str_checked(path, sizeof(path), upath);
    if (rc < 0) return rc;
    return sys_chown(path, uid, gid);
}

static i64 sys_lstat_user(u64 upath, u64 uout) {
    char path[256];
    yam_stat_t st;
    i64 crc = copy_user_str_checked(path, sizeof(path), upath);
    if (crc < 0) return crc;
    if (!path[0]) return -ENOENT;
    if (!uout) return -EFAULT;
    i64 rc = sys_lstat(path, &st);
    if (rc < 0) return rc < -1 ? rc : -ENOENT;
    if (copy_to_user(uout, &st, sizeof(st)) != 0) return -EFAULT;
    return 0;
}

static i64 sys_setxattr_user(u64 upath, u64 uname, u64 uval, usize size, int flags) {
    char path[256], name[128];
    u8 kbuf[256];
    i64 rc = copy_user_str_checked(path, sizeof(path), upath);
    if (rc < 0) return rc;
    rc = copy_user_str_checked(name, sizeof(name), uname);
    if (rc < 0) return rc;
    if (size > sizeof(kbuf)) return -1;
    if (size > 0 && copy_from_user(kbuf, uval, size) != 0) return -14;
    return sys_setxattr(path, name, kbuf, size, flags);
}

static i64 sys_getxattr_user(u64 upath, u64 uname, u64 uval, usize size) {
    char path[256], name[128];
    u8 kbuf[256];
    i64 rc = copy_user_str_checked(path, sizeof(path), upath);
    if (rc < 0) return rc;
    rc = copy_user_str_checked(name, sizeof(name), uname);
    if (rc < 0) return rc;
    usize cap = size < sizeof(kbuf) ? size : sizeof(kbuf);
    isize n = sys_getxattr(path, name, uval ? kbuf : NULL, cap);
    if (n < 0) return -1;
    if (uval && size > 0) {
        usize c = ((usize)n < cap) ? (usize)n : cap;
        if (c > 0 && copy_to_user(uval, kbuf, c) != 0) return -14;
    }
    return n;
}

static i64 sys_listxattr_user(u64 upath, u64 ulist, usize size) {
    char path[256], kbuf[512];
    i64 rc = copy_user_str_checked(path, sizeof(path), upath);
    if (rc < 0) return rc;
    usize cap = size < sizeof(kbuf) ? size : sizeof(kbuf);
    isize n = sys_listxattr(path, ulist ? kbuf : NULL, cap);
    if (n < 0) return -1;
    if (ulist && size > 0) {
        usize c = ((usize)n < cap) ? (usize)n : cap;
        if (c > 0 && copy_to_user(ulist, kbuf, c) != 0) return -14;
    }
    return n;
}

static i64 sys_removexattr_user(u64 upath, u64 uname) {
    char path[256], name[128];
    i64 rc = copy_user_str_checked(path, sizeof(path), upath);
    if (rc < 0) return rc;
    rc = copy_user_str_checked(name, sizeof(name), uname);
    if (rc < 0) return rc;
    return sys_removexattr(path, name);
}

static i64 sys_yamfs_ctl_user(u32 op, u64 uarg, u64 uextra, usize extra_len) {
    if (op < YAMFS_CTL_INFO || op > YAMFS_CTL_FENCE_RESERVE) return -EOPNOTSUPP;
    bool mutating = (op != YAMFS_CTL_INFO && op != YAMFS_CTL_SNAP_LIST &&
                     op != YAMFS_CTL_FUZZ_PARSE && op != YAMFS_CTL_POOL_INFO &&
                     op != YAMFS_CTL_QUOTA_GET && op != YAMFS_CTL_FSCK);
    if (mutating &&
        !syscall_require_root_cap(YAM_CAP_VFS, YAM_PERM_WRITE, "yamfs_ctl")) {
        return -EPERM;
    }
    yamfs_ctl_arg_t karg;
    if (copy_from_user(&karg, uarg, sizeof(karg)) != 0) return -14;
    u8 *kextra = NULL;
    void *ep = NULL;
    usize elen = extra_len > 4096 ? 4096 : extra_len;
    if (uextra && elen > 0) {
        kextra = (u8 *)kmalloc(4096);
        if (!kextra) return -12;
        memset(kextra, 0, elen);
        /* the fuzz-parser op consumes an untrusted corpus block from
         * user memory; copy it in before handing it to the kernel parser. */
        if (copy_from_user(kextra, uextra, elen) != 0) {
            kfree(kextra);
            return -14;
        }
        ep = kextra;
    }
    i64 rc = sys_yamfs_ctl(op, &karg, ep, elen);
    if (copy_to_user(uarg, &karg, sizeof(karg)) != 0) {
        if (kextra) kfree(kextra);
        return -14;
    }
    /* Only ops that produce output copy the extra buffer back; FUZZ_PARSE
     * treats the corpus as read-only input (it may live in .rodata). */
    if (ep && rc > 0 && op != YAMFS_CTL_FUZZ_PARSE &&
        copy_to_user(uextra, kextra, elen) != 0) {
        kfree(kextra);
        return -14;
    }
    if (kextra) kfree(kextra);
    if (mutating && rc >= 0) {
        task_t *cur = this_cpu()->current;
        audit_log("YAMFS_CTL", cur ? cur->id : 0ULL, cur ? cur->uid : 0u, "yamfs mutation");
    } else if (op == YAMFS_CTL_SNAP_ROLLBACK && rc == -EPERM) {
        task_t *cur = this_cpu()->current;
        audit_log("YAMFS_WORM_DENY", cur ? cur->id : 0ULL, cur ? cur->uid : 0u, "WORM snapshot rollback blocked");
    }
    return rc;
}

extern bool kernel_is_uefi_boot(void);

/* ---- disk installer control plane ---- */
static i64 sys_installer_ctl_user(u32 op, u64 uarg, u64 uextra, usize extra_len) {
    if (op < YAM_INSTALLER_OP_DISKS || op > YAM_INSTALLER_OP_POWEROFF) return -EOPNOTSUPP;
    bool mutating = (op != YAM_INSTALLER_OP_DISKS && op != YAM_INSTALLER_OP_BLK_READ &&
                     op != YAM_INSTALLER_OP_TTY_GETC && op != YAM_INSTALLER_OP_READ_SECRET &&
                     op != YAM_INSTALLER_OP_SYSINFO);
    if (!syscall_require_root_cap(YAM_CAP_VFS, mutating ? YAM_PERM_WRITE : YAM_PERM_READ,
                                  "installer_ctl")) {
        return -EPERM;
    }
    yam_installer_ctl_arg_t arg;
    if (copy_from_user(&arg, uarg, sizeof(arg)) != 0) return -14;
    arg.dev[sizeof(arg.dev) - 1] = 0;
    arg.name[sizeof(arg.name) - 1] = 0;
    arg.name2[sizeof(arg.name2) - 1] = 0;

    i64 rc = 0;
    switch (op) {
    case YAM_INSTALLER_OP_DISKS: {
        if (!uextra || extra_len < sizeof(yam_installer_disk_t)) { rc = -EINVAL; break; }
        block_device_t *d = block_device_at(arg.index);
        if (!d) { rc = -ENOENT; break; }
        yam_installer_disk_t info;
        memset(&info, 0, sizeof(info));
        strncpy(info.name, d->name, sizeof(info.name) - 1);
        info.sectors = d->sector_count;
        info.sector_size = d->sector_size;
        info.writable = (!d->read_only && d->write) ? 1u : 0u;
        info.kind = (u32)d->kind;
        if (copy_to_user(uextra, &info, sizeof(info)) != 0) { rc = -14; break; }
        arg.out1 = (u64)block_device_count();
        break;
    }
    case YAM_INSTALLER_OP_BLK_READ:
    case YAM_INSTALLER_OP_BLK_WRITE: {
        block_device_t *d = block_find(arg.dev);
        if (!d) { rc = -ENODEV; break; }
        if (d->sector_size == 0 || arg.count == 0) { rc = -EINVAL; break; }
        u64 bytes = arg.count * (u64)d->sector_size;
        if (bytes > YAM_INSTALLER_MAX_IO_BYTES || !uextra) { rc = -EINVAL; break; }
        if (arg.lba >= d->sector_count || arg.count > d->sector_count - arg.lba) {
            rc = -EINVAL;
            break;
        }
        u8 *kbuf = (u8 *)kmalloc((usize)bytes);
        if (!kbuf) { rc = -ENOMEM; break; }
        if (op == YAM_INSTALLER_OP_BLK_WRITE) {
            if (d->read_only || !d->write) { kfree(kbuf); rc = -EROFS; break; }
            if (copy_from_user(kbuf, uextra, (usize)bytes) != 0) { kfree(kbuf); rc = -14; break; }
            int wr = d->write(d, arg.lba, (u32)arg.count, kbuf);
            rc = wr == 0 ? 0 : -EIO;
        } else {
            if (!d->read) { kfree(kbuf); rc = -EIO; break; }
            int rd = d->read(d, arg.lba, (u32)arg.count, kbuf);
            if (rd != 0) rc = -EIO;
            else if (copy_to_user(uextra, kbuf, (usize)bytes) != 0) rc = -14;
        }
        kfree(kbuf);
        break;
    }
    case YAM_INSTALLER_OP_BLK_FLUSH: {
        block_device_t *d = block_find(arg.dev);
        if (!d) { rc = -ENODEV; break; }
        if (d->flush) rc = d->flush(d) == 0 ? 0 : -EIO;
        break;
    }
    case YAM_INSTALLER_OP_FAT32_MKFS:
        rc = vfs_installer_mkfs(arg.dev, arg.lba, arg.count, arg.name, true, false, NULL);
        break;
    case YAM_INSTALLER_OP_YAMFS_MKFS:
        rc = vfs_installer_mkfs(arg.dev, arg.lba, arg.count, arg.name, false,
                                (arg.flags & 1u) != 0, arg.name2);
        break;
    case YAM_INSTALLER_OP_UNMOUNT:
        rc = vfs_installer_unmount(arg.name);
        break;
    case YAM_INSTALLER_OP_SET_ACCOUNT: {
        if (!arg.name[0] || !arg.name2[0]) { rc = -EINVAL; break; }
        bool ok = yam_account_set_ex(arg.name, arg.name2, true, false);
        memset(arg.name2, 0, sizeof(arg.name2));
        rc = ok ? 0 : -EIO;
        break;
    }
    case YAM_INSTALLER_OP_TTY_GETC: {
        int c = rc_input_pop();
        if (c < 0 && keyboard_has_key()) c = (unsigned char)keyboard_get_char();
        if (c < 0) c = serial_read_char();
        arg.out1 = (c >= 0) ? (u64)(u32)c : ~0ULL;
        arg.out2 = (c >= 0) ? 1u : 0u;
        break;
    }
    case YAM_INSTALLER_OP_READ_SECRET: {
        if (!uextra || extra_len == 0 || extra_len > 4096) { rc = -EINVAL; break; }
        u8 *kbuf = (u8 *)kmalloc(extra_len);
        if (!kbuf) { rc = -ENOMEM; break; }
        isize n = vfs_installer_read_secret(arg.name, kbuf, extra_len);
        if (n < 0) {
            rc = -ENOENT;
        } else if (copy_to_user(uextra, kbuf, (usize)n) != 0) {
            rc = -14;
        } else {
            arg.out1 = (u64)n;
        }
        kfree(kbuf);
        break;
    }
    case YAM_INSTALLER_OP_SYSINFO: {
        if (!uextra || extra_len < sizeof(yam_installer_sysinfo_t)) { rc = -EINVAL; break; }
        yam_installer_sysinfo_t si;
        memset(&si, 0, sizeof(si));
        si.ram_total_bytes = pmm_total_memory();
        si.ram_free_bytes = pmm_free_memory();
        si.cpu_count = smp_cpu_count();
        swap_stats_t ss;
        swap_get_stats(&ss);
        si.zram_mib = (u32)((ss.zram_slots_total * 4ULL) / 1024ULL);
        si.firmware_uefi = kernel_is_uefi_boot() ? 1u : 0u;
        si.net_link_up = (g_net_iface.link_up && g_net_iface.link_up()) ? 1u : 0u;
        si.net_ip_host = g_net_iface.ip_addr;
        si.net_prefix = net_prefix_from_mask(g_net_iface.netmask);
        memcpy(si.net_mac, g_net_iface.mac_addr, 6);
        if (g_net_iface.name) {
            strncpy(si.net_name, g_net_iface.name, sizeof(si.net_name) - 1);
        }
        const cpuid_info_t *ci = cpuid_get_info();
        if (ci && ci->brand[0]) {
            strncpy(si.cpu_brand, ci->brand, sizeof(si.cpu_brand) - 1);
        } else if (ci && ci->vendor[0]) {
            strncpy(si.cpu_brand, ci->vendor, sizeof(si.cpu_brand) - 1);
        } else {
            strncpy(si.cpu_brand, "x86_64 processor", sizeof(si.cpu_brand) - 1);
        }
        strncpy(si.os_version, YAMOS_VERSION, sizeof(si.os_version) - 1);
        if (copy_to_user(uextra, &si, sizeof(si)) != 0) rc = -14;
        break;
    }
    case YAM_INSTALLER_OP_SET_SSHKEY: {
        if (!arg.name[0] || !uextra || extra_len == 0 || extra_len >= 256) {
            rc = -EINVAL;
            break;
        }
        char keybuf[256];
        memset(keybuf, 0, sizeof(keybuf));
        if (copy_from_user(keybuf, uextra, extra_len) != 0) { rc = -14; break; }
        keybuf[extra_len] = 0;
        rc = yam_account_set_sshkey(arg.name, keybuf) ? 0 : -EIO;
        break;
    }
    case YAM_INSTALLER_OP_REBOOT:
        (void)yam_service_shutdown_all();
        power_clean_reset();
        break;
    case YAM_INSTALLER_OP_POWEROFF:
        (void)yam_service_shutdown_all();
        (void)power_acpi_s5();
        for (;;) __asm__ volatile ("cli; hlt");
        break;
    default:
        rc = -EOPNOTSUPP;
        break;
    }

    if (copy_to_user(uarg, &arg, sizeof(arg)) != 0) return -14;
    if (mutating && rc == 0) {
        task_t *cur = this_cpu()->current;
        audit_log("INSTALLER_CTL", cur ? cur->id : 0ULL, cur ? cur->uid : 0u,
                  "installer disk mutation");
    }
    return rc;
}

/* ---- swap / zram / MGLRU control ---- */
static i64 sys_swap_ctl_user(u32 op, u64 uarg, u64 a3, u64 a4) {
    if (op == YAM_SWAP_CTL_INFO) {
        yam_swap_info_t *info = (yam_swap_info_t *)kmalloc(sizeof(*info));
        if (!info) return -ENOMEM;
        memset(info, 0, sizeof(*info));
        swap_stats_t ss;
        swap_get_stats(&ss);
        info->zram_slots_total = ss.zram_slots_total;
        info->zram_slots_used = ss.zram_slots_used;
        info->disk_slots_total = ss.disk_slots_total;
        info->disk_slots_used = ss.disk_slots_used;
        info->swap_out_pages = ss.swap_out_pages;
        info->swap_in_pages = ss.swap_in_pages;
        info->swap_out_failures = ss.swap_out_failures;
        info->swap_in_failures = ss.swap_in_failures;
        info->bytes_out = ss.bytes_out;
        info->bytes_in = ss.bytes_in;
        info->oom_avoided = ss.oom_avoided;
        info->fork_shared_entries = ss.fork_shared_entries;
        info->zram_pages_stored = ss.zram.pages_stored;
        info->zram_pages_loaded = ss.zram.pages_loaded;
        info->zram_bytes_in = ss.zram.bytes_in;
        info->zram_bytes_stored = ss.zram.bytes_stored;
        info->zram_compressions = ss.zram.compressions;
        info->zram_raw_fallbacks = ss.zram.raw_fallbacks;
        info->zram_decompress_errors = ss.zram.decompress_errors;
        vmm_get_swap_stats(&info->vmm_swap_out, &info->vmm_swap_in);
        pagecache_stats_t pc;
        pagecache_get_stats(&pc);
        info->mglru_aged = pc.mglru_aged;
        info->mglru_evictions = pc.mglru_evictions;
        for (int i = 0; i < 4; i++) info->mglru_gen_pages[i] = pc.mglru_gen_pages[i];
        info->pagecache_cached = pc.cached_pages;
        info->pagecache_hits = pc.hits;
        info->pagecache_misses = pc.misses;
        info->pagecache_evictions = pc.evictions;
        info->pagecache_hit_permille = pc.hit_rate_permille;
        info->pagecache_frag_pct = pc.fragmentation_pct;
        i64 rc = 0;
        if (copy_to_user(uarg, info, sizeof(*info)) != 0) rc = -EFAULT;
        kfree(info);
        return rc;
    }
    if (op == YAM_SWAP_CTL_ENABLE_DISK) {
        if (!syscall_require_root_cap(YAM_CAP_VFS, YAM_PERM_WRITE, "swap_enable_disk"))
            return -EPERM;
        char name[BLOCK_DEVICE_NAME_MAX];
        i64 crc = copy_user_str_checked(name, sizeof(name), a3);
        if (crc < 0) return crc;
        block_device_t *dev = block_find(name);
        if (!dev) return -ENODEV;
        if (swap_enable_disk(dev, uarg, a4) != 0) return -EINVAL;
        return 0;
    }
    if (op == YAM_SWAP_CTL_DISABLE_DISK) {
        if (!syscall_require_root_cap(YAM_CAP_VFS, YAM_PERM_WRITE, "swap_disable_disk"))
            return -EPERM;
        swap_disable_disk();
        return 0;
    }
    if (op == YAM_SWAP_CTL_RECLAIM) {
        u64 target = uarg ? uarg : 64;
        if (target > 4096) target = 4096;
        u64 n = vmm_reclaim_swap(target);
        n += vmm_reclaim_madv_free(target);
        n += reclaim_shrink(target);
        return (i64)n;
    }
    if (op == YAM_SWAP_CTL_SELFTEST) {
        if (!syscall_require_root_cap(YAM_CAP_VFS, YAM_PERM_WRITE, "swap_selftest"))
            return -EPERM;
        zram_self_test();
        swap_self_test();
        return 0;
    }
    return -EOPNOTSUPP;
}

/* ---- low-speed bus + ACPI power/thermal control ---- */
static void bus_fill_info(u32 kind, u32 index, yam_bus_info_t *info) {
    memset(info, 0, sizeof(*info));
    info->kind = kind;
    info->index = index;
    if (kind == YAM_BUS_I2C) {
        i2c_controller_t *c = i2c_get_controller(index);
        if (!c) return;
        info->present = c->present ? 1u : 0u;
        info->caps = c->caps;
        info->base_addr = c->base_addr;
        info->irq = c->irq;
        strncpy(info->name, c->name, sizeof(info->name) - 1);
    } else if (kind == YAM_BUS_SPI) {
        spi_controller_t *c = spi_get_controller(index);
        if (!c) return;
        info->present = c->present ? 1u : 0u;
        info->caps = c->caps;
        info->base_addr = c->base_addr;
        info->irq = c->irq;
        strncpy(info->name, c->name, sizeof(info->name) - 1);
    } else if (kind == YAM_BUS_GPIO) {
        gpio_controller_t *c = gpio_get_controller(index);
        if (!c) return;
        info->present = c->present ? 1u : 0u;
        info->caps = c->pins;
        info->base_addr = c->base_addr;
        info->irq = c->irq;
        strncpy(info->name, c->name, sizeof(info->name) - 1);
    }
}

static int bus_do_xfer(yam_bus_arg_t *arg, u32 op) {
    if (arg->len > sizeof(arg->data)) return -EINVAL;
    if (op == YAM_BUS_CTL_I2C_XFER) {
        if (arg->kind != YAM_BUS_I2C) return -EINVAL;
        return i2c_transfer(arg->index, (u8)arg->addr, arg->data, arg->len,
                            (arg->flags & 1u) != 0);
    }
    if (op == YAM_BUS_CTL_SPI_XFER) {
        if (arg->kind != YAM_BUS_SPI) return -EINVAL;
        return spi_transfer(arg->index, arg->addr, arg->data, arg->data,
                            arg->len, arg->flags, 1000000u);
    }
    if (op == YAM_BUS_CTL_GPIO_GET) {
        u32 v = 0;
        int rc = gpio_get(arg->index, arg->addr, &v);
        if (rc == 0) arg->value = v;
        return rc;
    }
    if (op == YAM_BUS_CTL_GPIO_SET) {
        if (arg->flags & 1u) (void)gpio_direction(arg->index, arg->addr, true);
        return gpio_set(arg->index, arg->addr, (u32)arg->value);
    }
    return -EINVAL;
}

static i64 sys_bus_ctl_user(u32 op, u64 uarg, u64 a3, u64 a4) {
    if (op == YAM_BUS_CTL_INFO) {
        if (!syscall_require_cap(YAM_CAP_MMIO, YAM_PERM_READ, "bus_info")) return -EPERM;
        yam_bus_info_t info;
        bus_fill_info((u32)a3, (u32)a4, &info);
        if (!info.present) return -ENODEV;
        if (copy_to_user(uarg, &info, sizeof(info)) != 0) return -EFAULT;
        return 0;
    }
    if (op == YAM_BUS_CTL_SELFTEST) {
        if (!syscall_require_root_cap(YAM_CAP_MMIO, YAM_PERM_WRITE, "bus_selftest"))
            return -EPERM;
        i2c_self_test();
        spi_self_test();
        gpio_self_test();
        return 0;
    }
    if (op == YAM_BUS_CTL_I2C_XFER || op == YAM_BUS_CTL_SPI_XFER ||
        op == YAM_BUS_CTL_GPIO_GET || op == YAM_BUS_CTL_GPIO_SET) {
        if (!syscall_require_root_cap(YAM_CAP_MMIO, YAM_PERM_WRITE, "bus_xfer"))
            return -EPERM;
        yam_bus_arg_t *arg = (yam_bus_arg_t *)kmalloc(sizeof(*arg));
        if (!arg) return -ENOMEM;
        if (copy_from_user(arg, uarg, sizeof(*arg)) != 0) { kfree(arg); return -EFAULT; }
        int rc = bus_do_xfer(arg, op);
        arg->rc = rc == 0 ? 0u : 1u;
        i64 ret = rc == 0 ? 0 : -EIO;
        if (copy_to_user(uarg, arg, sizeof(*arg)) != 0) ret = -EFAULT;
        kfree(arg);
        return ret;
    }
    if (op == YAM_BUS_CTL_HOTPLUG_POLL) {
        if (!syscall_require_root_cap(YAM_CAP_MMIO, YAM_PERM_WRITE, "bus_hotplug"))
            return -EPERM;
        xhci_poll();
        ahci_hotplug_poll();
        nvme_hotplug_poll();
        ras_aer_poll();
        return 0;
    }
    if (op == YAM_BUS_CTL_RAS_INFO) {
        if (!syscall_require_cap(YAM_CAP_MMIO, YAM_PERM_READ, "ras_info")) return -EPERM;
        ras_stats_t rs;
        ras_get_stats(&rs);
        if (copy_to_user(uarg, &rs, sizeof(rs)) != 0) return -EFAULT;
        return 0;
    }
    if (op == YAM_BUS_CTL_RAS_INJECT) {
        if (!syscall_require_root_cap(YAM_CAP_MMIO, YAM_PERM_WRITE, "ras_inject"))
            return -EPERM;
        /* a3 = phys_addr (0 = alloc scratch page), a4 = 1 for UE else CE */
        return (ras_inject_ecc(a3, a4 != 0) == 0) ? 0 : -EIO;
    }
    if (op == YAM_BUS_CTL_WDT_CTL) {
        if (!syscall_require_root_cap(YAM_CAP_MMIO, YAM_PERM_WRITE, "wdt_ctl"))
            return -EPERM;
        /* a3 = action: 0=info, 1=arm(a4=sec), 2=pet, 3=disarm */
        if (a3 == 1u) return (wdt_arm((u32)a4) == 0) ? 0 : -ENODEV;
        if (a3 == 2u) return (wdt_pet() == 0) ? 0 : -ENODEV;
        if (a3 == 3u) return (wdt_disarm() == 0) ? 0 : -ENODEV;
        wdt_info_t wi;
        wdt_get_info(&wi);
        if (uarg && copy_to_user(uarg, &wi, sizeof(wi)) != 0) return -EFAULT;
        return wi.present ? 0 : -ENODEV;
    }
    if (op == YAM_BUS_CTL_STORAGE_INFO) {
        if (!syscall_require_cap(YAM_CAP_MMIO, YAM_PERM_READ, "storage_info"))
            return -EPERM;
        yam_storage_info_t info;
        memset(&info, 0, sizeof(info));
        info.ahci_ctrls = ahci_controller_count();
        info.ahci_ports = ahci_port_count();
        info.ahci_devices = ahci_device_count();
        info.ahci_online = ahci_online_ports();
        info.ahci_io_count = ahci_io_count();
        info.ahci_errors = ahci_error_count();
        info.ahci_hotplug_events = ahci_hotplug_events();
        info.xhci_ctrls = xhci_controller_count();
        info.xhci_ports = xhci_port_count();
        info.xhci_devices = xhci_device_count();
        info.xhci_online = xhci_online_devices();
        info.xhci_hid = xhci_hid_count();
        info.xhci_msc = xhci_msc_count();
        info.xhci_io_count = xhci_io_count();
        info.xhci_errors = xhci_error_count();
        info.xhci_hotplug_events = xhci_hotplug_events();
        if (copy_to_user(uarg, &info, sizeof(info)) != 0) return -EFAULT;
        return 0;
    }
    return -EOPNOTSUPP;
}

static void acpi_fill_info(yam_acpi_info_t *out) {
    acpi_power_info_t pi;
    acpi_get_power_info(&pi);
    memset(out, 0, sizeof(*out));
    out->thermal_count = pi.thermal_count;
    out->battery_count = pi.battery_count;
    out->power_button_pending = pi.power_button_pending;
    out->power_events = pi.power_events;
    out->has_fadt = pi.has_fadt;
    out->has_ec = pi.has_ec;
    out->aml_tables = pi.aml_tables;
    out->aml_ops = pi.aml_ops;
    out->power_button_gpe = pi.power_button_gpe;
    out->pm1a_evt_blk = pi.pm1a_evt_blk;
    out->aml_steps_max = pi.aml_steps_max;
}

static void acpi_fill_sensor(const acpi_sensor_t *s, yam_acpi_sensor_t *out) {
    memset(out, 0, sizeof(*out));
    out->index = s->index;
    out->kind = s->kind;
    out->state = s->state;
    out->present = s->present;
    out->temp_mc = s->temp_mc;
    out->critical_mc = s->critical_mc;
    out->rate_mw = s->rate_mw;
    out->capacity_mah = s->capacity_mah;
    out->voltage_mv = s->voltage_mv;
    out->percent = s->percent;
    strncpy(out->name, s->name, sizeof(out->name) - 1);
}

static i64 sys_acpi_ctl_user(u32 op, u64 uarg, u64 a3, u64 a4) {
    (void)a4;
    if (op == YAM_ACPI_CTL_INFO) {
        if (!syscall_require_cap(YAM_CAP_MMIO, YAM_PERM_READ, "acpi_info")) return -EPERM;
        yam_acpi_info_t out;
        acpi_fill_info(&out);
        if (copy_to_user(uarg, &out, sizeof(out)) != 0) return -EFAULT;
        return 0;
    }
    if (op == YAM_ACPI_CTL_THERMAL || op == YAM_ACPI_CTL_BATTERY) {
        if (!syscall_require_cap(YAM_CAP_MMIO, YAM_PERM_READ, "acpi_sensor")) return -EPERM;
        acpi_sensor_t s;
        bool ok = (op == YAM_ACPI_CTL_THERMAL) ? acpi_get_thermal((u32)a3, &s)
                                                : acpi_get_battery((u32)a3, &s);
        if (!ok) return -ENODEV;
        yam_acpi_sensor_t out;
        acpi_fill_sensor(&s, &out);
        if (copy_to_user(uarg, &out, sizeof(out)) != 0) return -EFAULT;
        return 0;
    }
    if (op == YAM_ACPI_CTL_POWER_BUTTON) {
        if (!syscall_require_cap(YAM_CAP_MMIO, YAM_PERM_READ, "acpi_pwrbtn")) return -EPERM;
        acpi_power_poll();
        bool pending = acpi_power_button_pending();
        if (a3 == 1) acpi_power_button_clear();
        return pending ? 1 : 0;
    }
    if (op == YAM_ACPI_CTL_AML_SELFTEST) {
        if (!syscall_require_root_cap(YAM_CAP_MMIO, YAM_PERM_WRITE, "acpi_aml_selftest"))
            return -EPERM;
        return acpi_aml_self_test() ? 0 : -EINVAL;
    }
    return -EOPNOTSUPP;
}

static i64 sys_ext4_ctl_user(u32 op, u64 uarg, u64 a3, u64 a4) {
    (void)a3; (void)a4;
    bool mutating = (op == YAM_EXT4_CTL_MOUNT || op == YAM_EXT4_CTL_SYNC ||
                     op == YAM_EXT4_CTL_UMOUNT);
    if (mutating) {
        if (!syscall_require_root_cap(YAM_CAP_VFS, YAM_PERM_WRITE, "ext4_ctl")) return -EPERM;
    } else if (op == YAM_EXT4_CTL_INFO || op == YAM_EXT4_CTL_STATFS) {
        if (!syscall_require_cap(YAM_CAP_VFS, YAM_PERM_READ, "ext4_ctl")) return -EPERM;
    } else {
        return -EOPNOTSUPP;
    }
    yam_ext4_ctl_arg_t *arg = (yam_ext4_ctl_arg_t *)kmalloc(sizeof(*arg));
    if (!arg) return -ENOMEM;
    if (copy_from_user(arg, uarg, sizeof(*arg)) != 0) { kfree(arg); return -EFAULT; }
    i64 rc = ext4_ctl(op, arg);
    if (rc == 0) {
        if (copy_to_user(uarg, arg, sizeof(*arg)) != 0) rc = -EFAULT;
    }
    kfree(arg);
    return rc;
}

/* ---- select: wait for multiple file descriptors ---- */
typedef u64 yam_fd_set_word_t;
#define YAM_FD_SETWORDS 2
typedef struct { yam_fd_set_word_t bits[YAM_FD_SETWORDS]; } yam_fd_set_t;

static inline bool yfds_isset(const yam_fd_set_t *s, int fd) {
    if (fd < 0 || fd >= 128) return false;
    return (s->bits[fd / 64] >> (fd % 64)) & 1;
}
static inline void yfds_set(yam_fd_set_t *s, int fd) {
    if (fd >= 0 && fd < 128) s->bits[fd / 64] |= (1ULL << (fd % 64));
}

static i64 sys_select_user(int nfds, u64 readfds_u, u64 writefds_u, i64 timeout_ms) {
    if (nfds <= 0 || nfds > 128) return -1;
    yam_fd_set_t rfds_k, wfds_k;
    memset(&rfds_k, 0, sizeof(rfds_k));
    memset(&wfds_k, 0, sizeof(wfds_k));
    if (readfds_u && copy_from_user(&rfds_k, readfds_u, sizeof(yam_fd_set_t)) != 0) return -14;
    if (writefds_u && copy_from_user(&wfds_k, writefds_u, sizeof(yam_fd_set_t)) != 0) return -14;
    pollfd_t pfds[128];
    int pcount = 0;
    int fd_to_poll[128];
    for (int i = 0; i < nfds; i++) {
        bool want_r = yfds_isset(&rfds_k, i);
        bool want_w = yfds_isset(&wfds_k, i);
        if (!want_r && !want_w) continue;
        pfds[pcount].fd = i;
        pfds[pcount].events = 0;
        pfds[pcount].revents = 0;
        if (want_r) pfds[pcount].events |= POLLIN;
        if (want_w) pfds[pcount].events |= POLLOUT;
        fd_to_poll[pcount] = i;
        pcount++;
    }
    if (pcount == 0) return 0;
    int ready = sys_poll(pfds, (u32)pcount, timeout_ms);
    if (readfds_u) {
        yam_fd_set_t rout;
        memset(&rout, 0, sizeof(rout));
        for (int i = 0; i < pcount; i++)
            if (pfds[i].revents & (POLLIN | POLLERR | POLLHUP))
                yfds_set(&rout, fd_to_poll[i]);
        if (copy_to_user(readfds_u, &rout, sizeof(rout)) != 0) return -14;
    }
    if (writefds_u) {
        yam_fd_set_t wout;
        memset(&wout, 0, sizeof(wout));
        for (int i = 0; i < pcount; i++)
            if (pfds[i].revents & POLLOUT)
                yfds_set(&wout, fd_to_poll[i]);
        if (copy_to_user(writefds_u, &wout, sizeof(wout)) != 0) return -14;
    }
    return ready;
}


/* ---- Privileged Driver Syscalls ---- */
static i64 sys_ioport_read(u16 port, u8 width) {
    if (!syscall_require_cap(YAM_CAP_MMIO, YAM_PERM_READ, "ioport_read")) return -1;
    if (width == 1) return (i64)inb(port);
    if (width == 2) return (i64)inw(port);
    if (width == 4) return (i64)inl(port);
    return -1;
}

static i64 sys_ioport_write(u16 port, u8 width, u64 value) {
    if (!syscall_require_cap(YAM_CAP_MMIO, YAM_PERM_WRITE, "ioport_write")) return -1;
    if (width == 1) outb(port, (u8)value);
    else if (width == 2) outw(port, (u16)value);
    else if (width == 4) outl(port, (u32)value);
    return 0;
}

static i64 sys_pci_config_read(u8 bus, u8 slot, u8 func, u8 offset, u8 width) {
    if (!syscall_require_cap(YAM_CAP_MMIO, YAM_PERM_READ, "pci_config_read")) return -1;
    if (width == 4) return (i64)pci_read_32(bus, slot, func, offset);
    if (width == 2) return (i64)pci_read_16(bus, slot, func, offset);
    if (width == 1) return (i64)pci_read_8(bus, slot, func, offset);
    return -1;
}

static i64 sys_map_mmio(u64 phys_addr, u64 virt_addr, u64 size) {
    if (!syscall_require_cap(YAM_CAP_MMIO, YAM_PERM_WRITE | YAM_PERM_EXEC, "map_mmio")) return -1;
    task_t *t = this_cpu()->current;
    if (!t || !t->mm || !t->mm->pml4) return -1;
    u64 pages = (size + PAGE_SIZE - 1) / PAGE_SIZE;
    for (u64 i = 0; i < pages; i++) {
        vmm_map_page(t->mm->pml4, virt_addr + i * PAGE_SIZE, phys_addr + i * PAGE_SIZE,
                     VMM_FLAG_PRESENT | VMM_FLAG_USER | VMM_FLAG_WRITE | VMM_FLAG_NX | VMM_FLAG_NOCACHE);
    }
    return 0;
}

/* ---- YamGraph IPC Syscalls ---- */
static i64 sys_channel_send(u32 node_id, u32 msg_type, u64 udata, u32 length) {
    if (!syscall_require_cap(YAM_CAP_IPC, YAM_PERM_WRITE, "channel_send")) return -1;
    if (length > CHANNEL_MSG_MAX_SIZE) return -22;
    task_t *t = this_cpu()->current;
    yam_channel_t *chan = channel_get(node_id);
    if (!chan) return -1;

    u8 kbuf[CHANNEL_MSG_MAX_SIZE];
    if (length > 0 && udata) {
        if (copy_from_user(kbuf, udata, length) != 0) return -14;
    }
    bool ret = channel_send(chan, t->graph_node, msg_type, (length > 0 && udata) ? kbuf : NULL, length);
    return ret ? 0 : -2;
}

static i64 sys_channel_recv(u32 node_id, u64 uout) {
    if (!syscall_require_cap(YAM_CAP_IPC, YAM_PERM_READ, "channel_recv")) return -1;
    task_t *t = this_cpu()->current;
    yam_channel_t *chan = channel_get(node_id);
    if (!chan) return -1;
    
    yam_message_t msg;
    if (!channel_recv(chan, t->graph_node, &msg)) return -2;
    return copy_to_user(uout, &msg, sizeof(yam_message_t));
}

static i64 sys_channel_lookup(u64 uname) {
    char name[64];
    i64 rc = copy_user_str_checked(name, sizeof(name), uname);
    if (rc < 0) return rc;
    if (!name[0]) return 0;
    yam_node_id_t id = yamgraph_find_node_by_name(name);
    return (i64)id;
}

static i64 sys_channel_create(u64 uname, u32 peer_node) {
    if (!syscall_require_cap(YAM_CAP_IPC, YAM_PERM_CREATE, "channel_create")) return -1;
    task_t *t = this_cpu()->current;
    if (!t || t->graph_node == TASK_GRAPH_NODE_INVALID || t->graph_node == 0) return -1;
    char name[64];
    i64 crc = copy_user_str_checked(name, sizeof(name), uname);
    if (crc < 0) return crc;
    if (!name[0]) return -1;
    char *heap_name = (char *)kmalloc(strlen(name) + 1);
    if (!heap_name) return -1;
    strcpy(heap_name, name);
    yam_node_id_t b = t->graph_node;
    if (peer_node == YAM_NODE_SERVICE_ANY) {
        b = (yam_node_id_t)YAM_NODE_SERVICE_ANY;
    } else if (peer_node != 0) {
        yam_channel_t *target_chan = channel_get(peer_node);
        b = target_chan ? target_chan->endpoint_a : (yam_node_id_t)peer_node;
    }
    yam_channel_t *chan = channel_create(heap_name, t->graph_node, b);
    if (!chan) {
        kfree(heap_name);
        return -1;
    }
    return (i64)chan->node_id;
}

static i64 sys_cap_ctl_user(u32 op, u64 a1, u64 a2, u64 a3) {
    task_t *cur = this_cpu()->current;
    if (!cur) return -1;
    switch (op) {
    case YAM_CAP_OP_QUERY:
        if (a1 >= YAM_CAP_SLOT_COUNT) return -1;
        return (i64)yamgraph_task_get_caps(cur, (yam_cap_slot_t)a1);
    case YAM_CAP_OP_DROP: {
        if (a1 >= YAM_CAP_SLOT_COUNT) return -1;
        bool ok = yamgraph_task_drop_cap(cur, (yam_cap_slot_t)a1, (yam_perm_t)a2);
        if (ok) audit_log("CAP_DROP", cur->id, cur->uid, "attenuated task capability");
        return ok ? 0 : -1;
    }
    case YAM_CAP_OP_DELEGATE: {
        task_t *dst = (a1 == 0) ? cur : sched_find_task_by_pid(a1);
        if (!dst || a2 >= YAM_CAP_SLOT_COUNT) return -1;
        yam_edge_id_t eid = yamgraph_task_delegate_cap(cur, dst, (yam_cap_slot_t)a2, (yam_perm_t)a3);
        if (eid == (yam_edge_id_t)-1) return -1;
        audit_log("CAP_DELEGATE", cur->id, cur->uid, "delegated derived capability");
        return (i64)eid;
    }
    case YAM_CAP_OP_REVOKE: {
        if (a1 == 0 || a1 >= YAMGRAPH_MAX_EDGES) return -1;
        yam_edge_t *e = yamgraph_edge_get((yam_edge_id_t)a1);
        if (!e) return -1;
        /* Only root, the edge holder, or an ancestor delegator may revoke. */
        bool authorized = (cur->uid == 0 || e->source == cur->graph_node);
        if (!authorized) {
            task_t *cred = (cur->tg_leader && cur->tg_leader != cur) ? cur->tg_leader : cur;
            yam_edge_id_t pe = e->parent_edge;
            for (u32 depth = 0; pe != 0 && pe < YAMGRAPH_MAX_EDGES && depth < 64; depth++) {
                yam_edge_t *anc = yamgraph_edge_get(pe);
                if (!anc) break;
                if (anc->source == cred->graph_node || anc->source == cur->graph_node) {
                    authorized = true;
                    break;
                }
                for (u32 s = 0; s < YAM_CAP_SLOT_COUNT; s++) {
                    if (cred->cap_edges[s] == pe) { authorized = true; break; }
                }
                if (authorized) break;
                pe = anc->parent_edge;
            }
        }
        if (!authorized) {
            audit_log("AUTH_DENY", cur->id, cur->uid, "cap revoke of foreign edge");
            return -EPERM;
        }
        bool ok = yamgraph_edge_revoke((yam_edge_id_t)a1);
        if (ok) audit_log("CAP_REVOKE", cur->id, cur->uid, "transitive capability revocation");
        return ok ? 0 : -1;
    }
    case YAM_CAP_OP_LIST: {
        u32 buf[YAM_CAP_SLOT_COUNT];
        for (u32 s = 0; s < YAM_CAP_SLOT_COUNT; s++) {
            buf[s] = yamgraph_task_get_caps(cur, (yam_cap_slot_t)s);
        }
        return a1 ? copy_to_user(a1, buf, sizeof(buf)) : 0;
    }
    case YAM_CAP_OP_GET_EDGE: {
        if (a1 >= YAM_CAP_SLOT_COUNT) return 0;
        return (i64)yamgraph_task_get_edge(cur, (yam_cap_slot_t)a1);
    }
    case YAM_CAP_OP_MAC_STATUS: {
        yam_mac_status_t st;
        mac_get_status(&st);
        if (a1 && copy_to_user(a1, &st, sizeof(st)) != 0) return -EFAULT;
        return (i64)st.mode;
    }
    case YAM_CAP_OP_MAC_SET_MODE:
        if (cur->uid != 0) return -EPERM;
        return (i64)mac_set_mode((u32)a1);
    case YAM_CAP_OP_MAC_SET_TASK: {
        if (cur->uid != 0) return -EPERM;
        task_t *dst = (a1 == 0) ? cur : sched_find_task_by_pid(a1);
        if (!dst || !a2) return -EINVAL;
        yam_mac_label_t lbl;
        if (copy_from_user(&lbl, a2, sizeof(lbl)) != 0) return -EFAULT;
        dst->mac_label = lbl;
        return 0;
    }
    case YAM_CAP_OP_MAC_SET_OBJ: {
        if (cur->uid != 0) return -EPERM;
        if (!a1 || !a2) return -EINVAL;
        char prefix[YAM_MAC_PATH_MAX];
        memset(prefix, 0, sizeof(prefix));
        if (copy_user_str_checked(prefix, sizeof(prefix), a1) < 0) return -EFAULT;
        yam_mac_label_t lbl;
        if (copy_from_user(&lbl, a2, sizeof(lbl)) != 0) return -EFAULT;
        return (i64)mac_set_obj_rule(prefix, &lbl);
    }
    case YAM_CAP_OP_MAC_LOAD_BUNDLE: {
        if (cur->uid != 0) return -EPERM;
        if (!a1 || a2 == 0 || a2 > 4096u) return -EINVAL;
        u8 *buf = (u8 *)kmalloc((usize)a2);
        if (!buf) return -ENOMEM;
        if (copy_from_user(buf, a1, (usize)a2) != 0) { kfree(buf); return -EFAULT; }
        int rc = mac_load_signed_policy(buf, (usize)a2);
        kfree(buf);
        return (i64)rc;
    }
    case YAM_CAP_OP_MAC_SELFTEST:
        if (cur->uid != 0) return -EPERM;
        return (i64)mac_self_test();
    default:
        return -1;
    }
}

static i64 sys_getuid_user(void) {
    task_t *cur = this_cpu()->current;
    return cur ? (i64)cur->uid : 0;
}

static i64 sys_setuid_user(u32 uid, u32 gid) {
    task_t *cur = this_cpu()->current;
    if (!cur) return -1;
    if (cur->uid != 0 && cur->cap_profile != YAM_PROFILE_NET_WORKER) {
        audit_log("AUTH_DENY", cur->id, cur->uid, "unprivileged setuid rejected");
        return -1;
    }
    if (cur->uid != 0 && uid == 0) {
        audit_log("AUTH_DENY", cur->id, cur->uid, "setuid(0) escalation blocked");
        return -1;
    }
    cur->uid = uid;
    cur->gid = gid;
    return 0;
}

static i64 sys_audit_log_user(u32 op, u64 a1, u64 a2) {
    task_t *cur = this_cpu()->current;
    if (op == 0) {
        char cat[32], msg[160];
        memset(cat, 0, sizeof(cat));
        memset(msg, 0, sizeof(msg));
        if (a1) {
            i64 crc = copy_user_str_checked(cat, sizeof(cat), a1);
            if (crc < 0) return crc;
        }
        if (a2) {
            i64 crc = copy_user_str_checked(msg, sizeof(msg), a2);
            if (crc < 0) return crc;
        }
        audit_log(cat[0] ? cat : "USER", cur ? cur->id : 0ULL, cur ? cur->uid : 0u, msg);
        return 0;
    }
    if (op == 1) {
        return audit_flush();
    }
    if (op == 2) {
        return (i64)audit_entry_count();
    }
    if (op == 3) {
        char pbuf[128];
        memset(pbuf, 0, sizeof(pbuf));
        if (a1) {
            i64 crc = copy_user_str_checked(pbuf, sizeof(pbuf), a1);
            if (crc < 0) return crc;
        }
        u64 ok_entries = 0, bad_seq = 0;
        bool ok = audit_verify_file(pbuf[0] ? pbuf : NULL, &ok_entries, &bad_seq);
        return ok ? (i64)ok_entries : -1;
    }
    if (op == YAM_AUDIT_OP_CHECKPOINT) {
        yam_audit_checkpoint_t cp;
        if (audit_emit_checkpoint(&cp) != 0) return -1;
        if (a1 && copy_to_user(a1, &cp, sizeof(cp)) != 0) return -EFAULT;
        return (i64)audit_checkpoint_count();
    }
    if (op == YAM_AUDIT_OP_STATS) {
        return (i64)audit_checkpoint_count();
    }
    if (op == YAM_AUDIT_OP_WORM_SEAL) {
        if (cur && cur->uid != 0) return -EPERM;
        audit_worm_seal();
        return audit_is_worm_sealed() ? 1 : 0;
    }
    return -1;
}

/* ---- AF_UNIX Socketpair + SCM_RIGHTS FD Passing ---- */
#define UNIX_BUF_CAP 4096u
#define UNIX_FD_CAP  16u

typedef struct {
    u8      data[UNIX_BUF_CAP];
    u32     head;
    u32     tail;
    file_t *passed_fds[UNIX_FD_CAP];
    u32     fd_head;
    u32     fd_tail;
    bool    closed;
} unix_sock_end_t;

typedef struct {
    spinlock_t      lock;
    unix_sock_end_t ends[2];
    u32             refcount;
} yam_unix_pair_t;

typedef struct {
    yam_unix_pair_t *pair;
    int              idx;
    bool             nonblocking;
} yam_unix_handle_t;

static isize unix_end_write_locked(unix_sock_end_t *dst, const u8 *src, usize count) {
    usize avail = UNIX_BUF_CAP - 1u - (usize)((dst->tail - dst->head) % UNIX_BUF_CAP);
    if (avail == 0) return -EAGAIN;
    usize w = count < avail ? count : avail;
    for (usize i = 0; i < w; i++) {
        dst->data[dst->tail] = src[i];
        dst->tail = (dst->tail + 1u) % UNIX_BUF_CAP;
    }
    return (isize)w;
}

static isize unix_end_read_locked(unix_sock_end_t *src, u8 *dst, usize count) {
    usize used = (usize)((src->tail - src->head) % UNIX_BUF_CAP);
    if (used == 0) return 0;
    usize r = count < used ? count : used;
    for (usize i = 0; i < r; i++) {
        dst[i] = src->data[src->head];
        src->head = (src->head + 1u) % UNIX_BUF_CAP;
    }
    return (isize)r;
}

static isize unix_sock_read(file_t *file, void *buf, usize count) {
    yam_unix_handle_t *h = (yam_unix_handle_t *)file->private_data;
    if (!h || !h->pair || !buf || count == 0) return -EINVAL;
    for (;;) {
        u64 f = spin_lock_irqsave(&h->pair->lock);
        unix_sock_end_t *me = &h->pair->ends[h->idx];
        unix_sock_end_t *peer = &h->pair->ends[1 - h->idx];
        isize r = unix_end_read_locked(me, (u8 *)buf, count);
        if (r > 0) {
            spin_unlock_irqrestore(&h->pair->lock, f);
            return r;
        }
        if (peer->closed) {
            spin_unlock_irqrestore(&h->pair->lock, f);
            return 0;
        }
        bool nb = h->nonblocking;
        spin_unlock_irqrestore(&h->pair->lock, f);
        if (nb) return -EAGAIN;
        sched_yield();
    }
}

static isize unix_sock_write(file_t *file, const void *buf, usize count) {
    yam_unix_handle_t *h = (yam_unix_handle_t *)file->private_data;
    if (!h || !h->pair || !buf || count == 0) return -EINVAL;
    u64 f = spin_lock_irqsave(&h->pair->lock);
    unix_sock_end_t *peer = &h->pair->ends[1 - h->idx];
    if (peer->closed) {
        spin_unlock_irqrestore(&h->pair->lock, f);
        return -32; /* EPIPE */
    }
    isize w = unix_end_write_locked(peer, (const u8 *)buf, count);
    spin_unlock_irqrestore(&h->pair->lock, f);
    return w;
}

static int unix_sock_poll(file_t *file) {
    yam_unix_handle_t *h = (yam_unix_handle_t *)file->private_data;
    if (!h || !h->pair) return 0;
    u64 f = spin_lock_irqsave(&h->pair->lock);
    unix_sock_end_t *me = &h->pair->ends[h->idx];
    unix_sock_end_t *peer = &h->pair->ends[1 - h->idx];
    int ev = 0;
    if (me->head != me->tail || me->fd_head != me->fd_tail || peer->closed) ev |= POLLIN;
    if (!peer->closed && ((peer->tail - peer->head) % UNIX_BUF_CAP) < UNIX_BUF_CAP - 1u) ev |= POLLOUT;
    spin_unlock_irqrestore(&h->pair->lock, f);
    return ev;
}

static int unix_sock_close(file_t *file) {
    yam_unix_handle_t *h = (yam_unix_handle_t *)file->private_data;
    if (!h) return 0;
    yam_unix_pair_t *pair = h->pair;
    file_t *to_rel[UNIX_FD_CAP];
    u32 rel_n = 0;
    bool free_pair = false;
    if (pair) {
        u64 f = spin_lock_irqsave(&pair->lock);
        unix_sock_end_t *me = &pair->ends[h->idx];
        me->closed = true;
        while (me->fd_head != me->fd_tail && rel_n < UNIX_FD_CAP) {
            to_rel[rel_n++] = me->passed_fds[me->fd_head];
            me->passed_fds[me->fd_head] = NULL;
            me->fd_head = (me->fd_head + 1u) % UNIX_FD_CAP;
        }
        if (pair->refcount > 0) pair->refcount--;
        free_pair = (pair->refcount == 0);
        spin_unlock_irqrestore(&pair->lock, f);
    }
    for (u32 i = 0; i < rel_n; i++) vfs_file_release(to_rel[i]);
    if (free_pair) kfree(pair);
    kfree(h);
    file->private_data = NULL;
    return 0;
}

static file_operations_t unix_sock_fops = {
    .read = unix_sock_read,
    .write = unix_sock_write,
    .mmap = NULL,
    .poll = unix_sock_poll,
    .close = unix_sock_close,
};

static i64 sys_socketpair_user(int domain, int type, int proto, u64 usv) {
    (void)proto;
    if (domain != AF_UNIX || !usv) return -EINVAL;
    bool nb = (type & SOCK_NONBLOCK) != 0;
    bool ce = (type & SOCK_CLOEXEC) != 0;
    int base = type & ~(SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (base != SOCK_STREAM) return -EOPNOTSUPP;

    yam_unix_pair_t *pair = (yam_unix_pair_t *)kmalloc(sizeof(*pair));
    if (!pair) return -ENOMEM;
    memset(pair, 0, sizeof(*pair));
    spin_init_ranked(&pair->lock, LOCK_RANK_PIPE, "unix_sock");
    pair->refcount = 2;

    file_t *files[2] = { NULL, NULL };
    int sv[2] = { -1, -1 };
    for (int i = 0; i < 2; i++) {
        yam_unix_handle_t *h = (yam_unix_handle_t *)kmalloc(sizeof(*h));
        file_t *f = vfs_file_alloc();
        if (!h || !f) {
            if (h) kfree(h);
            if (f) vfs_file_release(f);
            goto fail;
        }
        memset(h, 0, sizeof(*h));
        h->pair = pair;
        h->idx = i;
        h->nonblocking = nb;
        f->fops = &unix_sock_fops;
        f->private_data = h;
        f->ref_count = 1;
        f->mount_idx = -1;
        strncpy(f->path, "socket:[unix]", sizeof(f->path) - 1);
        files[i] = f;
        sv[i] = fd_alloc(f);
        if (sv[i] < 0) goto fail;
        if (ce) fd_set_flags(sv[i], YAM_FD_CLOEXEC);
    }
    if (copy_to_user(usv, sv, sizeof(sv)) != 0) goto fail;
    return 0;

fail:
    if (sv[0] >= 0) fd_free(sv[0]);
    if (sv[1] >= 0) fd_free(sv[1]);
    if (files[0] && sv[0] < 0) vfs_file_release(files[0]);
    if (files[1] && sv[1] < 0) vfs_file_release(files[1]);
    return -ENOMEM;
}

static i64 sys_sendmsg_user(int fd, u64 umsg, int flags) {
    (void)flags;
    file_t *f = fd_get(fd);
    if (!f || !umsg) return -EBADF;
    yam_msghdr_t msg;
    if (copy_from_user(&msg, umsg, sizeof(msg)) != 0) return -14;

    if (f->fops == &socket_fops) {
        yam_iovec_t iov;
        if (!msg.msg_iov || msg.msg_iovlen == 0) return 0;
        if (msg.msg_iovlen > 1024) return -22;
        usize iovcnt = msg.msg_iovlen > 16 ? 16 : msg.msg_iovlen;
        if (!user_array_ok((u64)msg.msg_iov, iovcnt, sizeof(yam_iovec_t))) return -14;
        isize total = 0;
        usize sum = 0;
        for (usize i = 0; i < iovcnt; i++) {
            if (copy_from_user(&iov, (u64)msg.msg_iov + i * sizeof(iov), sizeof(iov)) != 0)
                return total > 0 ? total : -14;
            if (!iov.iov_base || iov.iov_len == 0) continue;
            if (!user_range_ok((u64)(uintptr_t)iov.iov_base, iov.iov_len))
                return total > 0 ? total : -14;
            if (!user_size_add_ok(&sum, iov.iov_len, (usize)-1))
                return total > 0 ? total : -22;
            i64 w = sys_sendto_user(fd, (u64)iov.iov_base, iov.iov_len, flags, 0, 0);
            if (w <= 0) return total > 0 ? total : w;
            total += (isize)w;
        }
        return total;
    }

    if (f->fops != &unix_sock_fops || !f->private_data) return -ENOTSOCK;
    yam_unix_handle_t *h = (yam_unix_handle_t *)f->private_data;

    file_t *send_files[UNIX_FD_CAP];
    u32 n_send_fds = 0;
    if (msg.msg_control && msg.msg_controllen >= sizeof(yam_cmsghdr_t)) {
        u8 cbuf[256];
        usize clen = msg.msg_controllen > sizeof(cbuf) ? sizeof(cbuf) : msg.msg_controllen;
        if (copy_from_user(cbuf, (u64)msg.msg_control, clen) != 0) return -14;
        yam_cmsghdr_t ch;
        memcpy(&ch, cbuf, sizeof(ch));
        if (ch.cmsg_level == SOL_SOCKET && ch.cmsg_type == SCM_RIGHTS &&
            ch.cmsg_len >= sizeof(yam_cmsghdr_t) && ch.cmsg_len <= clen) {
            usize data_bytes = ch.cmsg_len - sizeof(yam_cmsghdr_t);
            u32 nf = (u32)(data_bytes / sizeof(int));
            for (u32 i = 0; i < nf && n_send_fds < UNIX_FD_CAP; i++) {
                int sfd = -1;
                memcpy(&sfd, cbuf + sizeof(yam_cmsghdr_t) + i * sizeof(int), sizeof(int));
                file_t *sf = fd_get_ref(sfd);
                if (!sf) {
                    for (u32 k = 0; k < n_send_fds; k++) vfs_file_release(send_files[k]);
                    return -EBADF;
                }
                send_files[n_send_fds++] = sf;
            }
        }
    }

    u8 kbuf[1024];
    usize total_bytes = 0;
    isize wrote = 0;
    u8 *flat = NULL;
    if (msg.msg_iov && msg.msg_iovlen > 0) {
        if (msg.msg_iovlen > 1024) {
            for (u32 k = 0; k < n_send_fds; k++) vfs_file_release(send_files[k]);
            return -22;
        }
        if (!user_array_ok((u64)msg.msg_iov, 1, sizeof(yam_iovec_t))) {
            for (u32 k = 0; k < n_send_fds; k++) vfs_file_release(send_files[k]);
            return -14;
        }
        yam_iovec_t iov0;
        if (copy_from_user(&iov0, (u64)msg.msg_iov, sizeof(iov0)) != 0) {
            for (u32 k = 0; k < n_send_fds; k++) vfs_file_release(send_files[k]);
            return -14;
        }
        total_bytes = iov0.iov_len > sizeof(kbuf) ? sizeof(kbuf) : iov0.iov_len;
        if (total_bytes > 0 && iov0.iov_base) {
            if (!user_range_ok((u64)(uintptr_t)iov0.iov_base, total_bytes) ||
                copy_from_user(kbuf, (u64)iov0.iov_base, total_bytes) != 0) {
                for (u32 k = 0; k < n_send_fds; k++) vfs_file_release(send_files[k]);
                return -14;
            }
            flat = kbuf;
        }
    }

    u64 lf = spin_lock_irqsave(&h->pair->lock);
    unix_sock_end_t *peer = &h->pair->ends[1 - h->idx];
    if (peer->closed) {
        spin_unlock_irqrestore(&h->pair->lock, lf);
        for (u32 k = 0; k < n_send_fds; k++) vfs_file_release(send_files[k]);
        return -32;
    }
    u32 fd_used = (peer->fd_tail - peer->fd_head) % UNIX_FD_CAP;
    if (n_send_fds > (UNIX_FD_CAP - 1u - fd_used)) {
        spin_unlock_irqrestore(&h->pair->lock, lf);
        for (u32 k = 0; k < n_send_fds; k++) vfs_file_release(send_files[k]);
        return -EAGAIN;
    }
    if (flat && total_bytes > 0) {
        wrote = unix_end_write_locked(peer, flat, total_bytes);
        if (wrote < 0 && n_send_fds == 0) {
            spin_unlock_irqrestore(&h->pair->lock, lf);
            return wrote;
        }
        if (wrote < 0) wrote = 0;
    }
    for (u32 k = 0; k < n_send_fds; k++) {
        peer->passed_fds[peer->fd_tail] = send_files[k];
        peer->fd_tail = (peer->fd_tail + 1u) % UNIX_FD_CAP;
    }
    spin_unlock_irqrestore(&h->pair->lock, lf);
    return wrote;
}

static i64 sys_recvmsg_user(int fd, u64 umsg, int flags) {
    file_t *f = fd_get(fd);
    if (!f || !umsg) return -EBADF;
    yam_msghdr_t msg;
    if (copy_from_user(&msg, umsg, sizeof(msg)) != 0) return -14;

    if (f->fops == &socket_fops) {
        if (!msg.msg_iov || msg.msg_iovlen == 0) return 0;
        if (msg.msg_iovlen > 1024) return -22;
        if (!user_array_ok((u64)msg.msg_iov, 1, sizeof(yam_iovec_t))) return -14;
        yam_iovec_t iov;
        if (copy_from_user(&iov, (u64)msg.msg_iov, sizeof(iov)) != 0) return -14;
        if (!iov.iov_base || iov.iov_len == 0) return 0;
        if (!user_range_ok((u64)(uintptr_t)iov.iov_base, iov.iov_len)) return -14;
        return sys_recvfrom_user(fd, (u64)iov.iov_base, iov.iov_len, flags, 0, 0);
    }

    if (f->fops != &unix_sock_fops || !f->private_data) return -ENOTSOCK;
    yam_unix_handle_t *h = (yam_unix_handle_t *)f->private_data;
    bool nb = h->nonblocking || ((flags & MSG_DONTWAIT) != 0);

    u8 kbuf[1024];
    file_t *recv_files[UNIX_FD_CAP];
    u32 n_recv_fds = 0;
    isize got = 0;

    usize want_bytes = 0;
    yam_iovec_t iov0;
    memset(&iov0, 0, sizeof(iov0));
    if (msg.msg_iov && msg.msg_iovlen > 0) {
        if (msg.msg_iovlen > 1024) return -22;
        if (!user_array_ok((u64)msg.msg_iov, 1, sizeof(yam_iovec_t))) return -14;
        if (copy_from_user(&iov0, (u64)msg.msg_iov, sizeof(iov0)) != 0) return -14;
        want_bytes = iov0.iov_len > sizeof(kbuf) ? sizeof(kbuf) : iov0.iov_len;
        if (want_bytes > 0 && iov0.iov_base &&
            !user_range_ok((u64)(uintptr_t)iov0.iov_base, want_bytes)) return -14;
    }

    u32 max_fit = 0;
    if (msg.msg_control && msg.msg_controllen >= sizeof(yam_cmsghdr_t)) {
        max_fit = (u32)((msg.msg_controllen - sizeof(yam_cmsghdr_t)) / sizeof(int));
        if (max_fit > UNIX_FD_CAP) max_fit = UNIX_FD_CAP;
    }

    for (u32 spin = 0;; spin++) {
        u64 lf = spin_lock_irqsave(&h->pair->lock);
        unix_sock_end_t *me = &h->pair->ends[h->idx];
        unix_sock_end_t *peer = &h->pair->ends[1 - h->idx];
        if (want_bytes > 0) got = unix_end_read_locked(me, kbuf, want_bytes);
        while (me->fd_head != me->fd_tail && n_recv_fds < max_fit) {
            recv_files[n_recv_fds++] = me->passed_fds[me->fd_head];
            me->passed_fds[me->fd_head] = NULL;
            me->fd_head = (me->fd_head + 1u) % UNIX_FD_CAP;
        }
        bool eof = peer->closed;
        spin_unlock_irqrestore(&h->pair->lock, lf);

        if (got > 0 || n_recv_fds > 0 || eof) break;
        if (nb || spin > 50000u) return -EAGAIN;
        sched_yield();
    }

    if (got > 0 && iov0.iov_base) {
        if (copy_to_user((u64)iov0.iov_base, kbuf, (usize)got) != 0) {
            for (u32 k = 0; k < n_recv_fds; k++) vfs_file_release(recv_files[k]);
            return -14;
        }
    }

    if (n_recv_fds > 0 && msg.msg_control && msg.msg_controllen >= sizeof(yam_cmsghdr_t)) {
        u8 cbuf[256];
        memset(cbuf, 0, sizeof(cbuf));
        u32 max_fit = (u32)((msg.msg_controllen - sizeof(yam_cmsghdr_t)) / sizeof(int));
        u32 emit = n_recv_fds < max_fit ? n_recv_fds : max_fit;
        yam_cmsghdr_t ch;
        ch.cmsg_level = SOL_SOCKET;
        ch.cmsg_type = SCM_RIGHTS;
        ch.cmsg_len = sizeof(yam_cmsghdr_t) + (usize)emit * sizeof(int);
        memcpy(cbuf, &ch, sizeof(ch));
        for (u32 i = 0; i < emit; i++) {
            int nfd = fd_alloc(recv_files[i]);
            if (nfd < 0) vfs_file_release(recv_files[i]);
            memcpy(cbuf + sizeof(yam_cmsghdr_t) + i * sizeof(int), &nfd, sizeof(int));
        }
        for (u32 i = emit; i < n_recv_fds; i++) vfs_file_release(recv_files[i]);
        if (copy_to_user((u64)msg.msg_control, cbuf, ch.cmsg_len) != 0) return -14;
        msg.msg_controllen = ch.cmsg_len;
        (void)copy_to_user(umsg, &msg, sizeof(msg));
    } else {
        for (u32 i = 0; i < n_recv_fds; i++) vfs_file_release(recv_files[i]);
        msg.msg_controllen = 0;
        (void)copy_to_user(umsg, &msg, sizeof(msg));
    }

    return got;
}

/* ---- SysV / POSIX Shared Memory + 2 MiB HugePage Buffer Pool ---- */
#define YAM_SHM_MAX_REGIONS  32
#define YAM_SHM_MAX_ATTACHES 128

typedef struct {
    bool   active;
    bool   unlinked;
    bool   is_huge;
    i32    id;
    i32    key;
    u32    ipc_ns_id;
    char   name[64];
    u64    size;
    usize  chunk_count;
    u64   *phys_list;
    u32    attach_count;
} yam_shm_region_t;

typedef struct {
    bool   active;
    i32    shm_id;
    u64    pml4_phys;
    u64    vaddr;
    u64    size;
} yam_shm_attach_t;

static spinlock_t g_shm_lock = SPINLOCK_INIT;
static yam_shm_region_t g_shm_regions[YAM_SHM_MAX_REGIONS];
static yam_shm_attach_t g_shm_attaches[YAM_SHM_MAX_ATTACHES];
static i32 g_next_shm_id = 1;

static void shm_free_region_pages(yam_shm_region_t *r) {
    if (!r || !r->phys_list) return;
    for (usize i = 0; i < r->chunk_count; i++) {
        if (r->phys_list[i]) {
            if (r->is_huge) pmm_free_pages(r->phys_list[i], 512);
            else pmm_free_page(r->phys_list[i]);
        }
    }
    kfree(r->phys_list);
    r->phys_list = NULL;
    r->chunk_count = 0;
    r->active = false;
    r->unlinked = false;
}

static i64 sys_shm_ctl_user(u32 op, u64 a1, u64 a2, u64 a3) {
    (void)a3;
    task_t *cur = sched_current();
    if (!cur || !cur->mm) return -EINVAL;

    if (op == YAM_SHM_OP_GET) {
        yam_shm_arg_t req;
        if (!a1 || copy_from_user(&req, a1, sizeof(req)) != 0) return -14;
        req.name[sizeof(req.name) - 1] = 0;

        u64 lf = spin_lock_irqsave(&g_shm_lock);
        for (int i = 0; i < YAM_SHM_MAX_REGIONS; i++) {
            yam_shm_region_t *r = &g_shm_regions[i];
            if (!r->active || r->unlinked || r->ipc_ns_id != cur->ipc_ns_id) continue;
            bool match = (req.name[0] && r->name[0] && strcmp(r->name, req.name) == 0) ||
                         (req.key != 0 && r->key == req.key);
            if (match) {
                req.shm_id = r->id;
                req.size = r->size;
                req.is_huge = r->is_huge ? 1u : 0u;
                req.page_count = r->chunk_count;
                req.attach_count = r->attach_count;
                req.phys_base = (r->chunk_count > 0 && r->phys_list) ? r->phys_list[0] : 0ULL;
                spin_unlock_irqrestore(&g_shm_lock, lf);
                (void)copy_to_user(a1, &req, sizeof(req));
                return (i64)req.shm_id;
            }
        }
        if (!(req.flags & YAM_SHM_CREATE) || req.size == 0) {
            spin_unlock_irqrestore(&g_shm_lock, lf);
            return -ENOENT;
        }
        int free_slot = -1;
        for (int i = 0; i < YAM_SHM_MAX_REGIONS; i++) {
            if (!g_shm_regions[i].active) { free_slot = i; break; }
        }
        if (free_slot < 0) {
            spin_unlock_irqrestore(&g_shm_lock, lf);
            return -ENOMEM;
        }
        bool want_huge = (req.flags & YAM_SHM_HUGETLB) != 0;
        u64 unit = want_huge ? HUGE_PAGE_SIZE : PAGE_SIZE;
        usize chunks = (usize)((req.size + unit - 1ULL) / unit);
        if (chunks == 0 || chunks > 256u) {
            spin_unlock_irqrestore(&g_shm_lock, lf);
            return -EINVAL;
        }
        g_shm_regions[free_slot].active = true;
        g_shm_regions[free_slot].unlinked = false;
        g_shm_regions[free_slot].id = g_next_shm_id++;
        g_shm_regions[free_slot].key = req.key;
        g_shm_regions[free_slot].ipc_ns_id = cur->ipc_ns_id;
        memset(g_shm_regions[free_slot].name, 0, 64);
        memcpy(g_shm_regions[free_slot].name, req.name, 63);
        g_shm_regions[free_slot].is_huge = want_huge;
        g_shm_regions[free_slot].size = (u64)chunks * unit;
        g_shm_regions[free_slot].chunk_count = 0;
        g_shm_regions[free_slot].phys_list = NULL;
        g_shm_regions[free_slot].attach_count = 0;
        i32 assigned_id = g_shm_regions[free_slot].id;
        spin_unlock_irqrestore(&g_shm_lock, lf);

        u64 *plist = (u64 *)kmalloc(chunks * sizeof(u64));
        if (!plist) {
            lf = spin_lock_irqsave(&g_shm_lock);
            g_shm_regions[free_slot].active = false;
            spin_unlock_irqrestore(&g_shm_lock, lf);
            return -ENOMEM;
        }
        memset(plist, 0, chunks * sizeof(u64));
        for (usize c = 0; c < chunks; c++) {
            u64 p = want_huge ? pmm_alloc_pages(512) : pmm_alloc_page();
            if (!p) {
                for (usize j = 0; j < c; j++) {
                    if (want_huge) pmm_free_pages(plist[j], 512);
                    else pmm_free_page(plist[j]);
                }
                kfree(plist);
                lf = spin_lock_irqsave(&g_shm_lock);
                g_shm_regions[free_slot].active = false;
                spin_unlock_irqrestore(&g_shm_lock, lf);
                return -ENOMEM;
            }
            memset(vmm_phys_to_virt(p), 0, (usize)unit);
            plist[c] = p;
        }

        lf = spin_lock_irqsave(&g_shm_lock);
        g_shm_regions[free_slot].phys_list = plist;
        g_shm_regions[free_slot].chunk_count = chunks;
        req.shm_id = assigned_id;
        req.size = g_shm_regions[free_slot].size;
        req.is_huge = want_huge ? 1u : 0u;
        req.page_count = chunks;
        req.attach_count = 0;
        req.phys_base = plist[0];
        spin_unlock_irqrestore(&g_shm_lock, lf);
        (void)copy_to_user(a1, &req, sizeof(req));
        return (i64)assigned_id;
    }

    if (op == YAM_SHM_OP_ATTACH) {
        i32 shm_id = (i32)a1;
        u32 prot = a2 ? (u32)a2 : (PROT_READ | PROT_WRITE);
        u64 *plist_copy = NULL;
        usize chunks = 0;
        bool is_huge = false;
        u64 sz = 0;
        int slot = -1;

        u64 lf = spin_lock_irqsave(&g_shm_lock);
        for (int i = 0; i < YAM_SHM_MAX_REGIONS; i++) {
            if (g_shm_regions[i].active && g_shm_regions[i].id == shm_id &&
                g_shm_regions[i].phys_list && g_shm_regions[i].chunk_count > 0) {
                slot = i;
                chunks = g_shm_regions[i].chunk_count;
                is_huge = g_shm_regions[i].is_huge;
                sz = g_shm_regions[i].size;
                g_shm_regions[i].attach_count++;
                break;
            }
        }
        if (slot < 0) {
            spin_unlock_irqrestore(&g_shm_lock, lf);
            return -ENOENT;
        }
        spin_unlock_irqrestore(&g_shm_lock, lf);

        plist_copy = (u64 *)kmalloc(chunks * sizeof(u64));
        if (!plist_copy) {
            lf = spin_lock_irqsave(&g_shm_lock);
            if (g_shm_regions[slot].attach_count > 0) g_shm_regions[slot].attach_count--;
            spin_unlock_irqrestore(&g_shm_lock, lf);
            return -ENOMEM;
        }
        lf = spin_lock_irqsave(&g_shm_lock);
        memcpy(plist_copy, g_shm_regions[slot].phys_list, chunks * sizeof(u64));
        spin_unlock_irqrestore(&g_shm_lock, lf);

        u64 va = vmm_map_shm_pages(cur->mm, plist_copy, chunks, is_huge, prot);
        kfree(plist_copy);
        if (!va) {
            lf = spin_lock_irqsave(&g_shm_lock);
            if (g_shm_regions[slot].attach_count > 0) g_shm_regions[slot].attach_count--;
            spin_unlock_irqrestore(&g_shm_lock, lf);
            return -ENOMEM;
        }

        lf = spin_lock_irqsave(&g_shm_lock);
        for (int i = 0; i < YAM_SHM_MAX_ATTACHES; i++) {
            if (!g_shm_attaches[i].active) {
                g_shm_attaches[i].active = true;
                g_shm_attaches[i].shm_id = shm_id;
                g_shm_attaches[i].pml4_phys = cur->mm->pml4_phys;
                g_shm_attaches[i].vaddr = va;
                g_shm_attaches[i].size = sz;
                break;
            }
        }
        spin_unlock_irqrestore(&g_shm_lock, lf);
        return (i64)va;
    }

    if (op == YAM_SHM_OP_DETACH) {
        u64 vaddr = a1;
        i32 shm_id = -1;
        u64 sz = 0;
        u64 lf = spin_lock_irqsave(&g_shm_lock);
        for (int i = 0; i < YAM_SHM_MAX_ATTACHES; i++) {
            if (g_shm_attaches[i].active &&
                g_shm_attaches[i].pml4_phys == cur->mm->pml4_phys &&
                g_shm_attaches[i].vaddr == vaddr) {
                shm_id = g_shm_attaches[i].shm_id;
                sz = g_shm_attaches[i].size;
                g_shm_attaches[i].active = false;
                break;
            }
        }
        spin_unlock_irqrestore(&g_shm_lock, lf);
        if (shm_id < 0 || sz == 0) return -EINVAL;
        (void)sys_munmap((void *)vaddr, (usize)sz);

        yam_shm_region_t temp;
        bool need_free = false;
        memset(&temp, 0, sizeof(temp));
        lf = spin_lock_irqsave(&g_shm_lock);
        for (int i = 0; i < YAM_SHM_MAX_REGIONS; i++) {
            yam_shm_region_t *r = &g_shm_regions[i];
            if (r->active && r->id == shm_id) {
                if (r->attach_count > 0) r->attach_count--;
                if (r->unlinked && r->attach_count == 0) {
                    temp = *r;
                    r->active = false;
                    r->phys_list = NULL;
                    need_free = true;
                }
                break;
            }
        }
        spin_unlock_irqrestore(&g_shm_lock, lf);
        if (need_free) shm_free_region_pages(&temp);
        return 0;
    }

    if (op == YAM_SHM_OP_UNLINK) {
        i32 shm_id = (i32)a1;
        char name_buf[64];
        memset(name_buf, 0, sizeof(name_buf));
        if (a2) {
            i64 crc = copy_user_str_checked(name_buf, sizeof(name_buf), a2);
            if (crc < 0) return crc;
        }

        yam_shm_region_t temp;
        bool need_free = false;
        int rc = -ENOENT;
        memset(&temp, 0, sizeof(temp));
        u64 lf = spin_lock_irqsave(&g_shm_lock);
        for (int i = 0; i < YAM_SHM_MAX_REGIONS; i++) {
            yam_shm_region_t *r = &g_shm_regions[i];
            if (!r->active) continue;
            bool match = (shm_id > 0 && r->id == shm_id) ||
                         (name_buf[0] && r->name[0] && strcmp(r->name, name_buf) == 0);
            if (match) {
                r->unlinked = true;
                rc = 0;
                if (r->attach_count == 0) {
                    temp = *r;
                    r->active = false;
                    r->phys_list = NULL;
                    need_free = true;
                }
                break;
            }
        }
        spin_unlock_irqrestore(&g_shm_lock, lf);
        if (need_free) shm_free_region_pages(&temp);
        return rc;
    }

    if (op == YAM_SHM_OP_STAT) {
        i32 shm_id = (i32)a1;
        yam_shm_arg_t out;
        memset(&out, 0, sizeof(out));
        u64 lf = spin_lock_irqsave(&g_shm_lock);
        for (int i = 0; i < YAM_SHM_MAX_REGIONS; i++) {
            yam_shm_region_t *r = &g_shm_regions[i];
            if (r->active && r->id == shm_id) {
                memcpy(out.name, r->name, 64);
                out.key = r->key;
                out.shm_id = r->id;
                out.size = r->size;
                out.is_huge = r->is_huge ? 1u : 0u;
                out.page_count = r->chunk_count;
                out.attach_count = r->attach_count;
                out.phys_base = (r->chunk_count > 0 && r->phys_list) ? r->phys_list[0] : 0ULL;
                spin_unlock_irqrestore(&g_shm_lock, lf);
                if (a2 && copy_to_user(a2, &out, sizeof(out)) != 0) return -14;
                return 0;
            }
        }
        spin_unlock_irqrestore(&g_shm_lock, lf);
        return -ENOENT;
    }

    return -EINVAL;
}

static i64 sys_keyring_verify(u64 umsg, usize msg_len, u64 usig, u64 upub, u32 flags) {
    if (!usig || msg_len > 4096 || (!umsg && msg_len > 0)) return -1;
    u8 *msg = msg_len > 0 ? (u8 *)kmalloc(msg_len) : NULL;
    if (msg_len > 0 && !msg) return -1;

    u8 sig[ED25519_SIG_BYTES];
    u8 pub[ED25519_PUBKEY_BYTES];
    if (msg_len > 0 && copy_from_user(msg, umsg, msg_len) != 0) {
        if (msg) kfree(msg);
        return -1;
    }
    if (copy_from_user(sig, usig, sizeof(sig)) != 0) {
        if (msg) kfree(msg);
        return -1;
    }
    const u8 *pub_ptr = NULL;
    if (upub) {
        if (copy_from_user(pub, upub, sizeof(pub)) != 0) {
            if (msg) kfree(msg);
            return -1;
        }
        pub_ptr = pub;
    }
    task_t *cur = this_cpu()->current;
    bool ok = keyring_verify_ed25519(msg, msg_len, sig, pub_ptr, flags);
    if (msg) kfree(msg);
    kprintf_color(ok ? 0xFF00FF88 : 0xFFFF5555,
                  "[SEC-AUDIT] keyring Ed25519 verify %s pid=%lu len=%lu\n",
                  ok ? "PASS" : "FAIL", cur ? cur->id : 0, (unsigned long)msg_len);
    return ok ? 0 : -1;
}

static i64 sys_jit_cap(u64 op) {
    task_t *cur = this_cpu()->current;
    if (!cur || cur->graph_node == TASK_GRAPH_NODE_INVALID || cur->graph_node == 0) return -1;
    yam_node_id_t jit_node = vmm_jit_cap_node();
    if (jit_node == 0) return -1;

    switch (op) {
    case YAM_JIT_CAP_QUERY:
        return yamgraph_has_permission(cur->graph_node, jit_node, YAM_PERM_EXEC) ? 1 : 0;
    case YAM_JIT_CAP_GRANT:
        if (cur->sec_flags & TASK_SEC_NO_JIT) {
            kprintf_color(0xFFFF5555,
                          "[SEC-AUDIT] JIT YAM_PERM_EXEC grant denied (sandboxed) pid=%lu\n",
                          cur->id);
            return -1;
        }
        if (yamgraph_has_permission(cur->graph_node, jit_node, YAM_PERM_EXEC)) return 1;
        cur->jit_cap_edge = yamgraph_edge_link(cur->graph_node, jit_node, YAM_EDGE_DEPENDS,
                                               YAM_PERM_EXEC);
        if (cur->jit_cap_edge == 0) return -1;
        kprintf_color(0xFF88DDFF,
                      "[SEC-AUDIT] JIT YAM_PERM_EXEC granted pid=%lu edge=%lu\n",
                      cur->id, (unsigned long)cur->jit_cap_edge);
        return 1;
    case YAM_JIT_CAP_REVOKE:
        if (cur->jit_cap_edge != 0) {
            yamgraph_edge_revoke(cur->jit_cap_edge);
            cur->jit_cap_edge = 0;
        }
        kprintf_color(0xFF88DDFF, "[SEC-AUDIT] JIT YAM_PERM_EXEC revoked pid=%lu\n", cur->id);
        return 0;
    case YAM_JIT_CAP_LOCK_DENY:
        if (cur->jit_cap_edge != 0) {
            yamgraph_edge_revoke(cur->jit_cap_edge);
            cur->jit_cap_edge = 0;
        }
        cur->sec_flags |= TASK_SEC_NO_JIT;
        kprintf_color(0xFFFF8833, "[SEC-AUDIT] JIT locked denied (TASK_SEC_NO_JIT) pid=%lu\n",
                      cur->id);
        return 0;
    default:
        return -1;
    }
}

static i64 sys_mem_info_user(u64 uout) {
    if (!uout) return -1;
    yam_mem_info_t info;
    memset(&info, 0, sizeof(info));
    info.total_bytes = pmm_total_memory();
    info.free_bytes  = pmm_free_memory();
    info.vmemmap_mapped_bytes = pmm_vmemmap_mapped_bytes();
    info.max_pfn     = pmm_max_pfn();
    pmm_get_pcp_stats(&info.pcp_fast_allocs, &info.pcp_fast_frees, &info.buddy_fallbacks);
    info.vmalloc_used_bytes = vmalloc_used_bytes();
    slab_get_totals(&info.slab_caches, &info.slab_pages);

    pagecache_stats_t pcs;
    pagecache_get_stats(&pcs);
    info.pagecache_pages      = pcs.cached_pages;
    info.pagecache_active     = pcs.active_pages;
    info.pagecache_inactive   = pcs.inactive_pages;
    info.pagecache_dirty      = pcs.dirty_pages;
    info.pagecache_hits       = pcs.hits;
    info.pagecache_misses     = pcs.misses;
    info.pagecache_evictions  = pcs.evictions;
    info.pagecache_writebacks = pcs.writebacks;

    vmm_get_stats(&info.zero_faults, &info.cow_faults, &info.huge_faults,
                  &info.stack_grows, &info.demand_faults);
    vmm_get_madv_stats(&info.madv_free_pages, &info.madv_free_reclaimed);
    info.oom_kills = oom_get_kills();
    return copy_to_user(uout, &info, sizeof(info));
}

static i64 sys_mem_reclaim_user(u64 target_pages, u64 flags) {
    if (flags & 1ULL) {
        (void)pagecache_writeback_all();
    }
    if (target_pages == 0) target_pages = 256;
    u64 madv = vmm_reclaim_madv_free(target_pages);
    u64 cache = reclaim_shrink(target_pages);
    return (i64)(madv + cache);
}

static i64 sys_cgroup_ctl_user(u64 op, u64 a1, u64 a2) {
    task_t *cur = sched_current();
    switch (op) {
    case YAM_CG_CREATE: {
        if (!syscall_require_root_cap(YAM_CAP_PROC, YAM_PERM_CREATE, "cgroup_create"))
            return -EPERM;
        char name[CGROUP_NAME_LEN];
        memset(name, 0, sizeof(name));
        if (a1) {
            i64 crc = copy_user_str_checked(name, sizeof(name), a1);
            if (crc < 0) return crc;
        }
        if (!name[0]) return -1;
        cgroup_t *parent = (a2 == 0) ? cgroup_root() : cgroup_get_by_id((u32)a2);
        cgroup_t *cg = cgroup_create(name, parent);
        if (cg) audit_log("CGROUP_CTL", cur ? cur->id : 0ULL, cur ? cur->uid : 0u, "create");
        return cg ? (i64)cg->id : -1;
    }
    case YAM_CG_ATTACH: {
        if (!syscall_require_root_cap(YAM_CAP_PROC, YAM_PERM_WRITE, "cgroup_attach"))
            return -EPERM;
        i64 rc = cgroup_attach_task((u32)a1, a2);
        if (rc == 0) audit_log("CGROUP_CTL", cur ? cur->id : 0ULL, cur ? cur->uid : 0u, "attach");
        return rc;
    }
    case YAM_CG_SET_LIMITS: {
        if (!syscall_require_root_cap(YAM_CAP_PROC, YAM_PERM_WRITE, "cgroup_set_limits"))
            return -EPERM;
        yam_cgroup_cfg_t cfg;
        if (!a2 || copy_from_user(&cfg, a2, sizeof(cfg)) != 0) return -14;
        cgroup_t *cg = cgroup_get_by_id((u32)a1);
        bool ok = cgroup_set_limits(cg, &cfg);
        if (ok) audit_log("CGROUP_CTL", cur ? cur->id : 0ULL, cur ? cur->uid : 0u, "set_limits");
        return ok ? 0 : -1;
    }
    case YAM_CG_GET_STATS: {
        yam_cgroup_stats_t st;
        cgroup_t *cg = cgroup_get_by_id((u32)a1);
        if (!cg || !a2) return -1;
        cgroup_get_stats(cg, &st);
        return copy_to_user(a2, &st, sizeof(st));
    }
    case YAM_CG_DESTROY: {
        if (!syscall_require_root_cap(YAM_CAP_PROC, YAM_PERM_DESTROY, "cgroup_destroy"))
            return -EPERM;
        cgroup_t *cg = cgroup_get_by_id((u32)a1);
        if (!cg || cg->id == 0) return -1;
        cgroup_destroy(cg);
        audit_log("CGROUP_CTL", cur ? cur->id : 0ULL, cur ? cur->uid : 0u, "destroy");
        return 0;
    }
    case YAM_CG_SELF: {
        task_t *t = sched_current();
        cgroup_t *cg = (t && t->cgroup) ? t->cgroup : cgroup_root();
        return (i64)(cg ? cg->id : 0);
    }
    default:
        return -EOPNOTSUPP;
    }
}

static i64 sys_mem_pressure_user(u64 op, u64 a1, u64 a2) {
    (void)a2;
    switch (op) {
    case YAM_PRESSURE_OP_SUBSCRIBE: {
        u64 cid = 0;
        if (oom_subscribe_pressure(&cid) < 0) return -1;
        if (a1 && copy_to_user(a1, &cid, sizeof(cid)) != 0) return -14;
        return (i64)cid;
    }
    case YAM_PRESSURE_OP_POLL: {
        yam_mem_pressure_t p;
        if (!a1 || oom_poll_pressure(&p) < 0) return -1;
        return copy_to_user(a1, &p, sizeof(p));
    }
    case YAM_PRESSURE_OP_INJECT:
        if (!syscall_require_root_cap(YAM_CAP_PROC, YAM_PERM_WRITE, "mem_pressure_inject"))
            return -EPERM;
        oom_inject_pressure((u32)a1);
        {
            task_t *cur = sched_current();
            audit_log("MEM_PRESSURE", cur ? cur->id : 0ULL, cur ? cur->uid : 0u, "inject");
        }
        return 0;
    case YAM_PRESSURE_OP_PSI: {
        yam_psi_info_t psi;
        if (!a1) return -1;
        psi_get_info(&psi);
        return copy_to_user(a1, &psi, sizeof(psi));
    }
    case YAM_PRESSURE_OP_FAIL_INJECT:
        if (!syscall_require_root_cap(YAM_CAP_PROC, YAM_PERM_WRITE, "mem_fail_inject"))
            return -EPERM;
        vmm_fail_inject_set((u32)a1);
        return 0;
    case YAM_PRESSURE_OP_FAIL_STATS: {
        yam_fail_inject_stats_t st;
        memset(&st, 0, sizeof(st));
        u64 fired = 0;
        u32 remaining = 0;
        vmm_fail_inject_get(&fired, &remaining);
        st.fired = fired;
        st.remaining = remaining;
        if (!a1) return -1;
        return copy_to_user(a1, &st, sizeof(st));
    }
    default:
        return -EOPNOTSUPP;
    }
}

/* ---- Threads & Signals ---- */

/*
 * User stacks for ELF tasks live in src/fs/elf.c (high canonical region). Threads may use
 * other mappings in the lower canonical half — accept any plausible ring-3 pointer.
 */
static bool user_rsp_plausible(u64 rsp) {
    if (rsp < 0x1000ULL || (rsp & 7ULL) != 0)
        return false;
    /* Lower canonical half (positive canonical user addresses). */
    return rsp < 0x0000800000000000ULL;
}

/*
 * deliver_pending_signals — called just before returning to user space (syscall path).
 * For a caught signal: push saved user RIP onto the user stack so the handler's RET resumes
 * the interrupted syscall/instruction; point user RIP at the handler and pass signum in RDI
 * (Sys V amd64). Patches syscall_entry's saved RCX/RDI/user_rsp slots read by sysret.
 */
static void deliver_pending_signals(task_t *t, syscall_frame_t *frame) {
    if (!t || !t->signal_pending || !frame)
        return;

    for (int sig = 1; sig < 32; sig++) {
        u32 bit = 1u << sig;
        if (!(t->signal_pending & bit))
            continue;
        if (t->sig_mask & bit)
            continue; /* blocked */
        if (sig == 17 /* SIGSTOP */ || sig == 22 /* SIGTSTP */) {
            u64 sh = t->sig_actions[sig].sa_handler;
            if (sh == 0 || sh == 1) {
                t->signal_pending &= ~bit;
                if (sh == 0) {
                    /* Default job-control stop: sleep until SIGCONT. */
                    __atomic_store_n(&t->state, TASK_STOPPED, __ATOMIC_RELEASE);
                    while (__atomic_load_n(&t->state, __ATOMIC_ACQUIRE) == TASK_STOPPED) {
                        sched_yield();
                    }
                }
                continue;
            }
        }
        t->signal_pending &= ~bit;
        yam_sigaction_t *act = &t->sig_actions[sig];
        u64 handler = (act->sa_flags & 0x00000004U /* SA_SIGINFO */)
                          ? (act->sa_sigaction ? act->sa_sigaction : act->sa_handler)
                          : act->sa_handler;
        if (!handler && t->sig_handlers[sig]) {
            handler = (u64)t->sig_handlers[sig];
        }
        if (handler == 1ULL /* SIG_IGN */) {
            continue;
        }
        if (!handler) {
            /* Default action: terminate for fatal signals */
            if (sig != 17 && sig != 18 && sig != 20) {
                kprintf_color(0xFFFF3333, "[SYS] signal %d default: kill task %lu\n", sig, t->id);
                sched_exit_group(128 + sig);
                for (;;) {
                    sched_yield();
                    __asm__ volatile("hlt");
                }
            }
            continue;
        }

        u64 sp_top = frame->user_rsp - 128ULL; /* skip 128-byte SysV red-zone */
        bool use_alt = ((act->sa_flags & 0x08000000U /* SA_ONSTACK */) != 0) &&
                       !t->on_sigaltstack &&
                       t->sigaltstack_sp != 0 &&
                       !(t->sigaltstack_flags & 2U /* SS_DISABLE */) &&
                       t->sigaltstack_size >= sizeof(yam_sigframe_t);
        if (use_alt) {
            sp_top = t->sigaltstack_sp + t->sigaltstack_size;
        }

        u64 frame_addr = sp_top - sizeof(yam_sigframe_t);
        frame_addr &= ~15ULL;
        frame_addr -= 8ULL; /* [RSP] = pretcode, RSP % 16 == 8 at handler entry */

        if (!user_rsp_plausible(frame_addr)) {
            kprintf_color(0xFFFFAA00,
                          "[SYS] signal %d delivery skipped: bad user rsp=%lx task=%lu\n",
                          sig, frame->user_rsp, t->id);
            continue;
        }

        yam_sigframe_t sf;
        memset(&sf, 0, sizeof(sf));
        sf.pretcode = act->sa_restorer ? act->sa_restorer : VMM_SIGTRAMP_VADDR;

        sf.info.si_signo = sig;
        sf.info.si_code = 0;
        sf.info.si_pid = t->parent ? t->parent->id : t->id;

        sf.uc.uc_flags = 0;
        sf.uc.uc_link = 0;
        sf.uc.uc_stack.ss_sp = t->sigaltstack_sp;
        sf.uc.uc_stack.ss_flags = t->on_sigaltstack ? 1 : (i32)t->sigaltstack_flags;
        sf.uc.uc_stack.ss_size = t->sigaltstack_size;
        sf.uc.uc_sigmask = t->sig_mask;

        sf.uc.uc_mcontext.r8  = frame->r8;
        sf.uc.uc_mcontext.r9  = frame->r9;
        sf.uc.uc_mcontext.r10 = frame->r10;
        sf.uc.uc_mcontext.r11 = frame->r11;
        sf.uc.uc_mcontext.r12 = frame->r12;
        sf.uc.uc_mcontext.r13 = frame->r13;
        sf.uc.uc_mcontext.r14 = frame->r14;
        sf.uc.uc_mcontext.r15 = frame->r15;
        sf.uc.uc_mcontext.rdi = frame->rdi;
        sf.uc.uc_mcontext.rsi = frame->rsi;
        sf.uc.uc_mcontext.rbp = frame->rbp;
        sf.uc.uc_mcontext.rbx = frame->rbx;
        sf.uc.uc_mcontext.rdx = frame->rdx;
        sf.uc.uc_mcontext.rax = frame->rax;
        sf.uc.uc_mcontext.rcx = frame->rcx;
        sf.uc.uc_mcontext.rsp = frame->user_rsp;
        sf.uc.uc_mcontext.rip = frame->rcx;
        sf.uc.uc_mcontext.rflags = frame->r11;
        sf.uc.uc_mcontext.oldmask = t->sig_mask;

        if (copy_to_user(frame_addr, &sf, sizeof(sf)) != 0) {
            kprintf_color(0xFFFFAA00,
                          "[SYS] signal %d delivery skipped: user stack fault rsp=%lx task=%lu\n",
                          sig, frame_addr, t->id);
            continue;
        }

        t->sig_mask |= act->sa_mask & ~((1ULL << 9) | (1ULL << 17));
        if (!(act->sa_flags & 0x40000000U /* SA_NODEFER */) && sig != 9 && sig != 17) {
            t->sig_mask |= bit;
        }
        if (use_alt) t->on_sigaltstack = 1;

        frame->rcx = handler;
        frame->user_rsp = frame_addr;
        frame->rdi = (u64)sig;
        frame->rsi = frame_addr + __builtin_offsetof(yam_sigframe_t, info);
        frame->rdx = frame_addr + __builtin_offsetof(yam_sigframe_t, uc);
        frame->rax = 0;
        return;
    }
}

static i64 sys_thread_create(u64 entry, u64 stack_top, u64 arg, u64 tls_base) {
    task_t *t = sched_thread_create(NULL, entry, stack_top, arg, tls_base);
    if (!t) return -1;
    static u32 thr_create_log_cnt = 0;
    if (__atomic_fetch_add(&thr_create_log_cnt, 1, __ATOMIC_RELAXED) < 24) {
        kprintf_bg_color(0xFF88FFAA, "[THREAD] created tid=%lu entry=%lx tls=%lx\n",
                         t->id, entry, tls_base);
    }
    return (i64)t->id;
}

static i64 sys_thread_exit(u64 code) {
    task_t *t = this_cpu()->current;
    static u32 thr_exit_log_cnt = 0;
    if (__atomic_fetch_add(&thr_exit_log_cnt, 1, __ATOMIC_RELAXED) < 24) {
        kprintf_color(0xFFFF8833, "[THREAD] tid=%lu exit(%lu)\n", t->id, code);
    }
    sched_exit_current((i32)code);
    for (;;) {
        sched_yield();
        __asm__ volatile ("hlt");
    }
    __builtin_unreachable();
}

static i64 sys_sigaction(int signum, u64 uact, u64 uoldact) {
    if (signum < 1 || signum >= 32) return -1;
    /* SIGKILL (9) and SIGSTOP (17) cannot be caught */
    if (signum == 9 || signum == 17) return -1;
    task_t *t = this_cpu()->current;

    if (uoldact) {
        yam_sigaction_t old;
        memcpy(&old, &t->sig_actions[signum], sizeof(old));
        if (!old.sa_handler && t->sig_handlers[signum]) {
            old.sa_handler = (u64)t->sig_handlers[signum];
        }
        old.sa_mask = t->sig_mask;
        if (copy_to_user(uoldact, &old, sizeof(old)) != 0) return -14;
    }

    if (uact) {
        yam_sigaction_t act;
        if (copy_from_user(&act, uact, sizeof(act)) != 0) return -14;
        t->sig_actions[signum] = act;
        t->sig_handlers[signum] = (act.sa_handler <= 1) ? NULL : (void *)act.sa_handler;
    }

    return 0;
}

static i64 sys_sigaltstack_user(u64 uss, u64 uoldss) {
    task_t *t = this_cpu()->current;
    if (!t) return -1;

    if (uoldss) {
        yam_stack_t old;
        old.ss_sp = t->sigaltstack_sp;
        old.ss_flags = t->on_sigaltstack ? 1 : (i32)t->sigaltstack_flags;
        old._pad = 0;
        old.ss_size = t->sigaltstack_size;
        if (copy_to_user(uoldss, &old, sizeof(old)) != 0) return -14;
    }

    if (uss) {
        yam_stack_t ss;
        if (copy_from_user(&ss, uss, sizeof(ss)) != 0) return -14;
        if (t->on_sigaltstack) return -1; /* EPERM while active on altstack */
        if (ss.ss_flags & 2 /* SS_DISABLE */) {
            t->sigaltstack_sp = 0;
            t->sigaltstack_size = 0;
            t->sigaltstack_flags = 2;
        } else {
            if (ss.ss_size < 2048 || ss.ss_sp < 0x1000ULL ||
                ss.ss_sp + ss.ss_size > 0x0000800000000000ULL) {
                return -22;
            }
            t->sigaltstack_sp = ss.ss_sp;
            t->sigaltstack_size = ss.ss_size;
            t->sigaltstack_flags = 0;
        }
    }
    return 0;
}

static i64 sys_exit_group_user(u64 code) {
    sched_exit_group((i32)code);
    for (;;) {
        sched_yield();
        __asm__ volatile("hlt");
    }
    __builtin_unreachable();
}

static i64 sys_set_robust_list_user(u64 head, usize len) {
    task_t *t = this_cpu()->current;
    if (!t) return -1;
    if (len != sizeof(yam_robust_list_head_t)) return -22;
    if (head && !user_range_ok(head, len)) return -14;
    t->robust_list_head = head;
    t->robust_list_len = len;
    return 0;
}

static i64 sys_sigprocmask(int how, u64 uset, u64 uoldset) {
    task_t *t = this_cpu()->current;

    if (uoldset) {
        u64 old = t->sig_mask;
        if (copy_to_user(uoldset, &old, sizeof(old)) != 0) return -14;
    }

    if (uset) {
        u64 set = 0;
        if (copy_from_user(&set, uset, sizeof(set)) != 0) return -14;
        /* Cannot block SIGKILL or SIGSTOP */
        set &= ~((1ULL << 9) | (1ULL << 17));
        if (how == 0 /* SIG_BLOCK */)   t->sig_mask |= set;
        else if (how == 1 /* SIG_UNBLOCK */) t->sig_mask &= ~set;
        else if (how == 2 /* SIG_SETMASK */) t->sig_mask = set;
        else return -1;
    }

    return 0;
}

static i64 sys_sigreturn(syscall_frame_t *frame) {
    task_t *t = this_cpu()->current;
    if (!t || !frame) return -1;

    u64 frame_addr = frame->user_rsp - sizeof(u64);
    if (!user_rsp_plausible(frame_addr)) {
        sched_exit_current(128 + 11);
        for (;;) { sched_yield(); __asm__ volatile("hlt"); }
    }

    yam_sigframe_t sf;
    if (copy_from_user(&sf, frame_addr, sizeof(sf)) != 0) {
        sched_exit_current(128 + 11);
        for (;;) { sched_yield(); __asm__ volatile("hlt"); }
    }

    if (sf.uc.uc_mcontext.rip >= 0x0000800000000000ULL ||
        sf.uc.uc_mcontext.rsp >= 0x0000800000000000ULL) {
        sched_exit_current(128 + 11);
        for (;;) { sched_yield(); __asm__ volatile("hlt"); }
    }

    frame->r8  = sf.uc.uc_mcontext.r8;
    frame->r9  = sf.uc.uc_mcontext.r9;
    frame->r10 = sf.uc.uc_mcontext.r10;
    frame->r12 = sf.uc.uc_mcontext.r12;
    frame->r13 = sf.uc.uc_mcontext.r13;
    frame->r14 = sf.uc.uc_mcontext.r14;
    frame->r15 = sf.uc.uc_mcontext.r15;
    frame->rdi = sf.uc.uc_mcontext.rdi;
    frame->rsi = sf.uc.uc_mcontext.rsi;
    frame->rbp = sf.uc.uc_mcontext.rbp;
    frame->rbx = sf.uc.uc_mcontext.rbx;
    frame->rdx = sf.uc.uc_mcontext.rdx;
    frame->rax = sf.uc.uc_mcontext.rax;
    frame->rcx = sf.uc.uc_mcontext.rip;
    frame->r11 = (sf.uc.uc_mcontext.rflags & 0x00000DD5ULL) | 0x202ULL;
    frame->user_rsp = sf.uc.uc_mcontext.rsp;

    t->sig_mask = sf.uc.uc_sigmask & ~((1ULL << 9) | (1ULL << 17));
    t->on_sigaltstack = (sf.uc.uc_stack.ss_flags & 1) ? 1 : 0;

    deliver_pending_signals(t, frame);
    return (i64)frame->rax;
}

static void syscall_restore_current_address_space(void) {
    task_t *t = this_cpu()->current;
    if (t && t->mm) {
        u64 cr3 = t->mm->pml4_phys;
        if (security_pcid_enabled()) cr3 |= (u64)(t->mm->pcid & 0xFFFU);
        write_cr3(cr3);
        return;
    }
    u64 *pml4 = syscall_current_pml4();
    u64 phys = vmm_virt_hhdm_to_phys(pml4);
    write_cr3(phys);
}

/* ---- YamPods Namespaces, DB Positional I/O, uname & A/B Boot ---- */

static i64 sys_ns_ctl_user(u32 op, u64 uarg) {
    if (op < YAM_NS_OP_UNSHARE || op > YAM_NS_OP_CHROOT) return -EOPNOTSUPP;
    bool mutating = (op == YAM_NS_OP_UNSHARE || op == YAM_NS_OP_ENTER ||
                     op == YAM_NS_OP_SETHOSTNAME || op == YAM_NS_OP_CHROOT);
    if (mutating &&
        !syscall_require_root_cap(YAM_CAP_PROC, YAM_PERM_WRITE, "ns_ctl")) {
        return -EPERM;
    }
    yam_ns_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    if (uarg && copy_from_user(&arg, uarg, sizeof(arg)) != 0) return -14;
    arg.root_dir[sizeof(arg.root_dir) - 1] = '\0';
    arg.hostname[sizeof(arg.hostname) - 1] = '\0';
    arg.net_if_name[sizeof(arg.net_if_name) - 1] = '\0';
    i64 rc = yam_ns_ctl(op, &arg);
    if (uarg) (void)copy_to_user(uarg, &arg, sizeof(arg));
    if (mutating && rc >= 0) {
        task_t *cur = sched_current();
        audit_log("NS_CTL", cur ? cur->id : 0ULL, cur ? cur->uid : 0u, "namespace mutation");
    }
    return rc;
}

static i64 sys_pread64_user(int fd, u64 ubuf, usize count, u64 offset) {
    if (count == 0) return 0;
    if (!ubuf || ubuf < 0x1000ULL || ubuf + count <= ubuf ||
        ubuf + count > 0x0000800000000000ULL) return -14;
    usize want = count > SYS_IO_BOUNCE_MAX ? SYS_IO_BOUNCE_MAX : count;
    u8 ksmall[1024];
    u8 *kbuf = want <= sizeof(ksmall) ? ksmall : (u8 *)kmalloc(want);
    if (!kbuf) return -12;
    isize n = sys_pread64(fd, kbuf, want, offset);
    if (n > 0 && copy_to_user(ubuf, kbuf, (usize)n) != 0) {
        if (kbuf != ksmall) kfree(kbuf);
        return -14;
    }
    if (kbuf != ksmall) kfree(kbuf);
    return (i64)n;
}

static i64 sys_pwrite64_user(int fd, u64 ubuf, usize count, u64 offset) {
    if (count == 0) return 0;
    if (!ubuf || ubuf < 0x1000ULL || ubuf + count <= ubuf ||
        ubuf + count > 0x0000800000000000ULL) return -14;
    usize cap = count > SYS_IO_BOUNCE_MAX ? SYS_IO_BOUNCE_MAX : count;
    u8 ksmall[1024];
    u8 *kbuf = cap <= sizeof(ksmall) ? ksmall : (u8 *)kmalloc(cap);
    if (!kbuf) return -12;
    usize done = 0;
    while (done < count) {
        usize want = count - done;
        if (want > cap) want = cap;
        if (copy_from_user(kbuf, ubuf + done, want) != 0) {
            if (kbuf != ksmall) kfree(kbuf);
            return -14;
        }
        isize n = sys_pwrite64(fd, kbuf, want, offset + done);
        if (n <= 0) {
            if (kbuf != ksmall) kfree(kbuf);
            return done > 0 ? (i64)done : (i64)n;
        }
        done += (usize)n;
        if ((usize)n < want) break;
    }
    if (kbuf != ksmall) kfree(kbuf);
    return (i64)done;
}

static void sys_uname_fill(yam_utsname_t *u) {
    memset(u, 0, sizeof(*u));
    strncpy(u->sysname, "YamOS", sizeof(u->sysname) - 1);
    task_t *cur = sched_current();
    yam_ns_get_uts_hostname(cur ? cur->uts_ns_id : 0u, u->nodename, sizeof(u->nodename));
    strncpy(u->release, YAMOS_VERSION, sizeof(u->release) - 1);
    strncpy(u->version, "#1 SMP YamKernel x86_64", sizeof(u->version) - 1);
    strncpy(u->machine, "x86_64", sizeof(u->machine) - 1);
}

static i64 sys_uname_user(u64 ubuf) {
    if (!ubuf) return -14;
    yam_utsname_t u;
    sys_uname_fill(&u);
    strncpy(u.release, YAMOS_VERSION, sizeof(u.release) - 1);
    return copy_to_user(ubuf, &u, sizeof(u));
}

static i64 sys_boot_ctl_user(u32 op, u64 uarg) {
    if (op < YAM_BOOT_OP_STATUS || op > YAM_BOOT_OP_CHECK_BOOT) return -EOPNOTSUPP;
    bool mutating = (op != YAM_BOOT_OP_STATUS);
    if (mutating &&
        !syscall_require_root_cap(YAM_CAP_PROC, YAM_PERM_WRITE, "boot_ctl")) {
        return -EPERM;
    }
    yam_boot_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    if (uarg && copy_from_user(&arg, uarg, sizeof(arg)) != 0) return -14;
    arg.volume[sizeof(arg.volume) - 1] = '\0';
    arg.snap_a[sizeof(arg.snap_a) - 1] = '\0';
    arg.snap_b[sizeof(arg.snap_b) - 1] = '\0';
    arg.version[sizeof(arg.version) - 1] = '\0';
    i64 rc = yam_ab_boot_ctl(op, &arg);
    if (uarg) (void)copy_to_user(uarg, &arg, sizeof(arg));
    if (mutating && rc >= 0) {
        task_t *cur = sched_current();
        audit_log("BOOT_CTL", cur ? cur->id : 0ULL, cur ? cur->uid : 0u, "boot state mutation");
    }
    return rc;
}

/* ---- /dev/fb0 framebuffer control ---- */
extern int devfs_fb_get_geometry(u64 *width, u64 *height, u64 *pitch, u32 *bpp, u64 *size);

static i64 sys_fb_ctl_user(int fd, u32 op, u64 uarg) {
    file_t *f = fd_get(fd);
    if (!f) return -EBADF;
    if (strcmp(f->path, "/dev/fb0") != 0) return -ENOTTY;
    if (op != YAM_FB_OP_QUERY) return -EINVAL;
    if (!uarg) return -EFAULT;
    yam_fb_info_t info;
    memset(&info, 0, sizeof(info));
    u64 w = 0, h = 0, pitch = 0, size = 0;
    u32 bpp = 0;
    int grc = devfs_fb_get_geometry(&w, &h, &pitch, &bpp, &size);
    if (grc < 0) return (i64)grc;
    info.width = w;
    info.height = h;
    info.pitch = pitch;
    info.bpp = bpp;
    info.size = size;
    if (copy_to_user(uarg, &info, sizeof(info)) != 0) return -EFAULT;
    return 0;
}

/* ---- POSIX & Linux compatibility surface ---- */

static i64 sys_bus_dev_ioctl(const char *path, u64 req, u64 uarg) {
    u32 kind = YAM_BUS_I2C;
    if (strcmp(path, "/dev/spi0") == 0) kind = YAM_BUS_SPI;
    else if (strcmp(path, "/dev/gpio0") == 0) kind = YAM_BUS_GPIO;
    if (req == (u64)YAM_BUSIO_INFO) {
        if (!syscall_require_cap(YAM_CAP_MMIO, YAM_PERM_READ, "busio_info")) return -EPERM;
        if (!uarg) return -EFAULT;
        yam_bus_info_t info;
        bus_fill_info(kind, 0, &info);
        if (!info.present) return -ENODEV;
        if (copy_to_user(uarg, &info, sizeof(info)) != 0) return -EFAULT;
        return 0;
    }
    u32 op = 0;
    if (req == (u64)YAM_BUSIO_I2C_XFER && kind == YAM_BUS_I2C) op = YAM_BUS_CTL_I2C_XFER;
    else if (req == (u64)YAM_BUSIO_SPI_XFER && kind == YAM_BUS_SPI) op = YAM_BUS_CTL_SPI_XFER;
    else if (req == (u64)YAM_BUSIO_GPIO_GET && kind == YAM_BUS_GPIO) op = YAM_BUS_CTL_GPIO_GET;
    else if (req == (u64)YAM_BUSIO_GPIO_SET && kind == YAM_BUS_GPIO) op = YAM_BUS_CTL_GPIO_SET;
    if (op == 0) return -ENOTTY;
    if (!syscall_require_root_cap(YAM_CAP_MMIO, YAM_PERM_WRITE, "busio_xfer")) return -EPERM;
    if (!uarg) return -EFAULT;
    yam_bus_arg_t *arg = (yam_bus_arg_t *)kmalloc(sizeof(*arg));
    if (!arg) return -ENOMEM;
    if (copy_from_user(arg, uarg, sizeof(*arg)) != 0) { kfree(arg); return -EFAULT; }
    arg->kind = kind;
    arg->index = 0;
    int rc = bus_do_xfer(arg, op);
    arg->rc = rc == 0 ? 0u : 1u;
    i64 ret = rc == 0 ? 0 : -EIO;
    if (copy_to_user(uarg, arg, sizeof(*arg)) != 0) ret = -EFAULT;
    kfree(arg);
    return ret;
}

static i64 sys_acpi_dev_ioctl(u64 req, u64 uarg) {
    if (req == (u64)YAM_ACPIIO_INFO) {
        if (!syscall_require_cap(YAM_CAP_MMIO, YAM_PERM_READ, "acpiio_info")) return -EPERM;
        if (!uarg) return -EFAULT;
        yam_acpi_info_t out;
        acpi_fill_info(&out);
        if (copy_to_user(uarg, &out, sizeof(out)) != 0) return -EFAULT;
        return 0;
    }
    if (req == (u64)YAM_ACPIIO_THERMAL || req == (u64)YAM_ACPIIO_BATTERY) {
        if (!syscall_require_cap(YAM_CAP_MMIO, YAM_PERM_READ, "acpiio_sensor")) return -EPERM;
        if (!uarg) return -EFAULT;
        yam_acpi_sensor_t *in = (yam_acpi_sensor_t *)kmalloc(sizeof(*in));
        if (!in) return -ENOMEM;
        if (copy_from_user(in, uarg, sizeof(*in)) != 0) { kfree(in); return -EFAULT; }
        acpi_sensor_t s;
        bool ok = (req == (u64)YAM_ACPIIO_THERMAL) ? acpi_get_thermal(in->index, &s)
                                                    : acpi_get_battery(in->index, &s);
        if (!ok) { kfree(in); return -ENODEV; }
        acpi_fill_sensor(&s, in);
        i64 ret = 0;
        if (copy_to_user(uarg, in, sizeof(*in)) != 0) ret = -EFAULT;
        kfree(in);
        return ret;
    }
    if (req == (u64)YAM_ACPIIO_POWER_BUTTON) {
        if (!syscall_require_cap(YAM_CAP_MMIO, YAM_PERM_READ, "acpiio_pwrbtn")) return -EPERM;
        acpi_power_poll();
        return acpi_power_button_pending() ? 1 : 0;
    }
    return -ENOTTY;
}

static i64 sys_ioctl_user(int fd, u64 req, u64 uarg) {
    file_t *f = fd_get_ref(fd);
    if (!f) return -EBADF;
    i64 rc = -ENOTTY;
    if (req == (u64)YAM_FBIO_QUERY) {
        vfs_file_release(f);
        return sys_fb_ctl_user(fd, YAM_FB_OP_QUERY, uarg);
    }
    if (strcmp(f->path, "/dev/i2c0") == 0 || strcmp(f->path, "/dev/spi0") == 0 ||
        strcmp(f->path, "/dev/gpio0") == 0) {
        rc = sys_bus_dev_ioctl(f->path, req, uarg);
        vfs_file_release(f);
        return rc;
    }
    if (strcmp(f->path, "/dev/acpi") == 0) {
        rc = sys_acpi_dev_ioctl(req, uarg);
        vfs_file_release(f);
        return rc;
    }
    if (pty_is_master_file(f) || pty_is_slave_file(f)) {
        switch (req) {
        case YAM_TCGETS: {
            yam_termios_t t;
            rc = pty_get_termios(f, &t);
            if (rc == 0 && copy_to_user(uarg, &t, sizeof(t)) != 0) rc = -EFAULT;
            break;
        }
        case YAM_TCSETS:
        case YAM_TCSETSW:
        case YAM_TCSETSF: {
            yam_termios_t t;
            if (copy_from_user(&t, uarg, sizeof(t)) != 0) { rc = -EFAULT; break; }
            rc = pty_set_termios(f, &t, req == YAM_TCSETSF ? 1 : 0);
            break;
        }
        case YAM_TIOCGWINSZ: {
            yam_winsize_t ws;
            rc = pty_get_winsize(f, &ws);
            if (rc == 0 && copy_to_user(uarg, &ws, sizeof(ws)) != 0) rc = -EFAULT;
            break;
        }
        case YAM_TIOCSWINSZ: {
            yam_winsize_t ws;
            if (copy_from_user(&ws, uarg, sizeof(ws)) != 0) { rc = -EFAULT; break; }
            rc = pty_set_winsize(f, &ws);
            break;
        }
        case YAM_TIOCGPGRP: {
            i32 pgid = 0;
            rc = pty_get_fg_pgrp(f, &pgid);
            if (rc == 0 && copy_to_user(uarg, &pgid, sizeof(pgid)) != 0) rc = -EFAULT;
            break;
        }
        case YAM_TIOCSPGRP: {
            i32 pgid = 0;
            if (copy_from_user(&pgid, uarg, sizeof(pgid)) != 0) { rc = -EFAULT; break; }
            rc = pty_set_fg_pgrp(f, pgid);
            break;
        }
        case YAM_TIOCSCTTY: {
            task_t *cur = sched_current();
            i32 pg = cur ? (i32)(cur->pgid ? cur->pgid : cur->id) : 0;
            rc = pty_set_fg_pgrp(f, pg);
            break;
        }
        case YAM_TIOCNOTTY:
            rc = 0;
            break;
        case YAM_FIONREAD: {
            i32 n = 0;
            rc = pty_readable_bytes(f, &n);
            if (rc == 0 && copy_to_user(uarg, &n, sizeof(n)) != 0) rc = -EFAULT;
            break;
        }
        case YAM_FIONBIO: {
            int nb = 0;
            if (copy_from_user(&nb, uarg, sizeof(nb)) != 0) { rc = -EFAULT; break; }
            if (nb) f->flags |= 0x0800u;
            else f->flags &= ~0x0800u;
            rc = 0;
            break;
        }
        case YAM_FIOCLEX:
            rc = fd_set_flags(fd, 1u) < 0 ? -EBADF : 0;
            break;
        case YAM_FIONCLEX:
            rc = fd_set_flags(fd, 0u) < 0 ? -EBADF : 0;
            break;
        default:
            rc = -ENOTTY;
            break;
        }
    }
    vfs_file_release(f);
    return rc;
}

static i64 sys_pty_ctl_user(u32 op, u64 a1, u64 a2, u64 a3) {
    switch (op) {
    case YAM_PTY_OPEN_MASTER:
        return pty_open_master_fd((u32)a1);
    case YAM_PTY_OPEN_SLAVE:
        return pty_open_slave_fd((u32)a1, (u32)a2);
    case YAM_PTY_GRANT:
        return pty_grant_fd((int)a1);
    case YAM_PTY_UNLOCK:
        return pty_unlock_fd((int)a1);
    case YAM_PTY_PTSNAME: {
        char name[64];
        i64 rc = pty_ptsname_fd((int)a1, name, sizeof(name));
        if (rc < 0) return rc;
        usize n = strlen(name) + 1;
        if (a3 != 0 && n > (usize)a3) return -ERANGE;
        if (copy_to_user(a2, name, n) != 0) return -EFAULT;
        return 0;
    }
    case YAM_PTY_IS_MASTER: {
        file_t *f = fd_get_ref((int)a1);
        if (!f) return -EBADF;
        int r = pty_is_master_file(f);
        vfs_file_release(f);
        return r;
    }
    case YAM_PTY_IS_SLAVE: {
        file_t *f = fd_get_ref((int)a1);
        if (!f) return -EBADF;
        int r = pty_is_slave_file(f);
        vfs_file_release(f);
        return r;
    }
    default:
        return -EINVAL;
    }
}

static i64 sys_inotify_ctl_user(u32 op, u64 a1, u64 a2, u64 a3) {
    switch (op) {
    case YAM_INOTIFY_CTL_INIT:
        return inotify_init1_kernel((u32)a1);
    case YAM_INOTIFY_CTL_ADD_WATCH: {
        char path[256];
        i64 rc = copy_user_str_checked(path, sizeof(path), a2);
        if (rc < 0) return rc;
        return inotify_add_watch_kernel((int)a1, path, (u32)a3);
    }
    case YAM_INOTIFY_CTL_RM_WATCH:
        return inotify_rm_watch_kernel((int)a1, (i32)a2);
    default:
        return -EINVAL;
    }
}

static i64 sys_pidfd_ctl_user(u32 op, u64 a1, u64 a2, u64 a3) {
    switch (op) {
    case YAM_PIDFD_CTL_OPEN:
        return pidfd_open_kernel(a1, (u32)a2);
    case YAM_PIDFD_CTL_SEND_SIGNAL:
        return pidfd_send_signal_kernel((int)a1, (u32)a2, (u32)a3);
    case YAM_PIDFD_CTL_GETPID:
        return pidfd_getpid_kernel((int)a1);
    default:
        return -EINVAL;
    }
}

static i64 sys_personality_user(u32 op, u64 arg) {
    task_t *cur = sched_current();
    if (!cur) return -1;
    if (op == YAM_PERSONALITY_GET) return (i64)cur->personality;
    if (op == YAM_PERSONALITY_SET) {
        u32 old = cur->personality;
        if (arg == 0xFFFFFFFFULL) return (i64)old;
        cur->personality = (arg & YAM_PERSONA_LINUX) ? TASK_PERS_LINUX : TASK_PERS_NATIVE;
        return (i64)old;
    }
    return -EINVAL;
}

static i64 sys_job_ctl_user(u32 op, u64 a1, u64 a2) {
    return sched_job_ctl(op, a1, a2);
}

static i64 sys_keyring_ctl_user(u32 op, u64 a1, u64 a2, u64 a3, u64 a4) {
    task_t *cur = this_cpu()->current;
    u32 uid = cur ? cur->uid : 0u;
    switch (op) {
    case YAM_KEYRING_CTL_VERIFY_ID: {
        if (!a4 || a3 > 4096) return -EINVAL;
        u8 *msg = (u8 *)kmalloc((usize)(a3 ? a3 : 1));
        if (!msg) return -ENOMEM;
        if (a3 && copy_from_user(msg, a2, (usize)a3) != 0) {
            kfree(msg);
            return -EFAULT;
        }
        u8 sig[ED25519_SIG_BYTES];
        if (copy_from_user(sig, a4, sizeof(sig)) != 0) {
            kfree(msg);
            return -EFAULT;
        }
        bool ok = keyring_verify_ed25519_keyid((u32)a1, msg, (usize)a3, sig);
        kfree(msg);
        return ok ? 0 : -1;
    }
    case YAM_KEYRING_CTL_ADD_KEY: {
        if (uid != 0) return -EPERM;
        if (!a2 || !a3) return -EINVAL;
        char name[YAM_KEYRING_KEYNAME_MAX];
        memset(name, 0, sizeof(name));
        i64 crc = copy_user_str_checked(name, sizeof(name), a2);
        if (crc < 0) return crc;
        u8 pub[ED25519_PUBKEY_BYTES];
        if (copy_from_user(pub, a3, sizeof(pub)) != 0) return -EFAULT;
        return (i64)keyring_add_key((u32)a1, name, pub);
    }
    case YAM_KEYRING_CTL_ROTATE: {
        if (uid != 0) return -EPERM;
        if (!a3 || !a4) return -EINVAL;
        char name[YAM_KEYRING_KEYNAME_MAX];
        memset(name, 0, sizeof(name));
        i64 crc = copy_user_str_checked(name, sizeof(name), a3);
        if (crc < 0) return crc;
        u8 pub[ED25519_PUBKEY_BYTES];
        if (copy_from_user(pub, a4, sizeof(pub)) != 0) return -EFAULT;
        return (i64)keyring_rotate_key((u32)a1, (u32)a2, name, pub);
    }
    case YAM_KEYRING_CTL_REVOKE:
        if (uid != 0) return -EPERM;
        return (i64)keyring_revoke_key((u32)a1);
    case YAM_KEYRING_CTL_LIST: {
        if (!a2) return -EINVAL;
        yam_keyring_key_info_t info;
        if (!keyring_key_get((u32)a1, &info)) return -ENOENT;
        yam_keyring_key_desc_t desc;
        memset(&desc, 0, sizeof(desc));
        desc.id = info.id;
        for (u32 i = 0; i < YAM_KEYRING_KEYNAME_MAX && i < sizeof(info.name); i++) {
            desc.name[i] = info.name[i];
            if (!info.name[i]) break;
        }
        memcpy(desc.pubkey, info.pubkey, sizeof(desc.pubkey));
        desc.generation = info.generation;
        desc.active = info.active ? 1u : 0u;
        desc.revoked = info.revoked ? 1u : 0u;
        desc.builtin = info.builtin ? 1u : 0u;
        if (copy_to_user(a2, &desc, sizeof(desc)) != 0) return -EFAULT;
        return 0;
    }
    case YAM_KEYRING_CTL_COUNT:
        return (i64)keyring_key_count();
    case YAM_KEYRING_CTL_GENERATION:
        return (i64)keyring_generation();
    case YAM_KEYRING_CTL_PQC_SELFTEST:
        return (i64)keyring_pqc_self_test();
    case YAM_KEYRING_CTL_DUAL_VERIFY:
        return (i64)keyring_pqc_self_test();
    case YAM_KEYRING_CTL_VOL_SET: {
        if (uid != 0) return -EPERM;
        if (!a1 || !a2) return -EINVAL;
        char vol[YAM_KEYRING_VOLUME_NAME_MAX];
        memset(vol, 0, sizeof(vol));
        i64 crc = copy_user_str_checked(vol, sizeof(vol), a1);
        if (crc < 0) return crc;
        u8 key[32];
        if (copy_from_user(key, a2, sizeof(key)) != 0) return -EFAULT;
        u32 owner = (u32)a3 ? (u32)a3 : uid;
        int rc = keyring_volume_key_set(vol, key, owner);
        volatile u8 *vp = (volatile u8 *)key;
        for (u32 i = 0; i < sizeof(key); i++) vp[i] = 0;
        return (i64)rc;
    }
    case YAM_KEYRING_CTL_VOL_GET: {
        if (!a1 || !a2) return -EINVAL;
        char vol[YAM_KEYRING_VOLUME_NAME_MAX];
        memset(vol, 0, sizeof(vol));
        i64 crc = copy_user_str_checked(vol, sizeof(vol), a1);
        if (crc < 0) return crc;
        u8 key[32];
        int rc = keyring_volume_key_get(vol, uid, key);
        if (rc == 0 && copy_to_user(a2, key, sizeof(key)) != 0) rc = -EFAULT;
        volatile u8 *vp = (volatile u8 *)key;
        for (u32 i = 0; i < sizeof(key); i++) vp[i] = 0;
        return (i64)rc;
    }
    case YAM_KEYRING_CTL_VOL_ZEROIZE: {
        if (!a1) return -EINVAL;
        char vol[YAM_KEYRING_VOLUME_NAME_MAX];
        memset(vol, 0, sizeof(vol));
        i64 crc = copy_user_str_checked(vol, sizeof(vol), a1);
        if (crc < 0) return crc;
        u32 owner = 0;
        if (keyring_volume_key_owner(vol, &owner) != 0) return -ENOENT;
        if (uid != 0 && uid != owner) return -EPERM;
        return (i64)keyring_volume_key_zeroize(vol);
    }
    case YAM_KEYRING_CTL_VOL_STATUS: {
        if (!a1) return -EINVAL;
        char vol[YAM_KEYRING_VOLUME_NAME_MAX];
        memset(vol, 0, sizeof(vol));
        i64 crc = copy_user_str_checked(vol, sizeof(vol), a1);
        if (crc < 0) return crc;
        return keyring_volume_key_present(vol) ? 1 : 0;
    }
    default:
        return -EINVAL;
    }
}

static i64 sys_seccomp_ctl_user(u32 op, u64 a1, u64 a2, u64 a3, u64 a4) {
    switch (op) {
    case YAM_SECCOMP_OP_SET: {
        u32 count = (u32)a2;
        if (count > YAM_SECCOMP_MAX_RULES) return -EINVAL;
        yam_seccomp_rule_t rules[YAM_SECCOMP_MAX_RULES];
        if (count > 0) {
            if (!a1) return -EINVAL;
            if (copy_from_user(rules, a1, (usize)count * sizeof(yam_seccomp_rule_t)) != 0)
                return -EFAULT;
        }
        return (i64)seccomp_set_rules(count ? rules : NULL, count, (u32)a3, (u32)a4);
    }
    case YAM_SECCOMP_OP_GET: {
        yam_seccomp_info_t info;
        seccomp_get_info(&info);
        if (!a1) return -EINVAL;
        if (copy_to_user(a1, &info, sizeof(info)) != 0) return -EFAULT;
        return 0;
    }
    case YAM_SECCOMP_OP_APPLY_PROFILE:
        return (i64)seccomp_apply_profile((u32)a1, (u32)a2);
    case YAM_SECCOMP_OP_SEAL:
        return (i64)seccomp_seal();
    case YAM_SECCOMP_OP_NO_NEW_PRIVS:
        return (i64)seccomp_set_no_new_privs();
    case YAM_SECCOMP_OP_STATS: {
        yam_seccomp_info_t info;
        seccomp_get_info(&info);
        if (!a1) return -EINVAL;
        if (copy_to_user(a1, &info, sizeof(info)) != 0) return -EFAULT;
        return 0;
    }
    default:
        return -EINVAL;
    }
}

/* ---- TPM 2.0 measured boot / attestation ---- */
static i64 sys_tpm_ctl_user(u32 op, u64 a1, u64 a2, u64 a3, u64 a4) {
    (void)a3;
    (void)a4;
    switch (op) {
    case YAM_TPM_CTL_STATUS: {
        if (!a1) return -EINVAL;
        yam_tpm_status_t st;
        tpm2_status(&st);
        if (copy_to_user(a1, &st, sizeof(st)) != 0) return -EFAULT;
        return 0;
    }
    case YAM_TPM_CTL_PCR_READ: {
        if (!a2) return -EINVAL;
        u32 idx = (u32)a1;
        if (idx >= YAM_TPM_MAX_PCRS) return -EINVAL;
        yam_tpm_pcr_t p;
        memset(&p, 0, sizeof(p));
        p.index = idx;
        int rc = tpm2_pcr_read(idx, p.digest);
        if (rc != 0) return (i64)rc;
        if (copy_to_user(a2, &p, sizeof(p)) != 0) return -EFAULT;
        return 0;
    }
    case YAM_TPM_CTL_QUOTE: {
        if (!a1 || !a2) return -EINVAL;
        u8 nonce[YAM_TPM_QUOTE_NONCE_BYTES];
        if (copy_from_user(nonce, a1, sizeof(nonce)) != 0) return -EFAULT;
        yam_tpm_quote_t q;
        int rc = tpm2_quote(nonce, &q);
        if (rc == 0 && copy_to_user(a2, &q, sizeof(q)) != 0) rc = -EFAULT;
        return (i64)rc;
    }
    case YAM_TPM_CTL_EVENT_LOG: {
        if (!a2) return -EINVAL;
        yam_tpm_event_t ev;
        if (!tpm2_event_get((u32)a1, &ev)) return -ENOENT;
        if (copy_to_user(a2, &ev, sizeof(ev)) != 0) return -EFAULT;
        return 0;
    }
    case YAM_TPM_CTL_ATTEST_VERIFY: {
        if (!a1) return -EINVAL;
        yam_tpm_quote_t q;
        if (copy_from_user(&q, a1, sizeof(q)) != 0) return -EFAULT;
        return (i64)tpm2_attest_verify(&q);
    }
    case YAM_TPM_CTL_SELFTEST:
        return tpm2_present() ? 0 : -ENODEV;
    case YAM_TPM_CTL_EK_INFO: {
        u8 ekh[32], akp[32];
        u32 mask = 0;
        tpm2_ek_info(ekh, akp, &mask);
        if (a1 && copy_to_user(a1, ekh, 32) != 0) return -EFAULT;
        if (a2 && copy_to_user(a2, akp, 32) != 0) return -EFAULT;
        return (i64)mask;
    }
    case YAM_TPM_CTL_PCR_SEAL: {
        if (!a2 || !a3) return -EINVAL;
        u8 k[32], blob[YAM_TPM_SEALED_KEY_BYTES];
        if (copy_from_user(k, a2, 32) != 0) return -EFAULT;
        int rc = tpm2_pcr_seal_key((u32)a1, k, blob);
        volatile u8 *vp = (volatile u8 *)k;
        for (int i = 0; i < 32; i++) vp[i] = 0;
        if (rc == 0 && copy_to_user(a3, blob, sizeof(blob)) != 0) rc = -EFAULT;
        return (i64)rc;
    }
    case YAM_TPM_CTL_PCR_UNSEAL: {
        if (!a1 || !a2) return -EINVAL;
        u8 blob[YAM_TPM_SEALED_KEY_BYTES], k[32];
        if (copy_from_user(blob, a1, sizeof(blob)) != 0) return -EFAULT;
        int rc = tpm2_pcr_unseal_key(blob, k);
        if (rc == 0 && copy_to_user(a2, k, 32) != 0) rc = -EFAULT;
        volatile u8 *vp = (volatile u8 *)k;
        for (int i = 0; i < 32; i++) vp[i] = 0;
        return (i64)rc;
    }
    default:
        return -EINVAL;
    }
}

/* ---- YamOS — VMware guest agent control plane (SYS_GUEST_CTL) ----
 * yamguestd is confined to YAM_PROFILE_GUEST (VFS+IPC, no NET, no MMIO) and
 * YAM_SECCOMP_PROFILE_GUEST. This is the only hardware-facing surface it has;
 * every operation is bounded and audited. MOCK ops additionally require
 * YAM_CAP_PROC write, which the guest profile does not hold. */
static i64 sys_guest_ctl_user(u32 op, u64 uarg) {
    if (!syscall_require_root_cap(YAM_CAP_IPC, YAM_PERM_WRITE, "guest_ctl")) return -EPERM;
    if (op < YAM_GUEST_OP_PROBE || op > YAM_GUEST_OP_MOCK) return -EOPNOTSUPP;
    if (op == YAM_GUEST_OP_MOCK &&
        (!vmware_backdoor_mock_allowed() ||
         !syscall_require_root_cap(YAM_CAP_PROC, YAM_PERM_WRITE, "guest_mock"))) return -EPERM;

    task_t *cur = this_cpu()->current;
    u64 pid = cur ? cur->id : 0ULL;
    u32 uid = cur ? cur->uid : 0u;

    if (op == YAM_GUEST_OP_PROBE) {
        vmware_backdoor_info_t info;
        vmware_backdoor_info(&info);
        if (!info.present) return -ENODEV;
        return (i64)info.version;
    }
    if (op == YAM_GUEST_OP_HOST_REQ) {
        acpi_power_poll();
        u32 req = 0;
        if (acpi_power_button_pending()) {
            acpi_power_button_clear();
            req |= 1u; /* shutdown */
        }
        return (i64)req;
    }
    if (!uarg) return -EINVAL;

    yam_guest_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    if (copy_from_user(&arg, uarg, sizeof(arg)) != 0) return -EFAULT;
    arg.key[sizeof(arg.key) - 1] = 0;
    arg.value[sizeof(arg.value) - 1] = 0;

    i64 rc = 0;
    switch (op) {
    case YAM_GUEST_OP_INFO_GET: {
        char out[YAM_GUEST_VAL_MAX];
        int r = vmware_backdoor_info_get(arg.key, out, sizeof(out));
        if (r == 0) {
            strncpy(arg.value, out, sizeof(arg.value) - 1);
            arg.value[sizeof(arg.value) - 1] = 0;
        }
        rc = (i64)r;
        break;
    }
    case YAM_GUEST_OP_INFO_SET: {
        rc = (i64)vmware_backdoor_info_set(arg.key, arg.value);
        if (rc == 0) {
            char msg[160];
            ksnprintf(msg, sizeof(msg), "key=%s value=%s", arg.key, arg.value);
            audit_log("GUESTINFO_SET", pid, uid, msg);
        }
        break;
    }
    case YAM_GUEST_OP_HOST_TIME: {
        u64 sec = 0;
        u32 usec = 0;
        int r = vmware_backdoor_host_time(&sec, &usec);
        if (r == 0) {
            arg.aux = sec;
            arg.result = (i64)usec;
        }
        rc = (i64)r;
        break;
    }
    case YAM_GUEST_OP_CLOCK_SET: {
        if (arg.aux < 1700000000ULL) { rc = -EINVAL; break; }
        clock_realtime_set_epoch(arg.aux);
        audit_log("GUEST_TIMESYNC", pid, uid, "clock stepped from host time");
        rc = 0;
        break;
    }
    case YAM_GUEST_OP_POWER: {
        u32 action = (u32)arg.aux;
        if (action != YAM_GUEST_POWER_SHUTDOWN && action != YAM_GUEST_POWER_REBOOT) {
            rc = -EINVAL;
            break;
        }
        const char *act = (action == YAM_GUEST_POWER_SHUTDOWN) ? "shutdown" : "reboot";
        char msg[64];
        ksnprintf(msg, sizeof(msg), "action=%s", act);
        audit_log("GUEST_POWER", pid, uid, msg);
        kprintf_color(0xFFFFDD00, "[VMWARE] host power request: %s (clean)\n", act);
        (void)yam_service_shutdown_all();
        if (action == YAM_GUEST_POWER_SHUTDOWN) {
            if (power_acpi_s5()) {
                for (;;) __asm__ volatile("cli; hlt");
            }
            rc = -EIO;
        } else {
            kprintf_color(0xFF00DDFF, "[POWER] clean reset (guest request)\n");
            power_clean_reset();
            for (;;) __asm__ volatile("cli; hlt");
        }
        break;
    }
    case YAM_GUEST_OP_MOCK: {
        u32 sub = (u32)arg.aux;
        switch (sub) {
        case YAM_GUEST_MOCK_ENABLE:
            vmware_backdoor_mock_enable(arg.result != 0);
            kprintf("[VMWARE] mock host %s (verify-vmware test harness)\n",
                    arg.result != 0 ? "enabled" : "disabled");
            rc = 0;
            break;
        case YAM_GUEST_MOCK_RESET:
            vmware_backdoor_mock_reset();
            rc = 0;
            break;
        case YAM_GUEST_MOCK_SET_INFO:
            rc = (i64)vmware_backdoor_mock_set_info(arg.key, arg.value);
            break;
        case YAM_GUEST_MOCK_SET_TIME:
            vmware_backdoor_mock_set_time(arg.result > 0 ? (u64)arg.result : 0);
            rc = 0;
            break;
        case YAM_GUEST_MOCK_DUMP:
            rc = (i64)vmware_backdoor_mock_dump(arg.value, sizeof(arg.value));
            break;
        default:
            rc = -EOPNOTSUPP;
            break;
        }
        break;
    }
    default:
        rc = -EOPNOTSUPP;
        break;
    }
    if (copy_to_user(uarg, &arg, sizeof(arg)) != 0) return -EFAULT;
    return rc;
}

/* ---- Dispatch ---- */
static i64 syscall_dispatch_inner(syscall_frame_t *frame, u64 nr, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5, u64 a6) {
    switch (nr) {
    case SYS_WRITE:    return sys_write_serial(a1, a2, a3);
    case SYS_EXIT:     return sys_exit(a1);
    case SYS_GETPID:   return sys_getpid();
    case SYS_YIELD:    return sys_yield();
    case SYS_SLEEPMS:  return sys_sleepms(a1);
    case SYS_OPEN:     return sys_open_user(a1, (u32)a2);
    case SYS_CLOSE:    return sys_close((int)a1);
    case SYS_READ:     return sys_read_user((int)a1, a2, (usize)a3);
    case SYS_WRITE_FD: return sys_write_user((int)a1, a2, (usize)a3);
    case SYS_MMAP:     return (i64)(u64)sys_mmap((void *)a1, (usize)a2, (u32)a3, (u32)a4, (int)a5, (usize)a6);
    case SYS_MUNMAP:   return sys_munmap((void *)a1, (usize)a2);
    case SYS_PIPE:     return sys_pipe_user(a1);
    case SYS_POLL:     return sys_poll((pollfd_t *)a1, (u32)a2, (i64)a3);

    /* v0.3.0 process management */
    case SYS_FORK:          return sys_fork((u64)frame);
    case SYS_WAITPID:       return sys_waitpid_user((i64)a1, a2, (u32)a3);
    case SYS_BRK:           return (i64)sys_brk(a1);
    case SYS_MPROTECT:      return sys_mprotect((void *)a1, (usize)a2, (u32)a3);
    case SYS_CLOCK_GETTIME: return sys_clock_gettime((int)a1, a2);
    case SYS_GETRUSAGE:     return sys_getrusage(a1);
    case SYS_GETPPID:       return sys_getppid();
    case SYS_DUP:           return sys_dup((int)a1);
    case SYS_DUP2:          return sys_dup2((int)a1, (int)a2);
    case SYS_KILL:          return sys_kill(a1, (u32)a2);
    case SYS_SCHED_SETAFFINITY: return sys_sched_setaffinity(a1);
    case SYS_SCHED_GETAFFINITY: return sys_sched_getaffinity();
    case SYS_SCHED_INFO:        return sys_sched_info(a1);
    case SYS_FUTEX:         return sys_futex((u32 *)a1, (int)a2, (u32)a3, a4, (u32 *)a5, (u32)a6);
    case SYS_CLIPBOARD_SET: return sys_clipboard_set(a1, (u32)a2);
    case SYS_CLIPBOARD_GET: return sys_clipboard_get(a1, (u32)a2);
    case SYS_INSTALLER_STATUS:  return sys_installer_status(a1, a2);
    case SYS_INSTALLER_REQUEST: return sys_installer_request(a1, a2);
    case SYS_OS_INFO:           return sys_os_info(a1);
    case SYS_APP_REGISTER:      return sys_app_register(a1);
    case SYS_APP_QUERY:         return sys_app_query((u32)a1, a2);
    case SYS_SOCKET:            return sys_socket_user((int)a1, (int)a2, (int)a3);
    case SYS_BIND:              return sys_bind_user((int)a1, a2, (u32)a3);
    case SYS_CONNECT:           return sys_connect_user((int)a1, a2, (u32)a3);
    case SYS_LISTEN:            return sys_listen_user((int)a1, (int)a2);
    case SYS_ACCEPT:            return sys_accept_user((int)a1, a2, a3);
    case SYS_SENDTO:            return sys_sendto_user((int)a1, a2, (usize)a3, (int)a4, a5, (u32)a6);
    case SYS_RECVFROM:          return sys_recvfrom_user((int)a1, a2, (usize)a3, (int)a4, a5, a6);
    case SYS_SPAWN:             return sys_spawn_user(a1, a2, a3);
    case SYS_EXECVE:            return sys_execve_user(a1, a2, a3);
    case SYS_STAT:              return sys_stat_user(a1, a2);
    case SYS_FSTAT:             return sys_fstat_user((int)a1, a2);
    case SYS_FTRUNCATE:         return sys_ftruncate((int)a1, (isize)a2);
    case SYS_RENAME:            return sys_rename_user(a1, a2);
    case SYS_OPENAT:            return sys_openat_user((int)a1, a2, (u32)a3);
    case SYS_FSTATAT:           return sys_fstatat_user((int)a1, a2, a3, (int)a4);
    case SYS_MKDIRAT:           return sys_mkdirat_user((int)a1, a2, (u32)a3);
    case SYS_UNLINKAT:          return sys_unlinkat_user((int)a1, a2, (int)a3);
    case SYS_RENAMEAT:          return sys_renameat_user((int)a1, a2, (int)a3, a4);
    /* Non-blocking I/O */
    case SYS_SELECT:            return sys_select_user((int)a1, a2, a3, (i64)a4);
    case SYS_FCNTL:             return sys_fcntl_user((int)a1, (int)a2, a3);

    /* Wayland */
    case SYS_LSEEK:             return sys_lseek((int)a1, (isize)a2, (int)a3);
    case SYS_MKDIR:             return sys_mkdir_user(a1, (u32)a2);
    case SYS_UNLINK:            return sys_unlink_user(a1);
    case SYS_READDIR:           return sys_readdir_user(a1, (u32)a2, a3);
    case SYS_CHDIR:             return sys_chdir_user(a1);
    case SYS_GETCWD:            return sys_getcwd_user(a1, (usize)a2);

    /* Drivers */
    case SYS_IOPORT_READ:     return sys_ioport_read((u16)a1, (u8)a2);
    case SYS_IOPORT_WRITE:    return sys_ioport_write((u16)a1, (u8)a2, a3);
    case SYS_PCI_CONFIG_READ: return sys_pci_config_read((u8)a1, (u8)a2, (u8)a3, (u8)a4, (u8)a5);
    case SYS_MAP_MMIO:        return sys_map_mmio(a1, a2, a3);

    /* YamGraph IPC */
    case SYS_CHANNEL_SEND:    return sys_channel_send((u32)a1, (u32)a2, a3, (u32)a4);
    case SYS_CHANNEL_RECV:    return sys_channel_recv((u32)a1, a2);
    case SYS_CHANNEL_LOOKUP:  return sys_channel_lookup(a1);
    case SYS_CHANNEL_CREATE:  return sys_channel_create(a1, (u32)a2);

    /* Threads & Signals */
    case SYS_THREAD_CREATE:   return sys_thread_create(a1, a2, a3, a4);
    case SYS_THREAD_EXIT:     return sys_thread_exit(a1);
    case SYS_SIGACTION:       return sys_sigaction((int)a1, a2, a3);
    case SYS_SIGPROCMASK:     return sys_sigprocmask((int)a1, a2, a3);
    case SYS_SIGRETURN:       return sys_sigreturn(frame);
    case SYS_EXIT_GROUP:      return sys_exit_group_user(a1);
    case SYS_SET_ROBUST_LIST: return sys_set_robust_list_user(a1, (usize)a2);
    case SYS_SIGALTSTACK:     return sys_sigaltstack_user(a1, a2);
    case SYS_GETRLIMIT:       return sys_getrlimit_user((int)a1, a2);
    case SYS_SETRLIMIT:       return sys_setrlimit_user((int)a1, a2);
    case SYS_ARCH_PRCTL:      return sys_arch_prctl((int)a1, a2);
    case SYS_KEYRING_VERIFY:  return sys_keyring_verify(a1, (usize)a2, a3, a4, (u32)a5);
    case SYS_JIT_CAP:         return sys_jit_cap(a1);
    case SYS_MEM_INFO:        return sys_mem_info_user(a1);
    case SYS_MEM_RECLAIM:     return sys_mem_reclaim_user(a1, a2);
    case SYS_MADVISE:         return sys_madvise((void *)a1, (usize)a2, (u32)a3);
    case SYS_CGROUP_CTL:      return sys_cgroup_ctl_user(a1, a2, a3);
    case SYS_MEM_PRESSURE:    return sys_mem_pressure_user(a1, a2, a3);
    case SYS_SYMLINK:         return sys_symlink_user(a1, a2);
    case SYS_READLINK:        return sys_readlink_user(a1, a2, (usize)a3);
    case SYS_LINK:            return sys_link_user(a1, a2);
    case SYS_CHMOD:           return sys_chmod_user(a1, (u32)a2);
    case SYS_CHOWN:           return sys_chown_user(a1, (u32)a2, (u32)a3);
    case SYS_FSYNC:           return sys_fsync((int)a1);
    case SYS_FDATASYNC:       return sys_fdatasync((int)a1);
    case SYS_FLOCK:           return sys_flock((int)a1, (int)a2);
    case SYS_LSTAT:           return sys_lstat_user(a1, a2);
    case SYS_SETXATTR:        return sys_setxattr_user(a1, a2, a3, (usize)a4, (int)a5);
    case SYS_GETXATTR:        return sys_getxattr_user(a1, a2, a3, (usize)a4);
    case SYS_LISTXATTR:       return sys_listxattr_user(a1, a2, (usize)a3);
    case SYS_REMOVEXATTR:     return sys_removexattr_user(a1, a2);
    case SYS_YAMFS_CTL:       return sys_yamfs_ctl_user((u32)a1, a2, a3, (usize)a4);
    case SYS_INSTALLER_CTL:   return sys_installer_ctl_user((u32)a1, a2, a3, (usize)a4);
    case SYS_SETSOCKOPT:      return sys_setsockopt_user((int)a1, (int)a2, (int)a3, a4, (u32)a5);
    case SYS_GETSOCKOPT:      return sys_getsockopt_user((int)a1, (int)a2, (int)a3, a4, a5);
    case SYS_SHUTDOWN:        return sys_shutdown_user((int)a1, (int)a2);
    case SYS_GETSOCKNAME:     return sys_getsockname_user((int)a1, a2, a3);
    case SYS_GETPEERNAME:     return sys_getpeername_user((int)a1, a2, a3);
    case SYS_ACCEPT4:         return sys_accept4_user((int)a1, a2, a3, (int)a4);
    case SYS_EPOLL_CREATE1:   return sys_epoll_create1((int)a1);
    case SYS_EPOLL_CTL:       return sys_epoll_ctl((int)a1, (int)a2, (int)a3, (const epoll_event_t *)a4);
    case SYS_EPOLL_WAIT:      return sys_epoll_wait((int)a1, (epoll_event_t *)a2, (int)a3, (int)a4);
    case SYS_YAMRING_SETUP:   return sys_yamring_setup((u32)a1, a2);
    case SYS_YAMRING_ENTER:   return sys_yamring_enter((int)a1, (u32)a2, (u32)a3, (u32)a4);
    case SYS_YAMRING_CTL:     return sys_yamring_ctl((int)a1, (u32)a2, a3, (u32)a4);
    case SYS_SENDFILE:        return sys_sendfile((int)a1, (int)a2, a3, (usize)a4);
    case SYS_NET_CTL:         return sys_net_ctl_user((u32)a1, a2);
    case SYS_METRICS_CTL:     return sys_metrics_ctl_user((u32)a1, a2);
    case SYS_YFW_CTL:         return sys_yfw_ctl_gated((u32)a1, a2, a3, (usize)a4);
    case SYS_CAP_CTL:         return sys_cap_ctl_user((u32)a1, a2, a3, a4);
    case SYS_GETUID:          return sys_getuid_user();
    case SYS_SETUID:          return sys_setuid_user((u32)a1, (u32)a2);
    case SYS_AUDIT_LOG:       return sys_audit_log_user((u32)a1, a2, a3);
    case SYS_SOCKETPAIR:      return sys_socketpair_user((int)a1, (int)a2, (int)a3, a4);
    case SYS_SENDMSG:         return sys_sendmsg_user((int)a1, a2, (int)a3);
    case SYS_RECVMSG:         return sys_recvmsg_user((int)a1, a2, (int)a3);
    case SYS_SHM_CTL:         return sys_shm_ctl_user((u32)a1, a2, a3, a4);
    case SYS_NS_CTL:          return sys_ns_ctl_user((u32)a1, a2);
    case SYS_PREAD64:         return sys_pread64_user((int)a1, a2, (usize)a3, a4);
    case SYS_PWRITE64:        return sys_pwrite64_user((int)a1, a2, (usize)a3, a4);
    case SYS_MSYNC:           return sys_msync((void *)a1, (usize)a2, (int)a3);
    case SYS_UNAME:           return sys_uname_user(a1);
    case SYS_BOOT_CTL:        return sys_boot_ctl_user((u32)a1, a2);
    case SYS_FB_CTL:          return sys_fb_ctl_user((int)a1, (u32)a2, a3);
    case SYS_IOCTL:           return sys_ioctl_user((int)a1, a2, a3);
    case SYS_PTY_CTL:         return sys_pty_ctl_user((u32)a1, a2, a3, a4);
    case SYS_INOTIFY_CTL:     return sys_inotify_ctl_user((u32)a1, a2, a3, a4);
    case SYS_PIDFD_CTL:       return sys_pidfd_ctl_user((u32)a1, a2, a3, a4);
    case SYS_PERSONALITY:     return sys_personality_user((u32)a1, a2);
    case SYS_JOB_CTL:         return sys_job_ctl_user((u32)a1, a2, a3);
    case SYS_SECCOMP_CTL:     return sys_seccomp_ctl_user((u32)a1, a2, a3, a4, a5);
    case SYS_KEYRING_CTL:     return sys_keyring_ctl_user((u32)a1, a2, a3, a4, a5);
    case SYS_TPM_CTL:         return sys_tpm_ctl_user((u32)a1, a2, a3, a4, a5);
    case SYS_SWAP_CTL:        return sys_swap_ctl_user((u32)a1, a2, a3, a4);
    case SYS_BUS_CTL:         return sys_bus_ctl_user((u32)a1, a2, a3, a4);
    case SYS_ACPI_CTL:        return sys_acpi_ctl_user((u32)a1, a2, a3, a4);
    case SYS_EXT4_CTL:        return sys_ext4_ctl_user((u32)a1, a2, a3, a4);
    case SYS_GUEST_CTL:       return sys_guest_ctl_user((u32)a1, a2);
    case SYS_CLOCK_SETTIME:   return sys_clock_settime_user((int)a1, a2, (u32)a3);
    case SYS_STATVFS:         return sys_statvfs_user(a1, a2);
    case SYS_UTIMENSAT:       return sys_utimensat_user((int)a1, a2, a3, (int)a4);
    case SYS_MKFIFO:          return sys_mkfifo_user(a1, (u32)a2);
    case SYS_WAITID:          return sys_waitid_user((int)a1, a2, a3, (u32)a4);
    case SYS_COPY_FILE_RANGE: return sys_copy_file_range((int)a1, a2, (int)a3, a4, (usize)a5, (u32)a6);
    case SYS_SPLICE:          return sys_splice((int)a1, a2, (int)a3, a4, (usize)a5, (u32)a6);

    /* Deliberately unsupported / retired syscall numbers (contract: -ENOSYS) */
    case SYS_IRQ_SUBSCRIBE:
    case SYS_TOUCH_CALIBRATE:
    case SYS_TOUCH_GET_SLOTS:
    case SYS_GESTURE_CONFIG:
        return -ENOSYS;

    default:
        return -ENOSYS;
    }
}

/* ---- opt-in Linux x86_64 ABI personality ---- */
#ifndef ABI_PERSONALITY_LINUX
#define ABI_PERSONALITY_LINUX 1
#endif

#if ABI_PERSONALITY_LINUX
typedef struct {
    u64 st_dev;
    u64 st_ino;
    u64 st_nlink;
    u32 st_mode;
    u32 st_uid;
    u32 st_gid;
    u32 __pad0;
    u64 st_rdev;
    i64 st_size;
    i64 st_blksize;
    i64 st_blocks;
    i64 st_atime;
    i64 st_atime_nsec;
    i64 st_mtime;
    i64 st_mtime_nsec;
    i64 st_ctime;
    i64 st_ctime_nsec;
    i64 __unused[3];
} linux_stat64_t;

typedef struct {
    char sysname[65];
    char nodename[65];
    char release[65];
    char version[65];
    char machine[65];
    char domainname[65];
} linux_utsname_t;

typedef struct {
    u64 handler;
    u64 flags;
    u64 restorer;
    u64 mask;
} linux_sigaction_t;

typedef struct {
    u64 base;
    u64 len;
} linux_iovec_t;

static u32 linux_open_flags_to_yam(u32 f) {
    u32 out = f & 3u;
    if (f & 0x00040u) out |= 0x00040u; /* O_CREAT */
    if (f & 0x00080u) out |= 0x00080u; /* O_EXCL */
    if (f & 0x00200u) out |= 0x00200u; /* O_TRUNC */
    if (f & 0x00400u) out |= 0x00400u; /* O_APPEND */
    if (f & 0x00800u) out |= 0x00800u; /* O_NONBLOCK */
    if (f & 0x04000u) out |= 0x04000u; /* O_DIRECT */
    if (f & 0x10000u) out |= 0x02000u; /* O_DIRECTORY */
    if (f & 0x20000u) out |= 0x01000u; /* O_NOFOLLOW */
    if (f & 0x80000u) out |= 0x08000u; /* O_CLOEXEC */
    return out;
}

static i64 linux_stat_to_user(u64 uout, const yam_stat_t *st) {
    if (!uout) return -EFAULT;
    linux_stat64_t ls;
    memset(&ls, 0, sizeof(ls));
    ls.st_dev = st->dev;
    ls.st_ino = st->ino;
    ls.st_nlink = st->nlink ? st->nlink : 1u;
    ls.st_mode = st->mode;
    ls.st_uid = st->uid;
    ls.st_gid = st->gid;
    ls.st_rdev = st->rdev;
    ls.st_size = st->size;
    ls.st_blksize = st->blksize ? st->blksize : 4096;
    ls.st_blocks = st->blocks ? st->blocks : ((st->size + 511) / 512);
    ls.st_atime = st->atime;
    ls.st_mtime = st->mtime;
    ls.st_ctime = st->ctime;
    return copy_to_user(uout, &ls, sizeof(ls)) == 0 ? 0 : -EFAULT;
}

static i64 linux_sys_stat(u64 upath, u64 uout) {
    char path[256];
    yam_stat_t st;
    i64 rc = copy_user_str_checked(path, sizeof(path), upath);
    if (rc < 0) return rc;
    if (!path[0] || sys_stat(path, &st) < 0) return -ENOENT;
    return linux_stat_to_user(uout, &st);
}

static i64 linux_sys_fstat(int fd, u64 uout) {
    yam_stat_t st;
    if (sys_fstat(fd, &st) < 0) return -EBADF;
    return linux_stat_to_user(uout, &st);
}

static i64 linux_sys_lstat(u64 upath, u64 uout) {
    char path[256];
    yam_stat_t st;
    i64 rc = copy_user_str_checked(path, sizeof(path), upath);
    if (rc < 0) return rc;
    if (!path[0] || sys_lstat(path, &st) < 0) return -ENOENT;
    return linux_stat_to_user(uout, &st);
}

static i64 linux_sys_newfstatat(int dirfd, u64 upath, u64 uout, int flags) {
    char path[256];
    i64 rc = resolve_at_path(dirfd, upath, path, sizeof(path));
    if (rc < 0) return rc;
    yam_stat_t st;
    int s = (flags & 0x100) ? sys_lstat(path, &st) : sys_stat(path, &st);
    if (s < 0) return -ENOENT;
    return linux_stat_to_user(uout, &st);
}

static i64 linux_sys_open(u64 upath, u32 flags) {
    char path[256];
    i64 rc = copy_user_str_checked(path, sizeof(path), upath);
    if (rc < 0) return rc;
    return sys_open(path, linux_open_flags_to_yam(flags));
}

static i64 linux_sys_openat(int dirfd, u64 upath, u32 flags) {
    char path[256];
    i64 rc = resolve_at_path(dirfd, upath, path, sizeof(path));
    if (rc < 0) return rc;
    return sys_open(path, linux_open_flags_to_yam(flags));
}

static i64 linux_sys_uname(u64 ubuf) {
    yam_utsname_t u;
    sys_uname_fill(&u);
    linux_utsname_t lu;
    memset(&lu, 0, sizeof(lu));
    strncpy(lu.sysname, "Linux", sizeof(lu.sysname) - 1);
    strncpy(lu.nodename, u.nodename, sizeof(lu.nodename) - 1);
    strncpy(lu.release, u.release, sizeof(lu.release) - 1);
    strncpy(lu.version, u.version, sizeof(lu.version) - 1);
    strncpy(lu.machine, u.machine, sizeof(lu.machine) - 1);
    strncpy(lu.domainname, "(none)", sizeof(lu.domainname) - 1);
    return copy_to_user(ubuf, &lu, sizeof(lu)) == 0 ? 0 : -EFAULT;
}

static i64 linux_sys_sigaction(int sig, u64 uact, u64 uoldact) {
    if (sig < 1 || sig >= 32) return -EINVAL;
    if (sig == 9 || sig == 17) return -EINVAL;
    task_t *t = this_cpu()->current;
    if (!t) return -1;
    if (uoldact) {
        linux_sigaction_t old;
        memset(&old, 0, sizeof(old));
        yam_sigaction_t *a = &t->sig_actions[sig];
        old.handler = a->sa_handler ? a->sa_handler : (u64)t->sig_handlers[sig];
        old.flags = a->sa_flags;
        old.restorer = a->sa_restorer;
        old.mask = t->sig_mask;
        if (copy_to_user(uoldact, &old, sizeof(old)) != 0) return -EFAULT;
    }
    if (uact) {
        linux_sigaction_t la;
        if (copy_from_user(&la, uact, sizeof(la)) != 0) return -EFAULT;
        yam_sigaction_t act;
        memset(&act, 0, sizeof(act));
        act.sa_handler = la.handler;
        act.sa_flags = (u32)la.flags;
        act.sa_mask = la.mask;
        act.sa_restorer = la.restorer;
        t->sig_actions[sig] = act;
        t->sig_handlers[sig] = (la.handler <= 1) ? NULL : (void *)la.handler;
    }
    return 0;
}

static i64 linux_sys_readv(int fd, u64 uiov, int iovcnt) {
    if (iovcnt < 0 || iovcnt > 16) return -EINVAL;
    linux_iovec_t iov[16];
    if (iovcnt > 0) {
        if (copy_from_user(iov, uiov, (usize)iovcnt * sizeof(linux_iovec_t)) != 0) return -EFAULT;
    }
    i64 total = 0;
    for (int i = 0; i < iovcnt; i++) {
        if (iov[i].len == 0) continue;
        i64 r = sys_read_user(fd, iov[i].base, (usize)iov[i].len);
        if (r < 0) return total > 0 ? total : r;
        total += r;
        if ((usize)r < (usize)iov[i].len) break;
    }
    return total;
}

static i64 linux_sys_writev(int fd, u64 uiov, int iovcnt) {
    if (iovcnt < 0 || iovcnt > 16) return -EINVAL;
    linux_iovec_t iov[16];
    if (iovcnt > 0) {
        if (copy_from_user(iov, uiov, (usize)iovcnt * sizeof(linux_iovec_t)) != 0) return -EFAULT;
    }
    i64 total = 0;
    for (int i = 0; i < iovcnt; i++) {
        if (iov[i].len == 0) continue;
        i64 r = sys_write_user(fd, iov[i].base, (usize)iov[i].len);
        if (r < 0) return total > 0 ? total : r;
        total += r;
        if ((usize)r < (usize)iov[i].len) break;
    }
    return total;
}

static i64 linux_sys_getrandom(u64 ubuf, usize len, u32 flags) {
    (void)flags;
    if (!ubuf) return -EFAULT;
    if (len == 0) return 0;
    int fd = sys_open("/dev/urandom", 0);
    if (fd < 0) return -ENOSYS;
    u8 kbuf[256];
    usize done = 0;
    while (done < len) {
        usize chunk = len - done;
        if (chunk > sizeof(kbuf)) chunk = sizeof(kbuf);
        isize r = sys_read(fd, kbuf, chunk);
        if (r <= 0) break;
        if (copy_to_user(ubuf + done, kbuf, (usize)r) != 0) {
            sys_close(fd);
            return -EFAULT;
        }
        done += (usize)r;
    }
    sys_close(fd);
    return done > 0 ? (i64)done : -EIO;
}

static i64 linux_sys_select(int nfds, u64 rfds, u64 wfds, u64 utv) {
    i64 timeout_ms = -1;
    if (utv) {
        struct { i64 sec; i64 usec; } tv;
        if (copy_from_user(&tv, utv, sizeof(tv)) != 0) return -EFAULT;
        timeout_ms = tv.sec * 1000 + tv.usec / 1000;
        if (timeout_ms < 0) timeout_ms = 0;
    }
    return sys_select_user(nfds, rfds, wfds, timeout_ms);
}

static i64 linux_sys_nanosleep(u64 ureq) {
    struct { i64 sec; i64 nsec; } req;
    if (!ureq || copy_from_user(&req, ureq, sizeof(req)) != 0) return -EFAULT;
    u64 ms = (u64)req.sec * 1000ULL + (u64)(req.nsec / 1000000);
    if (ms == 0 && req.nsec > 0) ms = 1;
    if (ms > 0) syscall_dispatch_inner(NULL, SYS_SLEEPMS, ms, 0, 0, 0, 0, 0);
    return 0;
}

static i64 linux_sys_fcntl(int fd, int cmd, u64 arg) {
    if (cmd == 0 || cmd == 1030) {
        i64 nfd = syscall_dispatch_inner(NULL, SYS_DUP, (u64)fd, 0, 0, 0, 0, 0);
        if (nfd >= 0 && cmd == 1030) {
            (void)syscall_dispatch_inner(NULL, SYS_FCNTL, (u64)nfd, 2, 1, 0, 0, 0);
        }
        return nfd;
    }
    return syscall_dispatch_inner(NULL, SYS_FCNTL, (u64)fd, (u64)cmd, arg, 0, 0, 0);
}

static i64 linux_sys_pipe2(u64 upipe, u32 flags) {
    i64 rc = syscall_dispatch_inner(NULL, SYS_PIPE, upipe, 0, 0, 0, 0, 0);
    if (rc < 0) return rc;
    if (flags & 0x80000u) {
        int fds[2];
        if (copy_from_user(fds, upipe, sizeof(fds)) == 0) {
            for (int i = 0; i < 2; i++) {
                (void)syscall_dispatch_inner(NULL, SYS_FCNTL, (u64)fds[i], 2, 1, 0, 0, 0);
            }
        }
    }
    return rc;
}

static i64 linux_sys_getaffinity(u64 umask, u64 usize_mask) {
    u64 m = syscall_dispatch_inner(NULL, SYS_SCHED_GETAFFINITY, 0, 0, 0, 0, 0, 0);
    if (!umask || usize_mask < sizeof(u64)) return -EINVAL;
    return copy_to_user(umask, &m, sizeof(m)) == 0 ? 0 : -EFAULT;
}

static i64 linux_sys_setaffinity(u64 umask, u64 usize_mask) {
    if (!umask || usize_mask < sizeof(u64)) return -EINVAL;
    u64 m = 0;
    if (copy_from_user(&m, umask, sizeof(m)) != 0) return -EFAULT;
    return syscall_dispatch_inner(NULL, SYS_SCHED_SETAFFINITY, m, 0, 0, 0, 0, 0);
}

static i64 linux_abi_dispatch(syscall_frame_t *frame, u64 nr, u64 a1, u64 a2,
                              u64 a3, u64 a4, u64 a5, u64 a6) {
    switch (nr) {
    /* core I/O */
    case 0:  return syscall_dispatch_inner(frame, SYS_READ, a1, a2, a3, a4, a5, a6);
    case 1:  return syscall_dispatch_inner(frame, SYS_WRITE_FD, a1, a2, a3, a4, a5, a6);
    case 2:  return linux_sys_open(a1, (u32)a2);
    case 3:  return syscall_dispatch_inner(frame, SYS_CLOSE, a1, a2, a3, a4, a5, a6);
    case 4:  return linux_sys_stat(a1, a2);
    case 5:  return linux_sys_fstat((int)a1, a2);
    case 6:  return linux_sys_lstat(a1, a2);
    case 7:  return syscall_dispatch_inner(frame, SYS_POLL, a1, a2, a3, a4, a5, a6);
    case 8:  return syscall_dispatch_inner(frame, SYS_LSEEK, a1, a2, a3, a4, a5, a6);
    case 9:  return syscall_dispatch_inner(frame, SYS_MMAP, a1, a2, a3, a4, a5, a6);
    case 10: return syscall_dispatch_inner(frame, SYS_MPROTECT, a1, a2, a3, a4, a5, a6);
    case 11: return syscall_dispatch_inner(frame, SYS_MUNMAP, a1, a2, a3, a4, a5, a6);
    case 12: return syscall_dispatch_inner(frame, SYS_BRK, a1, a2, a3, a4, a5, a6);
    case 13: return linux_sys_sigaction((int)a1, a2, a3);
    case 14: return syscall_dispatch_inner(frame, SYS_SIGPROCMASK, a1, a2, a3, a4, a5, a6);
    case 16: return syscall_dispatch_inner(frame, SYS_IOCTL, a1, a2, a3, a4, a5, a6);
    case 17: return syscall_dispatch_inner(frame, SYS_PREAD64, a1, a2, a3, a4, a5, a6);
    case 18: return syscall_dispatch_inner(frame, SYS_PWRITE64, a1, a2, a3, a4, a5, a6);
    case 19: return linux_sys_readv((int)a1, a2, (int)a3);
    case 20: return linux_sys_writev((int)a1, a2, (int)a3);
    case 21: return -ENOSYS;
    case 22: return syscall_dispatch_inner(frame, SYS_PIPE, a1, a2, a3, a4, a5, a6);
    case 23: return linux_sys_select((int)a1, a2, a3, a4);
    case 24: return syscall_dispatch_inner(frame, SYS_YIELD, 0, 0, 0, 0, 0, 0);
    case 26: return syscall_dispatch_inner(frame, SYS_MSYNC, a1, a2, a3, a4, a5, a6);
    case 28: return syscall_dispatch_inner(frame, SYS_MADVISE, a1, a2, a3, a4, a5, a6);
    case 32: return syscall_dispatch_inner(frame, SYS_DUP, a1, a2, a3, a4, a5, a6);
    case 33: return syscall_dispatch_inner(frame, SYS_DUP2, a1, a2, a3, a4, a5, a6);
    case 35: return linux_sys_nanosleep(a1);
    case 39: return syscall_dispatch_inner(frame, SYS_GETPID, 0, 0, 0, 0, 0, 0);
    case 41: return syscall_dispatch_inner(frame, SYS_SOCKET, a1, a2, a3, a4, a5, a6);
    case 42: return syscall_dispatch_inner(frame, SYS_CONNECT, a1, a2, a3, a4, a5, a6);
    case 43: return syscall_dispatch_inner(frame, SYS_ACCEPT, a1, a2, a3, a4, a5, a6);
    case 44: return syscall_dispatch_inner(frame, SYS_SENDTO, a1, a2, a3, a4, a5, a6);
    case 45: return syscall_dispatch_inner(frame, SYS_RECVFROM, a1, a2, a3, a4, a5, a6);
    case 48: return syscall_dispatch_inner(frame, SYS_SHUTDOWN, a1, a2, a3, a4, a5, a6);
    case 49: return syscall_dispatch_inner(frame, SYS_BIND, a1, a2, a3, a4, a5, a6);
    case 50: return syscall_dispatch_inner(frame, SYS_LISTEN, a1, a2, a3, a4, a5, a6);
    case 51: return syscall_dispatch_inner(frame, SYS_GETSOCKNAME, a1, a2, a3, a4, a5, a6);
    case 52: return syscall_dispatch_inner(frame, SYS_GETPEERNAME, a1, a2, a3, a4, a5, a6);
    case 53: return syscall_dispatch_inner(frame, SYS_SOCKETPAIR, a1, a2, a3, a4, a5, a6);
    case 54: return syscall_dispatch_inner(frame, SYS_SETSOCKOPT, a1, a2, a3, a4, a5, a6);
    case 55: return syscall_dispatch_inner(frame, SYS_GETSOCKOPT, a1, a2, a3, a4, a5, a6);
    case 59: return syscall_dispatch_inner(frame, SYS_EXECVE, a1, a2, a3, a4, a5, a6);
    case 60: return syscall_dispatch_inner(frame, SYS_EXIT, a1, a2, a3, a4, a5, a6);
    case 61: return syscall_dispatch_inner(frame, SYS_WAITPID, a1, a2, a3, a4, a5, a6);
    case 62: return syscall_dispatch_inner(frame, SYS_KILL, a1, a2, a3, a4, a5, a6);
    case 63: return linux_sys_uname(a1);
    case 72: return linux_sys_fcntl((int)a1, (int)a2, a3);
    case 73: return syscall_dispatch_inner(frame, SYS_FLOCK, a1, a2, a3, a4, a5, a6);
    case 74: return syscall_dispatch_inner(frame, SYS_FSYNC, a1, a2, a3, a4, a5, a6);
    case 75: return syscall_dispatch_inner(frame, SYS_FDATASYNC, a1, a2, a3, a4, a5, a6);
    case 77: return syscall_dispatch_inner(frame, SYS_FTRUNCATE, a1, a2, a3, a4, a5, a6);
    case 79: return syscall_dispatch_inner(frame, SYS_GETCWD, a1, a2, a3, a4, a5, a6);
    case 80: return syscall_dispatch_inner(frame, SYS_CHDIR, a1, a2, a3, a4, a5, a6);
    case 82: return syscall_dispatch_inner(frame, SYS_RENAME, a1, a2, a3, a4, a5, a6);
    case 83: return syscall_dispatch_inner(frame, SYS_MKDIR, a1, a2, a3, a4, a5, a6);
    case 84: return -ENOSYS;
    case 86: return syscall_dispatch_inner(frame, SYS_LINK, a1, a2, a3, a4, a5, a6);
    case 87: return syscall_dispatch_inner(frame, SYS_UNLINK, a1, a2, a3, a4, a5, a6);
    case 88: return syscall_dispatch_inner(frame, SYS_SYMLINK, a1, a2, a3, a4, a5, a6);
    case 89: return syscall_dispatch_inner(frame, SYS_READLINK, a1, a2, a3, a4, a5, a6);
    case 90: return syscall_dispatch_inner(frame, SYS_CHMOD, a1, a2, a3, a4, a5, a6);
    case 92: return syscall_dispatch_inner(frame, SYS_CHOWN, a1, a2, a3, a4, a5, a6);
    case 96: return -ENOSYS;
    case 98: return syscall_dispatch_inner(frame, SYS_GETRUSAGE, a1, a2, a3, a4, a5, a6);
    case 102:
    case 104:
    case 107:
    case 108:
        return syscall_dispatch_inner(frame, SYS_GETUID, 0, 0, 0, 0, 0, 0);
    case 110: return syscall_dispatch_inner(frame, SYS_GETPPID, 0, 0, 0, 0, 0, 0);
    case 135: return sys_personality_user(YAM_PERSONALITY_GET, 0);
    case 158: return syscall_dispatch_inner(frame, SYS_ARCH_PRCTL, a1, a2, a3, a4, a5, a6);
    case 186: return syscall_dispatch_inner(frame, SYS_GETPID, 0, 0, 0, 0, 0, 0);
    case 200:
    case 234: return syscall_dispatch_inner(frame, SYS_KILL, nr == 234 ? a2 : a1, nr == 234 ? a3 : a2, 0, 0, 0, 0);
    case 202: return syscall_dispatch_inner(frame, SYS_FUTEX, a1, a2, a3, a4, a5, a6);
    case 203: return linux_sys_setaffinity(a3, a2);
    case 204: return linux_sys_getaffinity(a3, a2);
    case 218: return syscall_dispatch_inner(frame, SYS_GETPID, 0, 0, 0, 0, 0, 0);
    case 228: return syscall_dispatch_inner(frame, SYS_CLOCK_GETTIME, a1, a2, a3, a4, a5, a6);
    case 231: return syscall_dispatch_inner(frame, SYS_EXIT_GROUP, a1, a2, a3, a4, a5, a6);
    case 232: return syscall_dispatch_inner(frame, SYS_EPOLL_WAIT, a1, a2, a3, a4, a5, a6);
    case 233: return syscall_dispatch_inner(frame, SYS_EPOLL_CTL, a1, a2, a3, a4, a5, a6);
    case 257: return linux_sys_openat((int)a1, a2, (u32)a3);
    case 258: return syscall_dispatch_inner(frame, SYS_MKDIRAT, a1, a2, a3, a4, a5, a6);
    case 262: return linux_sys_newfstatat((int)a1, a2, a3, (int)a4);
    case 263: return syscall_dispatch_inner(frame, SYS_UNLINKAT, a1, a2, a3, a4, a5, a6);
    case 264: return syscall_dispatch_inner(frame, SYS_RENAMEAT, a1, a2, a3, a4, a5, a6);
    case 267: return -ENOSYS;
    case 273: return syscall_dispatch_inner(frame, SYS_SET_ROBUST_LIST, a1, a2, a3, a4, a5, a6);
    case 288: return syscall_dispatch_inner(frame, SYS_ACCEPT4, a1, a2, a3, a4, a5, a6);
    case 291: return syscall_dispatch_inner(frame, SYS_EPOLL_CREATE1, a1, a2, a3, a4, a5, a6);
    case 292: return syscall_dispatch_inner(frame, SYS_DUP2, a1, a2, a3, a4, a5, a6);
    case 293: return linux_sys_pipe2(a1, (u32)a2);
    case 302: {
        if (a2) return -ENOSYS;
        return syscall_dispatch_inner(frame, SYS_GETRLIMIT, a1, a3, 0, 0, 0, 0);
    }
    case 318: return linux_sys_getrandom(a1, (usize)a2, (u32)a3);
    case 324: return 0;
    case 334: return -ENOSYS;
    case 435: return -ENOSYS;
    default:
        return -ENOSYS;
    }
}
#else
static i64 linux_abi_dispatch(syscall_frame_t *frame, u64 nr, u64 a1, u64 a2,
                              u64 a3, u64 a4, u64 a5, u64 a6) {
    (void)frame; (void)nr; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6;
    return -ENOSYS;
}
#endif

void syscall_abi_selftest(void) {
    static const u64 unsupported[] = {
        SYS_IRQ_SUBSCRIBE,
        SYS_TOUCH_CALIBRATE,
        SYS_TOUCH_GET_SLOTS,
        SYS_GESTURE_CONFIG,
        SYS_MAX + 7u,
    };
    for (usize i = 0; i < sizeof(unsupported) / sizeof(unsupported[0]); i++) {
        i64 rc = syscall_dispatch(unsupported[i], 0, 0, 0, 0, 0);
        if (rc != -ENOSYS) {
            kprintf_color(0xFFFF3333,
                          "[ FAIL ] [ABI] Syscall -ENOSYS contract self-test: nr=%lu got=%ld expected=%d\n",
                          unsupported[i], rc, -ENOSYS);
            return;
        }
    }
    kprintf_color(0xFF00FF88, "[ABI] Syscall -ENOSYS contract self-test: PASS\n");
}

void syscall_dispatch_frame(syscall_frame_t *frame) {
    if (!frame) return;
    task_t *entry_cur = this_cpu()->current;
    u64 nr = frame->rax;
    if (entry_cur) {
        entry_cur->syscall_rip = frame->rcx;
        entry_cur->syscall_nr = (u32)nr;
    }
    i64 ret;
    /* seccomp-lite policy gate (native ABI). Checked before any
     * dispatch so ERRNO/KILL/AUDIT rules apply to every syscall. */
    if (entry_cur && entry_cur->seccomp.active) {
        i64 sec_rc = seccomp_check_syscall(nr);
        if (sec_rc != 0) {
            frame->rax = (u64)sec_rc;
            task_t *scur = this_cpu()->current;
            if (scur && __atomic_load_n(&scur->pending_kill, __ATOMIC_ACQUIRE)) {
                sched_exit_current(128 + SIGKILL);
                for (;;) {
                    sched_yield();
                    __asm__ volatile("hlt");
                }
            }
            syscall_restore_current_address_space();
            deliver_pending_signals(scur, frame);
            return;
        }
    }
    u64 t0_ns = clock_monotonic_ns();
    if (entry_cur && entry_cur->personality == TASK_PERS_LINUX) {
        ret = linux_abi_dispatch(frame, nr, frame->rdi, frame->rsi,
                                 frame->rdx, frame->r10, frame->r8, frame->r9);
    } else {
        ret = syscall_dispatch_inner(frame, nr, frame->rdi, frame->rsi,
                                     frame->rdx, frame->r10, frame->r8, frame->r9);
    }
    u64 dt_ns = clock_monotonic_ns() - t0_ns;
    metrics_record_syscall(dt_ns);
    metrics_trace(1, (u32)nr, dt_ns);
    if (nr != SYS_SIGRETURN) {
        frame->rax = (u64)ret;
    }
    task_t *cur = this_cpu()->current;
    if (cur && __atomic_load_n(&cur->pending_kill, __ATOMIC_ACQUIRE)) {
        sched_exit_current(128 + SIGKILL);
        for (;;) {
            sched_yield();
            __asm__ volatile("hlt");
        }
    }
    syscall_restore_current_address_space();
    deliver_pending_signals(cur, frame);
}

i64 syscall_dispatch(u64 nr, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5) {
    return syscall_dispatch_inner(NULL, nr, a1, a2, a3, a4, a5, 0);
}
