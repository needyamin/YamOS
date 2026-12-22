#include "kernel/api/syscall.h"
#include "msr.h"
#include "percpu.h"
#include "security.h"
#include "gdt.h"
#include "apic.h"
#include "sched/sched.h"
#include "sched/cgroup.h"
#include "sched/wait.h"
#include "lib/kprintf.h"
#include "lib/string.h"
#include "drivers/serial/serial.h"
#include "fs/vfs.h"
#include "fs/elf.h"
#include "fs/poll.h"
#include "mem/pmm.h"
#include "mem/vmm.h"
#include "mem/oom.h"
#include "mem/slab.h"
#include "mem/reclaim.h"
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
#include "os/services/installer/installer.h"
#include "os/services/app_registry/app_registry.h"
#include "os/services/config/ab_boot.h"
#include "net/net.h"
#include "net/net_socket.h"
#include "mem/heap.h"
#include "security/keyring.h"
#include "security/audit.h"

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
        kprintf_color(0xFFFF8833, "[SYS] task '%s' exit(%lu)\n", t->name, code);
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

static void copy_user_string(char *dst, usize cap, u64 usrc) {
    if (!dst || cap == 0) return;
    dst[0] = 0;
    if (usrc < 0x1000ULL || usrc >= 0x0000800000000000ULL) return;
    int use_smap = ((read_cr4() & CR4_SMAP) != 0) ? 1 : 0;
    usize pos = 0;
    while (pos + 1 < cap) {
        u64 cur = usrc + pos;
        if (cur >= 0x0000800000000000ULL) { dst[pos] = 0; return; }
        usize page_rem = (usize)(0x1000ULL - (cur & 0xFFFULL));
        usize want = (cap - 1) - pos;
        if (want > page_rem) want = page_rem;
        if (want > 64u) want = 64u;
        char chunk[64];
        if (percpu_is_ready()) {
            if (uaccess_copy_safe(chunk, (const void *)cur, want,
                                  &this_cpu()->uaccess_fixup_rip, use_smap) != 0) {
                for (usize k = 0; k < want && pos + 1 < cap; k++) {
                    char ch = 0;
                    if (uaccess_copy_safe(&ch, (const void *)(usrc + pos), 1,
                                          &this_cpu()->uaccess_fixup_rip, use_smap) != 0) {
                        dst[0] = 0;
                        return;
                    }
                    dst[pos++] = ch;
                    if (!ch) return;
                }
                continue;
            }
        } else {
            if (use_smap) __asm__ volatile ("stac");
            memcpy(chunk, (const void *)cur, want);
            if (use_smap) __asm__ volatile ("clac");
        }
        for (usize k = 0; k < want && pos + 1 < cap; k++) {
            dst[pos++] = chunk[k];
            if (!chunk[k]) return;
        }
    }
    dst[cap - 1] = 0;
}

static i64 copy_installer_status_to_user(u64 uout, const yam_installer_status_t *st, i64 rc) {
    if (!uout || !st) return -1;
    if (copy_to_user(uout, st, sizeof(*st)) != 0) return -14;
    return rc;
}

static i64 sys_installer_status(u64 upackage, u64 uout) {
    char package[32];
    yam_installer_status_t st;
    copy_user_string(package, sizeof(package), upackage);
    i64 rc = installer_status(package, &st);
    return copy_installer_status_to_user(uout, &st, rc);
}

static i64 sys_installer_request(u64 upackage, u64 uout) {
    char package[32];
    yam_installer_status_t st;
    copy_user_string(package, sizeof(package), upackage);
    i64 rc = installer_request(package, &st);
    return copy_installer_status_to_user(uout, &st, rc);
}

static i64 sys_readdir_user(u64 upath, u32 index, u64 uout) {
    char path[256];
    vfs_dirent_t dent;
    yam_dirent_t out;

    copy_user_string(path, sizeof(path), upath);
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
    copy_user_string(path, sizeof(path), upath);
    if (!path[0] || !uout) return -1;
    if (sys_stat(path, &st) < 0) return -1;
    return copy_to_user(uout, &st, sizeof(st));
}

static i64 sys_fstat_user(int fd, u64 uout) {
    yam_stat_t st;
    if (!uout) return -1;
    if (sys_fstat(fd, &st) < 0) return -1;
    return copy_to_user(uout, &st, sizeof(st));
}

static i64 sys_unlink_user(u64 upath) {
    char path[256];
    copy_user_string(path, sizeof(path), upath);
    if (!path[0]) return -1;
    return sys_unlink(path);
}

static i64 sys_rename_user(u64 uold, u64 unew) {
    char oldpath[256];
    char newpath[256];
    copy_user_string(oldpath, sizeof(oldpath), uold);
    copy_user_string(newpath, sizeof(newpath), unew);
    if (!oldpath[0] || !newpath[0]) return -1;
    return sys_rename(oldpath, newpath);
}

static i64 resolve_at_path(int dirfd, u64 upath, char *out, usize cap) {
    char path[256];
    copy_user_string(path, sizeof(path), upath);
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
    if (resolve_at_path(dirfd, upath, path, sizeof(path)) < 0) return -1;
    return sys_open(path, flags);
}

static i64 sys_fstatat_user(int dirfd, u64 upath, u64 uout, int flags) {
    (void)flags;
    char path[256];
    yam_stat_t st;
    if (!uout || resolve_at_path(dirfd, upath, path, sizeof(path)) < 0) return -1;
    if (sys_stat(path, &st) < 0) return -1;
    return copy_to_user(uout, &st, sizeof(st));
}

static i64 sys_mkdirat_user(int dirfd, u64 upath, u32 mode) {
    char path[256];
    if (resolve_at_path(dirfd, upath, path, sizeof(path)) < 0) return -1;
    return sys_mkdir(path, mode);
}

static i64 sys_unlinkat_user(int dirfd, u64 upath, int flags) {
    if (flags & YAM_AT_REMOVEDIR) return -1;
    char path[256];
    if (resolve_at_path(dirfd, upath, path, sizeof(path)) < 0) return -1;
    return sys_unlink(path);
}

static i64 sys_renameat_user(int olddirfd, u64 uold, int newdirfd, u64 unew) {
    char oldpath[256];
    char newpath[256];
    if (resolve_at_path(olddirfd, uold, oldpath, sizeof(oldpath)) < 0) return -1;
    if (resolve_at_path(newdirfd, unew, newpath, sizeof(newpath)) < 0) return -1;
    return sys_rename(oldpath, newpath);
}

static i64 sys_open_user(u64 upath, u32 flags) {
    char path[256];
    copy_user_string(path, sizeof(path), upath);
    if (!path[0]) return -1;
    return sys_open(path, flags);
}

static i64 sys_mkdir_user(u64 upath, u32 mode) {
    char path[256];
    copy_user_string(path, sizeof(path), upath);
    if (!path[0]) return -1;
    return sys_mkdir(path, mode);
}

static i64 sys_chdir_user(u64 upath) {
    char path[256];
    copy_user_string(path, sizeof(path), upath);
    if (!path[0]) return -1;
    return sys_chdir(path);
}

static i64 sys_getcwd_user(u64 uout, usize size) {
    char cwd[256];
    isize n = sys_getcwd(cwd, sizeof(cwd));
    if (n < 0 || !uout || size == 0) return -1;
    if ((usize)n + 1 > size) return -1;
    return copy_to_user(uout, cwd, (usize)n + 1) == 0 ? n : -1;
}

static void free_user_string_vector(char **argv, int argc) {
    if (!argv) return;
    for (int i = 0; i < argc; i++) {
        if (argv[i]) kfree(argv[i]);
    }
}

static int copy_user_string_vector(u64 uargv, const char *fallback,
                                   char **argv, int max_argc) {
    int argc = 0;
    if (!argv || max_argc <= 0) return 0;
    memset(argv, 0, (usize)max_argc * sizeof(char *));
    if (!uargv) {
        if (!fallback) return 0;
        argv[0] = (char *)kmalloc(256);
        if (!argv[0]) return 0;
        strncpy(argv[0], fallback, 255);
        argv[0][255] = 0;
        return 1;
    }

    for (; argc < max_argc; argc++) {
        u64 uptr = 0;
        if (copy_from_user(&uptr, uargv + (u64)argc * sizeof(u64), sizeof(u64)) != 0) break;
        if (!uptr) break;
        argv[argc] = (char *)kmalloc(256);
        if (!argv[argc]) break;
        copy_user_string(argv[argc], 256, uptr);
    }
    if (argc == 0) {
        if (!fallback) return 0;
        argv[0] = (char *)kmalloc(256);
        if (!argv[0]) return 0;
        strncpy(argv[0], fallback, 255);
        argv[0][255] = 0;
        argc = 1;
    }
    return argc;
}

static i64 sys_execve_user(u64 upath, u64 uargv, u64 uenvp) {
    if (!syscall_require_cap(YAM_CAP_PROC, YAM_PERM_EXEC, "execve")) return -1;
    char path[256];
    char *argv[16];
    char *envp[16];
    copy_user_string(path, sizeof(path), upath);
    if (!path[0]) return -1;
    int argc = copy_user_string_vector(uargv, path, argv, 16);
    int envc = copy_user_string_vector(uenvp, NULL, envp, 16);
    i64 rc = elf_exec_resolved_argv_envp(path, argc,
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
    copy_user_string(path, sizeof(path), upath);
    if (!path[0]) return -1;
    int argc = copy_user_string_vector(uargv, path, argv, 16);
    int envc = copy_user_string_vector(uenvp, NULL, envp, 16);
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
    if (resource == YAM_RLIMIT_NOFILE) {
        if (files_get_rlimit(this_cpu()->current, &rlim.rlim_cur, &rlim.rlim_max) < 0) return -1;
    } else {
        rlim.rlim_cur = 0;
        rlim.rlim_max = ~0ULL;
    }
    return copy_to_user(u_rlim, &rlim, sizeof(rlim));
}

static i64 sys_setrlimit_user(int resource, u64 u_rlim) {
    if (!u_rlim) return -1;
    yam_rlimit_t rlim;
    bool smap = (read_cr4() & CR4_SMAP) != 0;
    if (smap) __asm__ volatile ("stac");
    memcpy(&rlim, (const void *)u_rlim, sizeof(rlim));
    if (smap) __asm__ volatile ("clac");
    if (resource == YAM_RLIMIT_NOFILE) {
        return files_set_rlimit(this_cpu()->current, rlim.rlim_cur, rlim.rlim_max);
    }
    return 0;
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
    bool smap = (read_cr4() & CR4_SMAP) != 0;
    if (smap) __asm__ volatile ("stac");
    memcpy(&manifest, (const void *)umanifest, sizeof(manifest));
    if (smap) __asm__ volatile ("clac");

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
        return -1;
    }
    if (tcp_fd >= 0) epoll_register_tcp_file(tcp_fd, f);
    if (cloexec) fd_set_flags(fd, YAM_FD_CLOEXEC);
    return fd;
}

int socket_wrap_tcp_fd_public(int tcp_fd, bool nonblock) {
    return socket_wrap_fd(tcp_fd, -1, AF_INET, SOCK_STREAM, IPPROTO_TCP, 0, false, nonblock, false);
}

static i64 sys_socket_user(int domain, int type, int proto) {
    if (!syscall_require_cap(YAM_CAP_NET, YAM_PERM_CREATE | YAM_PERM_READ, "socket")) return -1;
    if (domain != AF_INET) return -1;
    bool nonblock = (type & SOCK_NONBLOCK) != 0;
    bool cloexec  = (type & SOCK_CLOEXEC) != 0;
    int base_type = type & ~(SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (base_type == SOCK_STREAM) {
        if (proto != 0 && proto != IPPROTO_TCP) return -1;
        int tcpfd = tcp_socket();
        if (tcpfd < 0) return -1;
        if (nonblock) tcp_set_nonblock(tcpfd, true);
        return socket_wrap_fd(tcpfd, -1, domain, SOCK_STREAM, IPPROTO_TCP, 0, false, nonblock, cloexec);
    }
    if (base_type == SOCK_DGRAM) {
        if (proto != 0 && proto != IPPROTO_UDP) return -1;
        int udpfd = udp_socket();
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

static i64 sys_bind_user(int fd, u64 uaddr, u32 len) {
    if (!syscall_require_cap(YAM_CAP_NET, YAM_PERM_WRITE, "bind")) return -1;
    file_t *f = fd_get(fd);
    if (!f || f->fops != &socket_fops) return -1;
    yam_socket_file_t *sock = (yam_socket_file_t *)f->private_data;
    sockaddr_in_t addr;
    if (!sock || copy_sockaddr_in_from_user(uaddr, len, &addr) < 0) return -1;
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
    if (!f || f->fops != &socket_fops) return -1;
    yam_socket_file_t *sock = (yam_socket_file_t *)f->private_data;
    sockaddr_in_t addr;
    if (!sock || sock->type != SOCK_STREAM || copy_sockaddr_in_from_user(uaddr, len, &addr) < 0) return -1;
    u32 ip = ntohl(addr.sin_addr.s_addr);
    u16 port = ntohs(addr.sin_port);
    int rc = tcp_connect(sock->tcp_fd, ip, port);
    if (rc < 0 && rc != -EINPROGRESS) sock->so_error = -rc;
    else sock->so_error = 0;
    return rc;
}

static i64 sys_listen_user(int fd, int backlog) {
    if (!syscall_require_cap(YAM_CAP_NET, YAM_PERM_WRITE, "listen")) return -1;
    (void)backlog;
    file_t *f = fd_get(fd);
    if (!f || f->fops != &socket_fops) return -1;
    yam_socket_file_t *sock = (yam_socket_file_t *)f->private_data;
    if (!sock || sock->type != SOCK_STREAM || sock->bound_port == 0) return -1;
    int rc = tcp_listen(sock->tcp_fd, sock->bound_port);
    if (rc == 0) sock->listening = true;
    return rc;
}

static i64 sys_accept4_user(int fd, u64 uaddr, u64 ulen, int flags) {
    if (!syscall_require_cap(YAM_CAP_NET, YAM_PERM_READ, "accept")) return -1;
    file_t *f = fd_get(fd);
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
        u32 pip = 0; u16 pport = 0;
        if (tcp_get_peer(client_tcp, &pip, &pport) == 0) {
            (void)copy_sockaddr_in_to_user(uaddr, ulen, pip, pport);
        }
    }
    return client_fd;
}

static i64 sys_accept_user(int fd, u64 uaddr, u64 ulen) {
    return sys_accept4_user(fd, uaddr, ulen, 0);
}

static i64 sys_sendto_user(int fd, u64 ubuf, usize len, int flags, u64 uaddr, u32 alen) {
    if (!syscall_require_cap(YAM_CAP_NET, YAM_PERM_WRITE, "sendto")) return -1;
    file_t *f = fd_get(fd);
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

    sockaddr_in_t addr;
    if (copy_sockaddr_in_from_user(uaddr, alen, &addr) < 0) return -EINVAL;
    u8 kbuf[4096];
    usize n = len > sizeof(kbuf) ? sizeof(kbuf) : len;
    if (n > 0 && copy_from_user(kbuf, ubuf, n) != 0) return -14;
    (void)flags;
    return udp_sendto(sock->udp_fd, kbuf, n, ntohl(addr.sin_addr.s_addr), ntohs(addr.sin_port));
}

static i64 sys_recvfrom_user(int fd, u64 ubuf, usize len, int flags, u64 uaddr, u64 ulen) {
    if (!syscall_require_cap(YAM_CAP_NET, YAM_PERM_READ, "recvfrom")) return -1;
    file_t *f = fd_get(fd);
    if (!f || f->fops != &socket_fops) return -EBADF;
    yam_socket_file_t *sock = (yam_socket_file_t *)f->private_data;
    if (!sock || !ubuf) return -EINVAL;
    if (sock->type == SOCK_STREAM) {
        u8 kbuf[4096];
        usize want = len > sizeof(kbuf) ? sizeof(kbuf) : len;
        isize rc = socket_read(f, kbuf, want);
        if (rc > 0) {
            if (copy_to_user(ubuf, kbuf, (usize)rc) != 0) return -14;
        }
        return rc;
    }
    if (sock->type != SOCK_DGRAM || sock->udp_fd < 0) return -EINVAL;

    u8 kbuf[4096];
    usize want = len > sizeof(kbuf) ? sizeof(kbuf) : len;
    u32 sip = 0; u16 sport = 0;
    bool nb = sock->nonblocking || ((flags & MSG_DONTWAIT) != 0);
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
    if (!sock || sock->tcp_fd < 0) return 0;
    int val = 0;
    if (uval && optlen >= sizeof(int)) {
        if (copy_from_user(&val, uval, sizeof(val)) != 0) return -14;
    }
    if (level == SOL_SOCKET) {
        if (optname == SO_REUSEPORT) { tcp_set_reuseport(sock->tcp_fd, val != 0); return 0; }
        if (optname == SO_REUSEADDR) { tcp_set_reuseaddr(sock->tcp_fd, val != 0); return 0; }
        if (optname == SO_RCVBUF)    { return tcp_set_bufsize(sock->tcp_fd, false, (u32)val); }
        if (optname == SO_SNDBUF)    { return tcp_set_bufsize(sock->tcp_fd, true, (u32)val); }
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
    u32 lip = 0; u16 lport = sock->bound_port;
    if (sock->tcp_fd >= 0) (void)tcp_get_local(sock->tcp_fd, &lip, &lport);
    return copy_sockaddr_in_to_user(uaddr, ulen, lip, lport);
}

static i64 sys_getpeername_user(int fd, u64 uaddr, u64 ulen) {
    file_t *f = fd_get(fd);
    if (!f || f->fops != &socket_fops) return -EBADF;
    yam_socket_file_t *sock = (yam_socket_file_t *)f->private_data;
    if (!sock || sock->tcp_fd < 0) return -ENOTCONN;
    u32 pip = 0; u16 pport = 0;
    if (tcp_get_peer(sock->tcp_fd, &pip, &pport) != 0 || pip == 0) return -ENOTCONN;
    return copy_sockaddr_in_to_user(uaddr, ulen, pip, pport);
}

static i64 sys_net_ctl_user(u32 op, u64 uarg) {
    yam_net_ctl_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    if (uarg && copy_from_user(&arg, uarg, sizeof(arg)) != 0) return -14;
    arg.name[sizeof(arg.name) - 1] = '\0';
    arg.name2[sizeof(arg.name2) - 1] = '\0';

    i64 rc = -EINVAL;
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
            rc = net_route_add(arg.u5, arg.u1, (u8)arg.u2, arg.u3, arg.u4, 10);
            break;
        case YAM_NET_CTL_ROUTE_DEL:
            rc = net_route_del(arg.u5, arg.u1, (u8)arg.u2);
            break;
        case YAM_NET_CTL_BRIDGE_CREATE:
            rc = net_bridge_create(arg.name, arg.u3, arg.u1, (u8)arg.u2);
            arg.out1 = (u64)(rc > 0 ? rc : 0);
            break;
        case YAM_NET_CTL_BRIDGE_ADD_PORT:
            rc = net_bridge_add_port(arg.u1, arg.u2);
            break;
        case YAM_NET_CTL_VETH_PAIR:
            rc = net_veth_create_pair(arg.name, arg.u5, arg.u1, (u8)arg.u2,
                                      arg.name2, arg.u6, arg.u3, (u8)arg.u4);
            if (rc > 0) {
                net_if_t *pa = net_if_by_id((u32)rc);
                arg.out1 = (u64)rc;
                arg.out2 = pa ? pa->peer_if_id : 0;
            }
            break;
        case YAM_NET_CTL_NETNS_CREATE:
            rc = net_ns_create(arg.name);
            arg.out1 = (u64)(rc >= 0 ? rc : 0);
            break;
        case YAM_NET_CTL_NETNS_ENTER: {
            task_t *cur = sched_current();
            if (cur) {
                cur->net_ns_id = arg.u1;
                rc = 0;
            }
            break;
        }
        case YAM_NET_CTL_ENA_SELFTEST: {
            u32 mv = 0, rxp = 0, txp = 0;
            rc = ena_selftest((u16)arg.u1, (u16)arg.u2, &mv, &rxp, &txp);
            arg.out1 = mv; arg.out2 = rxp; arg.out3 = txp;
            break;
        }
        case YAM_NET_CTL_GVNIC_SELFTEST: {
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
            rc = net_if_set_addr(arg.u1, arg.u2, (u8)arg.u3, arg.u4);
            break;
        default:
            break;
    }

    if (uarg && copy_to_user(uarg, &arg, sizeof(arg)) != 0) return -14;
    return rc;
}

extern i64 sys_yfw_ctl_user(u32 op, u64 uarg, u64 uextra, usize extra_len);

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
                kprintf("[SOCKET] fcntl fd%d O_NONBLOCK=%d\n", fd, nonblock ? 1 : 0);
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
    copy_user_string(target, sizeof(target), utarget);
    copy_user_string(linkpath, sizeof(linkpath), ulinkpath);
    return sys_symlink(target, linkpath);
}

static i64 sys_readlink_user(u64 upath, u64 ubuf, usize bufsiz) {
    char path[256], kbuf[256];
    copy_user_string(path, sizeof(path), upath);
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
    copy_user_string(oldp, sizeof(oldp), uold);
    copy_user_string(newp, sizeof(newp), unew);
    return sys_link(oldp, newp);
}

static i64 sys_chmod_user(u64 upath, u32 mode) {
    char path[256];
    copy_user_string(path, sizeof(path), upath);
    return sys_chmod(path, mode);
}

static i64 sys_chown_user(u64 upath, u32 uid, u32 gid) {
    char path[256];
    copy_user_string(path, sizeof(path), upath);
    return sys_chown(path, uid, gid);
}

static i64 sys_lstat_user(u64 upath, u64 uout) {
    char path[256];
    yam_stat_t st;
    copy_user_string(path, sizeof(path), upath);
    if (!path[0] || !uout) return -1;
    if (sys_lstat(path, &st) < 0) return -1;
    return copy_to_user(uout, &st, sizeof(st));
}

static i64 sys_setxattr_user(u64 upath, u64 uname, u64 uval, usize size, int flags) {
    char path[256], name[128];
    u8 kbuf[256];
    copy_user_string(path, sizeof(path), upath);
    copy_user_string(name, sizeof(name), uname);
    if (size > sizeof(kbuf)) return -1;
    if (size > 0 && copy_from_user(kbuf, uval, size) != 0) return -14;
    return sys_setxattr(path, name, kbuf, size, flags);
}

static i64 sys_getxattr_user(u64 upath, u64 uname, u64 uval, usize size) {
    char path[256], name[128];
    u8 kbuf[256];
    copy_user_string(path, sizeof(path), upath);
    copy_user_string(name, sizeof(name), uname);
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
    copy_user_string(path, sizeof(path), upath);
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
    copy_user_string(path, sizeof(path), upath);
    copy_user_string(name, sizeof(name), uname);
    return sys_removexattr(path, name);
}

static i64 sys_yamfs_ctl_user(u32 op, u64 uarg, u64 uextra, usize extra_len) {
    yamfs_ctl_arg_t karg;
    if (copy_from_user(&karg, uarg, sizeof(karg)) != 0) return -14;
    u8 *kextra = NULL;
    void *ep = NULL;
    usize elen = extra_len > 4096 ? 4096 : extra_len;
    if (uextra && elen > 0) {
        kextra = (u8 *)kmalloc(4096);
        if (!kextra) return -12;
        memset(kextra, 0, elen);
        ep = kextra;
    }
    i64 rc = sys_yamfs_ctl(op, &karg, ep, elen);
    if (copy_to_user(uarg, &karg, sizeof(karg)) != 0) {
        if (kextra) kfree(kextra);
        return -14;
    }
    if (ep && rc > 0 && copy_to_user(uextra, kextra, elen) != 0) {
        kfree(kextra);
        return -14;
    }
    if (kextra) kfree(kextra);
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
    copy_user_string(name, sizeof(name), uname);
    if (!name[0]) return 0;
    yam_node_id_t id = yamgraph_find_node_by_name(name);
    return (i64)id;
}

static i64 sys_channel_create(u64 uname, u32 peer_node) {
    if (!syscall_require_cap(YAM_CAP_IPC, YAM_PERM_CREATE, "channel_create")) return -1;
    task_t *t = this_cpu()->current;
    if (!t || t->graph_node == TASK_GRAPH_NODE_INVALID || t->graph_node == 0) return -1;
    char name[64];
    copy_user_string(name, sizeof(name), uname);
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
        /* Only edge holder, parent edge holder, or kernel may revoke */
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
        if (a1) copy_user_string(cat, sizeof(cat), a1);
        if (a2) copy_user_string(msg, sizeof(msg), a2);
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
        if (a1) copy_user_string(pbuf, sizeof(pbuf), a1);
        u64 ok_entries = 0, bad_seq = 0;
        bool ok = audit_verify_file(pbuf[0] ? pbuf : NULL, &ok_entries, &bad_seq);
        return ok ? (i64)ok_entries : -1;
    }
    return -1;
}

/* ---- Phase 9: AF_UNIX Socketpair + SCM_RIGHTS FD Passing ---- */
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
        isize total = 0;
        for (usize i = 0; i < msg.msg_iovlen && i < 16; i++) {
            if (copy_from_user(&iov, (u64)msg.msg_iov + i * sizeof(iov), sizeof(iov)) != 0)
                return total > 0 ? total : -14;
            if (!iov.iov_base || iov.iov_len == 0) continue;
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
        yam_iovec_t iov0;
        if (copy_from_user(&iov0, (u64)msg.msg_iov, sizeof(iov0)) != 0) {
            for (u32 k = 0; k < n_send_fds; k++) vfs_file_release(send_files[k]);
            return -14;
        }
        total_bytes = iov0.iov_len > sizeof(kbuf) ? sizeof(kbuf) : iov0.iov_len;
        if (total_bytes > 0 && iov0.iov_base) {
            if (copy_from_user(kbuf, (u64)iov0.iov_base, total_bytes) != 0) {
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
        yam_iovec_t iov;
        if (copy_from_user(&iov, (u64)msg.msg_iov, sizeof(iov)) != 0) return -14;
        if (!iov.iov_base || iov.iov_len == 0) return 0;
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
        if (copy_from_user(&iov0, (u64)msg.msg_iov, sizeof(iov0)) != 0) return -14;
        want_bytes = iov0.iov_len > sizeof(kbuf) ? sizeof(kbuf) : iov0.iov_len;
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

/* ---- Phase 9: SysV / POSIX Shared Memory + 2 MiB HugePage Buffer Pool ---- */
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
        if (a2) copy_user_string(name_buf, sizeof(name_buf), a2);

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
    switch (op) {
    case YAM_CG_CREATE: {
        char name[CGROUP_NAME_LEN];
        memset(name, 0, sizeof(name));
        if (a1) copy_user_string(name, sizeof(name), a1);
        if (!name[0]) return -1;
        cgroup_t *parent = (a2 == 0) ? cgroup_root() : cgroup_get_by_id((u32)a2);
        cgroup_t *cg = cgroup_create(name, parent);
        return cg ? (i64)cg->id : -1;
    }
    case YAM_CG_ATTACH:
        return cgroup_attach_task((u32)a1, a2);
    case YAM_CG_SET_LIMITS: {
        yam_cgroup_cfg_t cfg;
        if (!a2 || copy_from_user(&cfg, a2, sizeof(cfg)) != 0) return -14;
        cgroup_t *cg = cgroup_get_by_id((u32)a1);
        return cgroup_set_limits(cg, &cfg) ? 0 : -1;
    }
    case YAM_CG_GET_STATS: {
        yam_cgroup_stats_t st;
        cgroup_t *cg = cgroup_get_by_id((u32)a1);
        if (!cg || !a2) return -1;
        cgroup_get_stats(cg, &st);
        return copy_to_user(a2, &st, sizeof(st));
    }
    case YAM_CG_DESTROY: {
        cgroup_t *cg = cgroup_get_by_id((u32)a1);
        if (!cg || cg->id == 0) return -1;
        cgroup_destroy(cg);
        return 0;
    }
    case YAM_CG_SELF: {
        task_t *cur = sched_current();
        cgroup_t *cg = (cur && cur->cgroup) ? cur->cgroup : cgroup_root();
        return (i64)(cg ? cg->id : 0);
    }
    default:
        return -1;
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
        oom_inject_pressure((u32)a1);
        return 0;
    case YAM_PRESSURE_OP_PSI: {
        yam_psi_info_t psi;
        if (!a1) return -1;
        psi_get_info(&psi);
        return copy_to_user(a1, &psi, sizeof(psi));
    }
    default:
        return -1;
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
                sched_exit_current(128 + sig);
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
        kprintf_color(0xFF88FFAA, "[THREAD] created tid=%lu entry=%lx tls=%lx\n",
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
    if (head && (head < 0x1000ULL || head + len > 0x0000800000000000ULL)) return -14;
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

/* ---- Phase 10: YamPods Namespaces, DB Positional I/O, uname & A/B Boot ---- */

static i64 sys_ns_ctl_user(u32 op, u64 uarg) {
    yam_ns_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    if (uarg && copy_from_user(&arg, uarg, sizeof(arg)) != 0) return -14;
    arg.root_dir[sizeof(arg.root_dir) - 1] = '\0';
    arg.hostname[sizeof(arg.hostname) - 1] = '\0';
    arg.net_if_name[sizeof(arg.net_if_name) - 1] = '\0';
    i64 rc = yam_ns_ctl(op, &arg);
    if (uarg) (void)copy_to_user(uarg, &arg, sizeof(arg));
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

static i64 sys_uname_user(u64 ubuf) {
    if (!ubuf) return -14;
    yam_utsname_t u;
    memset(&u, 0, sizeof(u));
    strncpy(u.sysname, "YamOS", sizeof(u.sysname) - 1);
    task_t *cur = sched_current();
    yam_ns_get_uts_hostname(cur ? cur->uts_ns_id : 0u, u.nodename, sizeof(u.nodename));
    strncpy(u.release, "1.0.0-p10", sizeof(u.release) - 1);
    strncpy(u.version, "#1 SMP YamKernel x86_64", sizeof(u.version) - 1);
    strncpy(u.machine, "x86_64", sizeof(u.machine) - 1);
    return copy_to_user(ubuf, &u, sizeof(u));
}

static i64 sys_boot_ctl_user(u32 op, u64 uarg) {
    yam_boot_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    if (uarg && copy_from_user(&arg, uarg, sizeof(arg)) != 0) return -14;
    arg.volume[sizeof(arg.volume) - 1] = '\0';
    arg.snap_a[sizeof(arg.snap_a) - 1] = '\0';
    arg.snap_b[sizeof(arg.snap_b) - 1] = '\0';
    arg.version[sizeof(arg.version) - 1] = '\0';
    i64 rc = yam_ab_boot_ctl(op, &arg);
    if (uarg) (void)copy_to_user(uarg, &arg, sizeof(arg));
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
    case SYS_PIPE:     return sys_pipe((int *)a1);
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
    /* Phase 3: Non-blocking I/O */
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
    case SYS_YFW_CTL:         return sys_yfw_ctl_user((u32)a1, a2, a3, (usize)a4);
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

    default: return -1;
    }
}

void syscall_dispatch_frame(syscall_frame_t *frame) {
    if (!frame) return;
    task_t *entry_cur = this_cpu()->current;
    if (entry_cur) entry_cur->syscall_rip = frame->rcx;
    u64 nr = frame->rax;
    i64 ret = syscall_dispatch_inner(frame, nr, frame->rdi, frame->rsi,
                                     frame->rdx, frame->r10, frame->r8, frame->r9);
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
