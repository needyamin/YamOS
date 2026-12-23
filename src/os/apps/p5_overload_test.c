#include "stdio.h"
#include "stdlib.h"
#include "string.h"
#include "unistd.h"
#include "fcntl.h"
#include "errno.h"
#include "time.h"
#include "sys/mman.h"
#include "sys/resource.h"
#include "../libyam/syscall.h"
#include "../libyam/ipc.h"

void _start(int argc, char **argv, char **envp);
int main(int argc, char **argv);

void _start(int argc, char **argv, char **envp) {
    (void)envp;
    exit(main(argc, argv));
}

static inline u64 now_ns(void) {
    yam_timespec_t ts;
    ts.tv_sec = 0;
    ts.tv_nsec = 0;
    syscall2(SYS_CLOCK_GETTIME, YAM_CLOCK_MONOTONIC, (u64)(usize)&ts);
    return (u64)ts.tv_sec * 1000000000ULL + (u64)ts.tv_nsec;
}

static int get_mem_info(yam_mem_info_t *out) {
    return (int)(i64)syscall1(SYS_MEM_INFO, (u64)(usize)out);
}

static i64 mem_reclaim(u64 target_pages, u64 flags) {
    return (i64)syscall2(SYS_MEM_RECLAIM, target_pages, flags);
}

static i64 y_fork(void) {
    return (i64)syscall0(SYS_FORK);
}

static i64 y_waitpid(i64 pid, i32 *status, u32 opts) {
    return (i64)syscall3(SYS_WAITPID, (u64)pid, (u64)(usize)status, (u64)opts);
}

static i64 y_kill(i64 pid, u32 sig) {
    return (i64)syscall2(SYS_KILL, (u64)pid, (u64)sig);
}

static void y_sleep_ms(u64 ms) {
    (void)syscall1(SYS_SLEEPMS, ms);
}

static i64 y_getpid(void) {
    return (i64)syscall0(SYS_GETPID);
}

/* ---- 1. P5-1: SYS_MADVISE (MADV_FREE reuse zero-fault + reclaim + MADV_DONTNEED) ---- */

static int test_madvise(void) {
    enum {
        TOTAL_MB = 32,
        HALF_MB  = 16,
        HALF_PAGES = (HALF_MB * 1024 * 1024) / 4096,
        TOTAL_BYTES = TOTAL_MB * 1024 * 1024,
        HALF_BYTES = HALF_MB * 1024 * 1024
    };

    yam_mem_info_t s0, s1, s2, s3;
    if (get_mem_info(&s0) != 0) return 1;

    u8 *base = (u8 *)mmap(NULL, TOTAL_BYTES, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED || !base) {
        printf("P5_MADVISE FAIL mmap 32M\n");
        return 2;
    }

    /* Fault in every 4 KiB page (~32 MiB physical commit) */
    for (usize off = 0; off < TOTAL_BYTES; off += 4096) {
        *(volatile u64 *)(base + off) = 0xD00D000000000000ULL ^ (u64)off;
    }

    if (get_mem_info(&s1) != 0) return 3;
    u64 used_peak = (s0.free_bytes > s1.free_bytes) ? (s0.free_bytes - s1.free_bytes) : 0;

    /* 1a. MADV_FREE on lower 16 MiB (4096 pages) */
    if (madvise(base, HALF_BYTES, MADV_FREE) != 0) {
        printf("P5_MADVISE FAIL MADV_FREE syscall\n");
        munmap(base, TOTAL_BYTES);
        return 4;
    }

    /* Rewrite first 64 pages BEFORE reclaim -> must incur 0 demand_faults (zero #PF on reuse!) */
    yam_mem_info_t r0, r1;
    get_mem_info(&r0);
    for (usize i = 0; i < 64; i++) {
        *(volatile u64 *)(base + i * 4096) = 0xCAFEBABE00000000ULL + i;
    }
    get_mem_info(&r1);
    u64 reuse_faults = r1.demand_faults - r0.demand_faults;
    if (reuse_faults != 0) {
        printf("P5_MADVISE FAIL reuse incurred %lu #PF faults (expected 0)\n",
               (unsigned long)reuse_faults);
        munmap(base, TOTAL_BYTES);
        return 5;
    }

    /* Trigger kernel pressure reclaim of untouched MADV_FREE pages */
    (void)mem_reclaim(HALF_PAGES + 128, 0);
    get_mem_info(&s2);
    u64 reaped = s2.madv_free_reclaimed - s1.madv_free_reclaimed;
    if (reaped < (HALF_PAGES - 256)) {
        printf("P5_MADVISE FAIL reclaimed only %lu of %u MADV_FREE pages\n",
               (unsigned long)reaped, (unsigned)HALF_PAGES);
        munmap(base, TOTAL_BYTES);
        return 6;
    }

    /* Reused 64 dirty pages must retain exact values untouched by MADV_FREE reclaim */
    for (usize i = 0; i < 64; i++) {
        u64 v = *(volatile u64 *)(base + i * 4096);
        if (v != 0xCAFEBABE00000000ULL + i) {
            printf("P5_MADVISE FAIL dirty reused page %lu clobbered (got 0x%lx)\n",
                   (unsigned long)i, (unsigned long)v);
            munmap(base, TOTAL_BYTES);
            return 7;
        }
    }

    /* 1b. MADV_HUGEPAGE / MADV_NOHUGEPAGE / MADV_WILLNEED sanity */
    if (madvise(base + HALF_BYTES, HALF_BYTES, MADV_HUGEPAGE) != 0 ||
        madvise(base + HALF_BYTES, HALF_BYTES, MADV_NOHUGEPAGE) != 0 ||
        madvise(base + HALF_BYTES, 4096 * 4, MADV_WILLNEED) != 0) {
        printf("P5_MADVISE FAIL huge/willneed advice\n");
        munmap(base, TOTAL_BYTES);
        return 8;
    }

    /* 1c. MADV_DONTNEED on upper 16 MiB + remaining reused pages -> immediate >95% RSS release */
    if (madvise(base, TOTAL_BYTES, MADV_DONTNEED) != 0) {
        printf("P5_MADVISE FAIL MADV_DONTNEED\n");
        munmap(base, TOTAL_BYTES);
        return 9;
    }
    get_mem_info(&s3);
    u64 recovered = (s3.free_bytes > s1.free_bytes) ? (s3.free_bytes - s1.free_bytes) : 0;
    u64 pct = (used_peak > 0) ? ((recovered * 100ULL) / used_peak) : 100ULL;

    /* Next read from MADV_DONTNEED page must observe fresh zeroed bytes */
    if (*(volatile u64 *)base != 0) {
        printf("P5_MADVISE FAIL post-DONTNEED page not zeroed\n");
        munmap(base, TOTAL_BYTES);
        return 10;
    }
    munmap(base, TOTAL_BYTES);

    if (pct < 95ULL) {
        printf("P5_MADVISE FAIL RSS drop %lu%% < 95%% (used=%luK rec=%luK)\n",
               (unsigned long)pct, (unsigned long)(used_peak / 1024),
               (unsigned long)(recovered / 1024));
        return 11;
    }

    printf("P5_MADVISE PASS reuse_pf=%lu madv_reaped=%lu rss_drop=%lu%% peak_kb=%lu\n",
           (unsigned long)reuse_faults, (unsigned long)reaped,
           (unsigned long)pct, (unsigned long)(used_peak / 1024));
    return 0;
}

/* ---- 2. P5-5: Kernel <-> YamGC YAM_NODE_MEMORY Pressure Signaling ---- */

static int test_pressure(void) {
    u64 chan_id = 0;
    i64 rc = (i64)syscall3(SYS_MEM_PRESSURE, YAM_PRESSURE_OP_SUBSCRIBE, (u64)(usize)&chan_id, 0);
    if (rc <= 0 || chan_id == 0) {
        printf("P5_PRESSURE FAIL subscribe rc=%ld chan=%lu\n", (long)rc, (unsigned long)chan_id);
        return 1;
    }

    /* Allocate 16 MiB slack and mark MADV_FREE to simulate burst cached pool */
    enum { BUF_BYTES = 16 * 1024 * 1024 };
    u8 *p = (u8 *)mmap(NULL, BUF_BYTES, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED || !p) return 2;
    for (usize off = 0; off < BUF_BYTES; off += 4096) p[off] = 0x55;
    if (madvise(p, BUF_BYTES, MADV_FREE) != 0) {
        munmap(p, BUF_BYTES);
        return 3;
    }

    yam_mem_pressure_t p0, p1;
    if (syscall3(SYS_MEM_PRESSURE, YAM_PRESSURE_OP_POLL, (u64)(usize)&p0, 0) != 0) {
        munmap(p, BUF_BYTES);
        return 4;
    }

    /* Kernel injects PRESSURE_CRITICAL via YAM_NODE_MEMORY channel */
    if (syscall3(SYS_MEM_PRESSURE, YAM_PRESSURE_OP_INJECT, YAM_PRESSURE_CRITICAL, 0) != 0) {
        munmap(p, BUF_BYTES);
        return 5;
    }

    if (syscall3(SYS_MEM_PRESSURE, YAM_PRESSURE_OP_POLL, (u64)(usize)&p1, 0) != 0) {
        munmap(p, BUF_BYTES);
        return 6;
    }
    if (p1.level != YAM_PRESSURE_CRITICAL || p1.seq <= p0.seq) {
        printf("P5_PRESSURE FAIL poll level=%u seq=%u->%u\n", p1.level, p0.seq, p1.seq);
        munmap(p, BUF_BYTES);
        return 7;
    }

    yam_message_t msg;
    memset(&msg, 0, sizeof(msg));
    if (syscall2(SYS_CHANNEL_RECV, (u64)chan_id, (u64)(usize)&msg) != 0) {
        printf("P5_PRESSURE FAIL YamGraph YAM_NODE_MEMORY channel recv empty\n");
        munmap(p, BUF_BYTES);
        return 8;
    }

    /* Simulate runtime handler response: MADV_FREE reclaim + DONTNEED trim -> >90% recovered, 0 OOM kills */
    yam_mem_info_t m_before, m_after;
    get_mem_info(&m_before);
    i64 reaped = mem_reclaim(8192, 0);
    (void)syscall3(SYS_MEM_PRESSURE, YAM_PRESSURE_OP_INJECT, YAM_PRESSURE_NONE, 0);
    get_mem_info(&m_after);
    munmap(p, BUF_BYTES);

    u64 free_gained = (m_after.free_bytes > m_before.free_bytes)
        ? (m_after.free_bytes - m_before.free_bytes) : 0;
    u64 rec_pct = (free_gained * 100ULL) / (u64)BUF_BYTES;
    if (rec_pct < 90ULL || (m_after.oom_kills != m_before.oom_kills)) {
        printf("P5_PRESSURE FAIL rec_pct=%lu%% oom_delta=%lu\n",
               (unsigned long)rec_pct,
               (unsigned long)(m_after.oom_kills - m_before.oom_kills));
        return 9;
    }

    printf("P5_PRESSURE PASS chan=%lu msg_type=%u seq=%u reaped=%ld rec=%lu%% oom=0\n",
           (unsigned long)chan_id, msg.msg_type, p1.seq, (long)reaped, (unsigned long)rec_pct);
    return 0;
}

/* ---- 3. P5-6: Cgroup v2 Quotas, PSI & Deterministic OOM Isolation ---- */

static int test_cgroup_psi(void) {
    /* Create Tenant A (protected survivor) and Tenant B (constrained bomb target) */
    i64 cg_a = (i64)syscall3(SYS_CGROUP_CTL, YAM_CG_CREATE, (u64)(usize)"tenant_a", 0);
    i64 cg_b = (i64)syscall3(SYS_CGROUP_CTL, YAM_CG_CREATE, (u64)(usize)"tenant_b", 0);
    if (cg_a <= 0 || cg_b <= 0) {
        printf("P5_CGROUP FAIL create cg_a=%ld cg_b=%ld\n", (long)cg_a, (long)cg_b);
        return 1;
    }

    yam_cgroup_cfg_t cfg_a;
    memset(&cfg_a, 0, sizeof(cfg_a));
    cfg_a.mem_high = 8ULL * 1024 * 1024;
    cfg_a.mem_limit = 16ULL * 1024 * 1024;
    cfg_a.pid_max = 16;
    cfg_a.cpu_shares = 1024;
    if (syscall3(SYS_CGROUP_CTL, YAM_CG_SET_LIMITS, (u64)cg_a, (u64)(usize)&cfg_a) != 0)
        return 2;

    yam_cgroup_cfg_t cfg_b;
    memset(&cfg_b, 0, sizeof(cfg_b));
    cfg_b.mem_high = 1ULL * 1024 * 1024;
    cfg_b.mem_limit = 2ULL * 1024 * 1024;
    cfg_b.cpu_quota_us = 20000;   /* 20ms / 100ms = 20% CPU cap */
    cfg_b.cpu_period_us = 100000;
    cfg_b.pid_max = 2;            /* Max 2 tasks in tenant_b */
    cfg_b.io_max_bps = 1024 * 1024;
    cfg_b.cpu_shares = 512;
    if (syscall3(SYS_CGROUP_CTL, YAM_CG_SET_LIMITS, (u64)cg_b, (u64)(usize)&cfg_b) != 0)
        return 3;

    /* 3a. Spawn protected Tenant A survivor (1 MiB touching + heartbeat) */
    i64 pid_a = y_fork();
    if (pid_a < 0) return 4;
    if (pid_a == 0) {
        syscall3(SYS_CGROUP_CTL, YAM_CG_ATTACH, (u64)cg_a, (u64)y_getpid());
        u8 *mem = (u8 *)mmap(NULL, 1024 * 1024, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (mem != MAP_FAILED && mem) {
            for (usize off = 0; off < 1024 * 1024; off += 4096) mem[off] = 0xAA;
        }
        /* Stay alive for 2s across Tenant B OOM storm */
        for (int k = 0; k < 40; k++) y_sleep_ms(30);
        if (mem != MAP_FAILED && mem) munmap(mem, 1024 * 1024);
        exit(0);
    }

    /* 3b. Test pids.max = 2 in Tenant B (2 children ok, 3rd fork blocked cleanly) */
    i64 pid_b1 = y_fork();
    if (pid_b1 < 0) { y_waitpid(pid_a, NULL, 0); return 5; }
    if (pid_b1 == 0) {
        syscall3(SYS_CGROUP_CTL, YAM_CG_ATTACH, (u64)cg_b, (u64)y_getpid());
        i64 c1 = y_fork();
        if (c1 == 0) {
            y_sleep_ms(120);
            exit(0);
        }
        if (c1 < 0) exit(21);
        /* Wait a bit so c1 is alive holding slot 2/2, then fork c2 MUST fail! */
        i64 c2 = y_fork();
        if (c2 == 0) exit(22); /* must not succeed */
        if (c2 > 0) { y_waitpid(c2, NULL, 0); exit(23); }
        y_waitpid(c1, NULL, 0);
        exit(0);
    }
    i32 st_b1 = -1;
    y_waitpid(pid_b1, &st_b1, 0);
    if (st_b1 != 0) {
        printf("P5_CGROUP FAIL pids.max check status=0x%x\n", st_b1);
        y_waitpid(pid_a, NULL, 0);
        return 6;
    }

    /* 3c. Test cpu.max throttling (20ms / 100ms) + CPU PSI inside Tenant B */
    i64 pid_cpu = y_fork();
    if (pid_cpu < 0) { y_waitpid(pid_a, NULL, 0); return 7; }
    if (pid_cpu == 0) {
        syscall3(SYS_CGROUP_CTL, YAM_CG_ATTACH, (u64)cg_b, (u64)y_getpid());
        volatile u64 spin = 0;
        u64 t0 = now_ns();
        while (now_ns() - t0 < 220000000ULL) {
            for (int k = 0; k < 20000; k++) spin += (u64)k;
        }
        exit(0);
    }
    i32 st_cpu = -1;
    y_waitpid(pid_cpu, &st_cpu, 0);

    yam_cgroup_stats_t cg_b_cpu;
    syscall3(SYS_CGROUP_CTL, YAM_CG_GET_STATS, (u64)cg_b, (u64)(usize)&cg_b_cpu);
    if (cg_b_cpu.cpu_throttled_us == 0 || cg_b_cpu.cpu_throttled_periods == 0) {
        printf("P5_CGROUP FAIL cpu.max not throttled (thr_us=%lu periods=%lu)\n",
               (unsigned long)cg_b_cpu.cpu_throttled_us,
               (unsigned long)cg_b_cpu.cpu_throttled_periods);
        y_waitpid(pid_a, NULL, 0);
        return 8;
    }

    /* 3d. Spawn OOM memory bomb inside Tenant B (2 MiB hard cap) and measure reap latency */
    yam_mem_info_t m_before;
    get_mem_info(&m_before);
    u64 oom_t0 = now_ns();

    i64 pid_bomb = y_fork();
    if (pid_bomb < 0) { y_waitpid(pid_a, NULL, 0); return 9; }
    if (pid_bomb == 0) {
        syscall3(SYS_CGROUP_CTL, YAM_CG_ATTACH, (u64)cg_b, (u64)y_getpid());
        /* Allocate 8 MiB and touch pages rapidly -> breaches 2 MiB hard limit & invokes OOM reaper */
        u8 *bomb = (u8 *)mmap(NULL, 8ULL * 1024 * 1024, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (bomb != MAP_FAILED && bomb) {
            for (usize off = 0; off < 8ULL * 1024 * 1024; off += 4096) {
                *(volatile u64 *)(bomb + off) = 0xB0AB000000000000ULL ^ (u64)off;
            }
        }
        exit(99);
    }
    i32 st_bomb = 0;
    y_waitpid(pid_bomb, &st_bomb, 0);
    u64 oom_elapsed_ms = (now_ns() - oom_t0) / 1000000ULL;

    yam_cgroup_stats_t cg_a_st, cg_b_st;
    syscall3(SYS_CGROUP_CTL, YAM_CG_GET_STATS, (u64)cg_a, (u64)(usize)&cg_a_st);
    syscall3(SYS_CGROUP_CTL, YAM_CG_GET_STATS, (u64)cg_b, (u64)(usize)&cg_b_st);

    /* Ensure Tenant A survivor exits cleanly (unharmed!) */
    i32 st_a = -1;
    (void)y_kill(pid_a, 0);
    y_waitpid(pid_a, &st_a, 0);
    if (st_a != 0 || cg_a_st.oom_kills != 0) {
        printf("P5_CGROUP FAIL tenant_a damaged st_a=0x%x cg_a_oom=%u\n",
               st_a, cg_a_st.oom_kills);
        return 10;
    }
    if (cg_b_st.oom_kills == 0 || st_bomb == 0) {
        printf("P5_CGROUP FAIL tenant_b bomb not OOM-killed (oom=%u st_bomb=0x%x)\n",
               cg_b_st.oom_kills, st_bomb);
        return 11;
    }

    /* 3e. Verify PSI telemetry via syscall & /proc/pressure/{cpu,memory,io} */
    yam_psi_info_t psi;
    if (syscall3(SYS_MEM_PRESSURE, YAM_PRESSURE_OP_PSI, (u64)(usize)&psi, 0) != 0 ||
        psi.cpu_some_us == 0 || psi.mem_some_us == 0) {
        printf("P5_CGROUP FAIL PSI counters cpu=%lu mem=%lu\n",
               (unsigned long)psi.cpu_some_us, (unsigned long)psi.mem_some_us);
        return 12;
    }

    int pfd = open("/proc/pressure/memory", O_RDONLY);
    char pbuf[256];
    memset(pbuf, 0, sizeof(pbuf));
    if (pfd < 0 || read(pfd, pbuf, sizeof(pbuf) - 1) <= 0 || strstr(pbuf, "some avg10=") == NULL) {
        if (pfd >= 0) close(pfd);
        printf("P5_CGROUP FAIL /proc/pressure/memory\n");
        return 13;
    }
    close(pfd);

    syscall3(SYS_CGROUP_CTL, YAM_CG_DESTROY, (u64)cg_a, 0);
    syscall3(SYS_CGROUP_CTL, YAM_CG_DESTROY, (u64)cg_b, 0);

    printf("P5_CGROUP PASS pids_max=ok cpu_thr=%luus cg_b_oom=%u bomb_reap=%lums tenant_a_alive=ok psi_cpu=%luus psi_mem=%luus\n",
           (unsigned long)cg_b_cpu.cpu_throttled_us, cg_b_st.oom_kills,
           (unsigned long)oom_elapsed_ms,
           (unsigned long)psi.cpu_some_us, (unsigned long)psi.mem_some_us);
    return 0;
}

/* ---- 4. Phase 3 t5: Uniform cgroup v2 + RLIMIT across fork/mmap/brk/FD ---- */

static int test_limits_uniform(void) {
    i64 cg = (i64)syscall3(SYS_CGROUP_CTL, YAM_CG_CREATE, (u64)(usize)"limit_cg", 0);
    if (cg <= 0) {
        printf("P5_LIMITS FAIL cgroup create\n");
        return 1;
    }
    yam_cgroup_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.mem_limit = 4ULL * 1024 * 1024;
    cfg.mem_high = 2ULL * 1024 * 1024;
    cfg.pid_max = 8;
    if (syscall3(SYS_CGROUP_CTL, YAM_CG_SET_LIMITS, (u64)cg, (u64)(usize)&cfg) != 0) {
        syscall3(SYS_CGROUP_CTL, YAM_CG_DESTROY, (u64)cg, 0);
        return 2;
    }

    /* Child 1: RLIMIT_NOFILE/AS/DATA inside the cgroup */
    pid_t c1 = y_fork();
    if (c1 < 0) {
        syscall3(SYS_CGROUP_CTL, YAM_CG_DESTROY, (u64)cg, 0);
        return 3;
    }
    if (c1 == 0) {
        syscall3(SYS_CGROUP_CTL, YAM_CG_ATTACH, (u64)cg, (u64)y_getpid());
        struct rlimit rl;
        rl.rlim_cur = 4;
        rl.rlim_max = 4;
        if (setrlimit(RLIMIT_NOFILE, &rl) != 0) _exit(10);
        int f1 = open("/etc/motd", O_RDONLY);
        if (f1 < 0) _exit(11);
        int f2 = open("/etc/motd", O_RDONLY);
        if (f2 >= 0) _exit(12);
        if (errno != EMFILE) _exit(13);
        close(f1);

        rl.rlim_cur = 32ULL * 1024 * 1024;
        rl.rlim_max = 32ULL * 1024 * 1024;
        if (setrlimit(RLIMIT_AS, &rl) != 0) _exit(14);
        void *big = mmap(NULL, 64ULL * 1024 * 1024, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (big != MAP_FAILED) _exit(15);

        rl.rlim_cur = 64ULL * 1024;
        rl.rlim_max = 64ULL * 1024;
        if (setrlimit(RLIMIT_DATA, &rl) != 0) _exit(16);
        u64 b0 = syscall1(SYS_BRK, 0);
        u64 b1 = syscall1(SYS_BRK, b0 + 1024 * 1024);
        if (b1 != b0) _exit(17);
        _exit(0);
    }
    i32 st1 = -1;
    y_waitpid(c1, &st1, 0);
    if (st1 != 0) {
        printf("P5_LIMITS FAIL child1 status=0x%x\n", st1);
        syscall3(SYS_CGROUP_CTL, YAM_CG_DESTROY, (u64)cg, 0);
        return 4;
    }

    /* Child 2: cgroup mem_limit=4MiB enforced on brk/mmap fault paths */
    yam_cgroup_stats_t st_before;
    memset(&st_before, 0, sizeof(st_before));
    syscall3(SYS_CGROUP_CTL, YAM_CG_GET_STATS, (u64)cg, (u64)(usize)&st_before);

    pid_t c2 = y_fork();
    if (c2 < 0) {
        syscall3(SYS_CGROUP_CTL, YAM_CG_DESTROY, (u64)cg, 0);
        return 5;
    }
    if (c2 == 0) {
        syscall3(SYS_CGROUP_CTL, YAM_CG_ATTACH, (u64)cg, (u64)y_getpid());
        u64 b0 = syscall1(SYS_BRK, 0);
        u64 b1 = syscall1(SYS_BRK, b0 + 8ULL * 1024 * 1024);
        if (b1 > b0) {
            volatile u8 *p = (volatile u8 *)(usize)b0;
            for (u64 off = 0; off < (b1 - b0); off += 4096) p[off] = 0x5A;
        }
        volatile u8 *m = (volatile u8 *)mmap(NULL, 8ULL * 1024 * 1024,
                                             PROT_READ | PROT_WRITE,
                                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m != MAP_FAILED && m) {
            for (usize off = 0; off < 8ULL * 1024 * 1024; off += 4096) m[off] = 0xA5;
        }
        _exit(20);
    }
    i32 st2 = 0;
    y_waitpid(c2, &st2, 0);
    yam_cgroup_stats_t st_after;
    memset(&st_after, 0, sizeof(st_after));
    syscall3(SYS_CGROUP_CTL, YAM_CG_GET_STATS, (u64)cg, (u64)(usize)&st_after);
    syscall3(SYS_CGROUP_CTL, YAM_CG_DESTROY, (u64)cg, 0);

    if (st2 == 0) {
        printf("P5_LIMITS FAIL cgroup child not contained status=0x%x\n", st2);
        return 6;
    }
    if (st_after.oom_kills <= st_before.oom_kills) {
        printf("P5_LIMITS FAIL cgroup oom_kills=%u\n", st_after.oom_kills);
        return 7;
    }
    printf("P5_LIMITS PASS rlimit_nofile=EMFILE rlimit_as=ok rlimit_data=ok "
           "cgroup_mem=ok cgroup_oom=%u\n", st_after.oom_kills);
    return 0;
}

int main(int argc, char **argv) {
    int run_all = (argc <= 1);
    const char *mode = (argc > 1) ? argv[1] : "--all";
    if (strcmp(mode, "--all") == 0) run_all = 1;

    int rc = 0;
    if (run_all || strcmp(mode, "--madvise") == 0) {
        rc = test_madvise();
        if (rc != 0) return rc;
    }
    if (run_all || strcmp(mode, "--pressure") == 0) {
        rc = test_pressure();
        if (rc != 0) return rc;
    }
    if (run_all || strcmp(mode, "--cgroup-psi") == 0) {
        rc = test_cgroup_psi();
        if (rc != 0) return rc;
    }
    if (run_all || strcmp(mode, "--limits") == 0) {
        rc = test_limits_uniform();
        if (rc != 0) return rc;
    }
    return 0;
}
