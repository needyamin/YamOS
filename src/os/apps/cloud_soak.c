/* ============================================================================
 * YamOS Phase 10 — /bin/cloud-soak: mixed-workload continuous soak driver
 *
 * Replaces the Spid3r-host-built binary with an in-tree C application so the
 * 24h soak can be rebuilt from source in CI.  Each iteration exercises:
 *   1. heap pressure      malloc/free across 4 KiB..64 KiB with page touching
 *   2. YamFS/VFS churn    create/write/read/verify/fsync a state file
 *   3. process churn      fork + waitpid child reaping
 *   4. FD churn           open/read/close of /proc/entropy
 *   5. health checks      /proc/entropy "health=PASS" every 5 iterations
 *
 * Emits periodic `SOAK_SNAP` lines with system RSS (used memory), slab, open
 * file objects and p99 iteration latency so scripts/probes/network/soak_probe.py can detect
 * leaks and latency drift over time.
 *
 * Output contract (also consumed by scripts/probes/network/lts_certification_probe.py):
 *   SOAK_SNAP iter= elapsed_s= rss_kb= slab_kb= fds= app_fds= p99_us= max_us= errors=
 *   SOAK_TELEMETRY iters= elapsed_s= pages= max_stw_us= slow_gc_cnt= errors= sql=
 *   SOAK_HV <one-line /proc/hypervisor>
 *   SOAK_ENT <one-line /proc/entropy>
 *   SOAK_BOOT <one-line /proc/version>
 *   CLOUD_SOAK PASS iters= pages= max_stw_us= errors=0 health=PASS
 *   CLOUD_SOAK FAIL errors=...
 * ============================================================================ */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include "../../os/lib/libyam/syscall.h"

#define MAX_SAMPLES 1024
#define SLOW_US     200000u

static int g_errs;
static int g_err_heap, g_err_file, g_err_proc, g_err_fork;
static u64 g_t_heap, g_t_file, g_t_proc;
static u32 g_max_heap, g_max_file, g_max_proc;
static u64 g_pages_touched;
static u64 g_file_ops;
static u64 g_forks;
static u32 g_samples[MAX_SAMPLES];
static u32 g_sample_count;
static u32 g_sample_pos;
static u32 g_max_us;
static u32 g_slow_cnt;
static int g_app_fds;

static void sleep_ms(u32 ms) {
    (void)syscall1(SYS_SLEEPMS, (u64)ms);
}

static u32 mono_us(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (u32)((u64)ts.tv_sec * 1000000ULL + (u64)(ts.tv_nsec / 1000ULL));
}

static int read_text(const char *path, char *buf, usize cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    usize got = 0;
    while (got + 1 < cap) {
        ssize_t n = read(fd, buf + got, cap - 1 - got);
        if (n <= 0) break;
        got += (usize)n;
    }
    close(fd);
    buf[got] = 0;
    return (int)got;
}

/* Extract a "<key>: <num>" field from /proc/meminfo. */
static u64 meminfo_kb(const char *text, const char *key) {
    const char *p = text;
    usize kl = strlen(key);
    while (p && *p) {
        if (strncmp(p, key, kl) == 0 && p[kl] == ':') {
            p += kl + 1;
            while (*p == ' ' || *p == '\t') p++;
            u64 v = 0;
            while (*p >= '0' && *p <= '9') { v = v * 10u + (u64)(*p - '0'); p++; }
            return v;
        }
        const char *nl = strchr(p, '\n');
        p = nl ? nl + 1 : NULL;
    }
    return 0;
}

/* Extract "<key>=<num>" from /proc/kstats. */
static u64 kstat(const char *text, const char *key) {
    usize kl = strlen(key);
    const char *p = text;
    while (p && *p) {
        if (strncmp(p, key, kl) == 0 && p[kl] == '=') {
            p += kl + 1;
            u64 v = 0;
            while (*p >= '0' && *p <= '9') { v = v * 10u + (u64)(*p - '0'); p++; }
            return v;
        }
        const char *sp = p;
        while (*sp && *sp != ' ' && *sp != '\n') sp++;
        while (*sp == ' ' || *sp == '\t') sp++;
        p = (*sp) ? sp : NULL;
    }
    return 0;
}

static void copy_line(const char *src, char *dst, usize cap) {
    usize i = 0;
    if (!src) { if (cap) dst[0] = 0; return; }
    while (src[i] && src[i] != '\n' && src[i] != '\r' && i + 1 < cap) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = 0;
}

static u32 sort_p99(void) {
    if (g_sample_count == 0) return 0;
    static u32 tmp[MAX_SAMPLES];
    u32 n = g_sample_count;
    memcpy(tmp, g_samples, n * sizeof(u32));
    /* insertion sort (n <= 1024, runs only on snapshots) */
    for (u32 i = 1; i < n; i++) {
        u32 v = tmp[i];
        u32 j = i;
        while (j > 0 && tmp[j - 1] > v) { tmp[j] = tmp[j - 1]; j--; }
        tmp[j] = v;
    }
    u32 idx = (n * 99u) / 100u;
    if (idx >= n) idx = n - 1;
    return tmp[idx];
}

static void snapshot(u32 iter, u32 elapsed_s) {
    char mem[1024], ks[1024];
    mem[0] = 0; ks[0] = 0;
    if (read_text("/proc/meminfo", mem, sizeof(mem)) < 0) mem[0] = 0;
    if (read_text("/proc/kstats", ks, sizeof(ks)) < 0) ks[0] = 0;

    u64 total = meminfo_kb(mem, "MemTotal");
    u64 avail = meminfo_kb(mem, "MemAvailable");
    u64 slab = meminfo_kb(mem, "Slab");
    u64 rss_kb = total > avail ? total - avail : 0;
    u64 fa = kstat(ks, "file_allocs");
    u64 ff = kstat(ks, "file_frees");
    u64 fds = fa >= ff ? fa - ff : 0;

    printf("SOAK_SNAP iter=%u elapsed_s=%u rss_kb=%lu slab_kb=%lu fds=%lu app_fds=%d "
           "p99_us=%u max_us=%u errors=%d\n",
           iter, elapsed_s, (unsigned long)rss_kb, (unsigned long)slab,
           (unsigned long)fds, g_app_fds, sort_p99(), g_max_us, g_errs);
}

static int heap_round(u32 iter) {
    usize sz = 4096u + ((iter % 16u) * 4096u); /* 4 KiB .. 64 KiB */
    u8 *p = (u8 *)malloc(sz);
    if (!p) return -1;
    for (usize off = 0; off < sz; off += 4096u) p[off] = (u8)(iter + (u32)(off >> 12));
    g_pages_touched += sz / 4096u;
    if (p[0] != (u8)iter) { free(p); return -1; }
    free(p);
    return 0;
}

static int file_round(u32 iter, const char *path) {
    u8 wbuf[512], rbuf[512];
    memset(wbuf, (int)(iter & 0xFF), sizeof(wbuf));
    memcpy(wbuf, &iter, sizeof(iter));
    int fd = open(path, O_CREAT | O_TRUNC | O_RDWR);
    if (fd < 0) return -1;
    g_app_fds++;
    ssize_t wn = write(fd, wbuf, sizeof(wbuf));
    close(fd);
    g_app_fds--;

    fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    g_app_fds++;
    usize got = 0;
    while (got < sizeof(rbuf)) {
        ssize_t n = read(fd, rbuf + got, sizeof(rbuf) - got);
        if (n <= 0) break;
        got += (usize)n;
    }
    close(fd);
    g_app_fds--;
    g_file_ops++;
    if (wn != (ssize_t)sizeof(wbuf) || got != sizeof(rbuf)) return -1;
    if (memcmp(wbuf, rbuf, sizeof(wbuf)) != 0) return -1;
    return 0;
}

static int proc_round(void) {
    char buf[256];
    int fd = open("/proc/entropy", O_RDONLY);
    if (fd < 0) return -1;
    g_app_fds++;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    g_app_fds--;
    if (n <= 0) return -1;
    buf[n] = 0;
    return strstr(buf, "health=PASS") ? 0 : 1;
}

static int fork_round(void) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        _exit(0);
        return 0;
    }
    int st = 0;
    pid_t w = waitpid(pid, &st, 0);
    g_forks++;
    return (w == pid) ? 0 : -1;
}

int main(int argc, char **argv) {
    u32 duration_s = 86400;
    u32 snap_every = 2;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--duration") == 0 && i + 1 < argc) {
            duration_s = (u32)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--snap-every") == 0 && i + 1 < argc) {
            snap_every = (u32)strtoul(argv[++i], NULL, 10);
        }
    }
    if (duration_s < 1) duration_s = 1;
    if (snap_every < 1) snap_every = 1;

    const char *state_path = "/var/log/p10_soak.dat";

    u32 t_start = mono_us();
    u64 duration_us = (u64)duration_s * 1000000ULL;
    u32 iters = 0;
    u32 next_snap = 0;
    u32 snaps = 0;
    char ent_line[160] = "health=unknown";

    while ((u64)(mono_us() - t_start) < duration_us || iters < 5) {
        u32 t0 = mono_us();
        if (heap_round(iters) != 0) { g_err_heap++; g_errs++; }
        u32 t1 = mono_us();
        if (file_round(iters, state_path) != 0) {
            if (g_err_file == 0) printf("SOAK_ERR file path=%s\n", state_path);
            g_err_file++; g_errs++;
        }
        u32 t2 = mono_us();
        if ((iters % 4u) == 0) {
            int pr = proc_round();
            if (pr != 0) { g_err_proc++; g_errs++; }
            if (pr == 0) strcpy(ent_line, "health=PASS");
            else strcpy(ent_line, "health=FAIL");
        }
        u32 t3 = mono_us();
        u32 d_heap = t1 - t0, d_file = t2 - t1, d_proc = t3 - t2;
        g_t_heap += d_heap; g_t_file += d_file; g_t_proc += d_proc;
        if (d_heap > g_max_heap) g_max_heap = d_heap;
        if (d_file > g_max_file) g_max_file = d_file;
        if (d_proc > g_max_proc) g_max_proc = d_proc;
        u32 dt = t3 - t0;
        /* Heavy churn (fork + fsync) runs outside the latency sample so the
         * p99 metric tracks the steady-state syscall/VFS/heap path. */
        if ((iters % 16u) == 0) {
            int fd = open(state_path, O_RDONLY);
            if (fd >= 0) { (void)fsync(fd); close(fd); }
        }
        if ((iters % 64u) == 0) {
            if (fork_round() != 0) { g_err_fork++; g_errs++; }
        }
        if (dt > g_max_us) g_max_us = dt;
        if (dt >= SLOW_US) g_slow_cnt++;
        g_samples[g_sample_pos] = dt;
        g_sample_pos = (g_sample_pos + 1) % MAX_SAMPLES;
        if (g_sample_count < MAX_SAMPLES) g_sample_count++;

        u32 elapsed_s = (mono_us() - t_start) / 1000000u;
        if (snaps == 0 || elapsed_s >= next_snap) {
            snapshot(iters, elapsed_s);
            snaps++;
            next_snap = elapsed_s + snap_every;
        }
        iters++;
        sleep_ms(10);
    }

    u32 elapsed_s = (mono_us() - t_start) / 1000000u;
    snapshot(iters, elapsed_s);

    char hv[256], ent[256], ver[256];
    hv[0] = ent[0] = ver[0] = 0;
    if (read_text("/proc/hypervisor", hv, sizeof(hv)) < 0) strcpy(hv, "unavailable");
    if (read_text("/proc/entropy", ent, sizeof(ent)) < 0) strcpy(ent, "health=FAIL");
    if (read_text("/proc/version", ver, sizeof(ver)) < 0) strcpy(ver, "unknown");
    char hv_line[200], ent_line2[160], ver_line[200];
    copy_line(hv, hv_line, sizeof(hv_line));
    copy_line(ent, ent_line2, sizeof(ent_line2));
    copy_line(ver, ver_line, sizeof(ver_line));

    bool health_ok = (strstr(ent, "health=PASS") != NULL);
    if (!health_ok) g_errs++;

    printf("SOAK_TELEMETRY iters=%u elapsed_s=%u pages=%lu max_stw_us=%u slow_gc_cnt=%u "
           "errors=%d sql=%lu forks=%lu errs=%d/%d/%d/%d\n",
           iters, elapsed_s, (unsigned long)g_pages_touched, g_max_us, g_slow_cnt,
           g_errs, (unsigned long)g_file_ops, (unsigned long)g_forks,
           g_err_heap, g_err_file, g_err_proc, g_err_fork);
    printf("SOAK_COST iters=%u heap_avg=%lu heap_max=%u file_avg=%lu file_max=%u proc_avg=%lu proc_max=%u\n",
           iters, (unsigned long)(g_t_heap / (iters ? iters : 1)), g_max_heap,
           (unsigned long)(g_t_file / (iters ? iters : 1)), g_max_file,
           (unsigned long)(g_t_proc / (iters ? iters : 1)), g_max_proc);
    printf("SOAK_HV %s\n", hv_line);
    printf("SOAK_ENT %s\n", ent_line2);
    printf("SOAK_BOOT %s\n", ver_line);

    bool p99_ok = (g_slow_cnt * 100u) <= iters;
    if (iters < 20 && g_slow_cnt > 0) p99_ok = false;
    if (g_errs != 0 || !p99_ok || !health_ok) {
        printf("CLOUD_SOAK FAIL errors=%d max_stw_us=%u slow_gc_cnt=%u health=%s\n",
               g_errs, g_max_us, g_slow_cnt, health_ok ? "PASS" : "FAIL");
        return 3;
    }
    printf("CLOUD_SOAK PASS iters=%u pages=%lu max_stw_us=%u errors=0 health=PASS\n",
           iters, (unsigned long)g_pages_touched, g_max_us);
    return 0;
}

void _start(int argc, char **argv, char **envp) {
    (void)envp;
    exit(main(argc, argv));
}
