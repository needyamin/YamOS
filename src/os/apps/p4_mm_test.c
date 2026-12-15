#include "stdio.h"
#include "stdlib.h"
#include "string.h"
#include "pthread.h"
#include "unistd.h"
#include "fcntl.h"
#include "time.h"
#include "sys/mman.h"
#include "../libyam/syscall.h"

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

/* ---- 1. 64-Thread Concurrent mmap/munmap + PCP Fast-Path Test (P4-2) ---- */

typedef struct {
    int tid;
    int ops;
    int err;
} pcp_arg_t;

static void *pcp_worker(void *arg) {
    pcp_arg_t *pa = (pcp_arg_t *)arg;
    for (int i = 0; i < pa->ops; i++) {
        volatile u64 *p = (volatile u64 *)mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED || !p) {
            pa->err = 1;
            return (void *)1;
        }
        *p = 0x5A5A000000000000ULL ^ ((u64)pa->tid << 16) ^ (u64)i;
        if (*p != (0x5A5A000000000000ULL ^ ((u64)pa->tid << 16) ^ (u64)i)) {
            munmap((void *)p, 4096);
            pa->err = 2;
            return (void *)2;
        }
        if (munmap((void *)p, 4096) != 0) {
            pa->err = 3;
            return (void *)3;
        }
    }
    return NULL;
}

static int test_pcp64(void) {
    yam_mem_info_t before, after;
    if (get_mem_info(&before) != 0) return 1;

    enum { NTH = 64, OPS = 150 };
    pthread_t th[NTH];
    pcp_arg_t args[NTH];
    u64 t0 = now_ns();
    for (int i = 0; i < NTH; i++) {
        args[i].tid = i;
        args[i].ops = OPS;
        args[i].err = 0;
        if (pthread_create(&th[i], NULL, pcp_worker, &args[i]) != 0) {
            printf("P4_PCP64 FAIL pthread_create %d\n", i);
            return 2;
        }
    }
    for (int i = 0; i < NTH; i++) {
        pthread_join(th[i], NULL);
        if (args[i].err != 0) {
            printf("P4_PCP64 FAIL worker %d err=%d\n", i, args[i].err);
            return 3;
        }
    }
    u64 dt_ms = (now_ns() - t0) / 1000000ULL;
    if (get_mem_info(&after) != 0) return 4;

    u64 d_alloc = after.pcp_fast_allocs - before.pcp_fast_allocs;
    u64 d_free  = after.pcp_fast_frees - before.pcp_fast_frees;
    u64 d_buddy = after.buddy_fallbacks - before.buddy_fallbacks;
    if (d_alloc < (u64)(NTH * OPS) || d_free < (u64)(NTH * OPS)) {
        printf("P4_PCP64 FAIL fast_alloc=%lu fast_free=%lu\n",
               (unsigned long)d_alloc, (unsigned long)d_free);
        return 5;
    }

    printf("P4_PCP64 PASS threads=%d ops=%d fast_allocs=%lu fast_frees=%lu buddy_batches=%lu ms=%lu\n",
           NTH, NTH * OPS, (unsigned long)d_alloc, (unsigned long)d_free,
           (unsigned long)d_buddy, (unsigned long)dt_ms);
    return 0;
}

/* ---- 2. 16 GiB Sparse Demand Paging & Zero-Page CoW (P4-3) ---- */

static int test_anon16g(void) {
    const usize sz16g = 16ULL * 1024ULL * 1024ULL * 1024ULL;
    yam_mem_info_t before, mid, after;
    get_mem_info(&before);

    u64 t0 = now_ns();
    volatile u64 *base = (volatile u64 *)mmap(NULL, sz16g, PROT_READ | PROT_WRITE,
                                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    u64 mmap_ns = now_ns() - t0;
    if (base == MAP_FAILED || !base) {
        printf("P4_ANON16G FAIL mmap\n");
        return 1;
    }

    static const usize offsets[6] = {
        0ULL,
        1ULL * 1024ULL * 1024ULL * 1024ULL,
        4ULL * 1024ULL * 1024ULL * 1024ULL,
        8ULL * 1024ULL * 1024ULL * 1024ULL,
        12ULL * 1024ULL * 1024ULL * 1024ULL,
        16ULL * 1024ULL * 1024ULL * 1024ULL - 4096ULL
    };

    /* Read-fault sparse offsets -> shared zero page */
    for (int i = 0; i < 6; i++) {
        u64 v = base[offsets[i] / sizeof(u64)];
        if (v != 0) {
            munmap((void *)base, sz16g);
            printf("P4_ANON16G FAIL nonzero read at %d: 0x%lx\n", i, (unsigned long)v);
            return 2;
        }
    }
    get_mem_info(&mid);

    /* Write-fault sparse offsets -> CoW promotion */
    for (int i = 0; i < 6; i++) {
        base[offsets[i] / sizeof(u64)] = 0xA11CE00000000000ULL + (u64)i;
    }
    for (int i = 0; i < 6; i++) {
        u64 got = base[offsets[i] / sizeof(u64)];
        u64 exp = 0xA11CE00000000000ULL + (u64)i;
        if (got != exp) {
            munmap((void *)base, sz16g);
            printf("P4_ANON16G FAIL writeback check %d\n", i);
            return 3;
        }
        /* Neighboring page still reads 0 from shared zero page */
        if (i < 5) {
            u64 z = base[(offsets[i] + 4096ULL) / sizeof(u64)];
            if (z != 0) {
                munmap((void *)base, sz16g);
                printf("P4_ANON16G FAIL neighbor nonzero\n");
                return 4;
            }
        }
    }
    get_mem_info(&after);
    munmap((void *)base, sz16g);

    u64 dz = mid.zero_faults - before.zero_faults;
    u64 dc = after.cow_faults - mid.cow_faults;
    if (dz < 6 || dc < 6) {
        printf("P4_ANON16G FAIL dz=%lu dc=%lu\n", (unsigned long)dz, (unsigned long)dc);
        return 5;
    }
    printf("P4_ANON16G PASS mmap_ns=%lu zero_faults=%lu cow_faults=%lu\n",
           (unsigned long)mmap_ns, (unsigned long)dz, (unsigned long)dc);
    return 0;
}

/* ---- 3. 48 GiB Concurrent Thread Fault + 2 MiB HugePage (P4-GATE) ---- */

typedef struct {
    int   tid;
    usize span;
    usize stride;
    u64   read_faults;
    u64   write_faults;
    int   err;
} fault48_arg_t;

static void *fault48_worker(void *arg) {
    fault48_arg_t *fa = (fault48_arg_t *)arg;
    volatile u64 *p = (volatile u64 *)mmap(NULL, fa->span, PROT_READ | PROT_WRITE,
                                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED || !p) {
        fa->err = 1;
        return (void *)1;
    }

    /* Touch read faults across the entire 6 GiB slice */
    for (usize off = 0; off < fa->span; off += fa->stride) {
        if (p[off / sizeof(u64)] != 0) {
            munmap((void *)p, fa->span);
            fa->err = 2;
            return (void *)2;
        }
        fa->read_faults++;
    }

    /* Promote sparse pages via CoW write across the 6 GiB slice */
    usize wstep = fa->span / 32ULL;
    for (int k = 0; k < 32; k++) {
        usize off = (usize)k * wstep;
        u64 pat = 0x4869676800000000ULL | ((u64)fa->tid << 16) | (u64)k;
        p[off / sizeof(u64)] = pat;
        if (p[off / sizeof(u64)] != pat) {
            munmap((void *)p, fa->span);
            fa->err = 3;
            return (void *)3;
        }
        fa->write_faults++;
    }

    if (munmap((void *)p, fa->span) != 0) {
        fa->err = 4;
        return (void *)4;
    }
    return NULL;
}

static int test_fault48g_and_huge(void) {
    yam_mem_info_t before, after;
    get_mem_info(&before);

    /* 8 threads * 6 GiB = 48 GiB faulted concurrently across cores */
    enum { NTH = 8 };
    const usize slice = 6ULL * 1024ULL * 1024ULL * 1024ULL;
    const usize stride = 2ULL * 1024ULL * 1024ULL; /* 3,072 pages/thread = 24,576 across 48 GiB */

    pthread_t th[NTH];
    fault48_arg_t args[NTH];
    u64 t0 = now_ns();
    for (int i = 0; i < NTH; i++) {
        args[i].tid = i;
        args[i].span = slice;
        args[i].stride = stride;
        args[i].read_faults = 0;
        args[i].write_faults = 0;
        args[i].err = 0;
        if (pthread_create(&th[i], NULL, fault48_worker, &args[i]) != 0) {
            printf("P4_FAULT48G FAIL pthread_create %d\n", i);
            return 1;
        }
    }
    u64 total_r = 0, total_w = 0;
    for (int i = 0; i < NTH; i++) {
        pthread_join(th[i], NULL);
        if (args[i].err != 0) {
            printf("P4_FAULT48G FAIL worker %d err=%d\n", i, args[i].err);
            return 2;
        }
        total_r += args[i].read_faults;
        total_w += args[i].write_faults;
    }

    /* Also exercise explicit 2 MiB MAP_HUGETLB + fork CoW */
    const usize huge_sz = 4ULL * 1024ULL * 1024ULL; /* 2 x 2 MiB huge pages */
    volatile u64 *hp = (volatile u64 *)mmap(NULL, huge_sz, PROT_READ | PROT_WRITE,
                                             MAP_PRIVATE | MAP_ANONYMOUS | MAP_HUGETLB, -1, 0);
    if (hp == MAP_FAILED || !hp) {
        printf("P4_FAULT48G FAIL MAP_HUGETLB mmap\n");
        return 3;
    }
    hp[0] = 0x200000BEEFCAFE01ULL;
    hp[(2ULL * 1024ULL * 1024ULL) / sizeof(u64)] = 0x200000BEEFCAFE02ULL;
    pid_t pid = fork();
    if (pid < 0) {
        munmap((void *)hp, huge_sz);
        printf("P4_FAULT48G FAIL huge fork\n");
        return 4;
    }
    if (pid == 0) {
        if (hp[0] != 0x200000BEEFCAFE01ULL) _exit(1);
        hp[0] = 0xC0C0A00000000001ULL;
        if (hp[0] != 0xC0C0A00000000001ULL) _exit(2);
        _exit(0);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    if (status != 0 || hp[0] != 0x200000BEEFCAFE01ULL) {
        munmap((void *)hp, huge_sz);
        printf("P4_FAULT48G FAIL huge cow status=%d val=0x%lx\n", status, (unsigned long)hp[0]);
        return 5;
    }
    munmap((void *)hp, huge_sz);

    u64 dt_ms = (now_ns() - t0) / 1000000ULL;
    get_mem_info(&after);
    u64 dh = after.huge_faults - before.huge_faults;
    if (dh < 2) {
        printf("P4_FAULT48G FAIL huge_faults=%lu\n", (unsigned long)dh);
        return 6;
    }

    printf("P4_FAULT48G PASS gb=48 threads=%d r_faults=%lu w_faults=%lu huge_faults=%lu ms=%lu\n",
           NTH, (unsigned long)total_r, (unsigned long)total_w,
           (unsigned long)dh, (unsigned long)dt_ms);
    return 0;
}

/* ---- 4. Guard-Page MAP_GROWSDOWN Auto-Expansion (P4-3) ---- */

static int test_growsdown(void) {
    yam_mem_info_t before, after;
    get_mem_info(&before);

    /* Place a growable stack-like region at an explicit aligned VA with clear space below */
    u8 *top_region = (u8 *)mmap((void *)0x0000400001000000ULL, 16384,
                                PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS | MAP_GROWSDOWN | MAP_FIXED,
                                -1, 0);
    if (top_region == MAP_FAILED || !top_region) {
        printf("P4_GROWSDOWN FAIL mmap\n");
        return 1;
    }

    /* Fault top page and descend 64 KiB below initial mapping */
    volatile u64 *p_top = (volatile u64 *)(top_region + 12288);
    *p_top = 0x1111222233334444ULL;
    volatile u64 *p_grow1 = (volatile u64 *)(top_region - 4096);
    *p_grow1 = 0x5555666677778888ULL;
    volatile u64 *p_grow2 = (volatile u64 *)(top_region - 65536);
    *p_grow2 = 0x9999AAAABBBBCCCCULL;

    if (*p_top != 0x1111222233334444ULL ||
        *p_grow1 != 0x5555666677778888ULL ||
        *p_grow2 != 0x9999AAAABBBBCCCCULL) {
        printf("P4_GROWSDOWN FAIL readback\n");
        return 2;
    }

    /* Verify guard page beyond 8 MiB stack limit faults cleanly in a child */
    pid_t pid = fork();
    if (pid < 0) return 3;
    if (pid == 0) {
        volatile u64 *guard = (volatile u64 *)(0x0000400001000000ULL + 16384 - (8ULL * 1024ULL * 1024ULL));
        *guard = 0xDEAD;
        _exit(0);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    if (st == 0) {
        printf("P4_GROWSDOWN FAIL guard page did not fault!\n");
        return 4;
    }

    munmap((void *)(top_region - 65536), 65536 + 16384);
    get_mem_info(&after);
    u64 dg = after.stack_grows - before.stack_grows;
    if (dg < 2) {
        printf("P4_GROWSDOWN FAIL stack_grows=%lu\n", (unsigned long)dg);
        return 5;
    }
    printf("P4_GROWSDOWN PASS grows=%lu guard_killed_status=%d\n",
           (unsigned long)dg, st);
    return 0;
}

/* ---- 5. Unified Radix File Page Cache, mmap(fd), Writeback & Reclaim (P4-4) ---- */

static ssize_t write_full(int fd, const void *buf, size_t len) {
    const u8 *p = (const u8 *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t w = write(fd, p + done, len - done);
        if (w <= 0) return -1;
        done += (size_t)w;
    }
    return (ssize_t)done;
}

static ssize_t read_full(int fd, void *buf, size_t len) {
    u8 *p = (u8 *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t r = read(fd, p + done, len - done);
        if (r < 0) return -1;
        if (r == 0) break;
        done += (size_t)r;
    }
    return (ssize_t)done;
}

static int test_pagecache_reclaim(void) {
    const char *path = "/home/p4_cache_test.bin";
    enum { NPAGES = 32, FSIZE = NPAGES * 4096 };
    u8 *buf = (u8 *)malloc(FSIZE);
    if (!buf) return 1;
    for (int p = 0; p < NPAGES; p++) {
        memset(buf + p * 4096, (u8)(0x40 + p), 4096);
    }

    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC);
    if (fd < 0) {
        free(buf);
        printf("P4_PAGECACHE FAIL create %s\n", path);
        return 2;
    }
    if (write_full(fd, buf, FSIZE) != FSIZE) {
        close(fd);
        free(buf);
        printf("P4_PAGECACHE FAIL write\n");
        return 3;
    }
    close(fd);

    yam_mem_info_t before, after_reads, after_reclaim;
    get_mem_info(&before);

    /* 40 passes over 32 pages = 1,280 page accesses -> >95% hit rate */
    u8 *rbuf = (u8 *)malloc(FSIZE);
    if (!rbuf) { free(buf); return 4; }
    for (int round = 0; round < 40; round++) {
        int rfd = open(path, O_RDONLY);
        if (rfd < 0) { free(rbuf); free(buf); return 5; }
        ssize_t n = read_full(rfd, rbuf, FSIZE);
        close(rfd);
        if (n != FSIZE || memcmp(rbuf, buf, FSIZE) != 0) {
            free(rbuf);
            free(buf);
            printf("P4_PAGECACHE FAIL read verify round=%d n=%ld\n", round, (long)n);
            return 6;
        }
    }
    get_mem_info(&after_reads);

    u64 dh = after_reads.pagecache_hits - before.pagecache_hits;
    u64 dm = after_reads.pagecache_misses - before.pagecache_misses;
    u64 hit_pct = (dh + dm) > 0 ? (dh * 100ULL) / (dh + dm) : 0;
    if (hit_pct < 95) {
        free(rbuf);
        free(buf);
        printf("P4_PAGECACHE FAIL low hit_rate=%lu%% (%lu/%lu)\n",
               (unsigned long)hit_pct, (unsigned long)dh, (unsigned long)(dh + dm));
        return 7;
    }

    /* Unified MAP_SHARED file mmap coherence + dirty writeback + clean page reclaim */
    int mfd = open(path, O_RDWR);
    if (mfd < 0) { free(rbuf); free(buf); return 8; }
    volatile u8 *mapped = (volatile u8 *)mmap(NULL, FSIZE, PROT_READ | PROT_WRITE,
                                               MAP_SHARED, mfd, 0);
    if (mapped == MAP_FAILED || !mapped) {
        close(mfd);
        free(rbuf);
        free(buf);
        printf("P4_PAGECACHE FAIL mmap(fd)\n");
        return 9;
    }
    if (mapped[0] != 0x40 || mapped[4096 * 5] != 0x45) {
        munmap((void *)mapped, FSIZE);
        close(mfd);
        free(rbuf);
        free(buf);
        printf("P4_PAGECACHE FAIL mmap content mismatch\n");
        return 10;
    }
    /* Dirty page 0 and page 31 through MAP_SHARED */
    mapped[0] = 0xE1;
    mapped[FSIZE - 1] = 0xE2;
    munmap((void *)mapped, FSIZE);
    close(mfd);

    /* Flush dirty pages + reclaim clean cold pages under pressure */
    i64 evicted = mem_reclaim(512, 1);
    get_mem_info(&after_reclaim);
    if (evicted < NPAGES) {
        free(rbuf);
        free(buf);
        printf("P4_PAGECACHE FAIL evicted=%ld < %d\n", (long)evicted, NPAGES);
        return 11;
    }

    /* Re-read from disk after eviction to confirm writeback durability */
    int vfd = open(path, O_RDONLY);
    if (vfd < 0) { free(rbuf); free(buf); return 12; }
    memset(rbuf, 0, FSIZE);
    ssize_t vn = read_full(vfd, rbuf, FSIZE);
    close(vfd);
    if (vn != FSIZE || rbuf[0] != 0xE1 || rbuf[FSIZE - 1] != 0xE2) {
        u8 b0 = rbuf[0];
        u8 blast = rbuf[FSIZE - 1];
        free(rbuf);
        free(buf);
        printf("P4_PAGECACHE FAIL post-evict verify n=%ld b0=0x%x blast=0x%x\n",
               (long)vn, b0, blast);
        return 13;
    }

    unlink(path);
    free(rbuf);
    free(buf);
    printf("P4_PAGECACHE PASS hit_rate=%lu%% hits=%lu misses=%lu evicted=%ld writebacks=%lu\n",
           (unsigned long)hit_pct, (unsigned long)dh, (unsigned long)dm,
           (long)evicted, (unsigned long)(after_reclaim.pagecache_writebacks - before.pagecache_writebacks));
    return 0;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--info") == 0) {
        yam_mem_info_t info;
        if (get_mem_info(&info) != 0) return 1;
        printf("MEM_INFO total_mb=%lu free_mb=%lu vmemmap_kb=%lu max_pfn=%lu "
               "pcp_allocs=%lu pcp_frees=%lu buddy_batches=%lu vmalloc_kb=%lu "
               "pc_pages=%lu pc_hits=%lu pc_misses=%lu pc_evict=%lu pc_wb=%lu "
               "zero_pf=%lu cow_pf=%lu huge_pf=%lu stack_grow=%lu demand_pf=%lu\n",
               (unsigned long)(info.total_bytes / (1024 * 1024)),
               (unsigned long)(info.free_bytes / (1024 * 1024)),
               (unsigned long)(info.vmemmap_mapped_bytes / 1024),
               (unsigned long)info.max_pfn,
               (unsigned long)info.pcp_fast_allocs,
               (unsigned long)info.pcp_fast_frees,
               (unsigned long)info.buddy_fallbacks,
               (unsigned long)(info.vmalloc_used_bytes / 1024),
               (unsigned long)info.pagecache_pages,
               (unsigned long)info.pagecache_hits,
               (unsigned long)info.pagecache_misses,
               (unsigned long)info.pagecache_evictions,
               (unsigned long)info.pagecache_writebacks,
               (unsigned long)info.zero_faults,
               (unsigned long)info.cow_faults,
               (unsigned long)info.huge_faults,
               (unsigned long)info.stack_grows,
               (unsigned long)info.demand_faults);
        return 0;
    }

    int rc = 0;
    if (argc == 1 || strcmp(argv[1], "--pcp64") == 0) {
        if ((rc = test_pcp64()) != 0) return rc;
    }
    if (argc == 1 || strcmp(argv[1], "--anon16g") == 0) {
        if ((rc = test_anon16g()) != 0) return rc;
    }
    if (argc == 1 || strcmp(argv[1], "--fault48g") == 0) {
        if ((rc = test_fault48g_and_huge()) != 0) return rc;
    }
    if (argc == 1 || strcmp(argv[1], "--growsdown") == 0) {
        if ((rc = test_growsdown()) != 0) return rc;
    }
    if (argc == 1 || strcmp(argv[1], "--pagecache") == 0) {
        if ((rc = test_pagecache_reclaim()) != 0) return rc;
    }

    if (argc == 1) {
        printf("P4_MM_TEST: ALL PASS\n");
    }
    return 0;
}
