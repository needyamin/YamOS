/* ============================================================================
 * YamKernel — /proc Pseudo-filesystem
 * Live read-only kernel telemetry exposed at /proc/
 * ============================================================================ */
#include <yamos_version.h>
#include "../../lib/kprintf.h"
#include "../../lib/string.h"
#include "../../sched/sched.h"
#include "../../cpu/tsc.h"
#include "../../cpu/apic.h"
#include "../../cpu/cpuid.h"
#include "../../drivers/crypto/virtio_rng.h"
#include "../../fs/vfs.h"
#include "../../net/net.h"
#include "../../mem/pmm.h"
#include "../../mem/heap.h"
#include "../../mem/slab.h"
#include "../../mem/vmm.h"
#include "../../mem/oom.h"
#include "../../mem/reclaim.h"
#include "../../sched/cgroup.h"
#include <nexus/types.h>

extern usize pmm_total_memory(void);
extern usize pmm_free_memory(void);
extern u32   smp_cpu_count(void);
extern void  devfs_rng_get_stats(u64 *reseeds, u64 *virtio_b, u64 *rdrand_b, u64 *rdseed_b, bool *health_ok);

static isize procfs_cpuinfo(void *buf, usize count) {
    char tmp[512];
    u32 ncpus = smp_cpu_count();
    int len = ksnprintf(tmp, sizeof(tmp),
        "processor\t: 0-%u\n"
        "vendor_id\t: YamKernel x86_64\n"
        "cpu cores\t: %u\n"
        "architecture\t: x86_64\n"
        "flags\t\t: sse sse2 avx avx2 xsave nx lm\n",
        ncpus > 0 ? (ncpus - 1) : 0, ncpus);
    if (len < 0) len = 0;
    if ((usize)len > count) len = (int)count;
    memcpy(buf, tmp, (usize)len);
    return len;
}

static isize procfs_meminfo(void *buf, usize count) {
    char tmp[768];
    usize total_kb = pmm_total_memory() / 1024;
    usize free_kb  = pmm_free_memory()  / 1024;
    pagecache_stats_t pcs;
    pagecache_get_stats(&pcs);
    u64 slab_caches = 0, slab_pages = 0;
    slab_get_totals(&slab_caches, &slab_pages);
    u64 madv_free_pg = 0, madv_reclaimed_pg = 0;
    vmm_get_madv_stats(&madv_free_pg, &madv_reclaimed_pg);
    usize cached_kb = (usize)(pcs.cached_pages * 4);
    usize avail_kb = free_kb + cached_kb + (usize)(madv_free_pg * 4);
    int len = ksnprintf(tmp, sizeof(tmp),
        "MemTotal:\t%lu kB\n"
        "MemFree:\t%lu kB\n"
        "MemAvailable:\t%lu kB\n"
        "Buffers:\t0 kB\n"
        "Cached:\t\t%lu kB\n"
        "Active:\t\t%lu kB\n"
        "Inactive:\t%lu kB\n"
        "Dirty:\t\t%lu kB\n"
        "MadvFree:\t%lu kB\n"
        "MadvReclaimed:\t%lu kB\n"
        "OomKills:\t%lu\n"
        "Slab:\t\t%lu kB\n"
        "VmallocUsed:\t%lu kB\n"
        "VmemmapUsed:\t%lu kB\n",
        total_kb, free_kb, avail_kb, cached_kb,
        (unsigned long)(pcs.active_pages * 4),
        (unsigned long)(pcs.inactive_pages * 4),
        (unsigned long)(pcs.dirty_pages * 4),
        (unsigned long)(madv_free_pg * 4),
        (unsigned long)(madv_reclaimed_pg * 4),
        (unsigned long)oom_get_kills(),
        (unsigned long)(slab_pages * 4),
        (unsigned long)(vmalloc_used_bytes() / 1024),
        (unsigned long)(pmm_vmemmap_mapped_bytes() / 1024));
    if (len < 0) len = 0;
    if ((usize)len > count) len = (int)count;
    memcpy(buf, tmp, (usize)len);
    return len;
}

static isize procfs_version(void *buf, usize count) {
    const char *ver = YAMOS_VERSION_LINE " (" YAMOS_MODEL " " YAMOS_ARCH ") #1 SMP\n";
    usize len = strlen(ver);
    if (len > count) len = count;
    memcpy(buf, ver, len);
    return (isize)len;
}

static isize procfs_uptime(void *buf, usize count) {
    char tmp[64];
    u64 ms = clock_monotonic_ns() / 1000000ULL;
    u64 sec = ms / 1000ULL;
    u64 frac = (ms % 1000ULL) / 10ULL;
    int len = ksnprintf(tmp, sizeof(tmp), "%lu.%02lu %lu.%02lu\n", sec, frac, sec, frac);
    if (len < 0) len = 0;
    if ((usize)len > count) len = (int)count;
    memcpy(buf, tmp, (usize)len);
    return len;
}

static isize procfs_loadavg(void *buf, usize count) {
    char tmp[64];
    usize tasks = sched_task_count();
    int len = ksnprintf(tmp, sizeof(tmp), "0.00 0.00 0.00 %lu/1 1\n", tasks);
    if (len < 0) len = 0;
    if ((usize)len > count) len = (int)count;
    memcpy(buf, tmp, (usize)len);
    return len;
}

static isize procfs_procs(void *buf, usize count) {
    char tmp[2048];
    usize len = sched_format_procs(tmp, sizeof(tmp));
    if (len > count) len = count;
    memcpy(buf, tmp, len);
    return (isize)len;
}

static isize procfs_net(void *buf, usize count) {
    char tmp[512];
    net_hw_stats_t st;
    memset(&st, 0, sizeof(st));
    if (g_net_iface.stats) g_net_iface.stats(&st);
    u32 ip = g_net_iface.ip_addr;
    u32 gw = g_net_iface.gateway;
    int len = ksnprintf(tmp, sizeof(tmp),
        "iface=%s up=%d dhcp=%d mac=%02x:%02x:%02x:%02x:%02x:%02x "
        "ip=%u.%u.%u.%u gw=%u.%u.%u.%u rx_pkts=%lu tx_pkts=%lu rx_bytes=%lu\n",
        g_net_iface.name ? g_net_iface.name : "none",
        g_net_iface.is_up ? 1 : 0,
        g_net_iface.dhcp_done ? 1 : 0,
        g_net_iface.mac_addr[0], g_net_iface.mac_addr[1], g_net_iface.mac_addr[2],
        g_net_iface.mac_addr[3], g_net_iface.mac_addr[4], g_net_iface.mac_addr[5],
        (ip >> 24) & 0xFF, (ip >> 16) & 0xFF, (ip >> 8) & 0xFF, ip & 0xFF,
        (gw >> 24) & 0xFF, (gw >> 16) & 0xFF, (gw >> 8) & 0xFF, gw & 0xFF,
        st.rx_packets, st.tx_packets, st.rx_bytes);
    if (len < 0) len = 0;
    if ((usize)len > count) len = (int)count;
    memcpy(buf, tmp, (usize)len);
    return len;
}

static isize procfs_mounts(void *buf, usize count) {
    char tmp[1024];
    vfs_mount_info_t ms[16];
    int n = vfs_mount_list_unlocked(ms, 16);
    int pos = 0;
    for (int i = 0; i < n && (usize)pos + 64 < sizeof(tmp); i++) {
        const char *dev = ms[i].device[0] ? ms[i].device : "-";
        int w = ksnprintf(tmp + pos, sizeof(tmp) - (usize)pos, "%s %s %s rw 0 0\n",
                          dev, ms[i].mount_point, ms[i].fs_type);
        if (w <= 0) break;
        pos += w;
    }
    if ((usize)pos > count) pos = (int)count;
    memcpy(buf, tmp, (usize)pos);
    return pos;
}

static isize procfs_hypervisor(void *buf, usize count) {
    char tmp[1024];
    const cpuid_info_t *ci = cpuid_get_info();
    apic_timer_stats_t ts;
    apic_timer_get_stats(&ts);
    virtio_rng_stats_t vr;
    virtio_rng_get_stats(&vr);
    u64 reseeds = 0, vb = 0, rdb = 0, rsb = 0;
    bool rng_ok = false;
    devfs_rng_get_stats(&reseeds, &vb, &rdb, &rsb, &rng_ok);
    u64 up_ms = clock_monotonic_ns() / 1000000ULL;
    if (up_ms == 0) up_ms = 1;
    int len = ksnprintf(tmp, sizeof(tmp),
        "hypervisor=%s\n"
        "clocksource=%s\n"
        "kvm_clock=%u\n"
        "nohz=%u\n"
        "timer_mode=%s\n"
        "tsc_deadline=%u\n"
        "tsc_hz=%lu\n"
        "uptime_ms=%lu\n"
        "timer_irqs_total=%lu\n"
        "cstate_halts=%lu\n"
        "nohz_idle_entries=%lu\n"
        "nohz_suppressed_ticks=%lu\n"
        "cpu0_timer_irqs=%lu\n"
        "cpu1_timer_irqs=%lu\n"
        "virtio_rng_present=%u\n"
        "virtio_rng_modern=%u\n"
        "virtio_rng_bytes=%lu\n"
        "csprng_health=%s\n"
        "csprng_reseeds=%lu\n"
        "rdrand=%u\n"
        "rdseed=%u\n"
        "rdrand_bytes=%lu\n"
        "rdseed_bytes=%lu\n",
        clock_hypervisor_name(),
        clock_source_name(),
        clock_kvm_active() ? 1u : 0u,
        ts.nohz_enabled ? 1u : 0u,
        apic_timer_mode_name(),
        ts.tsc_deadline ? 1u : 0u,
        (unsigned long)clock_tsc_hz(),
        (unsigned long)up_ms,
        (unsigned long)ts.total_timer_irqs,
        (unsigned long)ts.total_cstate_halts,
        (unsigned long)ts.total_nohz_idle_entries,
        (unsigned long)ts.total_suppressed_ticks,
        (unsigned long)ts.per_cpu_timer_irqs[0],
        (unsigned long)ts.per_cpu_timer_irqs[1],
        vr.present ? 1u : 0u,
        vr.modern ? 1u : 0u,
        (unsigned long)vr.bytes_drawn,
        rng_ok ? "PASS" : "FAIL",
        (unsigned long)reseeds,
        ci->has_rdrand ? 1u : 0u,
        ci->has_rdseed ? 1u : 0u,
        (unsigned long)rdb,
        (unsigned long)rsb);
    if (len < 0) len = 0;
    if ((usize)len > count) len = (int)count;
    memcpy(buf, tmp, (usize)len);
    return len;
}

static isize procfs_timer_stats(void *buf, usize count) {
    char tmp[1024];
    apic_timer_stats_t ts;
    apic_timer_get_stats(&ts);
    u32 n = smp_cpu_count();
    if (n == 0) n = 1;
    if (n > 16) n = 16;
    int pos = ksnprintf(tmp, sizeof(tmp),
        "mode=%s nohz=%u tick_hz=%u total_irqs=%lu total_halts=%lu suppressed_ticks=%lu\n",
        apic_timer_mode_name(), ts.nohz_enabled ? 1u : 0u, ts.tick_hz,
        (unsigned long)ts.total_timer_irqs,
        (unsigned long)ts.total_cstate_halts,
        (unsigned long)ts.total_suppressed_ticks);
    if (pos < 0) pos = 0;
    for (u32 c = 0; c < n && (usize)pos + 64 < sizeof(tmp); c++) {
        int m = ksnprintf(tmp + pos, sizeof(tmp) - (usize)pos,
                          "cpu%u irqs=%lu halts=%lu suppressed=%lu\n",
                          c,
                          (unsigned long)ts.per_cpu_timer_irqs[c],
                          (unsigned long)ts.per_cpu_halts[c],
                          (unsigned long)ts.per_cpu_suppressed[c]);
        if (m <= 0) break;
        pos += m;
    }
    if ((usize)pos > count) pos = (int)count;
    memcpy(buf, tmp, (usize)pos);
    return pos;
}

static isize procfs_entropy(void *buf, usize count) {
    char tmp[512];
    const cpuid_info_t *ci = cpuid_get_info();
    virtio_rng_stats_t vr;
    virtio_rng_get_stats(&vr);
    u64 reseeds = 0, vb = 0, rdb = 0, rsb = 0;
    bool rng_ok = false;
    devfs_rng_get_stats(&reseeds, &vb, &rdb, &rsb, &rng_ok);
    int len = ksnprintf(tmp, sizeof(tmp),
        "csprng=chacha20 health=%s reseeds=%lu virtio_rng=%u mode=%s vrng_bytes=%lu rdrand=%u rdrand_bytes=%lu rdseed=%u rdseed_bytes=%lu\n",
        rng_ok ? "PASS" : "FAIL",
        (unsigned long)reseeds,
        vr.present ? 1u : 0u,
        vr.modern ? "modern" : "legacy",
        (unsigned long)vr.bytes_drawn,
        ci->has_rdrand ? 1u : 0u,
        (unsigned long)rdb,
        ci->has_rdseed ? 1u : 0u,
        (unsigned long)rsb);
    if (len < 0) len = 0;
    if ((usize)len > count) len = (int)count;
    memcpy(buf, tmp, (usize)len);
    return len;
}

static isize procfs_pressure(int kind, void *buf, usize count) {
    char tmp[256];
    usize n = psi_format_proc(kind, tmp, sizeof(tmp));
    if (n > count) n = count;
    memcpy(buf, tmp, n);
    return (isize)n;
}

isize procfs_read(const char *path, void *buf, usize count) {
    if (!path || !buf) return -1;
    if (path[0] == '/') path++;
    if (strcmp(path, "cpuinfo")  == 0) return procfs_cpuinfo(buf, count);
    if (strcmp(path, "meminfo")  == 0) return procfs_meminfo(buf, count);
    if (strcmp(path, "version")  == 0) return procfs_version(buf, count);
    if (strcmp(path, "uptime")   == 0) return procfs_uptime(buf, count);
    if (strcmp(path, "loadavg")  == 0) return procfs_loadavg(buf, count);
    if (strcmp(path, "procs")    == 0) return procfs_procs(buf, count);
    if (strcmp(path, "net")      == 0) return procfs_net(buf, count);
    if (strcmp(path, "mounts")   == 0) return procfs_mounts(buf, count);
    if (strcmp(path, "hypervisor") == 0) return procfs_hypervisor(buf, count);
    if (strcmp(path, "timer_stats") == 0) return procfs_timer_stats(buf, count);
    if (strcmp(path, "entropy")  == 0) return procfs_entropy(buf, count);
    if (strcmp(path, "pressure/cpu")    == 0) return procfs_pressure(PSI_KIND_CPU, buf, count);
    if (strcmp(path, "pressure/memory") == 0) return procfs_pressure(PSI_KIND_MEMORY, buf, count);
    if (strcmp(path, "pressure/io")     == 0) return procfs_pressure(PSI_KIND_IO, buf, count);
    return -1;
}

isize procfs_read_at(const char *path, void *buf, usize count, usize offset) {
    if (!path || (!buf && count > 0)) return -1;
    char tmp[2048];
    isize total = procfs_read(path, tmp, sizeof(tmp));
    if (total < 0) return total;
    if (offset >= (usize)total) return 0;
    usize avail = (usize)total - offset;
    if (avail > count) avail = count;
    if (avail > 0) memcpy(buf, tmp + offset, avail);
    return (isize)avail;
}
