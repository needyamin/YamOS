/* ============================================================================
 * YamKernel — /proc Pseudo-filesystem
 * Live read-only kernel telemetry exposed at /proc/
 * ============================================================================ */
#include <yamos_version.h>
#include "../../lib/kprintf.h"
#include "../../lib/string.h"
#include "../../sched/sched.h"
#include "../../cpu/tsc.h"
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
