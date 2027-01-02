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
#include "../../drivers/block/nvme.h"
#include "../../drivers/block/ahci.h"
#include "../../drivers/block/megaraid_sas.h"
#include "../../drivers/block/mpt3sas.h"
#include "../../drivers/block/nvme_tcp.h"
#include "../../drivers/bmc/ipmi.h"
#include "../../drivers/watchdog/wdt.h"
#include "../../arch/x86_64/acpi.h"
#include "../../arch/x86_64/ras.h"
#include "../../arch/x86_64/ucode.h"
#include "../../fs/vfs.h"
#include "../../net/net.h"
#include "../../net/mbuf.h"
#include "../../net/yamfilter/yamfilter.h"
#include "../../net/fabric.h"
#include "../../mem/pmm.h"
#include "../../mem/heap.h"
#include "../../mem/slab.h"
#include "../../mem/vmm.h"
#include "../../mem/oom.h"
#include "../../mem/reclaim.h"
#include "../../sched/cgroup.h"
#include "../../ipc/pipe.h"
#include "../../nexus/graph.h"
#include "../../nexus/mac.h"
#include "../../security/audit.h"
#include "../../arch/x86_64/security.h"
#include "../../cpu/idt.h"
#include "../bin/service_manager.h"
#include <nexus/types.h>
#include "../../kernel/metrics.h"

extern void socket_get_object_stats(u64 *allocs, u64 *frees);

extern usize pmm_total_memory(void);
extern usize pmm_free_memory(void);
extern u32   smp_cpu_count(void);
extern void  devfs_rng_get_stats(u64 *reseeds, u64 *virtio_b, u64 *rdrand_b, u64 *rdseed_b, bool *health_ok);

static isize procfs_cpuinfo(void *buf, usize count) {
    char tmp[512];
    u32 ncpus = smp_cpu_count();
    ucode_info_t ui;
    memset(&ui, 0, sizeof(ui));
    ucode_get_info(&ui);
    int len = ksnprintf(tmp, sizeof(tmp),
        "processor\t: 0-%u\n"
        "vendor_id\t: %s\n"
        "cpu cores\t: %u\n"
        "architecture\t: x86_64\n"
        "microcode\t: 0x%x\n"
        "flags\t\t: sse sse2 avx avx2 xsave nx lm mce mca\n",
        ncpus > 0 ? (ncpus - 1) : 0,
        ui.vendor[0] ? ui.vendor : "YamKernel x86_64",
        ncpus, ui.current_rev);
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
    u32 nsync = 0, nstrat = 16, nleap = 3;
    i64 noff = 0, nppm = 0;
    u64 ndrift = 0;
    clock_ntp_get_state(&nsync, &nstrat, &noff, &nppm, &nleap, &ndrift);
    if ((usize)pos + 128 < sizeof(tmp)) {
        int m = ksnprintf(tmp + pos, sizeof(tmp) - (usize)pos,
            "ntp_synced=%u ntp_stratum=%u ntp_offset_us=%ld ntp_slew_ppm=%ld ntp_leap=%u ntp_drift_alerts=%lu\n",
            nsync, nstrat, (long)noff, (long)nppm, nleap, (unsigned long)ndrift);
        if (m > 0) pos += m;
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

static isize procfs_kstats(void *buf, usize count) {
    char tmp[768];
    sched_info_t si;
    memset(&si, 0, sizeof(si));
    sched_get_info(&si);
    u64 file_a = 0, file_f = 0, fs_a = 0, fs_f = 0;
    vfs_get_object_stats(&file_a, &file_f, &fs_a, &fs_f);
    u64 pipe_a = 0, pipe_f = 0;
    pipe_get_object_stats(&pipe_a, &pipe_f);
    u64 sock_a = 0, sock_f = 0;
    socket_get_object_stats(&sock_a, &sock_f);
    pagecache_stats_t pcs;
    memset(&pcs, 0, sizeof(pcs));
    pagecache_get_stats(&pcs);
    u64 slab_caches = 0, slab_pages = 0;
    slab_get_totals(&slab_caches, &slab_pages);
    u64 free_pages = (u64)(pmm_free_memory() / 4096u);
    int len = ksnprintf(tmp, sizeof(tmp),
        "tasks=%lu total_tasks=%u "
        "lifetime_tasks_created=%lu lifetime_processes_forked=%lu lifetime_threads_created=%lu "
        "lifetime_tasks_reaped=%lu lifetime_task_objects_freed=%lu lifetime_fd_tables_closed=%lu "
        "lifetime_graph_nodes_destroyed=%lu "
        "file_allocs=%lu file_frees=%lu files_struct_allocs=%lu files_struct_frees=%lu "
        "pipe_allocs=%lu pipe_frees=%lu sock_allocs=%lu sock_frees=%lu "
        "graph_nodes=%u graph_edges=%u "
        "pmm_free_pages=%lu slab_pages=%lu pagecache_pages=%lu oom_kills=%lu\n",
        (unsigned long)sched_task_count(),
        si.total_tasks,
        (unsigned long)si.lifetime_tasks_created,
        (unsigned long)si.lifetime_processes_forked,
        (unsigned long)si.lifetime_threads_created,
        (unsigned long)si.lifetime_tasks_reaped,
        (unsigned long)si.lifetime_task_objects_freed,
        (unsigned long)si.lifetime_fd_tables_closed,
        (unsigned long)si.lifetime_graph_nodes_destroyed,
        (unsigned long)file_a, (unsigned long)file_f,
        (unsigned long)fs_a, (unsigned long)fs_f,
        (unsigned long)pipe_a, (unsigned long)pipe_f,
        (unsigned long)sock_a, (unsigned long)sock_f,
        (unsigned)yamgraph_node_count(),
        (unsigned)yamgraph_edge_count(),
        (unsigned long)free_pages,
        (unsigned long)slab_pages,
        (unsigned long)pcs.cached_pages,
        (unsigned long)oom_get_kills());
    if (len < 0) len = 0;
    if ((usize)len > count) len = (int)count;
    memcpy(buf, tmp, (usize)len);
    return len;
}

/* machine-readable service health + task-crash diagnostics.
 * Whitespace-separated columns under a '#' header; must stay under 2 KiB. */
static isize procfs_metrics(void *buf, usize count) {
    char tmp[3072];
    int n = metrics_format_proc(tmp, sizeof(tmp));
    if (n < 0) n = 0;
    if ((usize)n > count) n = (int)count;
    if (n > 0) memcpy(buf, tmp, (usize)n);
    return n;
}

static isize procfs_services(void *buf, usize count) {
    char tmp[2048];
    int pos = ksnprintf(tmp, sizeof(tmp),
        "# name state pid restarts exit signal policy critical enabled readiness skipped\n");
    if (pos < 0) pos = 0;
    int n = yam_service_count();
    for (int i = 0; i < n && (usize)pos + 128 < sizeof(tmp); i++) {
        yam_service_status_t st;
        if (!yam_service_status(i, &st)) continue;
        int w = ksnprintf(tmp + pos, sizeof(tmp) - (usize)pos,
            "%s %s %lu %u %d %d %s %u %u %s %s\n",
            st.name, st.state, (unsigned long)st.pid, (unsigned)st.restarts,
            (int)st.last_exit_code, (int)st.last_signal, st.policy,
            st.critical ? 1u : 0u, st.enabled ? 1u : 0u, st.readiness,
            st.skipped_reason);
        if (w <= 0) break;
        pos += w;
    }
    idt_fault_stats_t fs;
    memset(&fs, 0, sizeof(fs));
    idt_get_fault_stats(&fs);
    if ((usize)pos + 192 < sizeof(tmp)) {
        int w = ksnprintf(tmp + pos, sizeof(tmp) - (usize)pos,
            "# faults total=%lu mem=%lu cpu=%lu syscall=%lu last_pid=%lu last_vec=%lu "
            "last_rip=0x%lx last_cr2=0x%lx last_err=0x%lx last_syscall=%lu last_task=%s\n",
            (unsigned long)fs.total, (unsigned long)fs.mem_faults,
            (unsigned long)fs.cpu_faults, (unsigned long)fs.syscall_faults,
            (unsigned long)fs.last_pid, (unsigned long)fs.last_vector,
            (unsigned long)fs.last_rip, (unsigned long)fs.last_cr2,
            (unsigned long)fs.last_error_code, (unsigned long)fs.last_syscall_nr,
            fs.last_task[0] ? fs.last_task : "-");
        if (w > 0) pos += w;
    }
    if (pos < 0) pos = 0;
    if ((usize)pos > count) pos = (int)count;
    memcpy(buf, tmp, (usize)pos);
    return pos;
}

static isize procfs_ras(void *buf, usize count) {
    char tmp[768];
    ras_stats_t rs;
    ras_get_stats(&rs);
    int len = ksnprintf(tmp, sizeof(tmp),
        "mce_supported=%u mca_supported=%u banks=%u mce_total=%lu "
        "edac_ce=%lu edac_ue=%lu pages_offlined=%lu last_poison_phys=0x%lx "
        "aer_devices=%u aer_corr=%lu aer_uncorr=%lu aer_resets=%lu\n",
        rs.mce_supported ? 1u : 0u, rs.mca_supported ? 1u : 0u, rs.bank_count,
        (unsigned long)rs.mce_total, (unsigned long)rs.edac_ce_count,
        (unsigned long)rs.edac_ue_count, (unsigned long)rs.pages_offlined,
        (unsigned long)rs.last_poison_phys, rs.aer_devices,
        (unsigned long)rs.aer_correctable, (unsigned long)rs.aer_uncorrectable,
        (unsigned long)rs.aer_resets);
    if (len < 0) len = 0;
    if ((usize)len > count) len = (int)count;
    memcpy(buf, tmp, (usize)len);
    return len;
}

static isize procfs_bmc(void *buf, usize count) {
    char tmp[512];
    ipmi_info_t bi;
    ipmi_get_info(&bi);
    int len = ksnprintf(tmp, sizeof(tmp),
        "present=%u io_base=0x%x dev_id=0x%02x fw=%u.%02x ipmi=%u.%u "
        "self_test=0x%02x wdt_active=%u\n",
        bi.present ? 1u : 0u, bi.io_base, bi.device_id,
        bi.fw_major, bi.fw_minor,
        (bi.ipmi_ver & 0x0Fu), (bi.ipmi_ver >> 4) & 0x0Fu,
        bi.self_test_result, bi.wdt_active ? 1u : 0u);
    if (len < 0) len = 0;
    if ((usize)len > count) len = (int)count;
    memcpy(buf, tmp, (usize)len);
    return len;
}

static isize procfs_watchdog(void *buf, usize count) {
    char tmp[256];
    wdt_info_t wi;
    wdt_get_info(&wi);
    int len = ksnprintf(tmp, sizeof(tmp),
        "present=%u armed=%u backend=%s timeout_sec=%u pets=%lu\n",
        wi.present ? 1u : 0u, wi.armed ? 1u : 0u,
        wi.backend[0] ? wi.backend : "none",
        wi.timeout_sec, (unsigned long)wi.pets);
    if (len < 0) len = 0;
    if ((usize)len > count) len = (int)count;
    memcpy(buf, tmp, (usize)len);
    return len;
}

static isize procfs_thermal(void *buf, usize count) {
    char tmp[512];
    int pos = 0;
    int tc = acpi_thermal_count();
    for (int i = 0; i < tc && (usize)pos + 96 < sizeof(tmp); i++) {
        acpi_sensor_t s;
        if (!acpi_get_thermal((u32)i, &s)) continue;
        int w = ksnprintf(tmp + pos, sizeof(tmp) - (usize)pos,
                          "zone=%s temp_mc=%d crit_mc=%d\n",
                          s.name, s.temp_mc, s.critical_mc);
        if (w > 0) pos += w;
    }
    int fc = acpi_fan_count();
    for (int i = 0; i < fc && (usize)pos + 64 < sizeof(tmp); i++) {
        acpi_fan_t f;
        if (!acpi_get_fan((u32)i, &f)) continue;
        int w = ksnprintf(tmp + pos, sizeof(tmp) - (usize)pos,
                          "fan=%s state=%u rpm=%u\n",
                          f.name, f.state, f.rpm);
        if (w > 0) pos += w;
    }
    if (pos == 0) {
        pos = ksnprintf(tmp, sizeof(tmp), "zones=0 fans=0\n");
    }
    if (pos < 0) pos = 0;
    if ((usize)pos > count) pos = (int)count;
    memcpy(buf, tmp, (usize)pos);
    return pos;
}

static isize procfs_storage_health(void *buf, usize count) {
    char tmp[2048];
    int pos = 0;
    u32 n_nvme = nvme_controller_count();
    for (u32 i = 0; i < n_nvme && (usize)pos + 160 < sizeof(tmp); i++) {
        nvme_smart_t sm;
        memset(&sm, 0, sizeof(sm));
        (void)nvme_get_smart(i, &sm);
        int w = ksnprintf(tmp + pos, sizeof(tmp) - (usize)pos,
            "nvme%u online=%u ns=%u queues=%u irqs=%lu vwc=%u smart=%u "
            "temp_c=%d spare=%u%% wear=%u%% crit=0x%02x media_err=%lu\n",
            i, nvme_ctrl_online(i) ? 1u : 0u, nvme_namespace_count(i),
            nvme_queue_count(i), (unsigned long)nvme_irq_count(i),
            nvme_ctrl_has_vwc(i) ? 1u : 0u, sm.valid,
            (int)sm.temp_c, (unsigned)sm.avail_spare, (unsigned)sm.percent_used,
            sm.critical_warning, (unsigned long)sm.media_errors);
        if (w > 0) pos += w;
    }
    u32 n_ahci = ahci_port_info_count();
    for (u32 i = 0; i < n_ahci && (usize)pos + 128 < sizeof(tmp); i++) {
        ahci_port_info_t pi;
        if (!ahci_port_info_at(i, &pi)) continue;
        ahci_smart_t sm;
        memset(&sm, 0, sizeof(sm));
        (void)ahci_get_smart(i, &sm);
        int w = ksnprintf(tmp + pos, sizeof(tmp) - (usize)pos,
            "%s online=%u ncq=%u depth=%u smart=%s temp_c=%d io=%lu err=%lu\n",
            pi.dev_name, pi.online, pi.ncq_enabled, pi.ncq_depth,
            sm.valid ? (sm.health_ok ? "OK" : "FAIL") : "N/A",
            (int)sm.temp_c, (unsigned long)pi.io_count, (unsigned long)pi.errors);
        if (w > 0) pos += w;
    }
    u32 n_mr = megaraid_ld_count();
    for (u32 i = 0; i < n_mr && (usize)pos + 96 < sizeof(tmp); i++) {
        char nm[32]; u32 fw = 0; u64 ok = 0, er = 0;
        if (!megaraid_get_info(i, nm, sizeof(nm), &fw, &ok, &er)) continue;
        int w = ksnprintf(tmp + pos, sizeof(tmp) - (usize)pos,
            "%s kind=megaraid fw=0x%x io=%lu err=%lu\n",
            nm, fw, (unsigned long)ok, (unsigned long)er);
        if (w > 0) pos += w;
    }
    u32 n_mpt = mpt3sas_device_count();
    for (u32 i = 0; i < n_mpt && (usize)pos + 96 < sizeof(tmp); i++) {
        char nm[32]; u16 did = 0; u64 ok = 0, er = 0;
        if (!mpt3sas_get_info(i, nm, sizeof(nm), &did, &ok, &er)) continue;
        int w = ksnprintf(tmp + pos, sizeof(tmp) - (usize)pos,
            "%s kind=mpt3sas dev=0x%04x io=%lu err=%lu\n",
            nm, did, (unsigned long)ok, (unsigned long)er);
        if (w > 0) pos += w;
    }
    if ((usize)pos + 64 < sizeof(tmp)) {
        int w = ksnprintf(tmp + pos, sizeof(tmp) - (usize)pos,
            "nvme_tcp_sessions=%u\n", nvme_tcp_session_count());
        if (w > 0) pos += w;
    }
    if (pos < 0) pos = 0;
    if ((usize)pos > count) pos = (int)count;
    memcpy(buf, tmp, (usize)pos);
    return pos;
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
    if (strcmp(path, "services") == 0) return procfs_services(buf, count);
    if (strcmp(path, "kstats")   == 0) return procfs_kstats(buf, count);
    if (strcmp(path, "metrics")  == 0) return procfs_metrics(buf, count);
    if (strcmp(path, "ras")      == 0) return procfs_ras(buf, count);
    if (strcmp(path, "bmc")      == 0) return procfs_bmc(buf, count);
    if (strcmp(path, "watchdog") == 0) return procfs_watchdog(buf, count);
    if (strcmp(path, "thermal")  == 0) return procfs_thermal(buf, count);
    if (strcmp(path, "storage_health") == 0) return procfs_storage_health(buf, count);
    if (strcmp(path, "net_datapath") == 0) {
        net_datapath_stats_t ds;
        net_datapath_get_stats(&ds);
        net_fabric_stats_t fs;
        net_fabric_get_stats(&fs);
        yfw_scrub_stats_t ss;
        yamfilter_get_scrub_stats(&ss);
        char tmp[1024];
        int n = ksnprintf(tmp, sizeof(tmp),
            "pool_cap=%u pool_used=%u max_mtu=%u rx_allocs=%lu rx_frees=%lu alloc_fails=%lu\n"
            "rps_enqueued=%lu rps_drained=%lu rps_drops=%lu backpressure_drops=%lu\n"
            "gso_segs=%lu gro_merges=%lu jumbo_frames=%lu csum_tx=%lu csum_rx=%lu\n"
            "vrfs=%u bonds=%u pbr=%u ecmp=%u cross_vrf_drops=%lu lacp_tx=%lu lacp_rx=%lu "
            "bond_failovers=%lu rstp_tx=%lu rstp_rx=%lu qinq_tx=%lu qinq_rx=%lu pbr_hits=%lu ecmp_hits=%lu "
            "quic_initial_drops=%lu\n",
            ds.pool_cap, ds.pool_used, ds.max_mtu,
            (unsigned long)ds.rx_allocs, (unsigned long)ds.rx_frees, (unsigned long)ds.alloc_fails,
            (unsigned long)ds.rps_enqueued, (unsigned long)ds.rps_drained, (unsigned long)ds.rps_drops,
            (unsigned long)ds.backpressure_drops,
            (unsigned long)ds.gso_segs, (unsigned long)ds.gro_merges, (unsigned long)ds.jumbo_frames,
            (unsigned long)ds.csum_offload_tx, (unsigned long)ds.csum_offload_rx,
            fs.vrf_count, fs.bond_count, fs.pbr_count, fs.ecmp_count,
            (unsigned long)fs.cross_vrf_drops, (unsigned long)fs.lacp_tx, (unsigned long)fs.lacp_rx,
            (unsigned long)fs.bond_failovers, (unsigned long)fs.rstp_bpdu_tx, (unsigned long)fs.rstp_bpdu_rx,
            (unsigned long)fs.qinq_tx, (unsigned long)fs.qinq_rx,
            (unsigned long)fs.pbr_hits, (unsigned long)fs.ecmp_hits,
            (unsigned long)ss.quic_initial_drops);
        if (n < 0) n = 0;
        if ((usize)n > count) n = (int)count;
        memcpy(buf, tmp, (usize)n);
        return n;
    }
    if (strcmp(path, "pressure/cpu")    == 0) return procfs_pressure(PSI_KIND_CPU, buf, count);
    if (strcmp(path, "pressure/memory") == 0) return procfs_pressure(PSI_KIND_MEMORY, buf, count);
    if (strcmp(path, "pressure/io")     == 0) return procfs_pressure(PSI_KIND_IO, buf, count);
    if (strcmp(path, "mac_policy") == 0) {
        char tmp[512];
        usize n = mac_format_proc(tmp, sizeof(tmp));
        if (n > count) n = count;
        memcpy(buf, tmp, n);
        return (isize)n;
    }
    if (strcmp(path, "audit_merkle") == 0) {
        char tmp[512];
        usize n = audit_format_merkle_proc(tmp, sizeof(tmp));
        if (n > count) n = count;
        memcpy(buf, tmp, n);
        return (isize)n;
    }
    if (strcmp(path, "sec_hardening") == 0) {
        char tmp[512];
        usize n = security_format_proc(tmp, sizeof(tmp));
        if (n > count) n = count;
        memcpy(buf, tmp, n);
        return (isize)n;
    }
    if (strcmp(path, "yamfs_pools") == 0) {
        extern usize vfs_format_yamfs_pools_proc(char *buf, usize cap);
        char tmp[512];
        usize n = vfs_format_yamfs_pools_proc(tmp, sizeof(tmp));
        if (n > count) n = count;
        memcpy(buf, tmp, n);
        return (isize)n;
    }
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
