/* ============================================================================
 * YamKernel — /proc/metrics latency histograms + bounded trace ring
 * ============================================================================ */
#include "metrics.h"
#include "kdump.h"
#include "../lib/string.h"
#include "../lib/kprintf.h"
#include "../lib/spinlock.h"
#include "../cpu/percpu.h"
#include "../cpu/tsc.h"
#include "../cpu/acpi.h"
#include "../arch/x86_64/ras.h"
#include "../drivers/block/block.h"
#include "../drivers/block/nvme.h"
#include "../mem/pmm.h"
#include "../mem/vmm.h"
#include "../net/net.h"
#include "../net/yamfilter/yamfilter.h"
#include "../sched/cgroup.h"
#include "../sched/sched.h"

static spinlock_t g_metrics_lock = SPINLOCK_INIT;
static metrics_hist_t g_hist_syscall, g_hist_vm, g_hist_irq;
static metrics_trace_t g_trace[METRICS_TRACE_CAP];
static u64 g_trace_total = 0;
static u32 g_trace_head = 0;

static u32 hist_bucket(u64 ns) {
    if (ns == 0) return 0;
    u32 b = 0;
    u64 v = ns;
    while (v > 1 && b < METRICS_HIST_BUCKETS - 1) { v >>= 1; b++; }
    return b;
}

static void hist_add(metrics_hist_t *h, u64 ns) {
    if (!h) return;
    __atomic_fetch_add(&h->count, 1, __ATOMIC_RELAXED);
    __atomic_fetch_add(&h->sum_ns, ns, __ATOMIC_RELAXED);
    u64 mn = __atomic_load_n(&h->min_ns, __ATOMIC_RELAXED);
    while (ns < mn && !__atomic_compare_exchange_n(&h->min_ns, &mn, ns, false,
                                                   __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}
    u64 mx = __atomic_load_n(&h->max_ns, __ATOMIC_RELAXED);
    while (ns > mx && !__atomic_compare_exchange_n(&h->max_ns, &mx, ns, false,
                                                   __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}
    u32 b = hist_bucket(ns);
    if (b >= METRICS_HIST_BUCKETS) b = METRICS_HIST_BUCKETS - 1;
    __atomic_fetch_add(&h->buckets[b], 1, __ATOMIC_RELAXED);
}

void metrics_init(void) {
    memset(&g_hist_syscall, 0, sizeof(g_hist_syscall));
    memset(&g_hist_vm, 0, sizeof(g_hist_vm));
    memset(&g_hist_irq, 0, sizeof(g_hist_irq));
    memset(g_trace, 0, sizeof(g_trace));
    g_trace_total = 0;
    g_trace_head = 0;
    g_hist_syscall.min_ns = ~0ULL;
    g_hist_vm.min_ns = ~0ULL;
    g_hist_irq.min_ns = ~0ULL;
    kprintf_color(0xFF888888, "[METRICS] latency histograms + %u-entry trace ring ready\n",
                  (unsigned)METRICS_TRACE_CAP);
}

void metrics_reset(void) {
    u64 f = spin_lock_irqsave(&g_metrics_lock);
    memset(&g_hist_syscall, 0, sizeof(g_hist_syscall));
    memset(&g_hist_vm, 0, sizeof(g_hist_vm));
    memset(&g_hist_irq, 0, sizeof(g_hist_irq));
    g_hist_syscall.min_ns = ~0ULL;
    g_hist_vm.min_ns = ~0ULL;
    g_hist_irq.min_ns = ~0ULL;
    memset(g_trace, 0, sizeof(g_trace));
    g_trace_total = 0;
    g_trace_head = 0;
    spin_unlock_irqrestore(&g_metrics_lock, f);
}

void metrics_record_syscall(u64 ns) { hist_add(&g_hist_syscall, ns); }
void metrics_record_vm(u64 ns)      { hist_add(&g_hist_vm, ns); }
void metrics_record_irq(u64 ns)     { hist_add(&g_hist_irq, ns); }

void metrics_trace(u16 kind, u32 arg, u64 value) {
    u64 f = spin_lock_irqsave(&g_metrics_lock);
    metrics_trace_t *e = &g_trace[g_trace_head % METRICS_TRACE_CAP];
    e->ts_ms = clock_monotonic_ns() / 1000000ULL;
    e->kind = kind;
    e->cpu = (u16)(percpu_is_ready() ? percpu_current_id() : 0);
    e->arg = arg;
    e->value = value;
    g_trace_head = (g_trace_head + 1u) % METRICS_TRACE_CAP;
    g_trace_total++;
    spin_unlock_irqrestore(&g_metrics_lock, f);
}

void metrics_get(metrics_hist_t *sys_h, metrics_hist_t *vm_h, metrics_hist_t *irq_h,
                 u64 *trace_total, u32 *trace_head) {
    if (sys_h) *sys_h = g_hist_syscall;
    if (vm_h) *vm_h = g_hist_vm;
    if (irq_h) *irq_h = g_hist_irq;
    if (trace_total) *trace_total = g_trace_total;
    if (trace_head) *trace_head = g_trace_head;
}

int metrics_format_proc(char *buf, usize cap) {
    if (!buf || cap == 0) return 0;
    metrics_hist_t sy, vm, irq;
    u64 tt = 0;
    u32 th = 0;
    metrics_get(&sy, &vm, &irq, &tt, &th);
    u32 la57_cap = 0, la57_act = 0;
    vmm_la57_info(&la57_cap, &la57_act);
    const acpi_info_t *ai = acpi_get();
    u32 numa_nodes = ai ? ai->numa_node_count : 0;

    int n = ksnprintf(buf, cap,
        "# YamOS /proc/metrics — latency histograms (ns) + trace ring\n"
        "syscall count=%lu sum_ns=%lu min_ns=%lu max_ns=%lu\n"
        "vm_fault count=%lu sum_ns=%lu min_ns=%lu max_ns=%lu\n"
        "irq count=%lu sum_ns=%lu min_ns=%lu max_ns=%lu\n"
        "trace capacity=%u entries=%lu head=%u\n"
        "la57 capable=%u active=%u\n"
        "numa nodes=%u srat=%u slit=%u\n",
        (unsigned long)sy.count, (unsigned long)sy.sum_ns,
        (unsigned long)(sy.count ? sy.min_ns : 0), (unsigned long)sy.max_ns,
        (unsigned long)vm.count, (unsigned long)vm.sum_ns,
        (unsigned long)(vm.count ? vm.min_ns : 0), (unsigned long)vm.max_ns,
        (unsigned long)irq.count, (unsigned long)irq.sum_ns,
        (unsigned long)(irq.count ? irq.min_ns : 0), (unsigned long)irq.max_ns,
        (unsigned)METRICS_TRACE_CAP, (unsigned long)tt, (unsigned)th,
        (unsigned)la57_cap, (unsigned)la57_act,
        (unsigned)numa_nodes, (unsigned)(ai ? ai->numa_srat_present : 0),
        (unsigned)(ai ? ai->numa_slit_present : 0));
    u64 bchk = 0, bmig = 0;
    sched_get_balance_stats(&bchk, &bmig);
    n += ksnprintf(buf + n, cap - (usize)n,
                   "sched_balance checks=%lu migrations=%lu\n",
                   (unsigned long)bchk, (unsigned long)bmig);
    if (n < 0) n = 0;
    if ((usize)n >= cap) n = (int)cap - 1;

    /* Phase 7 national observability telemetry lines */
    u64 pmm_tot = pmm_total_memory();
    u64 pmm_free = pmm_free_memory();
    u64 pmm_used = (pmm_tot > pmm_free) ? (pmm_tot - pmm_free) : 0;
    yam_psi_info_t psi;
    psi_get_info(&psi);
    ras_stats_t rs;
    ras_get_stats(&rs);
    tcp_stats_t ts;
    tcp_get_stats(&ts);
    yfw_scrub_stats_t yfws;
    yamfilter_get_scrub_stats(&yfws);
    nvme_smart_t nsm;
    memset(&nsm, 0, sizeof(nsm));
    bool nsm_ok = nvme_get_smart(0, &nsm);
    bool kd_ready = false;
    char kd_dev[32];
    kdump_get_info(&kd_ready, kd_dev, sizeof(kd_dev));
    if ((usize)n + 384 < cap) {
        n += ksnprintf(buf + n, cap - (usize)n,
            "pmm total_bytes=%lu free_bytes=%lu used_bytes=%lu\n"
            "psi cpu_some_us=%lu mem_some_us=%lu io_some_us=%lu\n"
            "ras mce_total=%lu ecc_ce=%lu ecc_ue=%lu pages_offlined=%lu aer_ce=%lu aer_ue=%lu\n"
            "tcp active=%lu established=%lu syncookies=%lu retrans=%lu rst=%lu\n"
            "yamfilter syn_drops=%lu udp_drops=%lu icmp_drops=%lu trie_drops=%lu\n"
            "storage devices=%u nvme_smart_valid=%u nvme_temp_c=%d nvme_wear_pct=%u nvme_media_err=%lu\n"
            "kdump ready=%u dev=%s\n",
            (unsigned long)pmm_tot, (unsigned long)pmm_free, (unsigned long)pmm_used,
            (unsigned long)psi.cpu_some_us, (unsigned long)psi.mem_some_us, (unsigned long)psi.io_some_us,
            (unsigned long)rs.mce_total, (unsigned long)rs.edac_ce_count, (unsigned long)rs.edac_ue_count,
            (unsigned long)rs.pages_offlined, (unsigned long)rs.aer_correctable, (unsigned long)rs.aer_uncorrectable,
            (unsigned long)ts.active_sockets, (unsigned long)ts.established_sockets,
            (unsigned long)ts.syncookies_sent, (unsigned long)ts.sack_retransmits, (unsigned long)ts.rst_sent,
            (unsigned long)yfws.syn_flood_drops, (unsigned long)yfws.udp_amp_drops,
            (unsigned long)yfws.icmp_flood_drops, (unsigned long)yfws.trie_drops,
            (unsigned)block_device_count(), (unsigned)(nsm_ok && nsm.valid ? 1u : 0u),
            (int)nsm.temp_c, (unsigned)nsm.percent_used, (unsigned long)nsm.media_errors,
            (unsigned)(kd_ready ? 1u : 0u), kd_dev);
    }

    /* Bucket histogram lines */
    static const char *names[3] = { "syscall", "vm_fault", "irq" };
    metrics_hist_t *hs[3] = { &sy, &vm, &irq };
    for (int h = 0; h < 3 && (usize)n + 128 < cap; h++) {
        n += ksnprintf(buf + n, cap - (usize)n, "%s_buckets", names[h]);
        for (int b = 0; b < METRICS_HIST_BUCKETS && (usize)n + 24 < cap; b++)
            n += ksnprintf(buf + n, cap - (usize)n, " %lu", (unsigned long)hs[h]->buckets[b]);
        n += ksnprintf(buf + n, cap - (usize)n, "\n");
    }
    /* Trace tail (most recent 8 entries) */
    if (tt > 0 && (usize)n + 64 < cap) {
        n += ksnprintf(buf + n, cap - (usize)n, "trace_tail");
        u64 show = tt < 8 ? tt : 8;
        u32 start = (u32)((g_trace_head + METRICS_TRACE_CAP - (u32)show) % METRICS_TRACE_CAP);
        for (u64 i = 0; i < show && (usize)n + 64 < cap; i++) {
            metrics_trace_t *e = &g_trace[(start + (u32)i) % METRICS_TRACE_CAP];
            n += ksnprintf(buf + n, cap - (usize)n, " [%u:%u:%u:%lu]",
                           (unsigned)e->kind, (unsigned)e->cpu, (unsigned)e->arg,
                           (unsigned long)e->value);
        }
        n += ksnprintf(buf + n, cap - (usize)n, "\n");
    }
    if (n < 0) n = 0;
    if ((usize)n > cap) n = (int)cap;
    return n;
}

int metrics_selftest(u64 *out_mask, u64 *out_sys, u64 *out_vm, u64 *out_irq,
                     u64 *out_trace) {
    u64 mask = 0;
    metrics_hist_t s0, v0, i0;
    u64 tt0 = 0; u32 th0 = 0;
    metrics_get(&s0, &v0, &i0, &tt0, &th0);

    /* Histogram recording + bucket classification */
    for (int i = 1; i <= 64; i++) {
        metrics_record_syscall((u64)i * 137ULL);
        metrics_record_vm((u64)i * 4099ULL);
        metrics_record_irq((u64)i * 31ULL);
    }
    metrics_hist_t s1, v1, i1;
    metrics_get(&s1, &v1, &i1, &tt0, &th0);
    u64 sys_d = s1.count - s0.count;
    u64 vm_d = v1.count - v0.count;
    u64 irq_d = i1.count - i0.count;
    /* On SMP, live IRQs/syscalls/VM faults may fire concurrently during the loop. */
    if (sys_d >= 64 && vm_d >= 64 && irq_d >= 64) mask |= 1ULL;
    if (s1.sum_ns > s0.sum_ns && v1.max_ns >= v0.max_ns && i1.min_ns <= i0.min_ns)
        mask |= 2ULL;
    /* Verify bucket distribution sums to count */
    u64 bsum = 0;
    for (int b = 0; b < METRICS_HIST_BUCKETS; b++) bsum += s1.buckets[b];
    if (bsum == s1.count) mask |= 4ULL;

    /* Trace ring wrap bound: inject CAP+40 events, head must stay < CAP */
    u64 t_before = tt0;
    for (int i = 0; i < METRICS_TRACE_CAP + 40; i++)
        metrics_trace(5, (u32)i, (u64)i * 3ULL);
    u64 t_after = 0; u32 head = 0;
    metrics_get(NULL, NULL, NULL, &t_after, &head);
    /* Allow for incidental trace events (e.g. demand-paging faults). */
    if (t_after - t_before >= METRICS_TRACE_CAP + 40 && head < METRICS_TRACE_CAP)
        mask |= 8ULL;

    /* Arch probes: LA57 + NUMA self-tests */
    u64 la57_info = 0;
    if (vmm_la57_selftest(&la57_info) == 0) mask |= 16ULL;
    u64 nnodes = 0, nmem = 0;
    if (acpi_numa_selftest(&nnodes, &nmem) == 0) mask |= 32ULL;
    u64 npages = 0, nok = 0;
    if (pmm_numa_selftest(&npages, &nok) == 0) mask |= 64ULL;

    if (out_mask) *out_mask = mask;
    if (out_sys) *out_sys = s1.count;
    if (out_vm) *out_vm = v1.count;
    if (out_irq) *out_irq = i1.count;
    if (out_trace) *out_trace = t_after;
    return (mask == 0x7FULL) ? 0 : -1;
}
