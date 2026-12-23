/* ============================================================================
 * YamKernel — /proc/metrics latency histograms + bounded trace ring
 * Phase 9 t6
 * ============================================================================ */
#ifndef _KERNEL_METRICS_H
#define _KERNEL_METRICS_H

#include <nexus/types.h>

#define METRICS_HIST_BUCKETS 16
#define METRICS_TRACE_CAP    256

typedef struct {
    u64 count;
    u64 sum_ns;
    u64 min_ns;
    u64 max_ns;
    u64 buckets[METRICS_HIST_BUCKETS];
} metrics_hist_t;

typedef struct {
    u64 ts_ms;
    u16 kind;      /* 1=syscall 2=vm-fault 3=irq 4=net 5=trace-inject */
    u16 cpu;
    u32 arg;
    u64 value;
} metrics_trace_t;

void metrics_init(void);
void metrics_record_syscall(u64 ns);
void metrics_record_vm(u64 ns);
void metrics_record_irq(u64 ns);
void metrics_trace(u16 kind, u32 arg, u64 value);
void metrics_reset(void);
void metrics_get(metrics_hist_t *sys_h, metrics_hist_t *vm_h, metrics_hist_t *irq_h,
                 u64 *trace_total, u32 *trace_head);
int  metrics_format_proc(char *buf, usize cap);
int  metrics_selftest(u64 *out_mask, u64 *out_sys, u64 *out_vm, u64 *out_irq,
                      u64 *out_trace);

/* Architecture probes reported alongside metrics */
void vmm_la57_info(u32 *capable, u32 *active);
int  vmm_la57_selftest(u64 *out_info);
int  acpi_numa_selftest(u64 *out_nodes, u64 *out_mem_mb);
int  pmm_numa_selftest(u64 *out_pages, u64 *out_ok);

#endif
