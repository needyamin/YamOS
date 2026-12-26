/* YamKernel - TSC, kvm-clock & High-Resolution Monotonic/Realtime Clocksource */
#ifndef _CPU_TSC_H
#define _CPU_TSC_H

#include <nexus/types.h>

void        tsc_init(void);
void        tsc_calibrate(void);
void        kvmclock_init_ap(u32 cpu_id);
u64         tsc_read(void);
bool        tsc_deadline_available(void);

bool        clock_is_calibrated(void);
bool        clock_kvm_active(void);
const char *clock_source_name(void);
const char *clock_hypervisor_name(void);
u64         clock_tsc_hz(void);
u64         clock_res_ns(void);
u64         clock_monotonic_ns(void);
u64         clock_realtime_ns(void);
void        clock_realtime_set_epoch(u64 epoch_sec);
void        clock_self_test(void);

#endif
