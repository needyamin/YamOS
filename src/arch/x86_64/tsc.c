/* ============================================================================
 * YamKernel — TSC Calibration + KVM kvm-clock + HPET/ACPI Nanosecond Clocksource
 * ============================================================================ */
#include "tsc.h"
#include "cpuid.h"
#include "acpi.h"
#include "msr.h"
#include "percpu.h"
#include "../../drivers/timer/hpet.h"
#include "../../drivers/timer/pit.h"
#include "../../drivers/timer/rtc.h"
#include "../../mem/vmm.h"
#include "../../lib/kprintf.h"
#include "../../lib/string.h"

#define ACPI_PM_TMR_HZ            3579545ULL
#define KVM_WALL_CLOCK_NEW_MSR    0x4B564D00u
#define KVM_SYSTEM_TIME_NEW_MSR   0x4B564D01u
#define KVM_WALL_CLOCK_OLD_MSR    0x11u
#define KVM_SYSTEM_TIME_OLD_MSR   0x12u
#define KVM_MAX_VCPUS             256u

typedef enum {
    CLKSRC_PIT = 0,
    CLKSRC_HPET,
    CLKSRC_TSC,
    CLKSRC_TSC_NONINV,
    CLKSRC_KVMCLOCK
} clock_src_t;

typedef struct PACKED {
    u32 version;
    u32 pad0;
    u64 tsc_timestamp;
    u64 system_time;
    u32 tsc_to_system_mul;
    i8  tsc_shift;
    u8  flags;
    u8  pad[2];
} pvclock_vcpu_time_info_t;

typedef struct PACKED {
    u32 version;
    u32 sec;
    u32 nsec;
} pvclock_wall_clock_t;

typedef struct {
    pvclock_vcpu_time_info_t info;
    u8 pad[64 - sizeof(pvclock_vcpu_time_info_t)];
} kvm_pvclock_slot_t;

static __attribute__((aligned(4096))) kvm_pvclock_slot_t g_kvm_pvclock[KVM_MAX_VCPUS];
static __attribute__((aligned(4096))) pvclock_wall_clock_t g_kvm_wall;

static bool         g_tsc_deadline = false;
static bool         g_clock_calibrated = false;
static bool         g_kvmclock_active = false;
static u32          g_kvm_sys_msr = 0;
static u32          g_kvm_wall_msr = 0;
static clock_src_t  g_clock_src = CLKSRC_PIT;
static u64          g_tsc_hz = 0;
static u64          g_tsc_boot = 0;
static u64          g_base_ns = 0;
static u64          g_kvm_base_ns = 0;
static u64          g_realtime_offset_ns = 0;
static volatile u64 g_last_mono_ns = 0;
static volatile i64 g_ntp_slew_ppm = 0;
static volatile u64 g_ntp_slew_base_mono_ns = 0;
static volatile i64 g_ntp_slew_base_off_ns = 0;
static volatile i64 g_ntp_offset_ns = 0;
static volatile u32 g_ntp_stratum = 16u;
static volatile u32 g_ntp_leap = 3u;
static volatile u32 g_ntp_synced = 0u;
static volatile u64 g_ntp_drift_alerts = 0ULL;

static inline u64 tsc_read_ordered(void) {
    u32 lo, hi;
    __asm__ volatile ("lfence; rdtsc" : "=a"(lo), "=d"(hi) :: "memory");
    return ((u64)hi << 32) | lo;
}

u64 tsc_read(void) {
    u32 lo, hi;
    __asm__ volatile ("rdtsc" : "=a"(lo), "=d"(hi));
    return ((u64)hi << 32) | lo;
}

bool tsc_deadline_available(void) {
    return g_tsc_deadline;
}

bool clock_kvm_active(void) {
    return g_kvmclock_active;
}

const char *clock_hypervisor_name(void) {
    const cpuid_info_t *c = cpuid_get_info();
    if (c->has_kvm_pv) return "KVM";
    if (c->in_hypervisor && c->hypervisor_vendor[0]) return c->hypervisor_vendor;
    return "baremetal";
}

void tsc_init(void) {
    const cpuid_info_t *c = cpuid_get_info();
    g_tsc_deadline = c->has_tsc && c->has_apic && c->has_msr && c->has_tsc_deadline;
    kprintf_color(0xFF00FF88, "[TSC] rdtsc=%u invariant=%u deadline=%u hv=%s sample=0x%lx\n",
                  c->has_tsc, c->has_invariant_tsc, g_tsc_deadline,
                  clock_hypervisor_name(), tsc_read());
}

static bool kvmclock_sample_slot(u32 cpu_id, u64 *out_ns) {
    if (cpu_id >= KVM_MAX_VCPUS || !out_ns) return false;
    volatile pvclock_vcpu_time_info_t *ti = &g_kvm_pvclock[cpu_id].info;

    for (u32 tries = 0; tries < 64; tries++) {
        u32 v1 = __atomic_load_n(&ti->version, __ATOMIC_ACQUIRE);
        if (v1 & 1u) {
            __asm__ volatile ("pause");
            continue;
        }
        __asm__ volatile ("lfence" ::: "memory");
        u64 tsc_ts = ti->tsc_timestamp;
        u64 sys_t  = ti->system_time;
        u32 mul    = ti->tsc_to_system_mul;
        i8  shift  = ti->tsc_shift;
        u64 now    = tsc_read_ordered();
        __asm__ volatile ("lfence" ::: "memory");
        u32 v2 = __atomic_load_n(&ti->version, __ATOMIC_ACQUIRE);
        if (v1 != v2) continue;
        if (mul == 0) return false;

        u64 delta = (now >= tsc_ts) ? (now - tsc_ts) : 0;
        if (shift >= 0) {
            if ((u8)shift < 64) delta <<= (u8)shift;
        } else {
            u8 rsh = (u8)(-shift);
            if (rsh < 64) delta >>= rsh;
        }
        u64 off_ns = (u64)(((__uint128_t)delta * (u64)mul) >> 32);
        *out_ns = sys_t + off_ns;
        return true;
    }
    return false;
}

static bool kvmclock_init_bsp(void) {
    const cpuid_info_t *c = cpuid_get_info();
    if (!c->has_kvm_pv || (!c->has_kvm_clock2 && !c->has_kvm_clock)) return false;
    u64 *pml4 = vmm_get_kernel_pml4();
    if (!pml4) return false;

    u64 phys = vmm_virt_to_phys(pml4, (u64)&g_kvm_pvclock[0].info);
    if (!phys) return false;

    memset(&g_kvm_pvclock[0], 0, sizeof(g_kvm_pvclock[0]));
    g_kvm_sys_msr  = c->has_kvm_clock2 ? KVM_SYSTEM_TIME_NEW_MSR : KVM_SYSTEM_TIME_OLD_MSR;
    g_kvm_wall_msr = c->has_kvm_clock2 ? KVM_WALL_CLOCK_NEW_MSR  : KVM_WALL_CLOCK_OLD_MSR;

    wrmsr(g_kvm_sys_msr, phys | 1ULL);
    __asm__ volatile ("mfence" ::: "memory");

    u64 ns = 0;
    if (!kvmclock_sample_slot(0, &ns)) {
        wrmsr(g_kvm_sys_msr, 0ULL);
        return false;
    }

    g_kvmclock_active = true;
    g_kvm_base_ns = ns;
    return true;
}

void kvmclock_init_ap(u32 cpu_id) {
    if (!g_kvmclock_active || cpu_id == 0 || cpu_id >= KVM_MAX_VCPUS || !g_kvm_sys_msr) return;
    u64 *pml4 = vmm_get_kernel_pml4();
    if (!pml4) return;
    u64 phys = vmm_virt_to_phys(pml4, (u64)&g_kvm_pvclock[cpu_id].info);
    if (!phys) return;
    memset(&g_kvm_pvclock[cpu_id], 0, sizeof(g_kvm_pvclock[cpu_id]));
    wrmsr(g_kvm_sys_msr, phys | 1ULL);
}

static u64 kvmclock_tsc_hz(void) {
    volatile pvclock_vcpu_time_info_t *ti = &g_kvm_pvclock[0].info;
    u32 mul = __atomic_load_n(&ti->tsc_to_system_mul, __ATOMIC_ACQUIRE);
    i8 shift = ti->tsc_shift;
    if (mul == 0) return 0;
    /* ns_per_tsc = mul * 2^shift / 2^32 => tsc_hz = (1e9 * 2^32) / (mul * 2^shift) */
    __uint128_t num = (__uint128_t)1000000000ULL << 32;
    if (shift >= 0) num >>= (u8)shift;
    else            num <<= (u8)(-shift);
    return (u64)(num / (u64)mul);
}

static u64 calibrate_tsc_against_hpet(void) {
    u64 freq = hpet_frequency_hz();
    if (!hpet_available() || freq == 0) return 0;

    /* 20 ms calibration window over HPET main counter */
    u64 target = freq / 50ULL;
    if (target < 1000) target = 1000;

    u64 h0 = hpet_read_counter();
    u64 t0 = tsc_read_ordered();
    u64 h1;
    do {
        __asm__ volatile ("pause");
        h1 = hpet_read_counter();
    } while ((h1 - h0) < target);
    u64 t1 = tsc_read_ordered();

    u64 dh = h1 - h0;
    u64 dt = t1 - t0;
    if (dh == 0 || dt == 0) return 0;
    return (u64)(((__uint128_t)dt * freq) / dh);
}

static u64 calibrate_tsc_against_pm_tmr(u32 port, bool is_32bit) {
    if (!port) return 0;
    u64 mask = is_32bit ? 0xFFFFFFFFULL : 0xFFFFFFULL;
    u64 target = ACPI_PM_TMR_HZ / 50ULL; /* 20 ms */

    u64 p0 = (u64)inl((u16)port) & mask;
    u64 t0 = tsc_read_ordered();
    u64 dp = 0;
    for (;;) {
        __asm__ volatile ("pause");
        u64 p1 = (u64)inl((u16)port) & mask;
        dp = (p1 - p0) & mask;
        if (dp >= target) break;
    }
    u64 t1 = tsc_read_ordered();
    u64 dt = t1 - t0;
    if (dp == 0 || dt == 0) return 0;
    return (u64)(((__uint128_t)dt * ACPI_PM_TMR_HZ) / dp);
}

/* Howard Hinnant's exact civil-from-days inverse for Unix epoch seconds (UTC). */
static u64 rtc_to_unix_epoch(const rtc_time_t *rt) {
    i64 y = (i64)rt->year;
    u32 m = rt->month ? rt->month : 1;
    u32 d = rt->day ? rt->day : 1;
    y -= (m <= 2) ? 1 : 0;
    i64 era = (y >= 0 ? y : y - 399) / 400;
    u64 yoe = (u64)(y - era * 400);
    u64 doy = (153ULL * (u64)(m + (m > 2 ? (u32)-3 : 9)) + 2ULL) / 5ULL + (u64)d - 1ULL;
    u64 doe = yoe * 365ULL + yoe / 4ULL - yoe / 100ULL + doy;
    i64 days = era * 146097LL + (i64)doe - 719468LL;
    if (days < 0) days = 0;
    return (u64)days * 86400ULL +
           (u64)rt->hour * 3600ULL +
           (u64)rt->minute * 60ULL +
           (u64)rt->second;
}

static u64 raw_monotonic_ns(void) {
    switch (g_clock_src) {
        case CLKSRC_KVMCLOCK: {
            u64 ns = 0;
            u32 cpu = percpu_is_ready() ? percpu_current_id() : 0u;
            if (!kvmclock_sample_slot(cpu, &ns) && cpu != 0u) {
                (void)kvmclock_sample_slot(0, &ns);
            }
            if (ns >= g_kvm_base_ns) return g_base_ns + (ns - g_kvm_base_ns);
            u64 dt = tsc_read_ordered() - g_tsc_boot;
            return g_base_ns + (g_tsc_hz ? (u64)(((__uint128_t)dt * 1000000000ULL) / g_tsc_hz) : 0ULL);
        }
        case CLKSRC_TSC:
        case CLKSRC_TSC_NONINV: {
            u64 dt = tsc_read_ordered() - g_tsc_boot;
            return g_base_ns + (u64)(((__uint128_t)dt * 1000000000ULL) / g_tsc_hz);
        }
        case CLKSRC_HPET:
            return hpet_elapsed_ns();
        case CLKSRC_PIT:
        default: {
            u32 hz = pit_get_frequency();
            if (hz == 0) hz = 100;
            return (pit_get_ticks() * 1000000000ULL) / (u64)hz;
        }
    }
}

void tsc_calibrate(void) {
    const cpuid_info_t *c = cpuid_get_info();
    const acpi_info_t *a = acpi_get();

    bool kvm_ok = kvmclock_init_bsp();
    u64 hz = calibrate_tsc_against_hpet();
    if (hz == 0 && a->pm_tmr_blk) {
        hz = calibrate_tsc_against_pm_tmr(a->pm_tmr_blk, a->pm_tmr_32bit);
    }
    if (hz == 0 && c->tsc_denom && c->tsc_numer && c->tsc_crystal_hz) {
        hz = ((u64)c->tsc_crystal_hz * (u64)c->tsc_numer) / (u64)c->tsc_denom;
    }
    if (hz == 0 && kvm_ok) {
        hz = kvmclock_tsc_hz();
    }
    g_tsc_hz = hz;

    if (kvm_ok) {
        g_clock_src = CLKSRC_KVMCLOCK;
        g_base_ns = hpet_available() ? hpet_elapsed_ns() : 0;
        g_tsc_boot = tsc_read_ordered();
    } else if (c->has_invariant_tsc && g_tsc_hz > 0) {
        g_clock_src = CLKSRC_TSC;
        g_base_ns = hpet_available() ? hpet_elapsed_ns() : 0;
        g_tsc_boot = tsc_read_ordered();
    } else if (hpet_available()) {
        g_clock_src = CLKSRC_HPET;
        g_tsc_boot = tsc_read_ordered();
    } else if (g_tsc_hz > 0) {
        g_clock_src = CLKSRC_TSC_NONINV;
        g_base_ns = 0;
        g_tsc_boot = tsc_read_ordered();
    } else {
        g_clock_src = CLKSRC_PIT;
    }

    __atomic_store_n(&g_last_mono_ns, raw_monotonic_ns(), __ATOMIC_RELEASE);
    g_clock_calibrated = true;

    u64 epoch_sec = 0;
    if (g_kvmclock_active && g_kvm_wall_msr) {
        u64 wphys = vmm_virt_to_phys(vmm_get_kernel_pml4(), (u64)&g_kvm_wall);
        if (wphys) {
            memset(&g_kvm_wall, 0, sizeof(g_kvm_wall));
            wrmsr(g_kvm_wall_msr, wphys);
            __asm__ volatile ("lfence" ::: "memory");
            if (g_kvm_wall.sec > 1700000000u) {
                epoch_sec = (u64)g_kvm_wall.sec;
            }
        }
    }
    if (epoch_sec == 0) {
        rtc_time_t rt;
        rtc_read(&rt);
        epoch_sec = rtc_to_unix_epoch(&rt);
    }

    u64 mono_now = clock_monotonic_ns();
    u64 epoch_ns = epoch_sec * 1000000000ULL;
    g_realtime_offset_ns = (epoch_ns > mono_now) ? (epoch_ns - mono_now) : 0;

    kprintf_color(0xFF00FF88,
                  "[CLOCK] source=%s kvm_clock=%u tsc_hz=%lu hpet_hz=%lu res_ns=%lu epoch=%lu\n",
                  clock_source_name(), g_kvmclock_active ? 1u : 0u,
                  g_tsc_hz, hpet_frequency_hz(),
                  clock_res_ns(), epoch_sec);
}

bool clock_is_calibrated(void) {
    return g_clock_calibrated;
}

const char *clock_source_name(void) {
    switch (g_clock_src) {
        case CLKSRC_KVMCLOCK:   return "kvm-clock";
        case CLKSRC_TSC:        return "tsc";
        case CLKSRC_HPET:       return "hpet";
        case CLKSRC_TSC_NONINV: return "tsc-noninv";
        default:                return "pit";
    }
}

u64 clock_tsc_hz(void) {
    return g_tsc_hz;
}

u64 clock_res_ns(void) {
    switch (g_clock_src) {
        case CLKSRC_KVMCLOCK:
        case CLKSRC_TSC:
        case CLKSRC_TSC_NONINV:
            return 1;
        case CLKSRC_HPET: {
            u64 p = hpet_period_fs() / 1000000ULL;
            return p ? p : 10;
        }
        default:
            return 10000000ULL;
    }
}

u64 clock_monotonic_ns(void) {
    u64 raw = raw_monotonic_ns();
    u64 prev = __atomic_load_n(&g_last_mono_ns, __ATOMIC_ACQUIRE);
    while (raw > prev) {
        if (__atomic_compare_exchange_n(&g_last_mono_ns, &prev, raw,
                                        false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            return raw;
        }
    }
    return prev;
}

u64 clock_realtime_ns(void) {
    u64 mono = clock_monotonic_ns();
    u64 base_off = __atomic_load_n(&g_realtime_offset_ns, __ATOMIC_ACQUIRE);
    i64 ppm = __atomic_load_n(&g_ntp_slew_ppm, __ATOMIC_ACQUIRE);
    if (ppm == 0) return base_off + mono;
    u64 smono = __atomic_load_n(&g_ntp_slew_base_mono_ns, __ATOMIC_ACQUIRE);
    i64 soff = __atomic_load_n(&g_ntp_slew_base_off_ns, __ATOMIC_ACQUIRE);
    u64 dt = (mono > smono) ? (mono - smono) : 0ULL;
    /* Apply gradual ppm frequency slew (bounded +/- 500 ppm) strictly to
     * realtime; monotonic time never steps or slows backward. */
    i64 adj = (i64)(((__int128_t)dt * (__int128_t)ppm) / 1000000LL);
    i64 eff_off = (i64)base_off + soff + adj;
    if (eff_off < 0) return mono;
    return (u64)eff_off + mono;
}

/* Phase 2: step the wall clock from an authoritative host time (VMware
 * GETTIMEFULL). Monotonic time is never touched; only the realtime offset. */
void clock_realtime_set_epoch(u64 epoch_sec) {
    if (epoch_sec < 1700000000ULL) return;
    clock_realtime_set_ns(epoch_sec * 1000000000ULL, true);
}

void clock_realtime_set_ns(u64 epoch_ns, bool allow_backward) {
    if (epoch_ns < 1700000000ULL * 1000000000ULL) return;
    u64 mono = clock_monotonic_ns();
    u64 cur_rt = clock_realtime_ns();
    if (!allow_backward && epoch_ns < cur_rt) {
        /* Monotonicity guard: caller disallowed backward step. */
        return;
    }
    u64 off = (epoch_ns > mono) ? (epoch_ns - mono) : 0ULL;
    __atomic_store_n(&g_ntp_slew_base_off_ns, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_ntp_slew_base_mono_ns, mono, __ATOMIC_RELEASE);
    __atomic_store_n(&g_ntp_slew_ppm, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_realtime_offset_ns, off, __ATOMIC_RELEASE);
}

void clock_ntp_set_state(i64 offset_ns, i64 freq_ppm, u32 stratum,
                         u32 leap_indicator, bool synced, u64 drift_alert_inc) {
    u64 mono = clock_monotonic_ns();
    /* Snapshot any accrued slew into g_realtime_offset_ns before updating ppm */
    i64 prev_ppm = __atomic_load_n(&g_ntp_slew_ppm, __ATOMIC_ACQUIRE);
    if (prev_ppm != 0) {
        u64 smono = __atomic_load_n(&g_ntp_slew_base_mono_ns, __ATOMIC_ACQUIRE);
        i64 soff = __atomic_load_n(&g_ntp_slew_base_off_ns, __ATOMIC_ACQUIRE);
        u64 dt = (mono > smono) ? (mono - smono) : 0ULL;
        i64 adj = (i64)(((__int128_t)dt * (__int128_t)prev_ppm) / 1000000LL);
        i64 new_base = (i64)__atomic_load_n(&g_realtime_offset_ns, __ATOMIC_ACQUIRE) + soff + adj;
        if (new_base < 0) new_base = 0;
        __atomic_store_n(&g_realtime_offset_ns, (u64)new_base, __ATOMIC_RELEASE);
    }
    if (freq_ppm > 500) freq_ppm = 500;
    if (freq_ppm < -500) freq_ppm = -500;
    __atomic_store_n(&g_ntp_slew_base_mono_ns, mono, __ATOMIC_RELEASE);
    __atomic_store_n(&g_ntp_slew_base_off_ns, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_ntp_slew_ppm, freq_ppm, __ATOMIC_RELEASE);
    __atomic_store_n(&g_ntp_offset_ns, offset_ns, __ATOMIC_RELEASE);
    __atomic_store_n(&g_ntp_stratum, stratum, __ATOMIC_RELEASE);
    __atomic_store_n(&g_ntp_leap, leap_indicator, __ATOMIC_RELEASE);
    __atomic_store_n(&g_ntp_synced, synced ? 1u : 0u, __ATOMIC_RELEASE);
    if (drift_alert_inc) {
        __atomic_fetch_add(&g_ntp_drift_alerts, drift_alert_inc, __ATOMIC_RELAXED);
    }
}

void clock_ntp_get_state(u32 *synced, u32 *stratum, i64 *offset_us,
                         i64 *slew_ppm, u32 *leap, u64 *drift_alerts) {
    if (synced)       *synced       = __atomic_load_n(&g_ntp_synced, __ATOMIC_ACQUIRE);
    if (stratum)      *stratum      = __atomic_load_n(&g_ntp_stratum, __ATOMIC_ACQUIRE);
    if (offset_us)    *offset_us    = __atomic_load_n(&g_ntp_offset_ns, __ATOMIC_ACQUIRE) / 1000LL;
    if (slew_ppm)     *slew_ppm     = __atomic_load_n(&g_ntp_slew_ppm, __ATOMIC_ACQUIRE);
    if (leap)         *leap         = __atomic_load_n(&g_ntp_leap, __ATOMIC_ACQUIRE);
    if (drift_alerts) *drift_alerts = __atomic_load_n(&g_ntp_drift_alerts, __ATOMIC_RELAXED);
}

void clock_self_test(void) {
    u64 first = clock_monotonic_ns();
    u64 prev = first;
    bool mono_ok = true;
    for (int i = 0; i < 1000; i++) {
        u64 cur = clock_monotonic_ns();
        if (cur < prev) {
            mono_ok = false;
            break;
        }
        prev = cur;
    }
    u64 delta = prev - first;
    u64 rt_sec = clock_realtime_ns() / 1000000000ULL;
    bool ok = g_clock_calibrated && mono_ok && (delta > 0) && (rt_sec > 1700000000ULL);
    kprintf_color(ok ? 0xFF00FF88 : 0xFFFF3333,
                  "[CLOCK] Monotonic/realtime self-test: %s (src=%s 1k_delta=%luns epoch=%lus)\n",
                  ok ? "PASS" : "[ FAIL ]", clock_source_name(), delta, rt_sec);
}
