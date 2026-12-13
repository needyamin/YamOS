/* ============================================================================
 * YamKernel — TSC Calibration + HPET/ACPI Nanosecond Clocksource
 * ============================================================================ */
#include "tsc.h"
#include "cpuid.h"
#include "acpi.h"
#include "../drivers/timer/hpet.h"
#include "../drivers/timer/pit.h"
#include "../drivers/timer/rtc.h"
#include "../lib/kprintf.h"

#define ACPI_PM_TMR_HZ 3579545ULL

typedef enum {
    CLKSRC_PIT = 0,
    CLKSRC_HPET,
    CLKSRC_TSC,
    CLKSRC_TSC_NONINV
} clock_src_t;

static bool         g_tsc_deadline = false;
static bool         g_clock_calibrated = false;
static clock_src_t  g_clock_src = CLKSRC_PIT;
static u64          g_tsc_hz = 0;
static u64          g_tsc_boot = 0;
static u64          g_base_ns = 0;
static u64          g_realtime_offset_ns = 0;
static volatile u64 g_last_mono_ns = 0;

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

void tsc_init(void) {
    const cpuid_info_t *c = cpuid_get_info();
    g_tsc_deadline = c->has_tsc && c->has_apic && c->has_msr && c->has_tsc_deadline;
    kprintf_color(0xFF00FF88, "[TSC] rdtsc=%u invariant=%u deadline=%u sample=0x%lx\n",
                  c->has_tsc, c->has_invariant_tsc, g_tsc_deadline, tsc_read());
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

    u64 hz = calibrate_tsc_against_hpet();
    if (hz == 0 && a->pm_tmr_blk) {
        hz = calibrate_tsc_against_pm_tmr(a->pm_tmr_blk, a->pm_tmr_32bit);
    }
    if (hz == 0 && c->tsc_denom && c->tsc_numer && c->tsc_crystal_hz) {
        hz = ((u64)c->tsc_crystal_hz * (u64)c->tsc_numer) / (u64)c->tsc_denom;
    }
    g_tsc_hz = hz;

    if (c->has_invariant_tsc && g_tsc_hz > 0) {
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

    rtc_time_t rt;
    rtc_read(&rt);
    u64 epoch_sec = rtc_to_unix_epoch(&rt);
    u64 mono_now = clock_monotonic_ns();
    u64 epoch_ns = epoch_sec * 1000000000ULL;
    g_realtime_offset_ns = (epoch_ns > mono_now) ? (epoch_ns - mono_now) : 0;

    kprintf_color(0xFF00FF88,
                  "[CLOCK] source=%s tsc_hz=%lu hpet_hz=%lu res_ns=%lu epoch=%lu\n",
                  clock_source_name(), g_tsc_hz, hpet_frequency_hz(),
                  clock_res_ns(), epoch_sec);
}

bool clock_is_calibrated(void) {
    return g_clock_calibrated;
}

const char *clock_source_name(void) {
    switch (g_clock_src) {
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
    return g_realtime_offset_ns + clock_monotonic_ns();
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
