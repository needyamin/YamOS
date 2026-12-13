/* YamKernel - HPET discovery and counter access */
#include "hpet.h"
#include "../../cpu/acpi.h"
#include "../../mem/vmm.h"
#include "../../lib/kprintf.h"

#define HPET_REG_CAP_ID   0x000
#define HPET_REG_CONFIG   0x010
#define HPET_REG_COUNTER  0x0F0

static volatile u8 *g_hpet;
static u64 g_hpet_freq_hz;
static u64 g_hpet_period_fs;
static u64 g_hpet_boot_counter;
static bool g_hpet_64bit;
static volatile u64 g_hpet_wrap_state;

static inline u64 hpet_read64(u32 reg) {
    return *(volatile u64 *)(g_hpet + reg);
}

static inline void hpet_write64(u32 reg, u64 value) {
    *(volatile u64 *)(g_hpet + reg) = value;
}

void hpet_init(u64 hhdm_offset) {
    const acpi_info_t *a = acpi_get();
    if (!a->hpet_addr) {
        kprintf_color(0xFFFFDD00, "[HPET] not advertised by ACPI\n");
        return;
    }

    u64 phys = a->hpet_addr & ~0xFFFULL;
    vmm_map_page(vmm_get_kernel_pml4(), hhdm_offset + phys, phys,
                 VMM_FLAG_WRITE | VMM_FLAG_NOCACHE | VMM_FLAG_NX);
    g_hpet = (volatile u8 *)(hhdm_offset + a->hpet_addr);

    u64 cap = hpet_read64(HPET_REG_CAP_ID);
    u32 period_fs = (u32)(cap >> 32);
    if (!period_fs) {
        kprintf_color(0xFFFF3333, "[HPET] invalid period\n");
        g_hpet = NULL;
        return;
    }

    g_hpet_64bit = ((cap >> 13) & 1ULL) != 0;
    g_hpet_period_fs = (u64)period_fs;
    g_hpet_freq_hz = 1000000000000000ULL / g_hpet_period_fs;
    hpet_write64(HPET_REG_CONFIG, hpet_read64(HPET_REG_CONFIG) | 1);
    g_hpet_boot_counter = hpet_read64(HPET_REG_COUNTER);
    if (!g_hpet_64bit) {
        g_hpet_boot_counter &= 0xFFFFFFFFULL;
        g_hpet_wrap_state = g_hpet_boot_counter;
    }

    kprintf_color(0xFF00FF88, "[HPET] MMIO=0x%lx freq=%lu Hz (%s counter)\n",
                  a->hpet_addr, g_hpet_freq_hz, g_hpet_64bit ? "64-bit" : "32-bit");
}

bool hpet_available(void) {
    return g_hpet != NULL;
}

u64 hpet_frequency_hz(void) {
    return g_hpet_freq_hz;
}

u64 hpet_period_fs(void) {
    return g_hpet_period_fs;
}

u64 hpet_read_counter(void) {
    if (!g_hpet) return 0;
    if (g_hpet_64bit) {
        return hpet_read64(HPET_REG_COUNTER);
    }
    for (;;) {
        u64 prev = __atomic_load_n(&g_hpet_wrap_state, __ATOMIC_ACQUIRE);
        u32 lo = (u32)(hpet_read64(HPET_REG_COUNTER) & 0xFFFFFFFFULL);
        u64 hi = prev & ~0xFFFFFFFFULL;
        if (lo < (u32)(prev & 0xFFFFFFFFULL)) {
            hi += 0x100000000ULL;
        }
        u64 next = hi | (u64)lo;
        if (__atomic_compare_exchange_n(&g_hpet_wrap_state, &prev, next,
                                        false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            return next;
        }
    }
}

u64 hpet_elapsed_ns(void) {
    if (!g_hpet || g_hpet_period_fs == 0) return 0;
    u64 now = hpet_read_counter();
    u64 delta = now >= g_hpet_boot_counter ? (now - g_hpet_boot_counter) : 0;
    return (u64)(((__uint128_t)delta * g_hpet_period_fs) / 1000000ULL);
}
