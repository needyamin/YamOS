/* YamKernel — Enable NX, SMEP, SMAP, UMIP, WP */
#include "security.h"
#include "msr.h"
#include "../lib/kprintf.h"
#include "cpuid.h"

static bool g_pcid_enabled = false;
static bool g_invpcid_enabled = false;

bool security_pcid_enabled(void) {
    return __atomic_load_n(&g_pcid_enabled, __ATOMIC_ACQUIRE);
}

bool security_invpcid_enabled(void) {
    return __atomic_load_n(&g_invpcid_enabled, __ATOMIC_ACQUIRE);
}

static bool cpu_has(u32 leaf, u32 reg, u32 bit) {
    u32 a, b, c, d;
    cpuid_raw(leaf, 0, &a, &b, &c, &d);
    u32 r = (reg == 0) ? a : (reg == 1) ? b : (reg == 2) ? c : d;
    return (r >> bit) & 1;
}

void security_init(void) {
    u64 cr0 = read_cr0();
    cr0 |= (1ULL << 16);          /* WP: enforce R/W on kernel pages */
    write_cr0(cr0);

    u64 efer = rdmsr(MSR_EFER);
    if (cpu_has(0x80000001, 3, 20)) {
        efer |= EFER_NXE;
        wrmsr(MSR_EFER, efer);
        kprintf_color(0xFF00FF88, "[SEC] NX     enabled\n");
    }

    u64 cr4 = read_cr4();
    cr4 |= CR4_PGE;
    if (cpu_has(7, 1, 7))  { cr4 |= CR4_SMEP; kprintf_color(0xFF00FF88, "[SEC] SMEP   enabled\n"); }
    if (cpu_has(7, 1, 20)) { cr4 |= CR4_SMAP; kprintf_color(0xFF00FF88, "[SEC] SMAP   enabled\n"); }
    if (cpu_has(7, 2, 2))  { cr4 |= CR4_UMIP; kprintf_color(0xFF00FF88, "[SEC] UMIP   enabled\n"); }
    if (cpu_has(7, 1, 0))  { cr4 |= CR4_FSGSBASE; kprintf_color(0xFF00FF88, "[SEC] FSGSBASE enabled\n"); }

    /* ---- FPU & SIMD Setup ---- */
    const cpuid_info_t* info = cpuid_get_info();
    if (info->has_pcid && (read_cr3() & 0xFFFULL) == 0) {
        cr4 |= CR4_PCIDE;
        __atomic_store_n(&g_pcid_enabled, true, __ATOMIC_RELEASE);
        kprintf_color(0xFF00FF88, "[SEC] PCID   enabled\n");
    }
    if (info->has_invpcid) {
        __atomic_store_n(&g_invpcid_enabled, true, __ATOMIC_RELEASE);
    }
    
    /* Clear EM (bit 2) and TS (bit 3); set MP (bit 1) in CR0 */
    cr0 &= ~((1ULL << 2) | (1ULL << 3));
    cr0 |= (1ULL << 1);
    write_cr0(cr0);

    /* Enable FXSAVE/FXRSTOR and unmasked SIMD exceptions */
    if (info->has_fxsr) { cr4 |= CR4_OSFXSR; }
    if (info->has_sse)  { cr4 |= CR4_OSXMMEXCPT; }

    /* Enable XSAVE/XRSTOR if supported */
    if (info->has_xsave) {
        cr4 |= CR4_OSXSAVE;
    }

    write_cr4(cr4);

    if (info->has_xsave) {
        u32 xcr0_lo = info->xsave_xcr0_lo ? info->xsave_xcr0_lo
                                          : (info->has_avx ? 7u : 3u);
        u32 xcr0_hi = 0;
        __asm__ volatile("xsetbv" :: "a"(xcr0_lo), "d"(xcr0_hi), "c"(0));
        if (info->has_avx && info->has_avx2) {
            kprintf_color(0xFF00FF88, "[SEC] AVX2 & XSAVE enabled (XCR0=0x%x size=%u)\n",
                          xcr0_lo, info->xsave_size);
        } else if (info->has_avx) {
            kprintf_color(0xFF00FF88, "[SEC] AVX & XSAVE enabled (XCR0=0x%x size=%u)\n",
                          xcr0_lo, info->xsave_size);
        } else {
            kprintf_color(0xFF00FF88, "[SEC] XSAVE enabled (No AVX, XCR0=0x%x size=%u)\n",
                          xcr0_lo, info->xsave_size);
        }
    } else if (info->has_fxsr) {
        kprintf_color(0xFF00FF88, "[SEC] FXSAVE enabled\n");
    }
}
