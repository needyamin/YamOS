/* ============================================================================
 * YamKernel — CPUID Driver
 * Uses the x86 CPUID instruction to detect CPU vendor, brand, and features.
 * ============================================================================ */

#include "cpuid.h"
#include "../../lib/kprintf.h"
#include "../../lib/string.h"

static cpuid_info_t g_cpuid;

/* Execute CPUID instruction with subleaf */
static void cpuid_subleaf(u32 leaf, u32 subleaf, u32 *eax, u32 *ebx, u32 *ecx, u32 *edx) {
    __asm__ volatile ("cpuid"
        : "=a"(*eax), "=b"(*ebx), "=c"(*ecx), "=d"(*edx)
        : "a"(leaf), "c"(subleaf));
}

/* Execute CPUID instruction */
static void cpuid(u32 leaf, u32 *eax, u32 *ebx, u32 *ecx, u32 *edx) {
    cpuid_subleaf(leaf, 0, eax, ebx, ecx, edx);
}

void cpuid_init(void) {
    memset(&g_cpuid, 0, sizeof(g_cpuid));

    u32 eax, ebx, ecx, edx;

    /* ---- Leaf 0: Vendor String ---- */
    cpuid(0, &eax, &ebx, &ecx, &edx);
    u32 max_leaf = eax;
    /* Vendor is stored as EBX-EDX-ECX (yes, that order) */
    *(u32*)&g_cpuid.vendor[0] = ebx;
    *(u32*)&g_cpuid.vendor[4] = edx;
    *(u32*)&g_cpuid.vendor[8] = ecx;
    g_cpuid.vendor[12] = 0;

    /* ---- Leaf 1: Version & Feature Flags ---- */
    if (max_leaf >= 1) {
        cpuid(1, &eax, &ebx, &ecx, &edx);

        g_cpuid.stepping = eax & 0x0F;
        g_cpuid.model    = (eax >> 4) & 0x0F;
        g_cpuid.family   = (eax >> 8) & 0x0F;

        /* Extended model/family for family >= 6 or 15 */
        if (g_cpuid.family == 6 || g_cpuid.family == 15) {
            g_cpuid.model  += ((eax >> 16) & 0x0F) << 4;
        }
        if (g_cpuid.family == 15) {
            g_cpuid.family += (eax >> 20) & 0xFF;
        }

        /* EDX feature flags */
        g_cpuid.has_fpu  = (edx >> 0) & 1;
        g_cpuid.has_tsc  = (edx >> 4) & 1;
        g_cpuid.has_msr  = (edx >> 5) & 1;
        g_cpuid.has_pae  = (edx >> 6) & 1;
        g_cpuid.has_cx8  = (edx >> 8) & 1;
        g_cpuid.has_apic = (edx >> 9) & 1;
        g_cpuid.has_pse  = (edx >> 3) & 1;
        g_cpuid.has_fxsr = (edx >> 24) & 1;
        g_cpuid.has_sse  = (edx >> 25) & 1;
        g_cpuid.has_sse2 = (edx >> 26) & 1;

        /* ECX feature flags */
        g_cpuid.has_sse3   = (ecx >> 0) & 1;
        g_cpuid.has_pcid   = (ecx >> 17) & 1;
        g_cpuid.has_sse41  = (ecx >> 19) & 1;
        g_cpuid.has_sse42  = (ecx >> 20) & 1;
        g_cpuid.has_x2apic = (ecx >> 21) & 1;
        g_cpuid.has_tsc_deadline = (ecx >> 24) & 1;
        g_cpuid.has_aes    = (ecx >> 25) & 1;
        g_cpuid.has_xsave  = (ecx >> 26) & 1;
        g_cpuid.has_avx    = (ecx >> 28) & 1;
        g_cpuid.has_rdrand = (ecx >> 30) & 1;
    }

    /* ---- Leaf 7 subleaf 0: Extended Features (AVX2, INVPCID) ---- */
    if (max_leaf >= 7) {
        cpuid(7, &eax, &ebx, &ecx, &edx);
        g_cpuid.has_avx2    = (ebx >> 5) & 1;
        g_cpuid.has_invpcid = (ebx >> 10) & 1;
        g_cpuid.has_rdseed  = (ebx >> 18) & 1;
    }

    /* ECX bit 31 on leaf 1 indicates running inside a hypervisor */
    cpuid(1, &eax, &ebx, &ecx, &edx);
    g_cpuid.in_hypervisor = ((ecx >> 31) & 1) != 0;

    /* ---- Leaf 0x0D: XSAVE Features & Size ---- */
    if (g_cpuid.has_xsave && max_leaf >= 0x0D) {
        cpuid_subleaf(0x0D, 0, &eax, &ebx, &ecx, &edx);
        u32 sz = ecx;
        if (sz < 512) sz = 512;
        g_cpuid.xsave_size = (sz + 63u) & ~63u;
        g_cpuid.xsave_xcr0_lo = (g_cpuid.has_avx && (eax & (1u << 2))) ? 0x7u : 0x3u;
        cpuid_subleaf(0x0D, 1, &eax, &ebx, &ecx, &edx);
        g_cpuid.has_xsaveopt = (eax & 1u) != 0;
    } else {
        /* Default FXSAVE size is 512 bytes (64-byte aligned) */
        g_cpuid.xsave_size = 512;
        g_cpuid.xsave_xcr0_lo = 0;
    }

    /* ---- Leaf 0x15: Time Stamp Counter / Core Crystal Clock ---- */
    if (max_leaf >= 0x15) {
        cpuid(0x15, &eax, &ebx, &ecx, &edx);
        g_cpuid.tsc_denom = eax;
        g_cpuid.tsc_numer = ebx;
        g_cpuid.tsc_crystal_hz = ecx;
    }

    /* ---- Extended Leaf 0x80000002-4: Brand String ---- */
    cpuid(0x80000000, &eax, &ebx, &ecx, &edx);
    u32 max_ext = eax;

    if (max_ext >= 0x80000004) {
        u32 *brand = (u32 *)g_cpuid.brand;
        cpuid(0x80000002, &brand[0], &brand[1], &brand[2], &brand[3]);
        cpuid(0x80000003, &brand[4], &brand[5], &brand[6], &brand[7]);
        cpuid(0x80000004, &brand[8], &brand[9], &brand[10], &brand[11]);
        g_cpuid.brand[48] = 0;
    } else {
        strcpy(g_cpuid.brand, "(unknown)");
    }

    if (max_ext >= 0x80000007) {
        cpuid(0x80000007, &eax, &ebx, &ecx, &edx);
        g_cpuid.has_invariant_tsc = (edx >> 8) & 1;
    }

    /* ---- Hypervisor Paravirtual Leaves (0x40000000..0x40000100) ---- */
    if (g_cpuid.in_hypervisor) {
        for (u32 base = 0x40000000u; base <= 0x40000100u; base += 0x100u) {
            cpuid(base, &eax, &ebx, &ecx, &edx);
            char sig[13];
            *(u32 *)&sig[0] = ebx;
            *(u32 *)&sig[4] = ecx;
            *(u32 *)&sig[8] = edx;
            sig[12] = 0;
            if (g_cpuid.hypervisor_vendor[0] == '\0' && sig[0] != '\0') {
                memcpy(g_cpuid.hypervisor_vendor, sig, 13);
            }
            if (strcmp(sig, "KVMKVMKVM") == 0) {
                g_cpuid.has_kvm_pv = true;
                memcpy(g_cpuid.hypervisor_vendor, sig, 13);
                if (eax >= base + 1) {
                    cpuid(base + 1, &eax, &ebx, &ecx, &edx);
                    g_cpuid.has_kvm_clock        = (eax & (1u << 0)) != 0;
                    g_cpuid.has_kvm_nop_iodelay  = (eax & (1u << 1)) != 0;
                    g_cpuid.has_kvm_clock2       = (eax & (1u << 3)) != 0;
                    g_cpuid.has_kvm_pv_eoi       = (eax & (1u << 6)) != 0;
                    g_cpuid.has_kvm_clock_stable = (eax & (1u << 24)) != 0;
                }
                break;
            }
        }
    }

    kprintf_color(0xFF00FF88, "[CPU] %s — %s\n", g_cpuid.vendor, g_cpuid.brand);
    kprintf_color(0xFF00FF88, "[CPU] Family %u, Model %u, Stepping %u\n",
                  g_cpuid.family, g_cpuid.model, g_cpuid.stepping);
    kprintf_color(0xFF00FF88, "[CPU] TSC=%u invariant=%u deadline=%u x2apic=%u pcid=%u invpcid=%u hv=%s\n",
                  g_cpuid.has_tsc, g_cpuid.has_invariant_tsc, g_cpuid.has_tsc_deadline,
                  g_cpuid.has_x2apic, g_cpuid.has_pcid, g_cpuid.has_invpcid,
                  g_cpuid.has_kvm_pv ? "KVM" : (g_cpuid.in_hypervisor ? g_cpuid.hypervisor_vendor : "baremetal"));
}

const cpuid_info_t* cpuid_get_info(void) {
    return &g_cpuid;
}
