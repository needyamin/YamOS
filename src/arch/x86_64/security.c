/* YamKernel — Enable NX, SMEP, SMAP, UMIP, WP */
#include "security.h"
#include "msr.h"
#include "percpu.h"
#include "../../lib/kprintf.h"
#include "../../lib/string.h"
#include "../../mem/pmm.h"
#include "../../mem/vmm.h"
#include "cpuid.h"

extern i64 uaccess_probe_smap_read(u64 user_addr, u64 *fixup_slot);
extern i64 uaccess_probe_smep_exec(u64 user_code_addr, u64 *fixup_slot);

static bool g_pcid_enabled = false;
static bool g_invpcid_enabled = false;
static security_status_t g_sec_status;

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

    g_sec_status.nx   = (rdmsr(MSR_EFER) & EFER_NXE) != 0;
    g_sec_status.wp   = (read_cr0() & (1ULL << 16)) != 0;
    g_sec_status.smep = (read_cr4() & CR4_SMEP) != 0;
    g_sec_status.smap = (read_cr4() & CR4_SMAP) != 0;
    g_sec_status.umip = (read_cr4() & CR4_UMIP) != 0;
    g_sec_status.pcid = __atomic_load_n(&g_pcid_enabled, __ATOMIC_ACQUIRE);
    g_sec_status.ssp  = true;
}

void security_exploit_self_test(void) {
    g_sec_status.kaslr_slide = vmm_kaslr_slide();
    u64 *pml4 = vmm_get_kernel_pml4();
    u64 phys = pmm_alloc_page();
    if (!pml4 || !phys) return;

    u8 *kva = (u8 *)vmm_phys_to_virt(phys);
    memset(kva, 0, PAGE_SIZE);
    /* Write a 'ret' instruction and marker value via HHDM before flipping to USER */
    kva[0] = 0xC3u;
    *(volatile u64 *)(kva + 8) = 0xCAFEBABE12345678ULL;

    const u64 test_va = 0x0000400000000000ULL;

    /* 1. SMAP exploit self-test: attempt supervisor read of Ring-3 page without STAC */
    bool mapped_smap = vmm_map_page(pml4, test_va, phys, VMM_FLAG_PRESENT | VMM_FLAG_USER | VMM_FLAG_NX);
    bool smap_req = (read_cr4() & CR4_SMAP) != 0;
    if (smap_req) {
        __asm__ volatile("clac" ::: "memory");
        i64 rc = mapped_smap ? uaccess_probe_smap_read(test_va + 8, &this_cpu()->uaccess_fixup_rip) : 0;
        g_sec_status.smap_fault_caught = (rc == -14);
        kprintf_color(g_sec_status.smap_fault_caught ? 0xFF00FF88 : 0xFFFF3333,
                      "[SEC] SMAP exploit test (Ring-0 read of Ring-3 page without STAC): #PF=%d %s\n",
                      g_sec_status.smap_fault_caught ? 1 : 0,
                      g_sec_status.smap_fault_caught ? "PASS" : "FAIL");
    } else {
        kprintf_color(0xFF888888, "[SEC] SMAP exploit test skipped (CPUID SMAP absent)\n");
    }

    /* 2. SMEP exploit self-test: attempt supervisor instruction fetch of Ring-3 page */
    bool mapped_smep = vmm_map_page(pml4, test_va, phys, VMM_FLAG_PRESENT | VMM_FLAG_USER);
    bool smep_req = (read_cr4() & CR4_SMEP) != 0;
    if (smep_req) {
        i64 rc = mapped_smep ? uaccess_probe_smep_exec(test_va, &this_cpu()->uaccess_fixup_rip) : 0;
        g_sec_status.smep_fault_caught = (rc == -14);
        kprintf_color(g_sec_status.smep_fault_caught ? 0xFF00FF88 : 0xFFFF3333,
                      "[SEC] SMEP exploit test (Ring-0 fetch of Ring-3 code): #PF=%d %s\n",
                      g_sec_status.smep_fault_caught ? 1 : 0,
                      g_sec_status.smep_fault_caught ? "PASS" : "FAIL");
    } else {
        kprintf_color(0xFF888888, "[SEC] SMEP exploit test skipped (CPUID SMEP absent)\n");
    }

    bool all_ok = (!smap_req || g_sec_status.smap_fault_caught) &&
                  (!smep_req || g_sec_status.smep_fault_caught);
    kprintf_color(all_ok ? 0xFF00FF88 : 0xFFFF3333,
                  "[SEC-AUDIT] KASLR=0x%lx SMEP=%s SMAP=%s %s\n",
                  g_sec_status.kaslr_slide,
                  smep_req ? (g_sec_status.smep_fault_caught ? "PASS" : "FAIL") : "absent",
                  smap_req ? (g_sec_status.smap_fault_caught ? "PASS" : "FAIL") : "absent",
                  all_ok ? "PASS" : "FAIL");

    vmm_unmap_page(pml4, test_va);
    pmm_free_page(phys);
}

void security_get_status(security_status_t *out) {
    if (out) *out = g_sec_status;
}
