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

    /* ---- Phase 4: CET (IBT/SHSTK) & Side-Channel Mitigations ---- */
    u32 a7 = 0, b7 = 0, c7 = 0, d7 = 0;
    cpuid_raw(7, 0, &a7, &b7, &c7, &d7);
    g_sec_status.cet_ss_supported  = (c7 & (1u << 7)) != 0;
    g_sec_status.cet_ibt_supported = (d7 & (1u << 20)) != 0;
    g_sec_status.md_clear          = (d7 & (1u << 10)) != 0;
    g_sec_status.ibrs              = (d7 & (1u << 26)) != 0;
    g_sec_status.ibpb              = (d7 & (1u << 26)) != 0;
    g_sec_status.stibp             = (d7 & (1u << 27)) != 0;
    g_sec_status.ssbd              = (d7 & (1u << 31)) != 0;

    u32 a8 = 0, b8 = 0, c8 = 0, d8 = 0;
    cpuid_raw(0x80000008u, 0, &a8, &b8, &c8, &d8);
    if (b8 & (1u << 12)) g_sec_status.ibpb  = true;
    if (b8 & (1u << 14)) g_sec_status.ibrs  = true;
    if (b8 & (1u << 15)) g_sec_status.stibp = true;
    if (b8 & (1u << 24)) g_sec_status.ssbd  = true;

    u64 spec_val = 0;
    if (g_sec_status.ibrs)  spec_val |= SPEC_CTRL_IBRS;
    if (g_sec_status.stibp) spec_val |= SPEC_CTRL_STIBP;
    if (g_sec_status.ssbd)  spec_val |= SPEC_CTRL_SSBD;
    if (spec_val != 0) {
        wrmsr(MSR_IA32_SPEC_CTRL, spec_val);
    }

    if (g_sec_status.cet_ibt_supported) {
        write_cr4(read_cr4() | CR4_CET);
        u64 scet = rdmsr(MSR_IA32_S_CET);
        wrmsr(MSR_IA32_S_CET, scet | CET_ENDBR_EN);
        g_sec_status.cet_ibt_enabled = true;
    }
#ifdef __CET__
    g_sec_status.cfi_endbr = true;
#else
    g_sec_status.cfi_endbr = false;
#endif
    kprintf_color(0xFF00FF88,
                  "[SEC] P4 hardening: CET_IBT=%u/%u CET_SS=%u IBRS=%u STIBP=%u IBPB=%u SSBD=%u MD_CLEAR=%u ENDBR=%u\n",
                  g_sec_status.cet_ibt_supported ? 1u : 0u,
                  g_sec_status.cet_ibt_enabled ? 1u : 0u,
                  g_sec_status.cet_ss_supported ? 1u : 0u,
                  g_sec_status.ibrs ? 1u : 0u,
                  g_sec_status.stibp ? 1u : 0u,
                  g_sec_status.ibpb ? 1u : 0u,
                  g_sec_status.ssbd ? 1u : 0u,
                  g_sec_status.md_clear ? 1u : 0u,
                  g_sec_status.cfi_endbr ? 1u : 0u);
}

void security_issue_ibpb(void) {
    if (g_sec_status.ibpb) {
        wrmsr(MSR_IA32_PRED_CMD, PRED_CMD_IBPB);
    }
}

void security_clear_mds_buffers(void) {
    if (g_sec_status.md_clear) {
        static const u16 ds_sel = 0x10u;
        __asm__ volatile("verw %0" :: "m"(ds_sel) : "cc", "memory");
    }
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

    vmm_harden_kernel_wx();
    u64 rwx_k = 0, rwx_u = 0;
    vmm_audit_zero_rwx(&rwx_k, &rwx_u);
    g_sec_status.rwx_kernel_pages = rwx_k;
    g_sec_status.rwx_user_pages = rwx_u;
    kprintf_color((rwx_k == 0 && rwx_u == 0) ? 0xFF00FF88 : 0xFFFF3333,
                  "[SEC-HARDEN] CET_IBT=%u/%u CET_SS=%u IBRS=%u STIBP=%u IBPB=%u SSBD=%u MD_CLEAR=%u ENDBR=%u RWX_K=%lu RWX_U=%lu %s\n",
                  g_sec_status.cet_ibt_supported ? 1u : 0u,
                  g_sec_status.cet_ibt_enabled ? 1u : 0u,
                  g_sec_status.cet_ss_supported ? 1u : 0u,
                  g_sec_status.ibrs ? 1u : 0u,
                  g_sec_status.stibp ? 1u : 0u,
                  g_sec_status.ibpb ? 1u : 0u,
                  g_sec_status.ssbd ? 1u : 0u,
                  g_sec_status.md_clear ? 1u : 0u,
                  g_sec_status.cfi_endbr ? 1u : 0u,
                  (unsigned long)rwx_k, (unsigned long)rwx_u,
                  (rwx_k == 0 && rwx_u == 0) ? "PASS" : "FAIL");

    vmm_unmap_page(pml4, test_va);
    pmm_free_page(phys);
}

void security_get_status(security_status_t *out) {
    if (out) *out = g_sec_status;
}

extern u64 ubsan_hit_count(void);
extern u64 kasan_hit_count(void);

usize security_format_proc(char *buf, usize cap) {
    if (!buf || cap == 0) return 0;
    u64 rwx_k = 0, rwx_u = 0;
    vmm_audit_zero_rwx(&rwx_k, &rwx_u);
    int n = ksnprintf(buf, cap,
                      "nx=%u wp=%u smep=%u smap=%u umip=%u pcid=%u ssp=%u "
                      "cet_ibt_sup=%u cet_ibt_en=%u cet_ss_sup=%u cfi_endbr=%u "
                      "ibrs=%u stibp=%u ibpb=%u ssbd=%u md_clear=%u "
                      "rwx_kernel=%lu rwx_user=%lu ubsan_hits=%lu kasan_hits=%lu\n",
                      g_sec_status.nx ? 1u : 0u,
                      g_sec_status.wp ? 1u : 0u,
                      g_sec_status.smep ? 1u : 0u,
                      g_sec_status.smap ? 1u : 0u,
                      g_sec_status.umip ? 1u : 0u,
                      g_sec_status.pcid ? 1u : 0u,
                      g_sec_status.ssp ? 1u : 0u,
                      g_sec_status.cet_ibt_supported ? 1u : 0u,
                      g_sec_status.cet_ibt_enabled ? 1u : 0u,
                      g_sec_status.cet_ss_supported ? 1u : 0u,
                      g_sec_status.cfi_endbr ? 1u : 0u,
                      g_sec_status.ibrs ? 1u : 0u,
                      g_sec_status.stibp ? 1u : 0u,
                      g_sec_status.ibpb ? 1u : 0u,
                      g_sec_status.ssbd ? 1u : 0u,
                      g_sec_status.md_clear ? 1u : 0u,
                      (unsigned long)rwx_k, (unsigned long)rwx_u,
                      (unsigned long)ubsan_hit_count(),
                      (unsigned long)kasan_hit_count());
    if (n < 0) return 0;
    return ((usize)n >= cap) ? (cap - 1) : (usize)n;
}
