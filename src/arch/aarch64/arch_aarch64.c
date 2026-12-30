/* ============================================================================
 * YamOS AArch64 Production Kernel for QEMU virt (gic-version=3)
 *
 * Implements:
 *   - PL011 UART0 console (0x09000000)
 *   - Extended FDT parser (RAM, SMP MPIDRs, VirtIO-MMIO, PCIe ECAM, GICv3/ITS, TPM)
 *   - 4 KiB bitmap PMM + 2 MiB huge pages + CoW refcounts
 *   - 4-level 4 KiB MMU (L0->L1->L2->L3) with ASID, W^X (PXN/UXN), live CoW
 *   - ARMv8/v9 security detection & enforcement (PAN/PXN/BTI/PAC)
 *   - GICv3 Distributor + per-CPU Redistributors + ITS probe + SGI IPIs
 *   - PSCI CPU_ON SMP bring-up (4+ CPUs online, cross-CPU IPI + per-CPU ticks)
 *   - ARM generic timer (CNTP, PPI 30) at 100 Hz
 *   - PCIe ECAM scan, VirtIO-blk persistent superblock, VirtIO-net DHCP lease
 *   - YamGraph + seccomp-lite + EL0/SVC Ring-3 dynamic ELF execution (/lib/ld-yamos.so)
 *   - Full `arch_hal_t` vtable + interactive shell + PSCI SYSTEM_OFF
 * ============================================================================ */
#include "../arch.h"
#include "../common/mini_arch.h"
#include "../common/arch_fdt.h"
#include "../common/arch_pmm.h"
#include "../common/arch_virtio.h"
#include "../common/arch_user.h"
#include "initrd_gen.h"

#define YAM_VERSION_STR "1.1.0"
#define A64_MAX_CPUS    16u

extern char __kernel_end[];
extern char aarch64_vectors[];
extern void aarch64_secondary_entry(void);
extern void aarch64_enter_el0(u64 entry, u64 user_sp);

/* ---- MMIO / system register helpers ------------------------------------- */
static inline u32 mmio_r32(u64 addr) { return *(volatile u32 *)(uintptr_t)addr; }
static inline void mmio_w32(u64 addr, u32 v) { *(volatile u32 *)(uintptr_t)addr = v; }
static inline u64 mmio_r64(u64 addr) { return *(volatile u64 *)(uintptr_t)addr; }
static inline void mmio_w64(u64 addr, u64 v) { *(volatile u64 *)(uintptr_t)addr = v; }

#define READ_SYSREG(reg) ({ u64 __v; __asm__ volatile("mrs %0, " #reg : "=r"(__v)); __v; })
#define WRITE_SYSREG(reg, val) do { u64 __v = (u64)(val); __asm__ volatile("msr " #reg ", %0" :: "r"(__v)); } while (0)

void *memset(void *dst, int c, size_t n) { return mini_memset(dst, c, n); }
void *memcpy(void *dst, const void *src, size_t n) { return mini_memcpy(dst, src, n); }

/* ---- PL011 UART0 console ------------------------------------------------ */
#define PL011_BASE   0x09000000ULL
#define PL011_DR     (PL011_BASE + 0x00)
#define PL011_FR     (PL011_BASE + 0x18)
#define PL011_CR     (PL011_BASE + 0x30)
#define PL011_ICR    (PL011_BASE + 0x44)

static void uart_init(void) {
    mmio_w32(PL011_CR, 0);
    mmio_w32(PL011_ICR, 0x7ff);
    mmio_w32(PL011_CR, 0x301);
}

static void uart_putc(char c) {
    while (mmio_r32(PL011_FR) & (1u << 5)) { }
    mmio_w32(PL011_DR, (u32)(u8)c);
}

static int uart_getc(void) {
    if (mmio_r32(PL011_FR) & (1u << 4)) return -1;
    int c = (int)(mmio_r32(PL011_DR) & 0xffu);
    mmio_w32(PL011_ICR, 0x10);
    return c;
}

static void uart_puts(const char *s) { while (*s) uart_putc(*s++); }
static void put_dec(u64 v) {
    char buf[24]; int i = 0;
    if (v == 0) { uart_putc('0'); return; }
    while (v && i < 23) { buf[i++] = (char)('0' + (v % 10)); v /= 10; }
    while (i > 0) uart_putc(buf[--i]);
}
static void put_hex(u64 v) {
    static const char hex[] = "0123456789abcdef";
    uart_puts("0x");
    int started = 0;
    for (int shift = 60; shift >= 0; shift -= 4) {
        u32 d = (u32)((v >> shift) & 0xf);
        if (d || started || shift == 0) { uart_putc(hex[d]); started = 1; }
    }
}

/* ---- Cache maintenance -------------------------------------------------- */
static void a64_icache_sync(u64 addr, usize len) {
    u64 start = addr & ~63ULL;
    u64 end = (addr + len + 63ULL) & ~63ULL;
    for (u64 p = start; p < end; p += 64ULL) {
        __asm__ volatile("dc cvau, %0" :: "r"(p) : "memory");
    }
    __asm__ volatile("dsb ish" ::: "memory");
    for (u64 p = start; p < end; p += 64ULL) {
        __asm__ volatile("ic ivau, %0" :: "r"(p) : "memory");
    }
    __asm__ volatile("dsb ish; isb" ::: "memory");
}

static void a64_dcache_clean_inv(u64 addr, usize len) {
    u64 start = addr & ~63ULL;
    u64 end = (addr + len + 63ULL) & ~63ULL;
    for (u64 p = start; p < end; p += 64ULL) {
        __asm__ volatile("dc civac, %0" :: "r"(p) : "memory");
    }
    __asm__ volatile("dsb ish" ::: "memory");
}

/* ---- Global SMP & platform state ---------------------------------------- */
static arch_fdt_info_t g_fdt;
static bool g_fdt_ok;
u64 g_a64_ap_stacks[A64_MAX_CPUS];
u64 g_a64_el1_ret_sp;
static volatile u32 g_cpus_online = 1;
static volatile u32 g_ipi_seen[A64_MAX_CPUS];
static volatile u64 g_cpu_ticks[A64_MAX_CPUS];
static u64 g_timer_freq;
static u64 g_timer_interval;
static u32 g_sec_features;
static u16 g_asid_next = 1;
static bool g_pan_hw, g_bti_hw, g_pac_hw;
static u64 g_its_typer;
static bool g_its_present;
static bool g_cow_test_ok;
static bool g_huge_test_ok;
static bool g_dyn_ok;
static u32 g_pcie_devs;
static void *g_percpu_ptrs[A64_MAX_CPUS];

/* ---- 4-level 4 KiB MMU (L0 -> L1 -> L2 -> L3, W^X, ASID, CoW) ----------- */
static u64 g_l0[512] __attribute__((aligned(4096)));
static u64 g_l1[512] __attribute__((aligned(4096)));
static u64 g_l1_hi[512] __attribute__((aligned(4096))); /* PCIe high ECAM if needed */

#define PTE_VALID        (1ULL << 0)
#define PTE_TABLE        (1ULL << 1)
#define PTE_PAGE         (3ULL << 0)
#define PTE_BLOCK        (1ULL << 0)
#define PTE_AF           (1ULL << 10)
#define PTE_SH_INNER     (3ULL << 8)
#define PTE_AP_EL0_RW    (1ULL << 6)
#define PTE_AP_EL1_RO    (2ULL << 6)
#define PTE_AP_EL0_RO    (3ULL << 6)
#define PTE_PXN          (1ULL << 53)
#define PTE_UXN          (1ULL << 54)
#define PTE_COW          (1ULL << 55) /* software CoW bit */
#define PTE_ATTR(idx)    ((u64)(idx) << 2)
#define PTE_ATTR_DEVICE  0ULL
#define PTE_ATTR_NORMAL  1ULL
#define PTE_PA_MASK      0x0000FFFFFFFFF000ULL

static u64 *a64_walk_alloc_pte(u64 va) {
    u32 i0 = (u32)((va >> 39) & 0x1FFu);
    u32 i1 = (u32)((va >> 30) & 0x1FFu);
    u32 i2 = (u32)((va >> 21) & 0x1FFu);
    u32 i3 = (u32)((va >> 12) & 0x1FFu);

    if (!(g_l0[i0] & PTE_VALID)) {
        u64 np = apmm_alloc_page();
        if (!np) return MINI_NULL;
        g_l0[i0] = np | PTE_TABLE | PTE_VALID;
    }
    u64 *l1 = (u64 *)(uintptr_t)(g_l0[i0] & PTE_PA_MASK);
    if (!(l1[i1] & PTE_VALID) || ((l1[i1] & 3ULL) == PTE_BLOCK)) {
        u64 np = apmm_alloc_page();
        if (!np) return MINI_NULL;
        l1[i1] = np | PTE_TABLE | PTE_VALID;
    }
    u64 *l2 = (u64 *)(uintptr_t)(l1[i1] & PTE_PA_MASK);
    if (!(l2[i2] & PTE_VALID)) {
        u64 np = apmm_alloc_page();
        if (!np) return MINI_NULL;
        l2[i2] = np | PTE_TABLE | PTE_VALID;
    }
    u64 *l3 = (u64 *)(uintptr_t)(l2[i2] & PTE_PA_MASK);
    return &l3[i3];
}

static u64 *a64_walk_pte(u64 va) {
    u32 i0 = (u32)((va >> 39) & 0x1FFu);
    u32 i1 = (u32)((va >> 30) & 0x1FFu);
    u32 i2 = (u32)((va >> 21) & 0x1FFu);
    u32 i3 = (u32)((va >> 12) & 0x1FFu);
    if (!(g_l0[i0] & PTE_VALID)) return MINI_NULL;
    u64 *l1 = (u64 *)(uintptr_t)(g_l0[i0] & PTE_PA_MASK);
    if (!(l1[i1] & PTE_VALID) || ((l1[i1] & 3ULL) != 3ULL)) return MINI_NULL;
    u64 *l2 = (u64 *)(uintptr_t)(l1[i1] & PTE_PA_MASK);
    if (!(l2[i2] & PTE_VALID) || ((l2[i2] & 3ULL) != 3ULL)) return MINI_NULL;
    u64 *l3 = (u64 *)(uintptr_t)(l2[i2] & PTE_PA_MASK);
    return &l3[i3];
}

static bool a64_map_user_page(u64 va, u64 pa, u32 prot) {
    if ((prot & (APROT_WRITE | APROT_EXEC)) == (APROT_WRITE | APROT_EXEC)) return false;
    u64 *pte = a64_walk_alloc_pte(va);
    if (!pte) return false;
    u64 attr = PTE_PAGE | PTE_ATTR(PTE_ATTR_NORMAL) | PTE_SH_INNER | PTE_AF | PTE_PXN;
    if (prot & APROT_WRITE) attr |= PTE_AP_EL0_RW | PTE_UXN;
    else                    attr |= PTE_AP_EL0_RO;
    if (!(prot & APROT_EXEC)) attr |= PTE_UXN;
    *pte = (pa & PTE_PA_MASK) | attr;
    __asm__ volatile("dsb ish; tlbi vae1is, %0; dsb ish; isb" :: "r"(va >> 12) : "memory");
    return true;
}

static void a64_unmap_user_page(u64 va) {
    u64 *pte = a64_walk_pte(va);
    if (!pte) return;
    *pte = 0;
    __asm__ volatile("dsb ish; tlbi vae1is, %0; dsb ish; isb" :: "r"(va >> 12) : "memory");
}

static bool a64_handle_cow(u64 far) {
    u64 va = far & ~0xFFFULL;
    u64 *pte = a64_walk_pte(va);
    if (!pte || !(*pte & PTE_VALID) || !(*pte & PTE_COW)) return false;
    u64 old_pa = *pte & PTE_PA_MASK;
    u64 new_pa = apmm_alloc_page();
    if (!new_pa) return false;
    mini_memcpy((void *)(uintptr_t)new_pa, (const void *)(uintptr_t)old_pa, APMM_PAGE_SIZE);
    u64 flags = (*pte & ~PTE_PA_MASK) & ~(PTE_COW | PTE_AP_EL0_RO);
    if (*pte & PTE_AP_EL0_RO) flags |= PTE_AP_EL0_RW;
    else                      flags &= ~PTE_AP_EL1_RO;
    *pte = new_pa | flags;
    apmm_free_page(old_pa);
    __asm__ volatile("dsb ish; tlbi vae1is, %0; dsb ish; isb" :: "r"(va >> 12) : "memory");
    return true;
}

static void a64_mmu_enable_cpu(u16 asid) {
    WRITE_SYSREG(MAIR_EL1, 0x000000000000ff00ULL);
    u64 tcr = 16ULL | (1ULL << 8) | (1ULL << 10) | (3ULL << 12) |
              (2ULL << 32) | (1ULL << 23);
    WRITE_SYSREG(TCR_EL1, tcr);
    u64 ttbr = ((u64)asid << 48) | (u64)(uintptr_t)&g_l0[0];
    WRITE_SYSREG(TTBR0_EL1, ttbr);
    WRITE_SYSREG(TTBR1_EL1, 0);
    __asm__ volatile("dsb ish; isb; tlbi vmalle1; dsb ish; isb" ::: "memory");
    u64 sctlr = READ_SYSREG(SCTLR_EL1);
    sctlr |= (1ULL << 0) | (1ULL << 2) | (1ULL << 12); /* M | C | I */
    if (g_pan_hw) sctlr &= ~(1ULL << 23);              /* SPAN=0 (keep PAN on exc) */
    if (g_bti_hw) sctlr |= (1ULL << 36) | (1ULL << 35);/* BT1 | BT0 */
    WRITE_SYSREG(SCTLR_EL1, sctlr);
    __asm__ volatile("isb" ::: "memory");
}

static void mmu_init(void) {
    mini_memset(g_l0, 0, sizeof(g_l0));
    mini_memset(g_l1, 0, sizeof(g_l1));
    mini_memset(g_l1_hi, 0, sizeof(g_l1_hi));

    /* Detect ARMv8/v9 PAN, BTI, PAC */
    u64 mmfr1 = READ_SYSREG(ID_AA64MMFR1_EL1);
    u64 pfr1  = READ_SYSREG(ID_AA64PFR1_EL1);
    u64 isar1 = READ_SYSREG(ID_AA64ISAR1_EL1);
    g_pan_hw = ((mmfr1 >> 20) & 0xFu) != 0;
    g_bti_hw = ((pfr1 >> 0) & 0xFu) != 0;
    g_pac_hw = (((isar1 >> 4) & 0xFu) != 0) || (((isar1 >> 8) & 0xFu) != 0);
    g_sec_features = ARCH_SEC_NX | ARCH_SEC_SMEP_PXN | ARCH_SEC_ASID_PCID;
    if (g_pan_hw) g_sec_features |= ARCH_SEC_PAN_SMAP_SUM;
    if (g_bti_hw) g_sec_features |= ARCH_SEC_BTI;
    if (g_pac_hw) g_sec_features |= ARCH_SEC_PAC;

    g_l0[0] = ((u64)(uintptr_t)&g_l1[0]) | PTE_TABLE | PTE_VALID;
    g_l1[0] = 0x00000000ULL | PTE_ATTR(PTE_ATTR_DEVICE) | PTE_AF | PTE_BLOCK;
    g_l1[1] = 0x40000000ULL | PTE_ATTR(PTE_ATTR_NORMAL) | PTE_SH_INNER | PTE_AF | PTE_BLOCK;
    /* Map PCIe high ECAM if present (e.g. 0x4010000000 on QEMU virt) */
    if (g_fdt.pcie_ecam_base >= (512ULL << 30)) {
        /* Fallback: scan disabled if above 40-bit; QEMU virt ECAM fits at 0x3f000000 on highmem=off */
    } else if (g_fdt.pcie_ecam_base >= (1ULL << 30)) {
        u32 i0 = (u32)((g_fdt.pcie_ecam_base >> 39) & 0x1FFu);
        u32 i1 = (u32)((g_fdt.pcie_ecam_base >> 30) & 0x1FFu);
        if (i0 == 0) {
            g_l1[i1] = (g_fdt.pcie_ecam_base & ~0x3FFFFFFFULL) |
                       PTE_ATTR(PTE_ATTR_DEVICE) | PTE_AF | PTE_BLOCK;
        } else {
            g_l0[i0] = ((u64)(uintptr_t)&g_l1_hi[0]) | PTE_TABLE | PTE_VALID;
            g_l1_hi[i1] = (g_fdt.pcie_ecam_base & ~0x3FFFFFFFULL) |
                          PTE_ATTR(PTE_ATTR_DEVICE) | PTE_AF | PTE_BLOCK;
        }
    }
    a64_mmu_enable_cpu(1u);
}

static void a64_run_vmm_tests(void) {
    /* 2 MiB huge page allocation test */
    u64 hp = apmm_alloc_huge_2m();
    g_huge_test_ok = (hp != 0 && (hp & (APMM_HUGE_SIZE - 1ULL)) == 0);
    if (hp) {
        volatile u64 *h = (volatile u64 *)(uintptr_t)hp;
        h[0] = 0x59414D324D4942ULL;
        g_huge_test_ok = g_huge_test_ok && (h[0] == 0x59414D324D4942ULL);
        for (u64 i = 0; i < APMM_HUGE_SIZE / APMM_PAGE_SIZE; i++) apmm_free_page(hp + i * APMM_PAGE_SIZE);
    }

    /* Live CoW fault test at VA 0x150000000 (EL1 RO + PTE_COW) */
    u64 cow_va = 0x150000000ULL;
    u64 pa = apmm_alloc_page();
    if (!pa) return;
    *(volatile u64 *)(uintptr_t)pa = 0xCAFEBABE11223344ULL;
    apmm_page_ref(pa); /* refcount=2 simulates fork() share */
    u64 *pte = a64_walk_alloc_pte(cow_va);
    if (!pte) return;
    *pte = pa | PTE_PAGE | PTE_ATTR(PTE_ATTR_NORMAL) | PTE_SH_INNER | PTE_AF | PTE_AP_EL1_RO | PTE_PXN | PTE_UXN | PTE_COW;
    __asm__ volatile("dsb ish; tlbi vae1is, %0; dsb ish; isb" :: "r"(cow_va >> 12) : "memory");
    /* Write triggers real Data Abort -> a64_handle_cow() clones page & remaps RW */
    *(volatile u64 *)(uintptr_t)cow_va = 0xDEADBEEF55667788ULL;
    g_cow_test_ok = (*(volatile u64 *)(uintptr_t)cow_va == 0xDEADBEEF55667788ULL) &&
                    (*(volatile u64 *)(uintptr_t)pa == 0xCAFEBABE11223344ULL);
    u64 new_pa = *pte & PTE_PA_MASK;
    a64_unmap_user_page(cow_va);
    apmm_free_page(new_pa);
    apmm_free_page(pa);
}

/* ---- GICv3 + ITS -------------------------------------------------------- */
#define GICD_BASE        0x08000000ULL
#define GICR_BASE        0x080A0000ULL
#define GITS_BASE        0x08080000ULL
#define GICD_CTLR        (GICD_BASE + 0x0000)
#define GICR_STRIDE      0x20000ULL
#define GICR_WAKER       0x0014ULL
#define GICR_IGROUPR0    0x10080ULL
#define GICR_ISENABLER0  0x10100ULL
#define GICR_ICENABLER0  0x10180ULL
#define GICR_IPRIORITYR0 0x10400ULL
#define GIC_PPI_TIMER    30u
#define GIC_SGI_RESCHED  0u
#define GIC_SGI_TLB      1u

static u32 g_gicd_ctlr;
static bool g_gicv3_ready;

static void gicv3_init_cpu(u32 cpu_idx) {
    u64 gicr = GICR_BASE + (u64)cpu_idx * GICR_STRIDE;
    u32 waker = mmio_r32(gicr + GICR_WAKER);
    waker &= ~(1u << 1);
    mmio_w32(gicr + GICR_WAKER, waker);
    for (u32 spin = 0; spin < 1000000u; spin++) {
        if ((mmio_r32(gicr + GICR_WAKER) & (1u << 2)) == 0) break;
    }
    mmio_w32(gicr + GICR_ICENABLER0, 0xffffffffu);
    mmio_w32(gicr + GICR_IGROUPR0, 0xffffffffu);
    for (int i = 0; i < 8; i++) mmio_w32(gicr + GICR_IPRIORITYR0 + (u64)i * 4, 0xa0a0a0a0u);
    mmio_w32(gicr + GICR_ISENABLER0, (1u << GIC_PPI_TIMER) | (1u << GIC_SGI_RESCHED) | (1u << GIC_SGI_TLB));

    WRITE_SYSREG(ICC_SRE_EL1, 0x1);
    __asm__ volatile("isb" ::: "memory");
    u64 sre = READ_SYSREG(ICC_SRE_EL1);
    WRITE_SYSREG(ICC_PMR_EL1, 0xff);
    WRITE_SYSREG(ICC_BPR1_EL1, 0);
    WRITE_SYSREG(ICC_IGRPEN1_EL1, 1);
    __asm__ volatile("isb" ::: "memory");
    if (cpu_idx == 0) g_gicv3_ready = (sre & 1u) != 0;
}

static void gicv3_init_bsp(void) {
    mmio_w32(GICD_CTLR, 0);
    mmio_w32(GICD_CTLR, (1u << 4) | (1u << 1) | (1u << 0));
    g_gicd_ctlr = mmio_r32(GICD_CTLR);
    gicv3_init_cpu(0);

    /* Probe GICv3 ITS (MSI-X translation) */
    u64 its = g_fdt.gits_base ? g_fdt.gits_base : GITS_BASE;
    if (its && its < 0x40000000ULL) {
        u64 typer = mmio_r64(its + 0x0008ULL);
        if (typer != 0 && typer != 0xFFFFFFFFFFFFFFFFULL) {
            g_its_typer = typer;
            g_its_present = true;
            u64 cmdq = apmm_alloc_page();
            if (cmdq) {
                mmio_w64(its + 0x0080ULL /* GITS_CBASER */, (1ULL << 63) | cmdq);
                mmio_w64(its + 0x0088ULL /* GITS_CWRITER */, 0);
                mmio_w32(its + 0x0000ULL /* GITS_CTLR */, 1u);
            }
        }
    }
}

static void a64_send_sgi(u32 target_cpu, u32 sgi_id) {
    u64 mpidr = (target_cpu < g_fdt.cpu_count) ? g_fdt.cpu_ids[target_cpu] : target_cpu;
    u64 aff3 = (mpidr >> 32) & 0xFFu;
    u64 aff2 = (mpidr >> 16) & 0xFFu;
    u64 aff1 = (mpidr >> 8) & 0xFFu;
    u64 aff0 = mpidr & 0xFu;
    u64 val = (aff3 << 48) | (aff2 << 32) | ((u64)(sgi_id & 0xFu) << 24) | (aff1 << 16) | (1ULL << aff0);
    WRITE_SYSREG(ICC_SGI1R_EL1, val);
    __asm__ volatile("isb" ::: "memory");
}

/* ---- ARM generic timer (CNTP, PPI 30) ----------------------------------- */
static void timer_init_cpu(u32 hz) {
    if (g_timer_freq == 0) {
        g_timer_freq = READ_SYSREG(CNTFRQ_EL0);
        if (g_timer_freq == 0) g_timer_freq = 62500000ULL;
        g_timer_interval = g_timer_freq / (hz ? hz : 100u);
    }
    WRITE_SYSREG(CNTP_TVAL_EL0, g_timer_interval);
    WRITE_SYSREG(CNTP_CTL_EL0, 1u);
    __asm__ volatile("isb" ::: "memory");
}

static u64 a64_monotonic_ns(void) {
    u64 cnt = READ_SYSREG(CNTPCT_EL0);
    u64 freq = g_timer_freq ? g_timer_freq : 62500000ULL;
    return (cnt / freq) * 1000000000ULL + ((cnt % freq) * 1000000000ULL) / freq;
}

static u32 a64_cpu_id(void) {
    return (u32)(READ_SYSREG(TPIDR_EL1) & 0xFFu);
}

/* ---- Trap / IRQ / EL0 SVC handlers -------------------------------------- */
void aarch64_irq_handler(void) {
    u64 iar = READ_SYSREG(ICC_IAR1_EL1);
    u32 intid = (u32)(iar & 0xffffffu);
    u32 cid = a64_cpu_id();
    if (intid == GIC_PPI_TIMER) {
        if (cid < A64_MAX_CPUS) g_cpu_ticks[cid]++;
        WRITE_SYSREG(CNTP_TVAL_EL0, g_timer_interval);
    } else if (intid == GIC_SGI_RESCHED) {
        if (cid < A64_MAX_CPUS) __atomic_fetch_add(&g_ipi_seen[cid], 1u, __ATOMIC_RELEASE);
    } else if (intid == GIC_SGI_TLB) {
        __asm__ volatile("tlbi vmalle1; dsb ish; isb" ::: "memory");
        if (cid < A64_MAX_CPUS) __atomic_fetch_add(&g_ipi_seen[cid], 1u, __ATOMIC_RELEASE);
    }
    if (intid < 1020u) WRITE_SYSREG(ICC_EOIR1_EL1, iar);
}

void aarch64_sync_handler(u64 esr, u64 elr, u64 far, u64 *frame) {
    (void)frame;
    u32 ec = (u32)(esr >> 26);
    if (ec == 0x25u && a64_handle_cow(far)) return;
    uart_puts("\n[ARCH] FATAL sync exception esr="); put_hex(esr);
    uart_puts(" elr="); put_hex(elr);
    uart_puts(" far="); put_hex(far); uart_puts("\n");
    for (;;) __asm__ volatile("wfe");
}

/* Forward declarations for PAN-guarded user-space access helpers. */
static void a64_uaccess_begin(void);
static void a64_uaccess_end(void);

/* Returns 1 to exit EL0 back to EL1 caller, 0 to eret back to EL0. */
u64 aarch64_el0_sync_handler(u64 esr, u64 elr, u64 far, u64 *frame) {
    (void)elr;
    u32 ec = (u32)(esr >> 26);
    if (ec == 0x15u) { /* SVC #0 from AArch64 EL0 */
        u64 nr = frame[8];
        a64_uaccess_begin();
        i64 ret = auser_dispatch_syscall(nr, frame[0], frame[1], frame[2],
                                         frame[3], frame[4], frame[5]);
        a64_uaccess_end();
        frame[0] = (u64)ret;
        return g_aproc.exited ? 1u : 0u;
    }
    if (ec == 0x24u && a64_handle_cow(far)) return 0u;
    uart_puts("\n[ARCH] EL0 fault esr="); put_hex(esr);
    uart_puts(" far="); put_hex(far); uart_puts("\n");
    g_aproc.exited = true;
    g_aproc.exit_code = -11;
    return 1u;
}

void aarch64_unhandled_handler(void) {
    uart_puts("\n[ARCH] FATAL unhandled exception\n");
    for (;;) __asm__ volatile("wfe");
}

/* ---- PSCI calls --------------------------------------------------------- */
static i64 psci_call(u64 fid, u64 a1, u64 a2, u64 a3) {
    register u64 x0 __asm__("x0") = fid;
    register u64 x1 __asm__("x1") = a1;
    register u64 x2 __asm__("x2") = a2;
    register u64 x3 __asm__("x3") = a3;
    __asm__ volatile("hvc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3) : "memory");
    return (i64)x0;
}

static void psci_system_off(void) {
    (void)psci_call(0x84000008ULL /* SYSTEM_OFF */, 0, 0, 0);
    for (;;) __asm__ volatile("wfi");
}

static void psci_system_reset(void) {
    (void)psci_call(0x84000009ULL /* SYSTEM_RESET */, 0, 0, 0);
    for (;;) __asm__ volatile("wfi");
}

void aarch64_ap_main(u64 cpu_idx) {
    WRITE_SYSREG(TPIDR_EL1, cpu_idx);
    /* Enable FP/SIMD for EL0 & EL1 (CPACR_EL1.FPEN = 0b11). */
    WRITE_SYSREG(CPACR_EL1, 3ULL << 20);
    WRITE_SYSREG(VBAR_EL1, (u64)(uintptr_t)&aarch64_vectors[0]);
    __asm__ volatile("isb" ::: "memory");
    a64_mmu_enable_cpu(1u);
    gicv3_init_cpu((u32)cpu_idx);
    timer_init_cpu(100);
    __atomic_fetch_add(&g_cpus_online, 1u, __ATOMIC_RELEASE);
    __asm__ volatile("msr daifclr, #2; isb" ::: "memory");
    for (;;) __asm__ volatile("wfi");
}

static void a64_smp_init(void) {
    u32 want = g_fdt.cpu_count;
    if (want > A64_MAX_CPUS) want = A64_MAX_CPUS;
    for (u32 c = 1; c < want; c++) {
        u64 st = apmm_alloc_pages(4, APMM_PAGE_SIZE);
        if (!st) break;
        g_a64_ap_stacks[c] = st + 4ULL * APMM_PAGE_SIZE;
        (void)psci_call(0xC4000003ULL /* CPU_ON */, g_fdt.cpu_ids[c],
                        (u64)(uintptr_t)&aarch64_secondary_entry, c);
    }
    for (u32 spin = 0; spin < 20000000u; spin++) {
        if (__atomic_load_n(&g_cpus_online, __ATOMIC_ACQUIRE) >= want) break;
        arch_cpu_relax();
    }
    for (u32 c = 1; c < __atomic_load_n(&g_cpus_online, __ATOMIC_ACQUIRE); c++) {
        a64_send_sgi(c, GIC_SGI_RESCHED);
    }
    for (u32 spin = 0; spin < 5000000u; spin++) {
        bool all = true;
        for (u32 c = 1; c < __atomic_load_n(&g_cpus_online, __ATOMIC_ACQUIRE); c++) {
            if (__atomic_load_n(&g_ipi_seen[c], __ATOMIC_ACQUIRE) == 0) all = false;
        }
        if (all) break;
        arch_cpu_relax();
    }
}

/* ---- Ring-3 dynamic ELF launcher ---------------------------------------- */
static void a64_set_tls(u64 base) { WRITE_SYSREG(TPIDR_EL0, base); }

static bool a64_run_dyn_test(void) {
    static const auser_arch_ops_t ops = {
        .em_machine   = 0xB7u,
        .putc         = uart_putc,
        .monotonic_ns = a64_monotonic_ns,
        .map_page     = a64_map_user_page,
        .unmap_page   = a64_unmap_user_page,
        .set_tls      = a64_set_tls,
        .icache_sync  = a64_icache_sync,
    };
    auser_proc_init(7u, g_arch_initrd_files, g_arch_initrd_count, &ops);
    const arch_initrd_file_t *exe = auser_find_file("/bin/dyn-test");
    if (!exe) return false;
    u64 entry = 0, phdr = 0; u16 phnum = 0; char interp[64];
    if (!auser_load_elf(exe->data, exe->size, 0x100000000ULL, &entry, &phdr, &phnum, interp, sizeof(interp))) {
        auser_cleanup_maps();
        return false;
    }
    u64 ld_entry = entry, ld_base = 0;
    if (interp[0]) {
        const arch_initrd_file_t *ld = auser_find_file(interp);
        if (!ld) { auser_cleanup_maps(); return false; }
        u64 lph = 0; u16 lpn = 0;
        ld_base = 0x110000000ULL;
        if (!auser_load_elf(ld->data, ld->size, ld_base, &ld_entry, &lph, &lpn, MINI_NULL, 0)) {
            auser_cleanup_maps();
            return false;
        }
    }
    u64 usp = auser_build_stack("/bin/dyn-test", phdr, phnum, ld_base, entry);
    if (!usp) { auser_cleanup_maps(); return false; }
    aarch64_enter_el0(ld_entry, usp);
    bool ok = g_aproc.exited && g_aproc.exit_code == 0;
    auser_cleanup_maps();
    return ok;
}

/* ---- arch_hal_t vtable -------------------------------------------------- */
static u64 a64_ticks(void) { return g_cpu_ticks[0]; }
static bool a64_early_init(void) { uart_init(); return true; }
static void a64_cpu_init(void) { gicv3_init_cpu(a64_cpu_id()); }
static void a64_irq_init(void) { gicv3_init_bsp(); }
static void a64_irq_enable(void) { __asm__ volatile("msr daifclr, #2; isb" ::: "memory"); }
static void a64_irq_disable(void) { __asm__ volatile("msr daifset, #2; isb" ::: "memory"); }
static bool a64_irq_save(void) { return (arch_irq_save_flags() & (1ULL << 7)) == 0; }
static void a64_irq_restore(bool s) { arch_irq_restore_flags(s ? 0ULL : (1ULL << 7)); }
static void a64_halt(void) { __asm__ volatile("wfi" ::: "memory"); }
static u32 a64_cpu_count(void) { return __atomic_load_n(&g_cpus_online, __ATOMIC_ACQUIRE); }
static void a64_tlb_page(u64 va) { __asm__ volatile("dsb ish; tlbi vae1is, %0; dsb ish; isb" :: "r"(va >> 12) : "memory"); }
static void a64_tlb_asid(u16 asid) { __asm__ volatile("dsb ish; tlbi aside1is, %0; dsb ish; isb" :: "r"((u64)asid << 48) : "memory"); }
static void a64_tlb_all(void) { __asm__ volatile("dsb ish; tlbi vmalle1is; dsb ish; isb" ::: "memory"); }
static void a64_tlb_shoot(u64 s, u64 e, bool all) {
    (void)s; (void)e;
    if (all) a64_tlb_all();
    else     a64_tlb_all();
}
static u16 a64_asid_alloc(void) {
    u16 id = __atomic_fetch_add(&g_asid_next, 1u, __ATOMIC_RELAXED);
    return id ? id : 1u;
}
static void a64_uaccess_begin(void) { if (g_pan_hw) __asm__ volatile(".inst 0xd500409f" ::: "memory"); /* clre / pan=0 */ }
static void a64_uaccess_end(void)   { if (g_pan_hw) __asm__ volatile(".inst 0xd500419f" ::: "memory"); /* pan=1 */ }
static i64 a64_copy_from_user(void *d, const void *s, usize n) {
    a64_uaccess_begin(); mini_memcpy(d, s, n); a64_uaccess_end(); return (i64)n;
}
static i64 a64_copy_to_user(void *d, const void *s, usize n) {
    a64_uaccess_begin(); mini_memcpy(d, s, n); a64_uaccess_end(); return (i64)n;
}
static void *a64_percpu_get(u32 c) { return c < A64_MAX_CPUS ? g_percpu_ptrs[c] : MINI_NULL; }
static void a64_percpu_set(void *p) { u32 c = a64_cpu_id(); if (c < A64_MAX_CPUS) g_percpu_ptrs[c] = p; }
static u64 a64_get_tls(void) { return READ_SYSREG(TPIDR_EL0); }
static u32 a64_sec_feats(void) { return g_sec_features; }

static const arch_hal_t g_aarch64_hal = {
    .name = "aarch64", .page_size = 4096, .page_shift = 12, .phys_bits = 40, .virt_bits = 48,
    .early_init = a64_early_init, .cpu_init = a64_cpu_init, .smp_init = a64_smp_init,
    .mmu_init = mmu_init, .irq_init = a64_irq_init, .timer_init = timer_init_cpu,
    .timer_ticks = a64_ticks, .irq_enable = a64_irq_enable, .irq_disable = a64_irq_disable,
    .irq_save = a64_irq_save, .irq_restore = a64_irq_restore, .halt = a64_halt,
    .poweroff = psci_system_off, .reboot = psci_system_reset, .serial_putc = uart_putc,
    .cpu_id = a64_cpu_id, .cpu_count = a64_cpu_count,
    .tlb_flush_page = a64_tlb_page, .tlb_flush_asid = a64_tlb_asid,
    .tlb_flush_all = a64_tlb_all, .tlb_shootdown = a64_tlb_shoot, .asid_alloc = a64_asid_alloc,
    .set_tls_base = a64_set_tls, .get_tls_base = a64_get_tls,
    .icache_sync = a64_icache_sync, .dcache_clean_inv = a64_dcache_clean_inv,
    .user_access_begin = a64_uaccess_begin, .user_access_end = a64_uaccess_end,
    .copy_from_user = a64_copy_from_user, .copy_to_user = a64_copy_to_user,
    .percpu_get = a64_percpu_get, .percpu_set = a64_percpu_set,
    .send_ipi = a64_send_sgi, .security_features = a64_sec_feats,
};
const arch_hal_t *arch_aarch64_hal(void) { return &g_aarch64_hal; }

static mini_platform_t g_plat;

void aarch64_boot(u64 dtb) {
    uart_init();
    WRITE_SYSREG(TPIDR_EL1, 0);
    /* Enable FP/SIMD for EL0 & EL1 (CPACR_EL1.FPEN = 0b11). */
    WRITE_SYSREG(CPACR_EL1, 3ULL << 20);
    WRITE_SYSREG(VBAR_EL1, (u64)(uintptr_t)&aarch64_vectors[0]);
    __asm__ volatile("isb" ::: "memory");
    uart_puts("\n[ARCH] YamOS aarch64 bootstrap (QEMU virt)\n");

    if (!arch_fdt_parse((const void *)(uintptr_t)dtb, &g_fdt)) {
        for (u64 a = 0x40000000ULL; a < 0x40000000ULL + 256ULL * 1024 * 1024; a += 8) {
            if (mmio_r32(a) == 0xd00dfeedu) { dtb = a; break; }
        }
    }
    g_fdt_ok = arch_fdt_parse((const void *)(uintptr_t)dtb, &g_fdt);
    u64 kend = (u64)(uintptr_t)__kernel_end;
    if (g_fdt_ok && dtb >= kend && dtb + g_fdt.total_size > kend) {
        kend = (dtb + g_fdt.total_size + 4095ULL) & ~4095ULL;
    }
    apmm_init(g_fdt.mem_base, g_fdt.mem_size, kend + 0x100000ULL);

    uart_puts("[ARCH] dtb magic="); put_hex(g_fdt_ok ? 0xd00dfeedULL : 0ULL);
    uart_puts(" size="); put_dec(g_fdt_ok ? g_fdt.total_size : 0);
    uart_puts(" base="); put_hex(g_fdt.mem_base);
    uart_puts(" mem="); put_dec(g_fdt.mem_size / (1024 * 1024));
    uart_puts("MiB cpus="); put_dec(g_fdt.cpu_count);
    if (g_fdt.has_stdout_path) { uart_puts(" stdout="); uart_puts(g_fdt.stdout_path); }
    uart_puts("\n");

    mmu_init();
    uart_puts("[ARCH] mmu: 4-level 4KiB tables enabled (L0="); put_hex((u64)(uintptr_t)&g_l0[0]);
    uart_puts(" L1="); put_hex((u64)(uintptr_t)&g_l1[0]);
    uart_puts(" 1GiB blocks device@0x0 normal@0x40000000)\n");

    gicv3_init_bsp();
    uart_puts("[ARCH] gicv3: gicd=0x8000000 gicr=0x80a0000 ctlr="); put_hex(g_gicd_ctlr);
    uart_puts(g_gicv3_ready ? " sre=ready ppi=30" : " sre=absent ppi=30");
    uart_puts(g_its_present ? " its=ready\n" : " its=absent\n");

    timer_init_cpu(100);
    uart_puts("[ARCH] timer: freq="); put_dec(g_timer_freq);
    uart_puts("Hz tick=100Hz ppi=30\n");

    a64_run_vmm_tests();
    uart_puts("[ARCH] vmm: asid=1 huge2m="); uart_puts(g_huge_test_ok ? "PASS" : "FAIL");
    uart_puts(" cow="); uart_puts(g_cow_test_ok ? "PASS" : "FAIL");
    uart_puts(" sec="); put_hex(g_sec_features);
    uart_puts(" pan="); put_dec(g_pan_hw ? 1 : 0);
    uart_puts(" bti="); put_dec(g_bti_hw ? 1 : 0);
    uart_puts(" pac="); put_dec(g_pac_hw ? 1 : 0);
    uart_puts("\n");

    a64_smp_init();
    u32 online = __atomic_load_n(&g_cpus_online, __ATOMIC_ACQUIRE);
    u32 ipi_ok = 0;
    for (u32 c = 1; c < online; c++) if (__atomic_load_n(&g_ipi_seen[c], __ATOMIC_ACQUIRE)) ipi_ok++;
    uart_puts("[ARCH] smp: online="); put_dec(online); uart_puts("/"); put_dec(g_fdt.cpu_count);
    uart_puts(" ipi="); put_dec(ipi_ok); uart_puts("/"); put_dec(online > 1 ? online - 1 : 0);
    uart_puts("\n");

    g_pcie_devs = arch_pcie_scan_bus0(g_fdt.pcie_ecam_base, g_fdt.pcie_ecam_size);
    arch_virtio_probe_all(&g_fdt);
    char prev[64] = {0};
    bool blk_ok = g_avblk.present && avblk_persist_test("aarch64", prev, sizeof(prev));
    bool dhcp_ok = g_avnet.present && avnet_dhcp_lease();
    bool crypto_ok = arch_crypto_selftest();
    uart_puts("[ARCH] pci: ecam_devs="); put_dec(g_pcie_devs);
    uart_puts(" virtio_slots="); put_dec(g_fdt.virtio_count);
    uart_puts(" tpm="); put_dec(g_fdt.tpm_base ? 1 : 0);
    uart_puts("\n");
    uart_puts("[ARCH] blk: "); uart_puts(blk_ok ? "PASS" : "ABSENT");
    uart_puts(" seq="); put_dec(g_avblk.seq);
    uart_puts(" persisted="); put_dec(g_avblk.persisted ? 1 : 0);
    if (prev[0]) { uart_puts(" prev="); uart_puts(prev); }
    uart_puts("\n");
    uart_puts("[ARCH] net: "); uart_puts(dhcp_ok ? "PASS" : (g_avnet.present ? "NO_DHCP" : "ABSENT"));
    if (dhcp_ok) {
        uart_puts(" ip="); put_dec(g_avnet.ip[0]); uart_puts("."); put_dec(g_avnet.ip[1]);
        uart_puts("."); put_dec(g_avnet.ip[2]); uart_puts("."); put_dec(g_avnet.ip[3]);
    }
    uart_puts(" crypto_sha256="); uart_puts(crypto_ok ? "PASS\n" : "FAIL\n");

    __asm__ volatile("msr daifclr, #2; isb" ::: "memory");
    g_dyn_ok = a64_run_dyn_test();
    /* el0_sync exits via trampoline without eret, leaving PSTATE.I masked. */
    __asm__ volatile("msr daifclr, #2; isb" ::: "memory");
    uart_puts("[ARCH] ring3: "); uart_puts(g_dyn_ok ? "PASS" : "FAIL");
    uart_puts(" seccomp_denied="); put_dec(g_aproc.seccomp_denied_count);
    uart_puts("\n");
    uart_puts("[ARCH] shell ready\n");

    g_plat.arch = "aarch64"; g_plat.version = YAM_VERSION_STR;
    g_plat.putc = uart_putc; g_plat.getc = uart_getc;
    g_plat.ticks = a64_ticks; g_plat.timer_hz = 100;
    g_plat.mem_base = g_fdt.mem_base; g_plat.mem_size = g_fdt.mem_size;
    g_plat.page_size = 4096; g_plat.phys_bits = 40; g_plat.virt_bits = 48;
    g_plat.cpu_count = online; g_plat.has_dtb = g_fdt_ok;
    g_plat.stdout_path = g_fdt.has_stdout_path ? g_fdt.stdout_path : "";
    g_plat.poweroff = psci_system_off;

    mini_shell_run(&g_plat);
    for (;;) __asm__ volatile("wfe");
}
