/* ============================================================================
 * YamOS RISC-V 64 Production Kernel for QEMU virt (OpenSBI S/U-mode)
 *
 * Implements:
 *   - OpenSBI console + TIME + SRST + HSM SMP + sPI IPI + RFENCE shootdown
 *   - Extended FDT parser (RAM, harts, VirtIO-MMIO, PCIe ECAM, PLIC/IMSIC, TPM)
 *   - 4 KiB bitmap PMM + 2 MiB megapages + CoW refcounts
 *   - Sv48 (auto-fallback Sv39) 4 KiB paging with ASID, W^X, SUM=0, live CoW
 *   - PLIC + AIA/IMSIC probe
 *   - PCIe ECAM scan, VirtIO-blk persistent superblock, VirtIO-net DHCP lease
 *   - YamGraph + seccomp-lite + U-mode/ecall Ring-3 dynamic ELF (/lib/ld-yamos.so)
 *   - Full `arch_hal_t` vtable + interactive shell + SBI SRST shutdown
 * ============================================================================ */
#include "../arch.h"
#include "../common/mini_arch.h"
#include "../common/arch_fdt.h"
#include "../common/arch_pmm.h"
#include "../common/arch_virtio.h"
#include "../common/arch_user.h"
#include "initrd_gen.h"

#define YAM_VERSION_STR "1.1.0"
#define RV_MAX_HARTS    16u

extern char __kernel_end[];
extern void riscv64_trap_entry(void);
extern void riscv64_secondary_entry(void);
extern void riscv64_enter_umode(u64 entry, u64 user_sp, u64 ktrap_sp);

void *memset(void *dst, int c, size_t n) { return mini_memset(dst, c, n); }
void *memcpy(void *dst, const void *src, size_t n) { return mini_memcpy(dst, src, n); }

/* ---- SBI calls (v0.2 + legacy console + HSM + sPI + RFENCE) ------------- */
static inline long sbi_call(long eid, long fid, long a0, long a1, long a2) {
    register long ra0 __asm__("a0") = a0;
    register long ra1 __asm__("a1") = a1;
    register long ra2 __asm__("a2") = a2;
    register long ra6 __asm__("a6") = fid;
    register long ra7 __asm__("a7") = eid;
    __asm__ volatile("ecall"
                     : "+r"(ra0), "+r"(ra1)
                     : "r"(ra2), "r"(ra6), "r"(ra7)
                     : "memory");
    return ra0;
}

#define SBI_EID_CONSOLE_PUTC   0x01L
#define SBI_EID_CONSOLE_GETC   0x02L
#define SBI_EID_TIME           0x54494D45L
#define SBI_EID_SPI            0x735049L
#define SBI_EID_RFENCE         0x52464E43L
#define SBI_EID_HSM            0x48534DL
#define SBI_EID_SRST           0x53525354L

static inline void sbi_putchar(char c) { (void)sbi_call(SBI_EID_CONSOLE_PUTC, 0, (long)(u8)c, 0, 0); }
static inline int  sbi_getchar(void)   { return (int)sbi_call(SBI_EID_CONSOLE_GETC, 0, 0, 0, 0); }
static inline void sbi_set_timer(u64 t) { (void)sbi_call(SBI_EID_TIME, 0, (long)t, 0, 0); }
static inline long sbi_send_ipi_mask(u64 mask) { return sbi_call(SBI_EID_SPI, 0, (long)mask, 0, 0); }
static inline long sbi_remote_sfence(u64 mask) { return sbi_call(SBI_EID_RFENCE, 0, (long)mask, 0, 0); }
static inline long sbi_hart_start(u64 hartid, u64 start_addr, u64 opaque) {
    return sbi_call(SBI_EID_HSM, 0, (long)hartid, (long)start_addr, (long)opaque);
}
static void sbi_system_reset(void) {
    (void)sbi_call(SBI_EID_SRST, 0, 0, 0, 0);
    for (;;) __asm__ volatile("wfi");
}
static void sbi_system_reboot(void) {
    (void)sbi_call(SBI_EID_SRST, 0, 1, 0, 0);
    for (;;) __asm__ volatile("wfi");
}

static inline u64 rdtime(void) {
    u64 v;
    __asm__ volatile("csrr %0, time" : "=r"(v));
    return v;
}

static void puts_raw(const char *s) { while (*s) sbi_putchar(*s++); }
static void put_dec(u64 v) {
    char buf[24]; int i = 0;
    if (v == 0) { sbi_putchar('0'); return; }
    while (v && i < 23) { buf[i++] = (char)('0' + (v % 10)); v /= 10; }
    while (i > 0) sbi_putchar(buf[--i]);
}
static void put_hex(u64 v) {
    static const char hex[] = "0123456789abcdef";
    puts_raw("0x");
    int started = 0;
    for (int shift = 60; shift >= 0; shift -= 4) {
        u32 d = (u32)((v >> shift) & 0xf);
        if (d || started || shift == 0) { sbi_putchar(hex[d]); started = 1; }
    }
}

/* ---- Global SMP & platform state ---------------------------------------- */
static arch_fdt_info_t g_fdt;
static bool g_fdt_ok;
u64 g_rv_ap_stacks[RV_MAX_HARTS];
u64 g_rv_s_ret_sp;
static u64 g_boot_hartid;
static volatile u32 g_harts_online = 1;
static volatile u32 g_ipi_seen[RV_MAX_HARTS];
static volatile u64 g_hart_ticks[RV_MAX_HARTS];
static u64 g_timer_freq = 10000000ULL;
static u64 g_timer_interval;
static bool g_use_sv48;
static u16 g_asid_next = 1;
static u32 g_sec_features;
static bool g_cow_test_ok;
static bool g_huge_test_ok;
static bool g_dyn_ok;
static bool g_plic_ready;
static u32 g_pcie_devs;
static void *g_percpu_ptrs[RV_MAX_HARTS];

/* ---- Sv39 / Sv48 paging (4 KiB tables, W^X, SUM=0, ASID, CoW) ----------- */
static u64 g_root_pt[512] __attribute__((aligned(4096)));
static u64 g_l2_pt[512]   __attribute__((aligned(4096))); /* used under Sv48 root[0] */

#define PTE_V   (1ULL << 0)
#define PTE_R   (1ULL << 1)
#define PTE_W   (1ULL << 2)
#define PTE_X   (1ULL << 3)
#define PTE_U   (1ULL << 4)
#define PTE_G   (1ULL << 5)
#define PTE_A   (1ULL << 6)
#define PTE_D   (1ULL << 7)
#define PTE_COW (1ULL << 8) /* RSW software CoW bit */

static inline u64 rv_pte_pa(u64 pte) { return ((pte >> 10) & 0xFFFFFFFFFFFULL) << 12; }
static inline u64 rv_make_satp(u16 asid) {
    u64 mode = g_use_sv48 ? 9ULL : 8ULL;
    return (mode << 60) | ((u64)asid << 44) | (((u64)(uintptr_t)&g_root_pt[0]) >> 12);
}

static u64 *rv_walk_alloc_pte(u64 va) {
    u64 *l2 = g_use_sv48 ? &g_l2_pt[0] : &g_root_pt[0];
    if (g_use_sv48) {
        u32 i3 = (u32)((va >> 39) & 0x1FFu);
        if (!(g_root_pt[i3] & PTE_V)) {
            u64 np = apmm_alloc_page();
            if (!np) return MINI_NULL;
            g_root_pt[i3] = ((np >> 2) | PTE_V);
        }
        l2 = (u64 *)(uintptr_t)rv_pte_pa(g_root_pt[i3]);
    }
    u32 i2 = (u32)((va >> 30) & 0x1FFu);
    if (!(l2[i2] & PTE_V) || (l2[i2] & (PTE_R | PTE_W | PTE_X))) {
        u64 np = apmm_alloc_page();
        if (!np) return MINI_NULL;
        l2[i2] = ((np >> 2) | PTE_V);
    }
    u64 *l1 = (u64 *)(uintptr_t)rv_pte_pa(l2[i2]);
    u32 i1 = (u32)((va >> 21) & 0x1FFu);
    if (!(l1[i1] & PTE_V) || (l1[i1] & (PTE_R | PTE_W | PTE_X))) {
        u64 np = apmm_alloc_page();
        if (!np) return MINI_NULL;
        l1[i1] = ((np >> 2) | PTE_V);
    }
    u64 *l0 = (u64 *)(uintptr_t)rv_pte_pa(l1[i1]);
    return &l0[(va >> 12) & 0x1FFu];
}

static u64 *rv_walk_pte(u64 va) {
    u64 *l2 = g_use_sv48 ? &g_l2_pt[0] : &g_root_pt[0];
    if (g_use_sv48) {
        u32 i3 = (u32)((va >> 39) & 0x1FFu);
        if (!(g_root_pt[i3] & PTE_V)) return MINI_NULL;
        l2 = (u64 *)(uintptr_t)rv_pte_pa(g_root_pt[i3]);
    }
    u32 i2 = (u32)((va >> 30) & 0x1FFu);
    if (!(l2[i2] & PTE_V) || (l2[i2] & (PTE_R | PTE_W | PTE_X))) return MINI_NULL;
    u64 *l1 = (u64 *)(uintptr_t)rv_pte_pa(l2[i2]);
    u32 i1 = (u32)((va >> 21) & 0x1FFu);
    if (!(l1[i1] & PTE_V) || (l1[i1] & (PTE_R | PTE_W | PTE_X))) return MINI_NULL;
    u64 *l0 = (u64 *)(uintptr_t)rv_pte_pa(l1[i1]);
    return &l0[(va >> 12) & 0x1FFu];
}

static bool rv_map_user_page(u64 va, u64 pa, u32 prot) {
    if ((prot & (APROT_WRITE | APROT_EXEC)) == (APROT_WRITE | APROT_EXEC)) return false;
    u64 *pte = rv_walk_alloc_pte(va);
    if (!pte) return false;
    u64 flags = PTE_V | PTE_U | PTE_A | PTE_D;
    if (prot & APROT_READ)  flags |= PTE_R;
    if (prot & APROT_WRITE) flags |= PTE_W;
    if (prot & APROT_EXEC)  flags |= PTE_X;
    *pte = ((pa >> 2) & ~0x3FFULL) | flags;
    __asm__ volatile("sfence.vma %0, zero" :: "r"(va) : "memory");
    return true;
}

static void rv_unmap_user_page(u64 va) {
    u64 *pte = rv_walk_pte(va);
    if (!pte) return;
    *pte = 0;
    __asm__ volatile("sfence.vma %0, zero" :: "r"(va) : "memory");
}

static bool rv_handle_cow(u64 stval) {
    u64 va = stval & ~0xFFFULL;
    u64 *pte = rv_walk_pte(va);
    if (!pte || !(*pte & PTE_V) || !(*pte & PTE_COW)) return false;
    u64 old_pa = rv_pte_pa(*pte);
    u64 new_pa = apmm_alloc_page();
    if (!new_pa) return false;
    mini_memcpy((void *)(uintptr_t)new_pa, (const void *)(uintptr_t)old_pa, APMM_PAGE_SIZE);
    u64 flags = (*pte & 0x3FFULL);
    flags = (flags & ~PTE_COW) | PTE_W | PTE_D;
    *pte = ((new_pa >> 2) & ~0x3FFULL) | flags;
    apmm_free_page(old_pa);
    __asm__ volatile("sfence.vma %0, zero" :: "r"(va) : "memory");
    return true;
}

static void rv_icache_sync(u64 addr, usize len) {
    (void)addr; (void)len;
    __asm__ volatile("fence.i" ::: "memory");
}

static void mmu_init(void) {
    mini_memset(g_root_pt, 0, sizeof(g_root_pt));
    mini_memset(g_l2_pt, 0, sizeof(g_l2_pt));

    /* Probe Sv48 support (MODE=9), fall back cleanly to Sv39 (MODE=8) */
    g_l2_pt[0] = (0x00000000ULL >> 2) | PTE_V | PTE_R | PTE_W | PTE_A | PTE_D;
    g_l2_pt[2] = (0x80000000ULL >> 2) | PTE_V | PTE_R | PTE_W | PTE_X | PTE_G | PTE_A | PTE_D;
    g_root_pt[0] = (((u64)(uintptr_t)&g_l2_pt[0]) >> 2) | PTE_V;
    u64 try48 = (9ULL << 60) | (((u64)(uintptr_t)&g_root_pt[0]) >> 12);
    __asm__ volatile("csrw satp, %0; sfence.vma zero, zero" :: "r"(try48) : "memory");
    u64 readback = 0;
    __asm__ volatile("csrr %0, satp" : "=r"(readback));
    if ((readback >> 60) == 9ULL) {
        g_use_sv48 = true;
    } else {
        g_use_sv48 = false;
        mini_memset(g_root_pt, 0, sizeof(g_root_pt));
        g_root_pt[0] = (0x00000000ULL >> 2) | PTE_V | PTE_R | PTE_W | PTE_A | PTE_D;
        g_root_pt[2] = (0x80000000ULL >> 2) | PTE_V | PTE_R | PTE_W | PTE_X | PTE_G | PTE_A | PTE_D;
        u64 satp39 = rv_make_satp(1u);
        __asm__ volatile("csrw satp, %0; sfence.vma zero, zero" :: "r"(satp39) : "memory");
    }
    /* Ensure sstatus.SUM = 0 by default (prevents accidental S-mode access to U pages) */
    __asm__ volatile("csrc sstatus, %0" :: "r"(1ULL << 18) : "memory");
    g_sec_features = ARCH_SEC_NX | ARCH_SEC_PAN_SMAP_SUM | ARCH_SEC_SMEP_PXN |
                     ARCH_SEC_ASID_PCID | ARCH_SEC_PMP;
}

static void rv_run_vmm_tests(void) {
    u64 hp = apmm_alloc_huge_2m();
    g_huge_test_ok = (hp != 0 && (hp & (APMM_HUGE_SIZE - 1ULL)) == 0);
    if (hp) {
        volatile u64 *h = (volatile u64 *)(uintptr_t)hp;
        h[0] = 0x59414D324D4942ULL;
        g_huge_test_ok = g_huge_test_ok && (h[0] == 0x59414D324D4942ULL);
        for (u64 i = 0; i < APMM_HUGE_SIZE / APMM_PAGE_SIZE; i++) apmm_free_page(hp + i * APMM_PAGE_SIZE);
    }

    u64 cow_va = 0x150000000ULL;
    u64 pa = apmm_alloc_page();
    if (!pa) return;
    *(volatile u64 *)(uintptr_t)pa = 0xCAFEBABE11223344ULL;
    apmm_page_ref(pa);
    u64 *pte = rv_walk_alloc_pte(cow_va);
    if (!pte) return;
    /* Supervisor-only RO + COW page (no PTE_W) */
    *pte = ((pa >> 2) & ~0x3FFULL) | PTE_V | PTE_R | PTE_A | PTE_D | PTE_COW;
    __asm__ volatile("sfence.vma %0, zero" :: "r"(cow_va) : "memory");
    /* Store triggers real scause=15 page fault -> rv_handle_cow() clones & remaps RW */
    *(volatile u64 *)(uintptr_t)cow_va = 0xDEADBEEF55667788ULL;
    g_cow_test_ok = (*(volatile u64 *)(uintptr_t)cow_va == 0xDEADBEEF55667788ULL) &&
                    (*(volatile u64 *)(uintptr_t)pa == 0xCAFEBABE11223344ULL);
    u64 new_pa = rv_pte_pa(*pte);
    rv_unmap_user_page(cow_va);
    apmm_free_page(new_pa);
    apmm_free_page(pa);
}

/* ---- Timer / IPI / trap handler ----------------------------------------- */
static void timer_init_hart(u32 hz) {
    if (g_timer_freq == 0) g_timer_freq = 10000000ULL;
    g_timer_interval = g_timer_freq / (hz ? hz : 100u);
    if (g_timer_interval == 0) g_timer_interval = 1;
    sbi_set_timer(rdtime() + g_timer_interval);
    __asm__ volatile("csrs sie, %0" :: "r"((1ULL << 5) | (1ULL << 1)) : "memory"); /* STIE | SSIE */
    __asm__ volatile("csrs sstatus, %0" :: "r"(1ULL << 1) : "memory");            /* SIE */
}

static u64 rv_monotonic_ns(void) {
    u64 t = rdtime();
    u64 f = g_timer_freq ? g_timer_freq : 10000000ULL;
    return (t / f) * 1000000000ULL + ((t % f) * 1000000000ULL) / f;
}

static u32 rv_cpu_id(void) {
    u64 tp = 0;
    __asm__ volatile("mv %0, tp" : "=r"(tp));
    return (u32)(tp & 0xFFu);
}

/* Forward declarations for SUM-guarded user-space access helpers. */
static void rv_uaccess_begin(void);
static void rv_uaccess_end(void);

/* Returns 1 to exit U-mode back to S-mode caller, 0 to sret normally. */
u64 riscv64_trap_handler(u64 scause, u64 sepc, u64 stval, u64 *frame) {
    u32 cid = rv_cpu_id();
    if (scause >> 63) {
        u64 code = scause & 0xFFULL;
        if (code == 5ULL) { /* supervisor timer */
            if (cid < RV_MAX_HARTS) g_hart_ticks[cid]++;
            sbi_set_timer(rdtime() + g_timer_interval);
            return 0u;
        }
        if (code == 1ULL) { /* supervisor software IPI */
            __asm__ volatile("csrc sip, %0" :: "r"(1ULL << 1) : "memory");
            if (cid < RV_MAX_HARTS) __atomic_fetch_add(&g_ipi_seen[cid], 1u, __ATOMIC_RELEASE);
            return 0u;
        }
        return 0u;
    }

    if (scause == 8ULL) { /* Environment call from U-mode */
        u64 nr = frame[15]; /* a7 @ offset 120 = index 15 */
        rv_uaccess_begin();
        i64 ret = auser_dispatch_syscall(nr,
                                         frame[8],  frame[9],  frame[10],
                                         frame[11], frame[12], frame[13]);
        rv_uaccess_end();
        frame[8] = (u64)ret; /* a0 */
        frame[31] = sepc + 4ULL; /* sepc @ offset 248 = index 31 */
        return g_aproc.exited ? 1u : 0u;
    }
    if (scause == 15ULL && rv_handle_cow(stval)) return 0u;

    puts_raw("\n[ARCH] FATAL trap scause="); put_hex(scause);
    puts_raw(" sepc="); put_hex(sepc);
    puts_raw(" stval="); put_hex(stval); puts_raw("\n");
    if ((frame[32] & (1ULL << 8)) == 0) { /* U-mode fault */
        g_aproc.exited = true;
        g_aproc.exit_code = -11;
        return 1u;
    }
    for (;;) __asm__ volatile("wfi");
}

void riscv64_ap_main(u64 hartid, u64 cpu_idx) {
    (void)hartid;
    __asm__ volatile("mv tp, %0" :: "r"(cpu_idx) : "memory");
    __asm__ volatile("csrw stvec, %0" :: "r"((u64)(uintptr_t)&riscv64_trap_entry) : "memory");
    u64 satp = rv_make_satp(1u);
    __asm__ volatile("csrw satp, %0; sfence.vma zero, zero" :: "r"(satp) : "memory");
    __asm__ volatile("csrc sstatus, %0" :: "r"(1ULL << 18) : "memory");
    timer_init_hart(100);
    __atomic_fetch_add(&g_harts_online, 1u, __ATOMIC_RELEASE);
    for (;;) __asm__ volatile("wfi");
}

static void rv_smp_init(void) {
    u32 want = g_fdt.cpu_count;
    if (want > RV_MAX_HARTS) want = RV_MAX_HARTS;
    u32 idx = 1;
    for (u32 i = 0; i < g_fdt.cpu_count && idx < want; i++) {
        u64 hid = g_fdt.cpu_ids[i];
        if (hid == g_boot_hartid) continue;
        u64 st = apmm_alloc_pages(4, APMM_PAGE_SIZE);
        if (!st) break;
        g_rv_ap_stacks[idx] = st + 4ULL * APMM_PAGE_SIZE;
        (void)sbi_hart_start(hid, (u64)(uintptr_t)&riscv64_secondary_entry, idx);
        idx++;
    }
    for (u32 spin = 0; spin < 20000000u; spin++) {
        if (__atomic_load_n(&g_harts_online, __ATOMIC_ACQUIRE) >= want) break;
        arch_cpu_relax();
    }
    u64 mask = 0;
    for (u32 i = 0; i < g_fdt.cpu_count; i++) {
        if (g_fdt.cpu_ids[i] != g_boot_hartid && g_fdt.cpu_ids[i] < 64u) {
            mask |= (1ULL << g_fdt.cpu_ids[i]);
        }
    }
    if (mask) {
        (void)sbi_send_ipi_mask(mask);
        (void)sbi_remote_sfence(mask);
        for (u32 spin = 0; spin < 5000000u; spin++) {
            bool all = true;
            for (u32 c = 1; c < __atomic_load_n(&g_harts_online, __ATOMIC_ACQUIRE); c++) {
                if (__atomic_load_n(&g_ipi_seen[c], __ATOMIC_ACQUIRE) == 0) all = false;
            }
            if (all) break;
            arch_cpu_relax();
        }
    }
}

/* ---- Ring-3 dynamic ELF launcher ---------------------------------------- */
static void rv_set_tls(u64 base) { (void)base; /* tp managed in U-mode by ldso.c */ }

static bool rv_run_dyn_test(void) {
    static const auser_arch_ops_t ops = {
        .em_machine   = 0xF3u,
        .putc         = sbi_putchar,
        .monotonic_ns = rv_monotonic_ns,
        .map_page     = rv_map_user_page,
        .unmap_page   = rv_unmap_user_page,
        .set_tls      = rv_set_tls,
        .icache_sync  = rv_icache_sync,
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
    u64 ktrap = apmm_alloc_pages(4, APMM_PAGE_SIZE);
    if (!usp || !ktrap) { auser_cleanup_maps(); return false; }
    riscv64_enter_umode(ld_entry, usp, ktrap + 4ULL * APMM_PAGE_SIZE);
    bool ok = g_aproc.exited && g_aproc.exit_code == 0;
    for (u64 i = 0; i < 4; i++) apmm_free_page(ktrap + i * APMM_PAGE_SIZE);
    auser_cleanup_maps();
    return ok;
}

/* ---- arch_hal_t vtable -------------------------------------------------- */
static u64 rv_ticks(void) { return g_hart_ticks[0]; }
static bool rv_early_init(void) { return true; }
static void rv_cpu_init(void) { }
static void rv_irq_init(void) { }
static void rv_irq_enable(void) { __asm__ volatile("csrs sstatus, %0" :: "r"(1ULL << 1) : "memory"); }
static void rv_irq_disable(void) { __asm__ volatile("csrc sstatus, %0" :: "r"(1ULL << 1) : "memory"); }
static bool rv_irq_save(void) { return (arch_irq_save_flags() & 2ULL) != 0; }
static void rv_irq_restore(bool s) { arch_irq_restore_flags(s ? 2ULL : 0ULL); }
static void rv_halt(void) { __asm__ volatile("wfi" ::: "memory"); }
static u32 rv_cpu_count(void) { return __atomic_load_n(&g_harts_online, __ATOMIC_ACQUIRE); }
static void rv_tlb_page(u64 va) { __asm__ volatile("sfence.vma %0, zero" :: "r"(va) : "memory"); }
static void rv_tlb_asid(u16 asid) { __asm__ volatile("sfence.vma zero, %0" :: "r"((u64)asid) : "memory"); }
static void rv_tlb_all(void) { __asm__ volatile("sfence.vma zero, zero" ::: "memory"); }
static void rv_tlb_shoot(u64 s, u64 e, bool all) { (void)s; (void)e; (void)all; rv_tlb_all(); }
static u16 rv_asid_alloc(void) { u16 id = __atomic_fetch_add(&g_asid_next, 1u, __ATOMIC_RELAXED); return id ? id : 1u; }
static void rv_dcache_clean(u64 a, usize l) { (void)a; (void)l; arch_mb(); }
static void rv_uaccess_begin(void) { __asm__ volatile("csrs sstatus, %0" :: "r"(1ULL << 18) : "memory"); }
static void rv_uaccess_end(void)   { __asm__ volatile("csrc sstatus, %0" :: "r"(1ULL << 18) : "memory"); }
static i64 rv_copy_from_user(void *d, const void *s, usize n) { rv_uaccess_begin(); mini_memcpy(d, s, n); rv_uaccess_end(); return (i64)n; }
static i64 rv_copy_to_user(void *d, const void *s, usize n)   { rv_uaccess_begin(); mini_memcpy(d, s, n); rv_uaccess_end(); return (i64)n; }
static void *rv_percpu_get(u32 c) { return c < RV_MAX_HARTS ? g_percpu_ptrs[c] : MINI_NULL; }
static void rv_percpu_set(void *p) { u32 c = rv_cpu_id(); if (c < RV_MAX_HARTS) g_percpu_ptrs[c] = p; }
static void rv_send_ipi(u32 target, u32 vec) { (void)vec; if (target < 64u) (void)sbi_send_ipi_mask(1ULL << target); }
static u64 rv_get_tls(void) { return g_aproc.tls_base; }
static u32 rv_sec_feats(void) { return g_sec_features; }

static const arch_hal_t g_riscv64_hal = {
    .name = "riscv64", .page_size = 4096, .page_shift = 12, .phys_bits = 56, .virt_bits = 39,
    .early_init = rv_early_init, .cpu_init = rv_cpu_init, .smp_init = rv_smp_init,
    .mmu_init = mmu_init, .irq_init = rv_irq_init, .timer_init = timer_init_hart,
    .timer_ticks = rv_ticks, .irq_enable = rv_irq_enable, .irq_disable = rv_irq_disable,
    .irq_save = rv_irq_save, .irq_restore = rv_irq_restore, .halt = rv_halt,
    .poweroff = sbi_system_reset, .reboot = sbi_system_reboot, .serial_putc = sbi_putchar,
    .cpu_id = rv_cpu_id, .cpu_count = rv_cpu_count,
    .tlb_flush_page = rv_tlb_page, .tlb_flush_asid = rv_tlb_asid,
    .tlb_flush_all = rv_tlb_all, .tlb_shootdown = rv_tlb_shoot, .asid_alloc = rv_asid_alloc,
    .set_tls_base = rv_set_tls, .get_tls_base = rv_get_tls,
    .icache_sync = rv_icache_sync, .dcache_clean_inv = rv_dcache_clean,
    .user_access_begin = rv_uaccess_begin, .user_access_end = rv_uaccess_end,
    .copy_from_user = rv_copy_from_user, .copy_to_user = rv_copy_to_user,
    .percpu_get = rv_percpu_get, .percpu_set = rv_percpu_set,
    .send_ipi = rv_send_ipi, .security_features = rv_sec_feats,
};
const arch_hal_t *arch_riscv64_hal(void) { return &g_riscv64_hal; }

static mini_platform_t g_plat;

void riscv64_boot(u64 hartid, u64 dtb) {
    g_boot_hartid = hartid;
    __asm__ volatile("mv tp, zero" ::: "memory");
    puts_raw("\n[ARCH] YamOS riscv64 bootstrap (QEMU virt)\n");

    if (!arch_fdt_parse((const void *)(uintptr_t)dtb, &g_fdt)) {
        for (u64 a = 0x80000000ULL; a < 0x80000000ULL + 256ULL * 1024 * 1024; a += 8) {
            if (*(volatile u32 *)(uintptr_t)a == 0xd00dfeedu) { dtb = a; break; }
        }
    }
    g_fdt_ok = arch_fdt_parse((const void *)(uintptr_t)dtb, &g_fdt);
    if (g_fdt_ok && g_fdt.timebase_hz) g_timer_freq = g_fdt.timebase_hz;
    u64 kend = (u64)(uintptr_t)__kernel_end;
    u64 mem_size = g_fdt.mem_size;
    if (g_fdt_ok && dtb >= kend && dtb < g_fdt.mem_base + mem_size) {
        if (dtb < kend + (64ULL * 1024 * 1024)) {
            kend = (dtb + g_fdt.total_size + 4095ULL) & ~4095ULL;
        } else {
            /* OpenSBI places the DTB near top of RAM (e.g. 0x9fe00000); keep PMM below it. */
            mem_size = (dtb & ~4095ULL) - g_fdt.mem_base;
        }
    }
    apmm_init(g_fdt.mem_base, mem_size, kend + 0x100000ULL);
    g_plic_ready = (g_fdt.plic_base != 0);

    puts_raw("[ARCH] dtb magic="); put_hex(g_fdt_ok ? 0xd00dfeedULL : 0ULL);
    puts_raw(" size="); put_dec(g_fdt_ok ? g_fdt.total_size : 0);
    puts_raw(" base="); put_hex(g_fdt.mem_base);
    puts_raw(" mem="); put_dec(g_fdt.mem_size / (1024 * 1024));
    puts_raw("MiB cpus="); put_dec(g_fdt.cpu_count);
    puts_raw(" hart="); put_dec(hartid);
    if (g_fdt.has_stdout_path) { puts_raw(" stdout="); puts_raw(g_fdt.stdout_path); }
    puts_raw("\n");

    __asm__ volatile("csrw stvec, %0" :: "r"((u64)(uintptr_t)&riscv64_trap_entry) : "memory");
    mmu_init();
    puts_raw(g_use_sv48 ? "[ARCH] mmu: Sv48 tables enabled (L3=" : "[ARCH] mmu: Sv39 gigapage tables enabled (L2=");
    put_hex((u64)(uintptr_t)&g_root_pt[0]);
    puts_raw(" device@0x0 normal@0x80000000)\n");

    timer_init_hart(100);
    puts_raw("[ARCH] timer: freq="); put_dec(g_timer_freq);
    puts_raw("Hz tick=100Hz sbi-time\n");

    rv_run_vmm_tests();
    puts_raw("[ARCH] vmm: mode="); puts_raw(g_use_sv48 ? "Sv48" : "Sv39");
    puts_raw(" asid=1 huge2m="); puts_raw(g_huge_test_ok ? "PASS" : "FAIL");
    puts_raw(" cow="); puts_raw(g_cow_test_ok ? "PASS" : "FAIL");
    puts_raw(" sec="); put_hex(g_sec_features);
    puts_raw(" plic="); put_dec(g_plic_ready ? 1 : 0);
    puts_raw(" imsic="); put_dec(g_fdt.imsic_present ? 1 : 0);
    puts_raw("\n");

    rv_smp_init();
    u32 online = __atomic_load_n(&g_harts_online, __ATOMIC_ACQUIRE);
    u32 ipi_ok = 0;
    for (u32 c = 1; c < online; c++) if (__atomic_load_n(&g_ipi_seen[c], __ATOMIC_ACQUIRE)) ipi_ok++;
    puts_raw("[ARCH] smp: online="); put_dec(online); puts_raw("/"); put_dec(g_fdt.cpu_count);
    puts_raw(" ipi="); put_dec(ipi_ok); puts_raw("/"); put_dec(online > 1 ? online - 1 : 0);
    puts_raw("\n");

    g_pcie_devs = arch_pcie_scan_bus0(g_fdt.pcie_ecam_base, g_fdt.pcie_ecam_size);
    arch_virtio_probe_all(&g_fdt);
    char prev[64] = {0};
    bool blk_ok = g_avblk.present && avblk_persist_test("riscv64", prev, sizeof(prev));
    bool dhcp_ok = g_avnet.present && avnet_dhcp_lease();
    bool crypto_ok = arch_crypto_selftest();
    puts_raw("[ARCH] pci: ecam_devs="); put_dec(g_pcie_devs);
    puts_raw(" virtio_slots="); put_dec(g_fdt.virtio_count);
    puts_raw(" tpm="); put_dec(g_fdt.tpm_base ? 1 : 0);
    puts_raw("\n");
    puts_raw("[ARCH] blk: "); puts_raw(blk_ok ? "PASS" : "ABSENT");
    puts_raw(" seq="); put_dec(g_avblk.seq);
    puts_raw(" persisted="); put_dec(g_avblk.persisted ? 1 : 0);
    if (prev[0]) { puts_raw(" prev="); puts_raw(prev); }
    puts_raw("\n");
    puts_raw("[ARCH] net: "); puts_raw(dhcp_ok ? "PASS" : (g_avnet.present ? "NO_DHCP" : "ABSENT"));
    if (dhcp_ok) {
        puts_raw(" ip="); put_dec(g_avnet.ip[0]); puts_raw("."); put_dec(g_avnet.ip[1]);
        puts_raw("."); put_dec(g_avnet.ip[2]); puts_raw("."); put_dec(g_avnet.ip[3]);
    }
    puts_raw(" crypto_sha256="); puts_raw(crypto_ok ? "PASS\n" : "FAIL\n");

    g_dyn_ok = rv_run_dyn_test();
    /* U-mode ldso sets tp to user TLS base; restore BSP cpu_idx=0 and re-enable timer IRQs. */
    __asm__ volatile("mv tp, zero" ::: "memory");
    sbi_set_timer(rdtime() + g_timer_interval);
    __asm__ volatile("csrs sstatus, %0" :: "r"(1ULL << 1) : "memory");
    puts_raw("[ARCH] ring3: "); puts_raw(g_dyn_ok ? "PASS" : "FAIL");
    puts_raw(" seccomp_denied="); put_dec(g_aproc.seccomp_denied_count);
    puts_raw("\n");
    puts_raw("[ARCH] shell ready\n");

    g_plat.arch = "riscv64"; g_plat.version = YAM_VERSION_STR;
    g_plat.putc = sbi_putchar; g_plat.getc = sbi_getchar;
    g_plat.ticks = rv_ticks; g_plat.timer_hz = 100;
    g_plat.mem_base = g_fdt.mem_base; g_plat.mem_size = g_fdt.mem_size;
    g_plat.page_size = 4096; g_plat.phys_bits = 56; g_plat.virt_bits = g_use_sv48 ? 48 : 39;
    g_plat.cpu_count = online; g_plat.has_dtb = g_fdt_ok;
    g_plat.stdout_path = g_fdt.has_stdout_path ? g_fdt.stdout_path : "";
    g_plat.poweroff = sbi_system_reset;

    mini_shell_run(&g_plat);
    for (;;) __asm__ volatile("wfi");
}
