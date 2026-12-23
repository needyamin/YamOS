/* ============================================================================
 * YamOS AArch64 bootstrap kernel for QEMU virt (Phase 10 t5)
 *
 * Brings up an EL1 kernel on `qemu-system-aarch64 -M virt,gic-version=3`:
 *   - PL011 UART0 console (0x09000000)
 *   - device-tree parsing (DTB passed in x0 by QEMU): memory, cpus, stdout
 *   - 4-level 4 KiB MMU tables (L0 -> L1 1 GiB blocks, identity mapped)
 *   - GICv3 distributor + redistributor + CPU system-register interface
 *   - ARM generic timer (CNTP, PPI 30) at 100 Hz with IRQ dispatch
 *   - interactive serial shell (help/uname/arch/echo/mem/ticks/uptime/halt)
 * ============================================================================ */
#include "../common/mini_arch.h"

#define YAM_VERSION_STR "1.0.0-LTS"

/* ---- MMIO / system register helpers ------------------------------------- */
static inline u32 mmio_r32(u64 addr) { return *(volatile u32 *)(uintptr_t)addr; }
static inline void mmio_w32(u64 addr, u32 v) { *(volatile u32 *)(uintptr_t)addr = v; }

#define READ_SYSREG(reg) ({ u64 __v; __asm__ volatile("mrs %0, " #reg : "=r"(__v)); __v; })
#define WRITE_SYSREG(reg, val) do { u64 __v = (u64)(val); __asm__ volatile("msr " #reg ", %0" :: "r"(__v)); } while (0)

/* Freestanding helpers the compiler may emit calls to. */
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
    mmio_w32(PL011_CR, 0x301); /* UARTEN | TXE | RXE */
}

static void uart_putc(char c) {
    while (mmio_r32(PL011_FR) & (1u << 5)) { }
    mmio_w32(PL011_DR, (u32)(u8)c);
}

static int uart_getc(void) {
    if (mmio_r32(PL011_FR) & (1u << 4)) return -1; /* RXFE */
    int c = (int)(mmio_r32(PL011_DR) & 0xffu);
    mmio_w32(PL011_ICR, 0x10);
    return c;
}

static void uart_puts(const char *s) {
    while (*s) uart_putc(*s++);
}

static void put_dec(u64 v) {
    char buf[24];
    int i = 0;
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

/* ---- GICv3 -------------------------------------------------------------- */
#define GICD_BASE        0x08000000ULL
#define GICR_BASE        0x080A0000ULL
#define GICD_CTLR        (GICD_BASE + 0x0000)
#define GICR_WAKER       (GICR_BASE + 0x0014)
#define GICR_IGROUPR0    (GICR_BASE + 0x10080)
#define GICR_ISENABLER0  (GICR_BASE + 0x10100)
#define GICR_ICENABLER0  (GICR_BASE + 0x10180)
#define GICR_IPRIORITYR0 (GICR_BASE + 0x10400)

#define GIC_PPI_TIMER    30u

static u32 g_gicd_ctlr;
static bool g_gicv3_ready;

static void gicv3_init(void) {
    /* Distributor: enable Group 1 + affinity routing (single security state). */
    mmio_w32(GICD_CTLR, 0);
    mmio_w32(GICD_CTLR, (1u << 4) | (1u << 1) | (1u << 0));
    g_gicd_ctlr = mmio_r32(GICD_CTLR);

    /* Redistributor for the boot CPU (RD_base). */
    u32 waker = mmio_r32(GICR_WAKER);
    waker &= ~(1u << 1); /* clear ProcessorSleep */
    mmio_w32(GICR_WAKER, waker);
    for (u32 spin = 0; spin < 1000000u; spin++) {
        if ((mmio_r32(GICR_WAKER) & (1u << 2)) == 0) break; /* ChildrenAsleep == 0 */
    }

    mmio_w32(GICR_ICENABLER0, 0xffffffffu);
    mmio_w32(GICR_IGROUPR0, 0xffffffffu);
    for (int i = 0; i < 8; i++) mmio_w32(GICR_IPRIORITYR0 + (u64)i * 4, 0xa0a0a0a0u);
    mmio_w32(GICR_ISENABLER0, 1u << GIC_PPI_TIMER);

    /* CPU interface via system registers. */
    WRITE_SYSREG(ICC_SRE_EL1, 0x1);
    __asm__ volatile("isb" ::: "memory");
    u64 sre = READ_SYSREG(ICC_SRE_EL1);
    WRITE_SYSREG(ICC_PMR_EL1, 0xff);
    WRITE_SYSREG(ICC_BPR1_EL1, 0);
    WRITE_SYSREG(ICC_IGRPEN1_EL1, 1);
    __asm__ volatile("isb" ::: "memory");
    g_gicv3_ready = (sre & 1u) != 0;
}

/* ---- ARM generic timer (non-secure physical timer, PPI 30) -------------- */
static u64 g_timer_freq;
static u64 g_timer_interval;
static volatile u64 g_ticks;

static void timer_init(u32 hz) {
    g_timer_freq = READ_SYSREG(CNTFRQ_EL0);
    if (g_timer_freq == 0) g_timer_freq = 62500000ULL;
    g_timer_interval = g_timer_freq / (hz ? hz : 100u);
    WRITE_SYSREG(CNTP_TVAL_EL0, g_timer_interval);
    WRITE_SYSREG(CNTP_CTL_EL0, 1u); /* ENABLE=1, IMASK=0 */
    __asm__ volatile("isb" ::: "memory");
}

void aarch64_irq_handler(void) {
    u64 iar = READ_SYSREG(ICC_IAR1_EL1);
    u32 intid = (u32)(iar & 0xffffffu);
    if (intid == GIC_PPI_TIMER) {
        g_ticks++;
        WRITE_SYSREG(CNTP_TVAL_EL0, g_timer_interval);
    }
    if (intid < 1020u) WRITE_SYSREG(ICC_EOIR1_EL1, iar);
}

void aarch64_sync_handler(u64 esr, u64 elr, u64 far) {
    uart_puts("\n[ARCH] FATAL sync exception esr=");
    put_hex(esr);
    uart_puts(" elr=");
    put_hex(elr);
    uart_puts(" far=");
    put_hex(far);
    uart_puts("\n");
    for (;;) __asm__ volatile("wfe");
}

void aarch64_unhandled_handler(void) {
    uart_puts("\n[ARCH] FATAL unhandled exception\n");
    for (;;) __asm__ volatile("wfe");
}

/* ---- 4-level 4 KiB MMU -------------------------------------------------- */
static u64 g_l0[512] __attribute__((aligned(4096)));
static u64 g_l1[512] __attribute__((aligned(4096)));

#define PTE_VALID        (1ULL << 0)
#define PTE_TABLE        (1ULL << 1)
#define PTE_BLOCK        (1ULL << 0)
#define PTE_AF           (1ULL << 10)
#define PTE_SH_INNER     (3ULL << 8)
#define PTE_ATTR(idx)    ((u64)(idx) << 2)
#define PTE_ATTR_DEVICE  0ULL
#define PTE_ATTR_NORMAL  1ULL

static void mmu_init(void) {
    mini_memset(g_l0, 0, sizeof(g_l0));
    mini_memset(g_l1, 0, sizeof(g_l1));

    /* L0[0] -> L1 table (covers VA 0x0 .. 0x7fffffffff, 512 GiB). */
    g_l0[0] = ((u64)(uintptr_t)&g_l1[0]) | PTE_TABLE | PTE_VALID;
    /* L1[0]: 1 GiB device block at 0x00000000 (GIC, PL011, virtio-mmio). */
    g_l1[0] = 0x00000000ULL | PTE_ATTR(PTE_ATTR_DEVICE) | PTE_AF | PTE_BLOCK;
    /* L1[1]: 1 GiB normal-memory block at 0x40000000 (RAM + DTB). */
    g_l1[1] = 0x40000000ULL | PTE_ATTR(PTE_ATTR_NORMAL) | PTE_SH_INNER | PTE_AF | PTE_BLOCK;

    /* MAIR: attr0 = device-nGnRnE (0x00), attr1 = normal WB (0xff). */
    WRITE_SYSREG(MAIR_EL1, 0x000000000000ff00ULL);

    /* TCR_EL1: T0SZ=16 (48-bit VA), 4 KiB granule, inner-shareable WB walks,
     * 40-bit PA (IPS=2), TTBR1 walks disabled. */
    u64 tcr = 16ULL | (1ULL << 8) | (1ULL << 10) | (3ULL << 12) |
              (2ULL << 32) | (1ULL << 23);
    WRITE_SYSREG(TCR_EL1, tcr);
    WRITE_SYSREG(TTBR0_EL1, (u64)(uintptr_t)&g_l0[0]);
    WRITE_SYSREG(TTBR1_EL1, 0);
    __asm__ volatile("dsb ish; isb; tlbi vmalle1; dsb ish; isb" ::: "memory");

    u64 sctlr = READ_SYSREG(SCTLR_EL1);
    sctlr |= (1ULL << 0) | (1ULL << 2) | (1ULL << 12); /* M | C | I */
    WRITE_SYSREG(SCTLR_EL1, sctlr);
    __asm__ volatile("isb" ::: "memory");
}

/* ---- PSCI power off ----------------------------------------------------- */
static void psci_system_off(void) {
    register u64 x0 __asm__("x0") = 0x84000008ULL; /* PSCI SYSTEM_OFF */
    __asm__ volatile("hvc #0" : "+r"(x0) :: "memory");
    x0 = 0x84000008ULL;
    __asm__ volatile("smc #0" : "+r"(x0) :: "memory");
    for (;;) __asm__ volatile("wfi");
}

/* ---- Platform descriptor + boot entry ----------------------------------- */
static mini_platform_t g_plat;
static u64 aarch64_ticks(void) { return g_ticks; }
extern char aarch64_vectors[];

void aarch64_boot(u64 dtb) {
    uart_init();
    WRITE_SYSREG(VBAR_EL1, (u64)(uintptr_t)&aarch64_vectors[0]);
    __asm__ volatile("isb" ::: "memory");
    uart_puts("\n[ARCH] YamOS aarch64 bootstrap (QEMU virt)\n");

    fdt_info_t fdt;
    /* QEMU passes the DTB address in x0 for Linux-style boot, but for a raw
     * ELF payload x0 may be zero.  Fall back to scanning the first 256 MiB of
     * RAM for the FDT magic (0xd00dfeed, 8-byte aligned). */
    if (!fdt_parse((const void *)(uintptr_t)dtb, &fdt)) {
        u64 scan = 0x40000000ULL;
        for (u64 a = scan; a < scan + 256ULL * 1024 * 1024; a += 8) {
            if (mmio_r32(a) == 0xd00dfeedu) { dtb = a; break; }
        }
    }
    bool fdt_ok = fdt_parse((const void *)(uintptr_t)dtb, &fdt);
    uart_puts("[ARCH] dtb magic=");
    put_hex(fdt_ok ? 0xd00dfeedULL : 0ULL);
    uart_puts(" size=");
    put_dec(fdt_ok ? fdt.total_size : 0);
    uart_puts(" base=");
    put_hex(fdt.mem_base);
    uart_puts(" mem=");
    put_dec(fdt.mem_size / (1024 * 1024));
    uart_puts("MiB cpus=");
    put_dec(fdt.cpu_count);
    if (fdt.has_stdout_path) {
        uart_puts(" stdout=");
        uart_puts(fdt.stdout_path);
    }
    uart_puts("\n");

    mmu_init();
    uart_puts("[ARCH] mmu: 4-level 4KiB tables enabled (L0=");
    put_hex((u64)(uintptr_t)&g_l0[0]);
    uart_puts(" L1=");
    put_hex((u64)(uintptr_t)&g_l1[0]);
    uart_puts(" 1GiB blocks device@0x0 normal@0x40000000)\n");

    gicv3_init();
    uart_puts("[ARCH] gicv3: gicd=0x8000000 gicr=0x80a0000 ctlr=");
    put_hex(g_gicd_ctlr);
    uart_puts(g_gicv3_ready ? " sre=ready ppi=30\n" : " sre=absent ppi=30\n");

    /* Trap vectors + timer at 100 Hz. */
    WRITE_SYSREG(VBAR_EL1, (u64)(uintptr_t)&aarch64_vectors[0]);
    __asm__ volatile("isb" ::: "memory");
    timer_init(100);
    uart_puts("[ARCH] timer: freq=");
    put_dec(g_timer_freq);
    uart_puts("Hz tick=100Hz ppi=30\n");
    uart_puts("[ARCH] shell ready\n");

    g_plat.arch       = "aarch64";
    g_plat.version    = YAM_VERSION_STR;
    g_plat.putc       = uart_putc;
    g_plat.getc       = uart_getc;
    g_plat.ticks      = NULL;
    g_plat.timer_hz   = 100;
    g_plat.mem_base   = fdt.mem_base;
    g_plat.mem_size   = fdt.mem_size;
    g_plat.page_size  = 4096;
    g_plat.phys_bits  = 40;
    g_plat.virt_bits  = 48;
    g_plat.cpu_count  = fdt.cpu_count;
    g_plat.has_dtb    = fdt_ok;
    g_plat.stdout_path = fdt.has_stdout_path ? fdt.stdout_path : "";
    g_plat.poweroff   = psci_system_off;
    /* ticks callback */
    g_plat.ticks = aarch64_ticks;

    /* Unmask IRQs (DAIF.I = 0) and enter the shell. */
    __asm__ volatile("msr daifclr, #2; isb" ::: "memory");
    mini_shell_run(&g_plat);
    for (;;) __asm__ volatile("wfe");
}
