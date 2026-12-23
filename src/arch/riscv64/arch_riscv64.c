/* ============================================================================
 * YamOS RISC-V 64 bootstrap kernel for QEMU virt (Phase 10 t5)
 *
 * Runs as an S-mode payload under QEMU's default OpenSBI firmware:
 *   - SBI console (legacy putchar/getchar) for serial I/O
 *   - device-tree parsing (DTB passed in a1 by OpenSBI): memory, cpus, stdout
 *   - Sv39 paging (gigapage identity map: device @0x0, RAM @0x80000000)
 *   - SBI TIME extension timer at 100 Hz with S-mode timer interrupt dispatch
 *   - SBI SRST SYSTEM_RESET for halt/reboot
 *   - interactive serial shell (help/uname/arch/echo/mem/ticks/uptime/halt)
 * ============================================================================ */
#include "../common/mini_arch.h"

#define YAM_VERSION_STR "1.0.0-LTS"

/* ---- freestanding helpers the compiler may emit calls to ---------------- */
void *memset(void *dst, int c, size_t n) { return mini_memset(dst, c, n); }
void *memcpy(void *dst, const void *src, size_t n) { return mini_memcpy(dst, src, n); }

/* ---- SBI calls (v0.2 + legacy console) ---------------------------------- */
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
#define SBI_EID_SRST           0x53525354L

static inline void sbi_putchar(char c) { (void)sbi_call(SBI_EID_CONSOLE_PUTC, 0, (long)(u8)c, 0, 0); }
static inline int  sbi_getchar(void)   { return (int)sbi_call(SBI_EID_CONSOLE_GETC, 0, 0, 0, 0); }
static inline void sbi_set_timer(u64 t) { (void)sbi_call(SBI_EID_TIME, 0, (long)t, 0, 0); }
static void sbi_system_reset(void) {
    (void)sbi_call(SBI_EID_SRST, 0, 0 /* shutdown */, 0 /* no reason */, 0);
    for (;;) __asm__ volatile("wfi");
}

static inline u64 rdtime(void) {
    u64 v;
    __asm__ volatile("csrr %0, time" : "=r"(v));
    return v;
}

/* ---- console helpers ----------------------------------------------------- */
static void put_dec(u64 v) {
    char buf[24];
    int i = 0;
    if (v == 0) { sbi_putchar('0'); return; }
    while (v && i < 23) { buf[i++] = (char)('0' + (v % 10)); v /= 10; }
    while (i > 0) sbi_putchar(buf[--i]);
}

static void put_hex(u64 v) {
    static const char hex[] = "0123456789abcdef";
    sbi_putchar('0'); sbi_putchar('x');
    int started = 0;
    for (int shift = 60; shift >= 0; shift -= 4) {
        u32 d = (u32)((v >> shift) & 0xf);
        if (d || started || shift == 0) { sbi_putchar(hex[d]); started = 1; }
    }
}

static void puts_raw(const char *s) {
    while (*s) sbi_putchar(*s++);
}

/* ---- Sv39 paging --------------------------------------------------------- */
static u64 g_l2[512] __attribute__((aligned(4096)));

#define PTE_V   (1ULL << 0)
#define PTE_R   (1ULL << 1)
#define PTE_W   (1ULL << 2)
#define PTE_X   (1ULL << 3)
#define PTE_U   (1ULL << 4)
#define PTE_G   (1ULL << 5)
#define PTE_A   (1ULL << 6)
#define PTE_D   (1ULL << 7)

static void mmu_init(void) {
    mini_memset(g_l2, 0, sizeof(g_l2));

    /* Gigapage identity maps (VPN[2] indices):
     *   [0] 0x00000000..0x3fffffff: device (PL011 @0x10000000, test @0x100000)
     *   [2] 0x80000000..0xbfffffff: RAM (kernel @0x80200000, DTB, OpenSBI)
     * Supervisor-only (no U bit), accessed/dirty pre-set (no hardware A/D). */
    /* Sv39 PTE layout: PPN (PA >> 12) lives at bits 53:10, so the PA field
     * is placed as (pa >> 12) << 10 == pa >> 2 for 4 KiB-aligned addresses. */
    g_l2[0] = (0x00000000ULL >> 2) | PTE_V | PTE_R | PTE_W | PTE_A | PTE_D;
    g_l2[2] = (0x80000000ULL >> 2) | PTE_V | PTE_R | PTE_W | PTE_X | PTE_G | PTE_A | PTE_D;

    /* satp: MODE=Sv39 (8), ASID=0, PPN = g_l2 >> 12. */
    u64 satp = (8ULL << 60) | (((u64)(uintptr_t)&g_l2[0]) >> 12);
    __asm__ volatile("csrw satp, %0" :: "r"(satp) : "memory");
    __asm__ volatile("sfence.vma zero, zero" ::: "memory");
}

/* ---- SBI timer + trap handling ------------------------------------------ */
static u64 g_timer_freq = 10000000ULL;
static u64 g_timer_interval;
static volatile u64 g_ticks;
static bool g_timer_ready;

static void timer_init(u32 hz) {
    if (g_timer_freq == 0) g_timer_freq = 10000000ULL;
    g_timer_interval = g_timer_freq / (hz ? hz : 100u);
    if (g_timer_interval == 0) g_timer_interval = 1;
    sbi_set_timer(rdtime() + g_timer_interval);

    /* Enable S-mode timer interrupts (sie.STIE) and global SIE. */
    u64 stie = 1ULL << 5;
    __asm__ volatile("csrs sie, %0" :: "r"(stie) : "memory");
    u64 sie = 1ULL << 1;
    __asm__ volatile("csrs sstatus, %0" :: "r"(sie) : "memory");
    g_timer_ready = true;
}

void riscv64_trap_handler(u64 scause, u64 sepc, u64 stval) {
    /* Interrupt: top bit set. Supervisor timer interrupt = 5. */
    if ((scause >> 63) && (scause & 0xffULL) == 5ULL) {
        g_ticks++;
        sbi_set_timer(rdtime() + g_timer_interval);
        return;
    }
    puts_raw("\n[ARCH] FATAL trap scause=");
    put_hex(scause);
    puts_raw(" sepc=");
    put_hex(sepc);
    puts_raw(" stval=");
    put_hex(stval);
    puts_raw("\n");
    for (;;) __asm__ volatile("wfi");
}

extern void riscv64_trap_entry(void);

/* ---- Platform descriptor + boot entry ----------------------------------- */
static mini_platform_t g_plat;
static u64 riscv64_ticks(void) { return g_ticks; }

void riscv64_boot(u64 hartid, u64 dtb) {
    puts_raw("\n[ARCH] YamOS riscv64 bootstrap (QEMU virt)\n");

    fdt_info_t fdt;
    if (!fdt_parse((const void *)(uintptr_t)dtb, &fdt)) {
        for (u64 a = 0x80000000ULL; a < 0x80000000ULL + 256ULL * 1024 * 1024; a += 8) {
            if (*(volatile u32 *)(uintptr_t)a == 0xd00dfeedu) { dtb = a; break; }
        }
    }
    bool fdt_ok = fdt_parse((const void *)(uintptr_t)dtb, &fdt);
    if (fdt_ok && fdt.timebase_hz) g_timer_freq = fdt.timebase_hz;

    puts_raw("[ARCH] dtb magic=");
    put_hex(fdt_ok ? 0xd00dfeedULL : 0ULL);
    puts_raw(" size=");
    put_dec(fdt_ok ? fdt.total_size : 0);
    puts_raw(" base=");
    put_hex(fdt.mem_base);
    puts_raw(" mem=");
    put_dec(fdt.mem_size / (1024 * 1024));
    puts_raw("MiB cpus=");
    put_dec(fdt.cpu_count);
    puts_raw(" hart=");
    put_dec(hartid);
    if (fdt.has_stdout_path) {
        puts_raw(" stdout=");
        puts_raw(fdt.stdout_path);
    }
    puts_raw("\n");

    __asm__ volatile("csrw stvec, %0" :: "r"((u64)(uintptr_t)&riscv64_trap_entry) : "memory");
    mmu_init();
    puts_raw("[ARCH] mmu: Sv39 gigapage tables enabled (L2=");
    put_hex((u64)(uintptr_t)&g_l2[0]);
    puts_raw(" device@0x0 normal@0x80000000)\n");

    /* Trap vector was installed before MMU bring-up; enable the timer. */
    timer_init(100);
    puts_raw("[ARCH] timer: freq=");
    put_dec(g_timer_freq);
    puts_raw("Hz tick=100Hz sbi-time\n");
    puts_raw("[ARCH] shell ready\n");

    g_plat.arch       = "riscv64";
    g_plat.version    = YAM_VERSION_STR;
    g_plat.putc       = sbi_putchar;
    g_plat.getc       = sbi_getchar;
    g_plat.ticks      = riscv64_ticks;
    g_plat.timer_hz   = 100;
    g_plat.mem_base   = fdt.mem_base;
    g_plat.mem_size   = fdt.mem_size;
    g_plat.page_size  = 4096;
    g_plat.phys_bits  = 56;
    g_plat.virt_bits  = 39;
    g_plat.cpu_count  = fdt.cpu_count;
    g_plat.has_dtb    = fdt_ok;
    g_plat.stdout_path = fdt.has_stdout_path ? fdt.stdout_path : "";
    g_plat.poweroff   = sbi_system_reset;

    mini_shell_run(&g_plat);
    for (;;) __asm__ volatile("wfi");
}
