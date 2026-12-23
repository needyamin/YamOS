/* YamKernel — CPU Power Management v0.3.0
 * Idle governor using hlt/mwait C-states */
#include "power.h"
#include "cpuid.h"
#include "percpu.h"
#include "acpi.h"
#include "../../lib/kprintf.h"

static power_state_t g_power = {0};

void power_init(void) {
    const cpuid_info_t *cpu = cpuid_get_info();
    /* Check MONITOR/MWAIT support (CPUID.01H:ECX bit 3) */
    g_power.mwait_supported = false; /* Conservative default */
    g_power.current_state = CSTATE_C0;
    kprintf_color(0xFF00FF88, "[POWER] CPU idle governor initialized (mwait=%s)\n",
                  g_power.mwait_supported ? "yes" : "no (using hlt)");
    (void)cpu;
}

void power_idle(void) {
    percpu_t *pc = this_cpu();
    u64 idle_start = pc->ticks;

    if (g_power.mwait_supported) {
        /* Use MWAIT for deeper C-states */
        volatile u64 monitor_addr = 0;
        __asm__ volatile("monitor" :: "a"(&monitor_addr), "c"(0), "d"(0));
        __asm__ volatile("mwait" :: "a"(0x10), "c"(0));  /* C1E hint */
        g_power.current_state = CSTATE_C1E;
        g_power.c1e_residency++;
    } else {
        /* Fallback to HLT (C1) */
        __asm__ volatile("hlt");
        g_power.current_state = CSTATE_C1;
        g_power.c1_residency++;
    }

    g_power.total_idle_ticks += (pc->ticks - idle_start);
    g_power.current_state = CSTATE_C0;
}

const power_state_t *power_get_state(void) { return &g_power; }

void power_print_stats(void) {
    kprintf_color(0xFF00DDFF, "[POWER] Idle stats: C1=%lu C1E=%lu C3=%lu total_idle=%lu\n",
                  g_power.c1_residency, g_power.c1e_residency,
                  g_power.c3_residency, g_power.total_idle_ticks);
}

/* ---- Phase 4 t4: clean shutdown / reset primitives ---- */

bool power_acpi_s5(void) {
    const acpi_info_t *ac = acpi_get();

    /* Primary path: the FADT names the real PM1 control register, so this works
     * on bare metal and on any emulator instead of guessing fixed ports. */
    if (ac && ac->has_fadt && ac->pm1a_cnt_blk) {
        kprintf_color(0xFF888888, "  [ACPI] S5 via PM1a_CNT_BLK=0x%x (len=%u)\n",
                      ac->pm1a_cnt_blk, (u32)ac->pm1_cnt_len);
        cli();
        acpi_poweroff();          /* returns only if the platform ignored it */
        sti();
        kprintf_color(0xFFFFAA00, "  [ACPI] PM1 control did not power off\n");
    } else {
        kprintf_color(0xFFFFAA00, "  [ACPI] no FADT: falling back to fixed emulator ports\n");
    }

    /* Last resort for machines with no usable FADT. These are emulator-specific
     * and documented as such; they are not the primary path. */
    cli();
    outw(0x604, 0x2000);   /* QEMU (new) */
    for (volatile int i = 0; i < 100000; i++);
    outw(0xB004, 0x2000);  /* Bochs / older QEMU */
    for (volatile int i = 0; i < 100000; i++);
    outw(0x1004, 0x2000);  /* VMware (PM1a) */
    for (volatile int i = 0; i < 100000; i++);
    outw(0x600, 0x2000);   /* VMware (alt) */
    for (volatile int i = 0; i < 100000; i++);
    outw(0x4004, 0x3400);  /* VirtualBox */
    for (volatile int i = 0; i < 100000; i++);
    sti();
    return false;
}

void power_clean_reset(void) {
    cli();

    /* Method 1: PS/2 keyboard controller reset */
    int timeout = 100000;
    while ((inb(0x64) & 0x02) && --timeout > 0);
    outb(0x64, 0xFE);
    for (volatile int i = 0; i < 1000000; i++);

    /* Method 2: ACPI reset via port 0xCF9 (VMware, QEMU, real HW) */
    outb(0xCF9, 0x02);
    for (volatile int i = 0; i < 100000; i++);
    outb(0xCF9, 0x06);
    for (volatile int i = 0; i < 100000; i++);

    /* Method 3: Triple fault (guaranteed) */
    struct { u16 limit; u64 base; } PACKED null_idt = {0, 0};
    __asm__ volatile ("lidt %0" :: "m"(null_idt));
    __asm__ volatile ("int $0x03");
    for (;;) __asm__ volatile ("cli; hlt");
}
