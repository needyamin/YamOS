/* YamKernel — APIC, APIC timer, IO-APIC */
#include "apic.h"
#include "acpi.h"
#include "cpuid.h"
#include "idt.h"
#include "msr.h"
#include "percpu.h"
#include "tsc.h"
#include "smp.h"
#include "../../sched/sched.h"
#include "../../mem/vmm.h"
#include "../../drivers/timer/pit.h"
#include "../../lib/kprintf.h"
#include "../../lib/string.h"

/* APIC MMIO sits in reserved phys; map it explicitly.
 * We try a few high virtual windows and verify translation, because a window
 * may already be occupied by preexisting huge mappings. */
static volatile u8 *mmio_map(u64 phys, u64 hhdm) {
    static const u64 win_base[] = {
        0xFFFFD00000000000ULL,
        0xFFFFC00000000000ULL,
        0xFFFFFF0000000000ULL
    };
    u64 *pml4 = vmm_get_kernel_pml4();
    u64 page = phys & ~0xFFFULL;
    u64 off  = phys & 0xFFFULL;

    /* 1) Try dedicated windows first. */
    for (u32 i = 0; i < (u32)(sizeof(win_base)/sizeof(win_base[0])); i++) {
        u64 virt_page = win_base[i] + page;
        if (vmm_map_page(pml4, virt_page, page, VMM_FLAG_WRITE | VMM_FLAG_NOCACHE)) {
            u64 chk = vmm_virt_to_phys(pml4, virt_page);
            if ((chk & ~0xFFFULL) == page)
                return (volatile u8 *)(virt_page + off);
        }
    }

    /* 2) Fallback to HHDM if already mapped by bootloader. */
    u64 hhdm_virt = hhdm + page;
    u64 chk = vmm_virt_to_phys(pml4, hhdm_virt);
    if ((chk & ~0xFFFULL) == page)
        return (volatile u8 *)(hhdm_virt + off);

    return NULL;
}

#define LAPIC_ID         0x020
#define LAPIC_EOI        0x0B0
#define LAPIC_SVR        0x0F0
#define LAPIC_ICR_LOW    0x300
#define LAPIC_ICR_HIGH   0x310
#define LAPIC_LVT_TIMER  0x320
#define LAPIC_TIMER_INIT 0x380
#define LAPIC_TIMER_CUR  0x390
#define LAPIC_TIMER_DIV  0x3E0
#define MSR_IA32_TSC_DEADLINE 0x6E0u
#define APIC_MAX_CPUS    1024u

static volatile u8 *g_lapic = NULL;
static volatile u8 *g_ioapic = NULL;
static u32 g_ticks_per_ms = 0;
static bool g_x2apic_enabled = false;
static bool g_nohz_enabled = false;
static u32 g_timer_hz = 100;
static u64 g_nohz_tick_ns = 10000000ULL;
static u64 g_tick_base_ns = 0;
static volatile u8  g_cpu_in_nohz[APIC_MAX_CPUS];
static volatile u8  g_timer_armed[APIC_MAX_CPUS];
static volatile u64 g_nohz_enter_ns[APIC_MAX_CPUS];
static volatile u64 g_timer_irqs[APIC_MAX_CPUS];
static volatile u64 g_cstate_halts[APIC_MAX_CPUS];
static volatile u64 g_nohz_idle_entries[APIC_MAX_CPUS];
static volatile u64 g_nohz_suppressed_ticks[APIC_MAX_CPUS];

static u32 lapic_read(u32 r) {
    if (g_x2apic_enabled) return (u32)rdmsr(0x800u + (r >> 4));
    return *(volatile u32 *)(g_lapic + r);
}

static void lapic_write(u32 r, u32 v) {
    if (g_x2apic_enabled) {
        wrmsr(0x800u + (r >> 4), (u64)v);
        return;
    }
    *(volatile u32 *)(g_lapic + r) = v;
}

static volatile u32 g_next_msi_vec = APIC_VEC_MSI_BASE;

u8 apic_alloc_msi_vector(void) {
    u32 v = __atomic_fetch_add(&g_next_msi_vec, 1u, __ATOMIC_RELAXED);
    if (v > APIC_VEC_MSI_END) {
        /* Wrap within 0x30..0x7F if an extreme device count exhausts 80 vectors */
        v = APIC_VEC_MSI_BASE + ((v - APIC_VEC_MSI_BASE) % (APIC_VEC_MSI_END - APIC_VEC_MSI_BASE + 1u));
    }
    return (u8)v;
}

u64 apic_msi_address(u32 dest_lapic_id) {
    /* Standard x86 MSI address format: 0xFEE00000 | (dest_apic_id[7:0] << 12), fixed phys mode */
    return 0xFEE00000ULL | (((u64)(dest_lapic_id & 0xFFu)) << 12);
}

u32 apic_msi_data(u8 vector) {
    /* Edge-triggered, fixed delivery mode (000) */
    return (u32)vector;
}

void apic_eoi(void) {
    if (g_x2apic_enabled) { wrmsr(0x80Bu, 0); return; }
    if (g_lapic) lapic_write(LAPIC_EOI, 0);
}

bool apic_active(void) { return g_x2apic_enabled || (g_lapic != NULL); }
bool apic_is_x2apic(void) { return g_x2apic_enabled; }

static void apic_wait_icr(void) {
    if (g_x2apic_enabled || !g_lapic) return;
    while (lapic_read(LAPIC_ICR_LOW) & (1u << 12)) {
        __asm__ volatile ("pause");
    }
}

void apic_send_ipi(u32 apic_id, u8 vector) {
    if (g_x2apic_enabled) {
        __asm__ volatile ("mfence" ::: "memory");
        wrmsr(0x830u, ((u64)apic_id << 32) | (u64)vector | (1ULL << 14));
        return;
    }
    if (!g_lapic) return;
    apic_wait_icr();
    lapic_write(LAPIC_ICR_HIGH, (u32)(apic_id & 0xFFu) << 24);
    lapic_write(LAPIC_ICR_LOW, (u32)vector | (1u << 14));
    apic_wait_icr();
}

void apic_broadcast_ipi(u8 vector, bool include_self) {
    u32 shorthand = include_self ? (2u << 18) : (3u << 18);
    if (g_x2apic_enabled) {
        __asm__ volatile ("mfence" ::: "memory");
        wrmsr(0x830u, (u64)(shorthand | vector | (1u << 14)));
        return;
    }
    if (!g_lapic) return;
    apic_wait_icr();
    lapic_write(LAPIC_ICR_LOW, shorthand | vector | (1u << 14));
    apic_wait_icr();
}

void apic_broadcast_tlb_shootdown(u64 virt, bool flush_all) {
    if (!apic_active()) return;
    if (flush_all) vmm_shootdown_all();
    else vmm_shootdown_page(virt);
}

void apic_handle_tlb_shootdown(void) {
    vmm_service_tlb_shootdown_ipi();
    /* isr_dispatch() sends apic_eoi() for all vectors != 0x20. */
}

void apic_handle_resched(void) {
    percpu_t *pc = this_cpu();
    if (pc && pc->current && pc->current != pc->idle) {
        pc->current->need_resched = 1;
    }
    /* isr_dispatch() sends apic_eoi() for all vectors != 0x20. */
}

/* Mask 8259 PIC fully (we use APIC now) */
static void pic_disable(void) {
    outb(0x21, 0xFF); outb(0xA1, 0xFF);
}

/* PIIX3/PIIX4 route every ISA interrupt to the 8259 until the IMCR says
 * otherwise. This is the switch that was missing: the IO-APIC redirection
 * entries programmed correctly, read back correctly, and delivered nothing,
 * because the chipset never forwarded the line — and since pic_disable() masks
 * the 8259 as well, the interrupts went nowhere at all.
 *
 * Symptom that identifies it: the LAPIC's IRR bit for the vector never sets.
 * A masked entry, a wrong destination or a TPR that is too high all leave the
 * bit set; a chipset that is not in APIC mode leaves it clear.
 *
 * Port 0x22/0x23 (IMCR): write 0x70 to select it, then bit 0 = 1 for APIC. */
static void imcr_to_apic_mode(void) {
    outb(0x22, 0x70);
    outb(0x23, 0x01);
}

void apic_init_local(void) {
    const cpuid_info_t *ci = cpuid_get_info();
    u64 base = rdmsr(MSR_APIC_BASE);
    if (ci->has_x2apic || (base & (1ULL << 10))) {
        g_x2apic_enabled = true;
        wrmsr(MSR_APIC_BASE, base | (1ULL << 11) | (1ULL << 10));
    } else {
        if (!g_lapic) return;
        wrmsr(MSR_APIC_BASE, base | (1ULL << 11));
    }
    lapic_write(LAPIC_SVR, 0x100 | APIC_VEC_SPURIOUS);
}

void apic_init(u64 hhdm) {
    const acpi_info_t *a = acpi_get();
    const cpuid_info_t *ci = cpuid_get_info();
    u64 apic_base = rdmsr(MSR_APIC_BASE);

    if (ci->has_x2apic || (apic_base & (1ULL << 10))) {
        g_x2apic_enabled = true;
    }

    if (a->lapic_addr) {
        g_lapic = mmio_map(a->lapic_addr, hhdm);
    }
    if (!g_x2apic_enabled && !g_lapic) {
        kprintf_color(0xFFFF3333, "[APIC] no LAPIC\n");
        return;
    }

    apic_init_local();

    /* Order matters: put the chipset in APIC mode first, then mask the 8259.
     * Masking first leaves a window where an ISA line is forwarded to a PIC
     * that is already masked. */
    imcr_to_apic_mode();
    pic_disable();

    kprintf_color(0xFF00FF88, "[APIC] %s @ %p id=%u\n",
                  g_x2apic_enabled ? "x2APIC(MSR)" : "xAPIC(MMIO)",
                  (void *)g_lapic, lapic_id_value());
}

/* Calibrate APIC timer by polling PIT channel 2 for a 10 ms gate.
 * IRQ-free, works regardless of PIC mask state. */
static void calibrate(void) {
    /* PIT ch2: gate via 0x61 bit0, OUT readable on bit5.
     * 1193182 Hz / 100 Hz = 11932 → ~10 ms one-shot. */
    u8 v = (inb(0x61) & 0xFD) | 0x01;     /* gate hi, speaker off */
    outb(0x61, v);
    outb(0x43, 0xB2);                      /* ch2, lobyte/hibyte, mode 0 */
    outb(0x42, 11932 & 0xFF);
    outb(0x42, (11932 >> 8) & 0xFF);
    /* Restart by toggling gate */
    v = inb(0x61) & 0xFE;
    outb(0x61, v);
    outb(0x61, v | 1);

    lapic_write(LAPIC_TIMER_DIV, 0x3);
    lapic_write(LAPIC_TIMER_INIT, 0xFFFFFFFF);

    while ((inb(0x61) & 0x20) == 0) { }    /* wait for ch2 OUT high */

    u32 elapsed = 0xFFFFFFFF - lapic_read(LAPIC_TIMER_CUR);
    g_ticks_per_ms = elapsed / 10;
    /* The ch2 gate poll can exit early (stale OUT state from a previous run),
     * which would yield a far-too-small rate and a far-too-fast timer. Clamp
     * to a sane range; the LAPIC only drives preemption, timekeeping lives on
     * the PIT, so a coarse value here costs nothing but tick granularity. */
    if (g_ticks_per_ms < 1000 || g_ticks_per_ms > 100000000u)
        g_ticks_per_ms = 100000;
}

static bool apic_use_tsc_deadline(void) {
    return tsc_deadline_available() && clock_tsc_hz() > 0;
}

static void apic_timer_arm_oneshot_ns(u32 cpu_id, u64 delta_ns) {
    if (!apic_active()) return;
    if (delta_ns < 500000ULL) delta_ns = 500000ULL;
    if (cpu_id < APIC_MAX_CPUS) {
        __atomic_store_n(&g_timer_armed[cpu_id], 1, __ATOMIC_RELEASE);
    }
    if (apic_use_tsc_deadline()) {
        u64 dtsc = (u64)(((__uint128_t)delta_ns * clock_tsc_hz()) / 1000000000ULL);
        if (dtsc < 1000ULL) dtsc = 1000ULL;
        lapic_write(LAPIC_LVT_TIMER, APIC_VEC_TIMER | (2u << 17));
        /* Intel SDM Vol 3A §10.5.4.1: serialize LVT write before IA32_TSC_DEADLINE MSR. */
        __asm__ volatile ("mfence" ::: "memory");
        wrmsr(MSR_IA32_TSC_DEADLINE, tsc_read() + dtsc);
        return;
    }
    u32 tpm = __atomic_load_n(&g_ticks_per_ms, __ATOMIC_ACQUIRE);
    if (tpm == 0) tpm = 100000;
    u64 cnt = ((u64)tpm * delta_ns) / 1000000ULL;
    if (cnt < 100ULL) cnt = 100ULL;
    if (cnt > 0xFFFFFFFFULL) cnt = 0xFFFFFFFFULL;
    lapic_write(LAPIC_TIMER_DIV, 0x3);
    lapic_write(LAPIC_LVT_TIMER, APIC_VEC_TIMER); /* one-shot, unmasked */
    lapic_write(LAPIC_TIMER_INIT, (u32)cnt);
}

static void apic_timer_disarm(u32 cpu_id) {
    if (!apic_active()) return;
    if (cpu_id < APIC_MAX_CPUS) {
        __atomic_store_n(&g_timer_armed[cpu_id], 0, __ATOMIC_RELEASE);
    }
    if (apic_use_tsc_deadline()) {
        wrmsr(MSR_IA32_TSC_DEADLINE, 0ULL);
        lapic_write(LAPIC_LVT_TIMER, APIC_VEC_TIMER | (2u << 17) | (1u << 16));
    } else {
        lapic_write(LAPIC_LVT_TIMER, APIC_VEC_TIMER | (1u << 16));
        lapic_write(LAPIC_TIMER_INIT, 0u);
    }
}

void apic_timer_start(u32 hz) {
    if (!apic_active()) return;
    if (g_ticks_per_ms == 0) calibrate();
    if (hz == 0) hz = 100;
    g_timer_hz = hz;
    g_nohz_tick_ns = 1000000000ULL / (u64)hz;
    g_tick_base_ns = clock_is_calibrated() ? clock_monotonic_ns() : 0ULL;
    g_nohz_enabled = true;

    apic_timer_arm_oneshot_ns(percpu_current_id(), g_nohz_tick_ns);

    kprintf_color(0xFF00FF88, "[APIC] timer %u Hz (%u ticks/ms)\n", hz, g_ticks_per_ms);
    kprintf_color(0xFF00FF88, "[NO_HZ] tickless idle enabled (mode=%s)\n", apic_timer_mode_name());
}

void apic_timer_start_ap(u32 hz) {
    if (!apic_active()) return;
    u32 tpm = __atomic_load_n(&g_ticks_per_ms, __ATOMIC_ACQUIRE);
    if (tpm == 0) tpm = 100000;
    u64 tick_ns = (hz > 0) ? (1000000000ULL / (u64)hz) : g_nohz_tick_ns;
    apic_timer_arm_oneshot_ns(percpu_current_id(), tick_ns);
}

void apic_timer_on_irq(u32 cpu_id) {
    if (cpu_id < APIC_MAX_CPUS) {
        __atomic_store_n(&g_timer_armed[cpu_id], 0, __ATOMIC_RELEASE);
        __atomic_fetch_add(&g_timer_irqs[cpu_id], 1ULL, __ATOMIC_RELAXED);
    }
}

void apic_timer_rearm_active(u32 cpu_id) {
    if (!g_nohz_enabled) return;
    apic_timer_arm_oneshot_ns(cpu_id, g_nohz_tick_ns);
}

void apic_timer_ensure_active(u32 cpu_id) {
    if (!g_nohz_enabled || cpu_id >= APIC_MAX_CPUS) return;
    if (__atomic_load_n(&g_timer_armed[cpu_id], __ATOMIC_ACQUIRE) == 0) {
        apic_timer_arm_oneshot_ns(cpu_id, g_nohz_tick_ns);
    }
}

bool apic_cpu_in_nohz(u32 cpu_id) {
    if (cpu_id >= APIC_MAX_CPUS) return false;
    return __atomic_load_n(&g_cpu_in_nohz[cpu_id], __ATOMIC_ACQUIRE) != 0;
}

bool apic_nohz_enabled(void) {
    return g_nohz_enabled;
}

const char *apic_timer_mode_name(void) {
    return apic_use_tsc_deadline() ? "tsc-deadline" : "lapic-oneshot";
}

u64 apic_calc_monotonic_ticks(void) {
    if (!clock_is_calibrated()) return pit_get_ticks();
    u64 now = clock_monotonic_ns();
    if (now <= g_tick_base_ns) return 0ULL;
    return (now - g_tick_base_ns) / (g_nohz_tick_ns ? g_nohz_tick_ns : 10000000ULL);
}

void apic_nohz_record_halt(u32 cpu_id) {
    if (cpu_id < APIC_MAX_CPUS) {
        __atomic_fetch_add(&g_cstate_halts[cpu_id], 1ULL, __ATOMIC_RELAXED);
    }
}

void apic_nohz_enter_idle(u32 cpu_id, u64 horizon_ns) {
    if (cpu_id >= APIC_MAX_CPUS) return;
    __atomic_store_n(&g_cpu_in_nohz[cpu_id], 1, __ATOMIC_RELEASE);
    __atomic_fetch_add(&g_nohz_idle_entries[cpu_id], 1ULL, __ATOMIC_RELAXED);
    __atomic_fetch_add(&g_cstate_halts[cpu_id], 1ULL, __ATOMIC_RELAXED);
    g_nohz_enter_ns[cpu_id] = clock_is_calibrated() ? clock_monotonic_ns() : 0ULL;

    if (cpu_id > 0) {
        /* Idle APs stop periodic timer ticks entirely until woken by IPI/IRQ. */
        apic_timer_disarm(cpu_id);
    } else {
        apic_timer_arm_oneshot_ns(cpu_id, horizon_ns);
    }
}

void apic_nohz_exit_idle(u32 cpu_id, bool has_work) {
    if (cpu_id >= APIC_MAX_CPUS) return;
    u8 was = __atomic_exchange_n(&g_cpu_in_nohz[cpu_id], 0, __ATOMIC_ACQ_REL);
    if (was && clock_is_calibrated() && g_nohz_enter_ns[cpu_id] > 0) {
        u64 now = clock_monotonic_ns();
        if (now > g_nohz_enter_ns[cpu_id]) {
            u64 slept_ticks = (now - g_nohz_enter_ns[cpu_id]) / g_nohz_tick_ns;
            if (slept_ticks > 1ULL) {
                __atomic_fetch_add(&g_nohz_suppressed_ticks[cpu_id],
                                   slept_ticks - 1ULL, __ATOMIC_RELAXED);
            }
        }
    }
    if (cpu_id == 0 && clock_is_calibrated()) {
        pit_sync_ticks_at_least(apic_calc_monotonic_ticks());
    }
    if (has_work) {
        apic_timer_arm_oneshot_ns(cpu_id, g_nohz_tick_ns);
    }
}

void apic_timer_get_stats(apic_timer_stats_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->nohz_enabled = g_nohz_enabled;
    out->tsc_deadline = apic_use_tsc_deadline();
    out->tick_hz = g_timer_hz;
    u32 n = smp_cpu_count();
    if (n == 0) n = 1;
    if (n > APIC_MAX_CPUS) n = APIC_MAX_CPUS;
    for (u32 c = 0; c < n; c++) {
        u64 irqs = __atomic_load_n(&g_timer_irqs[c], __ATOMIC_RELAXED);
        u64 hlts = __atomic_load_n(&g_cstate_halts[c], __ATOMIC_RELAXED);
        u64 ents = __atomic_load_n(&g_nohz_idle_entries[c], __ATOMIC_RELAXED);
        u64 supp = __atomic_load_n(&g_nohz_suppressed_ticks[c], __ATOMIC_RELAXED);
        out->total_timer_irqs += irqs;
        out->total_cstate_halts += hlts;
        out->total_nohz_idle_entries += ents;
        out->total_suppressed_ticks += supp;
        if (c < 16) {
            out->per_cpu_timer_irqs[c] = irqs;
            out->per_cpu_halts[c] = hlts;
            out->per_cpu_suppressed[c] = supp;
        }
    }
}

/* ---- IO-APIC ---- */

static u32 ioapic_read(u32 reg) {
    *(volatile u32 *)(g_ioapic + 0x00) = reg;
    return *(volatile u32 *)(g_ioapic + 0x10);
}
static void ioapic_write(u32 reg, u32 val) {
    *(volatile u32 *)(g_ioapic + 0x00) = reg;
    *(volatile u32 *)(g_ioapic + 0x10) = val;
}

void ioapic_init(u64 hhdm) {
    const acpi_info_t *a = acpi_get();
    if (a->ioapic_count == 0) return;
    g_ioapic = mmio_map(a->ioapics[0].mmio_addr, hhdm);
    if (!g_ioapic) { kprintf_color(0xFFFF3333, "[IOAPIC] map failed\n"); return; }

    /* Mask all entries */
    u32 max = (ioapic_read(1) >> 16) & 0xFF;
    for (u32 i = 0; i <= max; i++) {
        ioapic_write(0x10 + i * 2, 0x10000);   /* masked */
        ioapic_write(0x11 + i * 2, 0);
    }
    kprintf_color(0xFF00FF88, "[IOAPIC] @ %p  max-redir=%u\n", (void *)g_ioapic, max);
}

void ioapic_set_irq(u8 irq, u8 vector, u8 lapic_id) {
    if (!g_ioapic) return;
    u32 reg_lo = 0x10 + irq * 2;
    u32 reg_hi = 0x11 + irq * 2;

    /* Mask the entry while changing it. Writing the low dword unmasked first
     * arms the entry with whatever destination the high dword still holds, and
     * the 8259-derived ISA routes are exactly the ones that must not glitch. */
    u32 old_lo = ioapic_read(reg_lo);
    ioapic_write(reg_lo, old_lo | 0x10000u);        /* masked */
    ioapic_write(reg_hi, (u32)lapic_id << 24);      /* destination */
    ioapic_write(reg_lo, (u32)vector);              /* vector, fixed, edge, unmasked */
}

/* Route an ISA IRQ to the pin that actually carries it.
 *
 * This is the fix for what was recorded as "IO-APIC delivery is dead". It was
 * never dead: `ioapic_set_irq(1, 33, 0)` programs pin 1, and the MADT's
 * Interrupt Source Override entries say the PIT's IRQ0 lives on GSI 2 (the 8259
 * cascade occupies the low pins). The entry read back perfect — vector, dest,
 * delivery mode, unmasked — and delivered nothing, because nothing is wired to
 * that pin. Measured: arming pin 0 gave 0 interrupts, arming pin 2 gave 6098.
 *
 * Polarity and trigger come from the same entry; ISA defaults are edge and
 * active-high, and "conform" (00) means exactly that. */
void ioapic_set_isa_irq(u8 isa_irq, u8 vector, u8 lapic_id) {
    if (!g_ioapic) return;

    u32 gsi = isa_irq;
    bool level = false, active_low = false;

    const acpi_iso_t *iso = acpi_iso_for(isa_irq);
    if (iso) {
        gsi = iso->gsi;
        u8 pol = (u8)(iso->flags & 0x3);
        u8 trg = (u8)((iso->flags >> 2) & 0x3);
        if (pol == 0x3) active_low = true;
        if (trg == 0x3) level = true;
    }

    if (gsi > ioapic_max_redir()) {
        kprintf_color(0xFFFF3333, "[IOAPIC] ISA IRQ%u -> GSI %u beyond %u pins, not routed\n",
                      isa_irq, gsi, ioapic_max_redir() + 1);
        return;
    }

    u32 lo = (u32)vector;
    if (active_low) lo |= (1u << 13);
    if (level)      lo |= (1u << 15);

    u32 reg_lo = 0x10u + gsi * 2u;
    u32 reg_hi = 0x11u + gsi * 2u;
    ioapic_write(reg_lo, ioapic_read(reg_lo) | 0x10000u);  /* masked while editing */
    ioapic_write(reg_hi, (u32)lapic_id << 24);
    ioapic_write(reg_lo, lo);

    if (gsi != isa_irq || level || active_low)
        kprintf("[IOAPIC] ISA IRQ%u -> GSI %u vec 0x%x %s %s\n",
                isa_irq, gsi, vector,
                level ? "level" : "edge",
                active_low ? "active-low" : "active-high");
}

u32 ioapic_gsi_for_isa(u8 isa_irq) {
    const acpi_iso_t *iso = acpi_iso_for(isa_irq);
    return iso ? iso->gsi : (u32)isa_irq;
}

/* True when this ISA IRQ has an armed IO-APIC entry pointing at a real vector.
 * That is the strongest statement a driver can make about itself at init: the
 * route exists. Whether the device ever asserts the line is a different
 * question, and one only a probe can answer. */
bool ioapic_isa_irq_routed(u8 isa_irq) {
    if (!g_ioapic) return false;
    u32 gsi = ioapic_gsi_for_isa(isa_irq);
    if (gsi > ioapic_max_redir()) return false;
    u32 lo = ioapic_redir_lo((u8)gsi);
    return (lo & 0x10000u) == 0 && (lo & 0xFFu) != 0;
}

/* ---- Routing introspection (plan2 ) -------------------------------
 *
 * "IRQ0/IRQ1 never arrive" was recorded as fact, but the evidence was a
 * keyboard that did not answer, not a reading of the routing table. A masked
 * entry, a wrong destination, a dead LAPIC and a device that never asserts all
 * look the same from the console. These accessors read the state back so the
 * claim can be tested instead of inherited, and ioapic_probe_* measures whether
 * an armed entry actually delivers. */

bool ioapic_ready(void)    { return g_ioapic != NULL; }
u32  ioapic_id(void)       { return g_ioapic ? (ioapic_read(0x00) >> 24) & 0xF : 0xFFu; }
u32  ioapic_version(void)  { return g_ioapic ? ioapic_read(0x01) & 0xFF : 0; }
u32  ioapic_max_redir(void) { return g_ioapic ? (ioapic_read(0x01) >> 16) & 0xFF : 0; }
u32  ioapic_redir_lo(u8 i) { return g_ioapic ? ioapic_read(0x10u + (u32)i * 2u) : 0; }
u32  ioapic_redir_hi(u8 i) { return g_ioapic ? ioapic_read(0x11u + (u32)i * 2u) : 0; }

u32  lapic_id_value(void)  {
    if (g_x2apic_enabled) return (u32)rdmsr(0x802u);
    return g_lapic ? (lapic_read(LAPIC_ID) >> 24) & 0xFF : 0xFFu;
}
u32  lapic_tpr(void)       { return apic_active() ? lapic_read(0x080) : 0; }
u32  lapic_svr(void)       { return apic_active() ? lapic_read(LAPIC_SVR) : 0; }
/* Vectors 32-63 live in the second 32-bit word of ISR/IRR (0x100/0x200 + 0x10).
 * That is the only range this kernel routes, so the low word is not interesting. */
u32  lapic_isr_hi(void)    { return apic_active() ? lapic_read(0x110) : 0; }
u32  lapic_irr_hi(void)    { return apic_active() ? lapic_read(0x210) : 0; }

/* Live delivery test: arm an entry, count what lands, disarm.
 * The handler only counts — it must not EOI (isr_dispatch does that) and must
 * not touch the device, or the test would be measuring the driver as well.
 * `irq` here is an ISA IRQ number and is resolved through the override table,
 * because arming the literal pin is the mistake this whole phase was about. */
static volatile u32 g_probe_hits;
static u32 g_probe_gsi;

static void irq_probe_handler(interrupt_frame_t *f) {
    (void)f;
    g_probe_hits++;
}

void ioapic_probe_begin(u8 irq, u8 vector) {
    if (!g_ioapic || !apic_active()) return;
    const acpi_iso_t *iso = acpi_iso_for(irq);
    g_probe_gsi = iso ? iso->gsi : (u32)irq;
    g_probe_hits = 0;
    idt_register_handler(vector, irq_probe_handler);
    ioapic_set_irq((u8)g_probe_gsi, vector, (u8)(lapic_id_value() & 0xFFu));
}

u32 ioapic_probe_gsi(void) { return g_probe_gsi; }

/* Same entry, trigger mode swapped. ISA lines are documented as edge-triggered,
 * but a chipset that drives them as levels will never produce a second edge —
 * and the first one happened before the entry was armed. This distinguishes the
 * two without guessing. */
void ioapic_probe_begin_trig(u8 irq, u8 vector, bool level) {
    ioapic_probe_begin(irq, vector);
    if (!g_ioapic) return;
    u32 r = 0x10u + g_probe_gsi * 2u;
    u32 lo = ioapic_read(r);
    if (level) lo |= (1u << 15); else lo &= ~(1u << 15);
    ioapic_write(r, lo);
}

u32 ioapic_probe_count(void) { return g_probe_hits; }

/* Self-IPI: exercises LAPIC delivery → IDT gate → handler → EOI without the
 * chipset in the path. If this counts and the IO-APIC test does not, the fault
 * is upstream of the LAPIC, not in the interrupt plumbing. */
u32 ioapic_probe_self_ipi(u8 vector) {
    if (!apic_active()) return 0xFFFFFFFFu;
    g_probe_hits = 0;
    idt_register_handler(vector, irq_probe_handler);
    apic_send_ipi(lapic_id_value(), vector);
    for (volatile u32 i = 0; i < 2000000; i++) __asm__ volatile ("pause");
    return g_probe_hits;
}

void ioapic_probe_end(u8 irq) {
    (void)irq;
    if (!g_ioapic) return;
    u32 reg_lo = 0x10u + g_probe_gsi * 2u;
    ioapic_write(reg_lo, ioapic_read(reg_lo) | 0x10000u);   /* mask again */
}

/* One line per entry that is armed, plus a summary. Masked-and-vector-0 pins are
 * the untouched defaults and would bury the two lines that matter. */
void ioapic_dump(void) {
    if (!g_ioapic) { kprintf("[IRQ] no IO-APIC mapped\n"); return; }
    if (!g_lapic)  { kprintf("[IRQ] no LAPIC mapped\n");  return; }

    u32 max = ioapic_max_redir();
    kprintf("[IRQ] IO-APIC id=%u ver=%u pins=%u | LAPIC id=%u tpr=0x%x svr=0x%x\n",
            ioapic_id(), ioapic_version(), max + 1,
            lapic_id_value(), lapic_tpr(), lapic_svr());
    kprintf("[IRQ] in-service(32-63)=0x%x pending(32-63)=0x%x\n",
            lapic_isr_hi(), lapic_irr_hi());

    u32 armed = 0;
    for (u32 i = 0; i <= max; i++) {
        u32 lo = ioapic_redir_lo((u8)i);
        u32 hi = ioapic_redir_hi((u8)i);
        u8  vec = (u8)(lo & 0xFF);
        bool masked = (lo & 0x10000u) != 0;
        if (masked && vec == 0) continue;      /* untouched default */

        kprintf("[IRQ] pin %u -> vec 0x%x %s delmod=%u destmode=%u pol=%u trig=%u dest=%u ds=%u\n",
                i, vec, masked ? "MASKED" : "ARMED",
                (lo >> 8) & 0x7, (lo >> 11) & 0x1,
                (lo >> 13) & 0x1, (lo >> 15) & 0x1, (hi >> 24) & 0xFF,
                (lo >> 12) & 0x1);   /* ds = delivery status: 1 means the
                                      * IO-APIC is holding a delivery the
                                      * destination never accepted */
        if (!masked) armed++;
    }
    kprintf("[IRQ] %u armed pin(s); ISA IRQ0=PIT IRQ1=keyboard IRQ2=cascade IRQ12=mouse\n", armed);

    const acpi_info_t *a = acpi_get();
    for (u32 i = 0; i < a->iso_count; i++) {
        kprintf("[IRQ] override: ISA IRQ%u -> GSI %u flags=0x%x (pol=%u trig=%u)\n",
                a->isos[i].source, a->isos[i].gsi, a->isos[i].flags,
                a->isos[i].flags & 0x3, (a->isos[i].flags >> 2) & 0x3);
    }
    kprintf("[IRQ] probe counter=%u (last ioapic_probe_begin window)\n", g_probe_hits);
}
