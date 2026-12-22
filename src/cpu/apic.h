/* YamKernel — Local APIC + APIC timer + IO-APIC */
#ifndef _CPU_APIC_H
#define _CPU_APIC_H

#include <nexus/types.h>

#define APIC_VEC_SPURIOUS  0xFF
#define APIC_VEC_TIMER     0x20   /* same as legacy IRQ0 vector */
#define APIC_VEC_MSI_BASE  0x30   /* 48..127 reserved for MSI / MSI-X */
#define APIC_VEC_MSI_END   0x7F
#define APIC_VEC_TLB       0xF0
#define APIC_VEC_RESCHED   0xF1

u8   apic_alloc_msi_vector(void);
u64  apic_msi_address(u32 dest_lapic_id);
u32  apic_msi_data(u8 vector);

void  apic_init(u64 hhdm);            /* call after acpi_init */
void  apic_init_local(void);          /* call on every CPU */
void  apic_eoi(void);
bool  apic_active(void);
bool  apic_is_x2apic(void);
void  apic_timer_start(u32 hz);       /* tickless-capable one-shot / NO_HZ timer */
void  apic_timer_start_ap(u32 hz);    /* arm AP LAPIC timer using BSP calibration */
void  apic_timer_on_irq(u32 cpu_id);
void  apic_timer_rearm_active(u32 cpu_id);
void  apic_timer_ensure_active(u32 cpu_id);
void  apic_nohz_enter_idle(u32 cpu_id, u64 horizon_ns);
void  apic_nohz_exit_idle(u32 cpu_id, bool has_work);
void  apic_nohz_record_halt(u32 cpu_id);
bool  apic_cpu_in_nohz(u32 cpu_id);
bool  apic_nohz_enabled(void);
u64   apic_calc_monotonic_ticks(void);
const char *apic_timer_mode_name(void);

typedef struct {
    bool nohz_enabled;
    bool tsc_deadline;
    u32  tick_hz;
    u64  total_timer_irqs;
    u64  total_cstate_halts;
    u64  total_nohz_idle_entries;
    u64  total_suppressed_ticks;
    u64  per_cpu_timer_irqs[16];
    u64  per_cpu_halts[16];
    u64  per_cpu_suppressed[16];
} apic_timer_stats_t;

void  apic_timer_get_stats(apic_timer_stats_t *out);
void  apic_send_ipi(u32 apic_id, u8 vector);
void  apic_broadcast_ipi(u8 vector, bool include_self);
void  apic_broadcast_tlb_shootdown(u64 virt, bool flush_all);
void  apic_handle_tlb_shootdown(void);
void  apic_handle_resched(void);

void  ioapic_init(u64 hhdm);
void  ioapic_set_irq(u8 irq, u8 vector, u8 lapic_id);  /* raw pin, no override lookup */
/* ISA IRQ → vector, resolving the MADT Interrupt Source Override. Use this for
 * anything with a legacy IRQ number; ioapic_set_irq takes a pin number. */
void  ioapic_set_isa_irq(u8 isa_irq, u8 vector, u8 lapic_id);
/* The pin an ISA IRQ actually lands on, after the MADT override table. */
u32   ioapic_gsi_for_isa(u8 isa_irq);
/* True when that pin has an armed entry with a non-zero vector. */
bool  ioapic_isa_irq_routed(u8 isa_irq);

/* Routing introspection — see apic.c for why this exists. */
bool  ioapic_ready(void);
u32   ioapic_id(void);
u32   ioapic_version(void);
u32   ioapic_max_redir(void);
u32   ioapic_redir_lo(u8 irq);
u32   ioapic_redir_hi(u8 irq);
u32   lapic_id_value(void);
u32   lapic_tpr(void);
u32   lapic_svr(void);
u32   lapic_isr_hi(void);
u32   lapic_irr_hi(void);
void  ioapic_dump(void);

/* Live delivery test: arm `irq` on `vector`, count what arrives, then disarm.
 * Caller does the waiting (it owns the clock), so this stays free of timers. */
void  ioapic_probe_begin(u8 irq, u8 vector);
void  ioapic_probe_begin_trig(u8 irq, u8 vector, bool level);
u32   ioapic_probe_count(void);
u32   ioapic_probe_gsi(void);
void  ioapic_probe_end(u8 irq);
u32   ioapic_probe_self_ipi(u8 vector);

#endif
