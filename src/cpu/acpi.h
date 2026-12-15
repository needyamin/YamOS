/* YamKernel — ACPI table parser (RSDP/XSDT/MADT) */
#ifndef _CPU_ACPI_H
#define _CPU_ACPI_H

#include <nexus/types.h>

#define ACPI_MAX_CPUS        256
#define ACPI_MAX_IOAPICS     8
#define ACPI_MAX_ISOS        16
#define ACPI_MAX_MCFG_ALLOCS 8
#define ACPI_MAX_DMAR_UNITS  8

typedef struct {
    u64 base_addr;
    u16 segment_group;
    u8  flags;
} acpi_dmar_unit_t;

typedef struct {
    u64 base_addr;
    u16 segment_group;
    u8  start_bus;
    u8  end_bus;
} acpi_mcfg_alloc_t;

typedef struct {
    u32  apic_id;
    u32  acpi_id;
    u32  flags;          /* bit0 = enabled */
    bool is_x2apic;
} acpi_cpu_t;

typedef struct {
    u8  id;
    u32 mmio_addr;
    u32 gsi_base;
} acpi_ioapic_t;

/* MADT type 2, Interrupt Source Override. Firmware uses these to say "ISA IRQ
 * n is not wired to GSI n": on every PC the PIT's IRQ0 sits on GSI 2, because
 * the 8259 cascade occupies the low pins. Programming the pin a device's IRQ
 * number suggests produces an entry that reads back perfectly and never fires,
 * so these entries are not optional. */
typedef struct {
    u8  bus;            /* 0 = ISA */
    u8  source;         /* ISA IRQ being overridden */
    u32 gsi;            /* IO-APIC pin that actually carries it */
    u16 flags;          /* bits 0-1 polarity (00 conform,01 high,11 low)
                         * bits 2-3 trigger  (00 conform,01 edge,11 level) */
} acpi_iso_t;

typedef struct {
    u64 lapic_addr;
    u64 hpet_addr;
    u32 cpu_count;
    u32 ioapic_count;
    u32 iso_count;
    u32 mcfg_count;
    /* FADT-derived power management registers. Zero when there is no FADT. */
    u32 pm1a_cnt_blk;
    u32 pm1b_cnt_blk;
    u32 pm_tmr_blk;
    u8  pm1_cnt_len;
    bool pm_tmr_32bit;
    bool has_fadt;
    acpi_cpu_t    cpus[ACPI_MAX_CPUS];
    acpi_ioapic_t ioapics[ACPI_MAX_IOAPICS];
    acpi_iso_t    isos[ACPI_MAX_ISOS];
    acpi_mcfg_alloc_t mcfg[ACPI_MAX_MCFG_ALLOCS];
    u32           dmar_count;
    u8            dmar_haw;
    u8            dmar_flags;
    acpi_dmar_unit_t dmar[ACPI_MAX_DMAR_UNITS];
    bool          has_ivrs;
    u64           ivrs_base_addr;
} acpi_info_t;

/* rsdp_addr = pointer from limine RSDP request */
void               acpi_init(void *rsdp_addr, u64 hhdm_offset);
const acpi_info_t *acpi_get(void);

/* The override for an ISA IRQ, or NULL when the firmware did not remap it
 * (which means GSI == IRQ, edge-triggered, active high). */
const acpi_iso_t  *acpi_iso_for(u8 isa_irq);

/* Enter S5 through the FADT's PM1 control register. Returns false if there is
 * no FADT or the machine did not power off; on success it does not return. */
bool               acpi_poweroff(void);

#endif
