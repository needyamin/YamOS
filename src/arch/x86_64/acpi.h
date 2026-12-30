/* YamKernel — ACPI table parser (RSDP/XSDT/MADT) */
#ifndef _CPU_ACPI_H
#define _CPU_ACPI_H

#include <nexus/types.h>

#define ACPI_MAX_CPUS        1024
#define ACPI_MAX_IOAPICS     8
#define ACPI_MAX_ISOS        16
#define ACPI_MAX_MCFG_ALLOCS 8
#define ACPI_MAX_DMAR_UNITS  8
#define ACPI_MAX_THERMAL     8
#define ACPI_MAX_FANS        8
#define ACPI_MAX_BATTERY     4
#define ACPI_MAX_SSDTS       16
#define ACPI_MAX_NUMA        64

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
    bool          has_tpm2;
    u64           tpm2_base;
    u32           tpm2_start_method; /* 6 = MMIO/TIS, 7 = CRB */
    /* Phase 8 t5: DSDT/SSDT tables, PM1 event block, GPE0 block */
    u64           dsdt_phys;
    u64           dsdt_len;
    u32           ssdt_count;
    u64           ssdt_phys[ACPI_MAX_SSDTS];
    u64           ssdt_len[ACPI_MAX_SSDTS];
    u32           sci_int;
    u32           pm1a_evt_blk;
    u32           pm1b_evt_blk;
    u32           pm1_evt_len;
    u32           gpe0_blk;
    u32           gpe1_blk;
    u8            gpe0_len;
    u8            gpe1_len;
    u32           dsdt_count;
    /* Phase 9 t6: NUMA topology (ACPI SRAT + SLIT) */
    u32           numa_node_count;
    bool          numa_srat_present;
    bool          numa_slit_present;
    u8            numa_dist[ACPI_MAX_NUMA][ACPI_MAX_NUMA];
    u32           numa_mem_ranges[ACPI_MAX_NUMA];
    u64           numa_mem_base[ACPI_MAX_NUMA][4];
    u64           numa_mem_len[ACPI_MAX_NUMA][4];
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

/* ---- Phase 8 t5: bounded AML evaluation, thermal zones, battery, power button ---- */
typedef struct {
    u32 index;
    u32 kind;          /* 1 = thermal zone, 2 = battery */
    u32 state;         /* battery: 0 unknown, 1 charging, 2 discharging, 3 full */
    u32 present;
    i32 temp_mc;       /* millidegrees C */
    i32 critical_mc;
    u32 rate_mw;
    u32 capacity_mah;
    u32 voltage_mv;
    u32 percent;
    char name[16];
} acpi_sensor_t;

typedef struct {
    u32 thermal_count;
    u32 battery_count;
    u32 power_button_pending;
    u32 power_events;
    u32 has_fadt;
    u32 has_ec;
    u32 aml_tables;
    u32 aml_ops;
    u32 power_button_gpe;
    u32 _pad;
    u64 pm1a_evt_blk;
    u64 aml_steps_max;
} acpi_power_info_t;

void acpi_power_init(void);
void acpi_get_power_info(acpi_power_info_t *out);
int  acpi_thermal_count(void);
int  acpi_battery_count(void);
bool acpi_get_thermal(u32 index, acpi_sensor_t *out);
bool acpi_get_battery(u32 index, acpi_sensor_t *out);
bool acpi_power_button_pending(void);
void acpi_power_button_clear(void);
void acpi_power_poll(void);
bool acpi_aml_self_test(void);
void *acpi_map_phys(u64 phys, u64 len);

typedef struct {
    u32  index;
    bool present;
    u32  rpm;
    u32  state;
    char name[16];
} acpi_fan_t;

int  acpi_fan_count(void);
bool acpi_get_fan(u32 index, acpi_fan_t *out);

/* Phase 9 t6: NUMA topology helpers */
u32  acpi_numa_node_for_phys(u64 phys);
int  acpi_numa_selftest(u64 *out_nodes, u64 *out_mem_mb);

#endif
