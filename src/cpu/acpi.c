/* YamKernel — ACPI: parse RSDP/XSDT/RSDT and MADT */
#include "acpi.h"
#include "../mem/vmm.h"
#include "../lib/kprintf.h"
#include "../lib/string.h"

typedef struct PACKED {
    char sig[8]; u8 csum; char oem[6]; u8 rev;
    u32 rsdt_addr;
    u32 length; u64 xsdt_addr; u8 ext_csum; u8 reserved[3];
} rsdp_t;

typedef struct PACKED {
    char sig[4]; u32 length; u8 rev; u8 csum;
    char oem[6]; char oem_table[8]; u32 oem_rev;
    u32 creator_id; u32 creator_rev;
} sdt_hdr_t;

typedef struct PACKED {
    sdt_hdr_t hdr;
    u32 lapic_addr;
    u32 flags;
    u8  entries[];
} madt_t;

typedef struct PACKED {
    sdt_hdr_t hdr;
    u32 event_timer_block_id;
    u8  address_space_id;
    u8  register_bit_width;
    u8  register_bit_offset;
    u8  access_size;
    u64 address;
    u8  hpet_number;
    u16 minimum_tick;
    u8  page_protection;
} hpet_t;

static acpi_info_t g_info;
static u64 g_hhdm = 0;

/* Limine's HHDM may not cover low/reserved phys regions where ACPI tables
 * live (e.g. 0xf0000-0x100000). Force-map a small range on demand. */
static void map_range(u64 phys, u64 bytes) {
    u64 start = phys & ~0xFFFULL;
    u64 end   = (phys + bytes + 0xFFF) & ~0xFFFULL;
    for (u64 p = start; p < end; p += 0x1000)
        vmm_map_page(vmm_get_kernel_pml4(), p + g_hhdm, p,
                     VMM_FLAG_PRESENT | VMM_FLAG_WRITE);
}
static void *p2v(u64 phys) { map_range(phys, 0x1000); return (void *)(phys + g_hhdm); }

static void parse_madt(madt_t *m) {
    g_info.lapic_addr = m->lapic_addr;
    u8 *p = m->entries;
    u8 *end = (u8 *)m + m->hdr.length;
    while (p < end) {
        u8 type = p[0], len = p[1];
        if (len == 0) break;
        switch (type) {
        case 0: {  /* Processor Local APIC */
            if (g_info.cpu_count < ACPI_MAX_CPUS) {
                acpi_cpu_t *c = &g_info.cpus[g_info.cpu_count++];
                c->acpi_id = p[2]; c->apic_id = p[3];
                c->flags = *(u32 *)&p[4];
                c->is_x2apic = false;
            }
            break;
        }
        case 1: {  /* IO APIC */
            if (g_info.ioapic_count < ACPI_MAX_IOAPICS) {
                acpi_ioapic_t *io = &g_info.ioapics[g_info.ioapic_count++];
                io->id = p[2]; io->mmio_addr = *(u32 *)&p[4];
                io->gsi_base = *(u32 *)&p[8];
            }
            break;
        }
        case 2: {  /* Interrupt Source Override */
            if (g_info.iso_count < ACPI_MAX_ISOS) {
                acpi_iso_t *s = &g_info.isos[g_info.iso_count++];
                s->bus    = p[2];
                s->source = p[3];
                s->gsi    = *(u32 *)&p[4];
                s->flags  = *(u16 *)&p[8];
            }
            break;
        }
        case 5:    /* Local APIC Address Override */
            g_info.lapic_addr = *(u64 *)&p[4];
            break;
        case 9: {  /* Processor Local x2APIC */
            if (len >= 16 && g_info.cpu_count < ACPI_MAX_CPUS) {
                u32 x2_id = *(u32 *)&p[4];
                u32 fl = *(u32 *)&p[8];
                u32 uid = *(u32 *)&p[12];
                if (x2_id != 0xFFFFFFFFu && (fl & 1u)) {
                    acpi_cpu_t *c = &g_info.cpus[g_info.cpu_count++];
                    c->apic_id = x2_id;
                    c->flags = fl;
                    c->acpi_id = uid;
                    c->is_x2apic = true;
                }
            }
            break;
        }
        }
        p += len;
    }
}

const acpi_iso_t *acpi_iso_for(u8 isa_irq) {
    for (u32 i = 0; i < g_info.iso_count; i++) {
        if (g_info.isos[i].bus == 0 && g_info.isos[i].source == isa_irq)
            return &g_info.isos[i];
    }
    return NULL;
}

static void parse_hpet(hpet_t *h) {
    g_info.hpet_addr = h->address;
}

/* FADT ("FACP"). Read the fields by offset rather than through a struct: the
 * table grew across ACPI revisions and a mis-packed struct would silently read
 * the wrong register. Layout from the ACPI 1.0 base table (fixed ever since):
 *   44 INT_MODEL(1) 45 reserved(1) 46 SCI_INT(2) 48 SMI_CMD(4)
 *   52 ACPI_ENABLE(1) 53 ACPI_DISABLE(1) 54 S4BIOS_REQ(1) 55 PSTATE_CNT(1)
 *   56 PM1a_EVT_BLK 60 PM1b_EVT_BLK 64 PM1a_CNT_BLK 68 PM1b_CNT_BLK
 *   72 PM2_CNT_BLK 76 PM_TMR_BLK 80 GPE0_BLK 84 GPE1_BLK
 *   88 PM1_EVT_LEN(1) 89 PM1_CNT_LEN(1)
 * Getting this wrong is not subtle at runtime: reading 56 instead of 64 yields
 * PM1a_EVT_BLK, and reading the length at 81 yields garbage. */
#define FADT_OFF_PM1A_CNT_BLK 64
#define FADT_OFF_PM1B_CNT_BLK 68
#define FADT_OFF_PM_TMR_BLK   76
#define FADT_OFF_PM1_CNT_LEN  89
#define FADT_OFF_FLAGS        112

static void parse_fadt(sdt_hdr_t *t) {
    const u8 *b = (const u8 *)t;
    if (t->length < 90) return;
    g_info.pm1a_cnt_blk = *(const u32 *)(const void *)(b + FADT_OFF_PM1A_CNT_BLK);
    g_info.pm1b_cnt_blk = *(const u32 *)(const void *)(b + FADT_OFF_PM1B_CNT_BLK);
    g_info.pm_tmr_blk   = *(const u32 *)(const void *)(b + FADT_OFF_PM_TMR_BLK);
    g_info.pm1_cnt_len  = b[FADT_OFF_PM1_CNT_LEN];
    if (t->length >= 116) {
        u32 flags = *(const u32 *)(const void *)(b + FADT_OFF_FLAGS);
        g_info.pm_tmr_32bit = ((flags >> 8) & 1u) != 0;
    }
    g_info.has_fadt     = true;
}

static void parse_mcfg(sdt_hdr_t *t) {
    /* MCFG: 36-byte sdt_hdr_t + 8-byte reserved + array of 16-byte allocation entries. */
    if (!t || t->length < 44) return;
    const u8 *b = (const u8 *)t;
    u32 avail = t->length - 44;
    u32 count = avail / 16u;
    for (u32 i = 0; i < count && g_info.mcfg_count < ACPI_MAX_MCFG_ALLOCS; i++) {
        const u8 *e = b + 44 + (i * 16u);
        acpi_mcfg_alloc_t *m = &g_info.mcfg[g_info.mcfg_count++];
        m->base_addr     = *(const u64 *)(const void *)(e + 0);
        m->segment_group = *(const u16 *)(const void *)(e + 8);
        m->start_bus     = e[10];
        m->end_bus       = e[11];
    }
}

static void parse_dmar(sdt_hdr_t *t) {
    /* DMAR: 36B sdt_hdr_t + haw(1) + flags(1) + reserved(10) = 48B */
    if (!t || t->length < 48) return;
    const u8 *b = (const u8 *)t;
    g_info.dmar_haw   = b[36];
    g_info.dmar_flags = b[37];
    u32 off = 48;
    while (off + 4 <= t->length) {
        u16 type = *(const u16 *)(const void *)(b + off);
        u16 len  = *(const u16 *)(const void *)(b + off + 2);
        if (len < 4 || off + len > t->length) break;
        if (type == 0 && len >= 16 && g_info.dmar_count < ACPI_MAX_DMAR_UNITS) {
            acpi_dmar_unit_t *u = &g_info.dmar[g_info.dmar_count++];
            u->flags         = b[off + 4];
            u->segment_group = *(const u16 *)(const void *)(b + off + 6);
            u->base_addr     = *(const u64 *)(const void *)(b + off + 8);
        }
        off += len;
    }
}

static void parse_ivrs(sdt_hdr_t *t) {
    /* IVRS: 36B sdt_hdr_t + IVinfo(4) + reserved(8) = 48B */
    if (!t || t->length < 48) return;
    const u8 *b = (const u8 *)t;
    u32 off = 48;
    while (off + 4 <= t->length) {
        u8  type = b[off];
        u16 len  = *(const u16 *)(const void *)(b + off + 2);
        if (len < 4 || off + len > t->length) break;
        if ((type == 0x10 || type == 0x11 || type == 0x40) && len >= 16) {
            g_info.has_ivrs = true;
            g_info.ivrs_base_addr = *(const u64 *)(const void *)(b + off + 8);
            break;
        }
        off += len;
    }
}

void acpi_init(void *rsdp_addr, u64 hhdm_offset) {
    g_hhdm = hhdm_offset;
    if (!rsdp_addr) { kprintf_color(0xFFFF3333, "[ACPI] No RSDP\n"); return; }

    /* Limine base revision 3 returns a physical address; if it looks like a
     * low phys addr (top bits clear), HHDM-translate (and map) it. */
    u64 raw = (u64)rsdp_addr;
    if (raw < g_hhdm) raw = (u64)p2v(raw);
    rsdp_t *r = (rsdp_t *)raw;
    sdt_hdr_t *root;
    bool xsdt = (r->rev >= 2 && r->xsdt_addr);
    root = (sdt_hdr_t *)p2v(xsdt ? r->xsdt_addr : (u64)r->rsdt_addr);

    /* Ensure the whole root table is mapped (it may span pages). */
    map_range((u64)root - g_hhdm, root->length);
    u32 entries = (root->length - sizeof(sdt_hdr_t)) / (xsdt ? 8 : 4);
    u8 *base = (u8 *)root + sizeof(sdt_hdr_t);

    for (u32 i = 0; i < entries; i++) {
        u64 phys = xsdt ? ((u64 *)base)[i] : (u64)((u32 *)base)[i];
        sdt_hdr_t *t = (sdt_hdr_t *)p2v(phys);
        map_range(phys, t->length);
        if (memcmp(t->sig, "APIC", 4) == 0) parse_madt((madt_t *)t);
        if (memcmp(t->sig, "HPET", 4) == 0) parse_hpet((hpet_t *)t);
        if (memcmp(t->sig, "FACP", 4) == 0) parse_fadt(t);
        if (memcmp(t->sig, "MCFG", 4) == 0) parse_mcfg(t);
        if (memcmp(t->sig, "DMAR", 4) == 0) parse_dmar(t);
        if (memcmp(t->sig, "IVRS", 4) == 0) parse_ivrs(t);
    }

    kprintf_color(0xFF00FF88,
        "[ACPI] %s rev=%u  CPUs=%u  IOAPICs=%u  LAPIC=0x%lx HPET=0x%lx MCFG=%u\n",
        xsdt ? "XSDT" : "RSDT", r->rev,
        g_info.cpu_count, g_info.ioapic_count, g_info.lapic_addr, g_info.hpet_addr,
        g_info.mcfg_count);
    if (g_info.has_fadt) {
        kprintf_color(0xFF00FF88,
            "[ACPI] FADT PM1a_CNT=0x%x PM1b_CNT=0x%x len=%u (S5 via PM1 control)\n",
            g_info.pm1a_cnt_blk, g_info.pm1b_cnt_blk, (u32)g_info.pm1_cnt_len);
    } else {
        kprintf_color(0xFFFFAA33, "[ACPI] no FADT: poweroff must fall back to fixed ports\n");
    }
}

const acpi_info_t *acpi_get(void) { return &g_info; }

/* ---- S5 (soft off) ------------------------------------------------------ */

/* The sleep type for S5 lives in the DSDT's _S5 object, which needs an AML
 * interpreter to read. Without one, try the two values actually in use:
 * 0 on QEMU/Bochs/VMware, 5 on VirtualBox and most real firmware. Writing
 * SLP_EN with a type the platform does not implement is ignored by the
 * hardware, so the wrong guess costs one no-op write, not a bad state. */
bool acpi_poweroff(void) {
    static const u16 slp_typa[] = { 0, 5 };
    u8 len;
    u32 i;

    if (!g_info.has_fadt || !g_info.pm1a_cnt_blk) return false;

    len = g_info.pm1_cnt_len ? g_info.pm1_cnt_len : 2;

    for (i = 0; i < sizeof(slp_typa) / sizeof(slp_typa[0]); i++) {
        u32 v = ((u32)slp_typa[i] << 10) | (1u << 13);   /* SLP_TYPa | SLP_EN */

        if (len == 4) outl((u16)g_info.pm1a_cnt_blk, v);
        else          outw((u16)g_info.pm1a_cnt_blk, (u16)v);

        if (g_info.pm1b_cnt_blk) {
            if (len == 4) outl((u16)g_info.pm1b_cnt_blk, v);
            else          outw((u16)g_info.pm1b_cnt_blk, (u16)v);
        }

        /* Still executing after a settle delay means the platform ignored it. */
        for (volatile u32 d = 0; d < 4000000; d++) __asm__ volatile ("pause");
    }

    return false;
}
