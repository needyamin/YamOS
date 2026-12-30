/* ============================================================================
 * YamKernel — Hardware Watchdog Subsystem
 * Backends (priority order):
 *   1. Intel i6300esb (PCI 8086:25AB — QEMU `-device i6300esb`)
 *   2. IPMI Hardware Watchdog (via ipmi_kcs_cmd)
 *   3. Intel iTCO_wdt (ICH9/PCH LPC bridge PMBASE + 0x60)
 *   4. AMD SP5100/FCH WDT (PCI 1022:790B / 1002:4385, MMIO 0xFEB00000)
 * ============================================================================ */
#include "wdt.h"
#include "../bus/pci.h"
#include "../bmc/ipmi.h"
#include "../../lib/kprintf.h"
#include "../../lib/spinlock.h"
#include "../../lib/string.h"
#include "../../mem/vmm.h"

typedef enum {
    WDT_NONE = 0,
    WDT_I6300ESB,
    WDT_IPMI,
    WDT_ITCO,
    WDT_SP5100,
} wdt_backend_t;

/* i6300esb PCI config / MMIO */
#define ESB_CFG_CONFIG     0x60u
#define ESB_CFG_LOCK       0x68u
#define ESB_TIMER1_REG     0x00u
#define ESB_TIMER2_REG     0x04u
#define ESB_RELOAD_REG     0x0Cu
#define ESB_LOCK_ENABLE    (1u << 1)
#define ESB_RELOAD_FLAG    (1u << 8)

/* iTCO IO registers (PMBASE + 0x60) */
#define ITCO_RLD           0x00u
#define ITCO_TCO1_CNT      0x08u
#define ITCO_TMR           0x12u

static wdt_backend_t g_backend;
static wdt_info_t    g_info;
static bool          g_autopet = false;
static pci_device_t *g_pci;
static volatile u8  *g_mmio;
static u16           g_io_base;
static spinlock_t    g_wdt_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_NIC, "wdt");

static inline void wdt_outw(u16 port, u16 v) {
    __asm__ volatile("outw %0, %1" :: "a"(v), "Nd"(port));
}
static inline u16 wdt_inw(u16 port) {
    u16 v;
    __asm__ volatile("inw %1, %0" : "=a"(v) : "Nd"(port));
    return v;
}

static void esb_unlock(void) {
    *(volatile u16 *)(g_mmio + ESB_RELOAD_REG) = 0x80u;
    *(volatile u16 *)(g_mmio + ESB_RELOAD_REG) = 0x86u;
}

void wdt_init(void) {
    memset(&g_info, 0, sizeof(g_info));
    g_backend = WDT_NONE;
    g_pci = NULL;
    g_mmio = NULL;
    g_io_base = 0;

    /* 1. Intel i6300esb (8086:25AB) */
    pci_device_t *esb = pci_get_device(0x8086, 0x25AB);
    if (esb) {
        pci_bar_t bar0;
        if (pci_read_bar(esb, 0, &bar0) && bar0.type != PCI_BAR_IO && bar0.base) {
            pci_enable_mmio(esb);
            g_mmio = (volatile u8 *)vmm_iomap(bar0.base, 0x1000u);
            if (g_mmio) {
                g_pci = esb;
                g_backend = WDT_I6300ESB;
                g_info.present = true;
                strncpy(g_info.backend, "i6300esb", sizeof(g_info.backend) - 1);
                /* Ensure watchdog starts disarmed until explicitly armed */
                pci_write_8((u8)esb->bus, (u8)esb->slot, (u8)esb->func, ESB_CFG_LOCK, 0x00u);
                kprintf("[WDT] i6300esb ready mmio=0x%lx\n", (unsigned long)bar0.base);
                return;
            }
        }
    }

    /* 2. IPMI hardware watchdog */
    if (ipmi_is_ready()) {
        g_backend = WDT_IPMI;
        g_info.present = true;
        strncpy(g_info.backend, "ipmi-wdt", sizeof(g_info.backend) - 1);
        kprintf("[WDT] ipmi-wdt ready\n");
        return;
    }

    /* 3. Intel iTCO_wdt on LPC bridge (ICH9/PCH) */
    for (u32 i = 0; i < pci_device_count(); i++) {
        pci_device_t *d = pci_device_at(i);
        if (!d || d->vendor_id != 0x8086 || d->class_id != 0x06 || d->subclass_id != 0x01) continue;
        u32 pmbase = pci_read_32((u8)d->bus, (u8)d->slot, (u8)d->func, 0x40u) & 0xFF80u;
        if (pmbase != 0) {
            g_pci = d;
            g_io_base = (u16)(pmbase + 0x60u);
            g_backend = WDT_ITCO;
            g_info.present = true;
            strncpy(g_info.backend, "iTCO_wdt", sizeof(g_info.backend) - 1);
            /* Halt TCO timer until armed */
            wdt_outw((u16)(g_io_base + ITCO_TCO1_CNT),
                     (u16)(wdt_inw((u16)(g_io_base + ITCO_TCO1_CNT)) | (1u << 11)));
            kprintf("[WDT] iTCO_wdt ready io=0x%x\n", g_io_base);
            return;
        }
    }

    /* 4. AMD SP5100/FCH WDT */
    pci_device_t *amd = pci_get_device(0x1022, 0x790B);
    if (!amd) amd = pci_get_device(0x1002, 0x4385);
    if (amd) {
        g_mmio = (volatile u8 *)vmm_iomap(0xFEB00000ULL, 0x1000u);
        if (g_mmio) {
            g_pci = amd;
            g_backend = WDT_SP5100;
            g_info.present = true;
            strncpy(g_info.backend, "sp5100_tco", sizeof(g_info.backend) - 1);
            kprintf("[WDT] sp5100_tco ready mmio=0xfeb00000\n");
            return;
        }
    }

    kprintf("[WDT] no hardware watchdog detected\n");
}

bool wdt_is_ready(void) { return g_info.present; }

int wdt_arm(u32 timeout_sec) {
    if (!g_info.present) return -1;
    if (timeout_sec < 2u) timeout_sec = 2u;
    if (timeout_sec > 600u) timeout_sec = 600u;

    u64 flags = spin_lock_irqsave(&g_wdt_lock);
    int rc = -1;
    if (g_backend == WDT_I6300ESB && g_mmio && g_pci) {
        /* Linux i6300esb formula: shift timeout_sec left by 9 so each stage
         * holds 512 * timeout_sec ticks at ~1 kHz (2 stages = ~timeout_sec). */
        u32 preload = timeout_sec << 9;
        if (preload > 0xFFFFFu) preload = 0xFFFFFu;
        /* True 16-bit config write (0x60): 1 kHz clock, IRQ disabled, reboot enabled. */
        pci_write_16((u8)g_pci->bus, (u8)g_pci->slot, (u8)g_pci->func, ESB_CFG_CONFIG, 0x0003u);
        /* True 8-bit lock write (0x68): disable while programming timers. */
        pci_write_8((u8)g_pci->bus, (u8)g_pci->slot, (u8)g_pci->func, ESB_CFG_LOCK, 0x00u);
        esb_unlock();
        *(volatile u32 *)(g_mmio + ESB_TIMER1_REG) = preload;
        esb_unlock();
        *(volatile u32 *)(g_mmio + ESB_TIMER2_REG) = preload;
        esb_unlock();
        *(volatile u16 *)(g_mmio + ESB_RELOAD_REG) = (u16)ESB_RELOAD_FLAG;
        /* True 8-bit lock write (0x68): enable watchdog in reset mode (bit 1). */
        pci_write_8((u8)g_pci->bus, (u8)g_pci->slot, (u8)g_pci->func, ESB_CFG_LOCK, (u8)ESB_LOCK_ENABLE);
        /* Trigger timer load after enable */
        esb_unlock();
        *(volatile u16 *)(g_mmio + ESB_RELOAD_REG) = (u16)ESB_RELOAD_FLAG;
        rc = 0;
    } else if (g_backend == WDT_IPMI) {
        rc = ipmi_wdt_set((u16)(timeout_sec * 10u), 0x01u /* hard reset */);
        if (rc == 0) (void)ipmi_wdt_reset();
    } else if (g_backend == WDT_ITCO && g_io_base) {
        u16 ticks = (u16)((timeout_sec * 10u) / 6u);
        if (ticks < 4u) ticks = 4u;
        wdt_outw((u16)(g_io_base + ITCO_TMR), ticks);
        wdt_outw((u16)(g_io_base + ITCO_RLD), 1u);
        wdt_outw((u16)(g_io_base + ITCO_TCO1_CNT),
                 (u16)(wdt_inw((u16)(g_io_base + ITCO_TCO1_CNT)) & ~(1u << 11)));
        rc = 0;
    } else if (g_backend == WDT_SP5100 && g_mmio) {
        *(volatile u32 *)(g_mmio + 0x04u) = timeout_sec;
        *(volatile u32 *)(g_mmio + 0x00u) = 0x81u; /* enable + trigger */
        rc = 0;
    }
    if (rc == 0) {
        g_info.armed = true;
        g_info.timeout_sec = timeout_sec;
        /* Explicit arming transfers petting ownership to the caller so a
         * userspace hang or WDT probe triggers a real hardware reset. */
        g_autopet = false;
        if (g_backend == WDT_I6300ESB && g_mmio && g_pci) {
            kprintf("[WDT] armed %s timeout=%us cfg=0x%x lock=0x%x\n",
                    g_info.backend, timeout_sec,
                    pci_read_16((u8)g_pci->bus, (u8)g_pci->slot, (u8)g_pci->func, ESB_CFG_CONFIG),
                    pci_read_8((u8)g_pci->bus, (u8)g_pci->slot, (u8)g_pci->func, ESB_CFG_LOCK));
        } else {
            kprintf("[WDT] armed %s timeout=%us\n", g_info.backend, timeout_sec);
        }
    }
    spin_unlock_irqrestore(&g_wdt_lock, flags);
    return rc;
}

int wdt_pet(void) {
    if (!g_info.present || !g_info.armed) return -1;
    u64 flags = spin_lock_irqsave(&g_wdt_lock);
    int rc = -1;
    if (g_backend == WDT_I6300ESB && g_mmio) {
        esb_unlock();
        *(volatile u16 *)(g_mmio + ESB_RELOAD_REG) = (u16)ESB_RELOAD_FLAG;
        rc = 0;
    } else if (g_backend == WDT_IPMI) {
        rc = ipmi_wdt_reset();
    } else if (g_backend == WDT_ITCO && g_io_base) {
        wdt_outw((u16)(g_io_base + ITCO_RLD), 1u);
        rc = 0;
    } else if (g_backend == WDT_SP5100 && g_mmio) {
        *(volatile u32 *)(g_mmio + 0x00u) |= (1u << 7);
        rc = 0;
    }
    if (rc == 0) g_info.pets++;
    spin_unlock_irqrestore(&g_wdt_lock, flags);
    return rc;
}

int wdt_disarm(void) {
    if (!g_info.present) return -1;
    u64 flags = spin_lock_irqsave(&g_wdt_lock);
    int rc = -1;
    if (g_backend == WDT_I6300ESB && g_pci) {
        pci_write_8((u8)g_pci->bus, (u8)g_pci->slot, (u8)g_pci->func, ESB_CFG_LOCK, 0x00u);
        rc = 0;
    } else if (g_backend == WDT_IPMI) {
        rc = ipmi_wdt_stop();
    } else if (g_backend == WDT_ITCO && g_io_base) {
        wdt_outw((u16)(g_io_base + ITCO_TCO1_CNT),
                 (u16)(wdt_inw((u16)(g_io_base + ITCO_TCO1_CNT)) | (1u << 11)));
        rc = 0;
    } else if (g_backend == WDT_SP5100 && g_mmio) {
        *(volatile u32 *)(g_mmio + 0x00u) = 0x00u;
        rc = 0;
    }
    if (rc == 0) {
        g_info.armed = false;
        g_autopet = false;
    }
    spin_unlock_irqrestore(&g_wdt_lock, flags);
    return rc;
}

bool wdt_autopet_enabled(void) {
    return __atomic_load_n(&g_autopet, __ATOMIC_ACQUIRE);
}

void wdt_set_autopet(bool on) {
    __atomic_store_n(&g_autopet, on, __ATOMIC_RELEASE);
}

void wdt_get_info(wdt_info_t *out) {
    if (out) *out = g_info;
}
