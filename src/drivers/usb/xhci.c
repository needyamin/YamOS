/* ============================================================================
 * YamKernel — USB 3.0 xHCI Host Controller Driver
 * ============================================================================
 * Phase 8 t4 implementation:
 *   - Controller reset (USBCMD.HCRST), CONFIG/DCBAAP setup
 *   - Command ring (Enable/Disable Slot, Address Device, Configure Endpoint)
 *   - Event ring with ERST + polling completion (interrupt-free)
 *   - Root port reset/enumeration, control transfers on EP0
 *   - USB Mass Storage BOT (CBW/CSW, SCSI INQUIRY/TEST UNIT READY/
 *     READ CAPACITY(10)/READ(10)/WRITE(10)) -> block device
 *   - USB HID boot keyboard/mouse interrupt IN polling -> evdev + kbd buffer
 *   - Hotplug attach and surprise removal without panics
 * ============================================================================ */
#include "xhci.h"
#include "../block/block.h"
#include "../block/ahci.h"
#include "../bus/pci.h"
#include "../input/evdev.h"
#include "../input/keyboard.h"
#include "../../lib/kprintf.h"
#include "../../lib/spinlock.h"
#include "../../lib/string.h"
#include "../../mem/pmm.h"
#include "../../mem/vmm.h"

#define XHCI_MAX_CTRL        4
#define XHCI_MAX_PORTS       32
#define XHCI_MAX_SLOTS       32
#define XHCI_MAX_DEVS        16
#define XHCI_RING_SIZE       64
#define XHCI_EVT_SIZE        256

#define XHCI_SPIN_EVENT      40000000u
#define XHCI_SPIN_PORT       20000000u

/* Capability register offsets */
#define XHCI_CAP_CAPLENGTH   0x00
#define XHCI_CAP_HCIVERSION  0x02
#define XHCI_CAP_HCSPARAMS1  0x04
#define XHCI_CAP_HCCPARAMS1  0x10
#define XHCI_CAP_DBOFF       0x14
#define XHCI_CAP_RTSOFF      0x18

/* Operational registers (relative to op_base) */
#define XHCI_OP_USBCMD       0x00
#define XHCI_OP_USBSTS       0x04
#define XHCI_OP_PAGESIZE     0x08
#define XHCI_OP_DNCTRL       0x14
#define XHCI_OP_CRCR         0x18
#define XHCI_OP_DCBAAP       0x30
#define XHCI_OP_CONFIG       0x38

#define XHCI_CMD_RS          (1u << 0)
#define XHCI_CMD_HCRST       (1u << 1)
#define XHCI_CMD_INTE        (1u << 2)
#define XHCI_STS_HCH         (1u << 12)
#define XHCI_STS_CNR         (1u << 11)

/* Port register bits */
#define XHCI_PORTSC_CCS      (1u << 0)
#define XHCI_PORTSC_PED      (1u << 1)
#define XHCI_PORTSC_PR       (1u << 4)
#define XHCI_PORTSC_PLS_MASK (0xFu << 5)
#define XHCI_PORTSC_PP       (1u << 9)
#define XHCI_PORTSC_SPEED_MASK (0xFu << 10)
#define XHCI_PORTSC_CSC      (1u << 17)
#define XHCI_PORTSC_PEC      (1u << 18)
#define XHCI_PORTSC_WRC      (1u << 19)
#define XHCI_PORTSC_OCC      (1u << 20)
#define XHCI_PORTSC_CHANGE   (XHCI_PORTSC_CSC | XHCI_PORTSC_PEC | \
                              XHCI_PORTSC_WRC | XHCI_PORTSC_OCC)

/* TRB types */
#define TRB_NORMAL           1u
#define TRB_SETUP            2u
#define TRB_DATA             3u
#define TRB_STATUS           4u
#define TRB_LINK             6u
#define TRB_EVENT_TRANSFER   32u
#define TRB_EVENT_CMD        33u
#define TRB_EVENT_PORT       34u

/* Command TRB types */
#define CMD_ENABLE_SLOT      9u
#define CMD_DISABLE_SLOT     10u
#define CMD_ADDRESS_DEVICE   11u
#define CMD_CONFIGURE_EP     12u
#define CMD_NOOP             23u

#define XHCI_CC_SUCCESS      1u
#define XHCI_CC_SHORT_PKT    13u

#define XHCI_DEV_NONE        0u
#define XHCI_DEV_MSC         1u
#define XHCI_DEV_HID_KBD     2u
#define XHCI_DEV_HID_MOUSE   3u

typedef struct PACKED {
    u32 dw0;
    u32 dw1;
    u32 dw2;
    u32 dw3;
} xhci_trb_t;

typedef struct PACKED {
    u64 rsba;
    u32 erst_size;
    u32 rsvd;
} xhci_erst_entry_t;

typedef struct {
    xhci_trb_t *trbs;
    u64 phys;
    u32 size;
    u32 idx;
    u8  cycle;
} xhci_ring_t;

typedef struct xhci_ctrl xhci_ctrl_t;

typedef struct {
    bool used;
    bool attached;
    bool online;
    u8   ctrl_idx;
    u8   port;
    u8   slot;
    u8   speed;
    u8   kind;
    u8   iface_num;
    u8   ep_in_dci;
    u8   ep_out_dci;
    u16  ep_in_mps;
    u16  ep_out_mps;
    u16  vid;
    u16  pid;
    u16  hid_len;
    u32  sector_size;
    u64  sectors;
    u32  dev_seq;
    bool registered;
    xhci_ctrl_t *ctrl;
    xhci_ring_t ep0;
    xhci_ring_t ep_in;
    xhci_ring_t ep_out;
    u64  buf_phys;
    u8  *buf;
    u64  hid_buf_phys;
    u8  *hid_buf;
    u8   prev_keys[6];
    u8   prev_buttons;
    bool hid_armed;
    u64  io_count;
    u64  errors;
} xhci_dev_t;

struct xhci_ctrl {
    pci_device_t *pci;
    volatile u8  *mmio;
    u8            caplen;
    u16           hciversion;
    u32           max_slots;
    u32           max_ports;
    u32           dboff;
    u32           rtsoff;
    u32           op_base;
    u32           port_base;
    u64           dcbaa_phys;
    u64          *dcbaa;
    xhci_ring_t   cmd;
    xhci_ring_t   evt;
    u64           evt_phys;
    u32           evt_idx;
    u8            evt_cycle;
    u64           erst_phys;
    xhci_erst_entry_t *erst;
    u64           in_ctx_phys;
    u8           *in_ctx;
    u64           out_ctx_phys[XHCI_MAX_SLOTS];
    u8           *out_ctx[XHCI_MAX_SLOTS];
    u8            port_dev[XHCI_MAX_PORTS]; /* dev index + 1, 0 = none */
    xhci_dev_t    devs[XHCI_MAX_DEVS];
    bool          initializing;
    u64           hotplug_events;
    u64           errors;
    spinlock_t    lock;
};

static xhci_ctrl_t g_xhci_ctrls[XHCI_MAX_CTRL];
static u32 g_xhci_ctrl_count;
static u32 g_xhci_dev_seq;
static u64 g_xhci_io_count;
static u64 g_xhci_error_count;
static u64 g_xhci_hotplug_events;

static inline u32 xhci_r32(xhci_ctrl_t *c, u32 off) {
    return *(volatile u32 *)(c->mmio + off);
}

static inline void xhci_w32(xhci_ctrl_t *c, u32 off, u32 val) {
    *(volatile u32 *)(c->mmio + off) = val;
}

static inline void xhci_w64(xhci_ctrl_t *c, u32 off, u64 val) {
    xhci_w32(c, off, (u32)(val & 0xFFFFFFFFu));
    xhci_w32(c, off + 4, (u32)(val >> 32));
}

static inline volatile u32 *xhci_portsc_reg(xhci_ctrl_t *c, u32 port) {
    return (volatile u32 *)(c->mmio + c->port_base + (port - 1u) * 0x10u);
}

static inline u32 xhci_portsc(xhci_ctrl_t *c, u32 port) {
    return *xhci_portsc_reg(c, port);
}

static inline void xhci_portsc_wr(xhci_ctrl_t *c, u32 port, u32 val) {
    *xhci_portsc_reg(c, port) = val;
}

static inline void xhci_doorbell(xhci_ctrl_t *c, u32 target, u32 slot) {
    *(volatile u32 *)(c->mmio + c->dboff + slot * 4u) = target;
}

static void xhci_mfence(void) {
    __asm__ volatile ("mfence" ::: "memory");
}

/* -------------------------------------------------------------------------- */
/* Rings                                                                      */
/* -------------------------------------------------------------------------- */

static bool xhci_ring_alloc(xhci_ctrl_t *c, xhci_ring_t *r, u32 size, u8 cycle) {
    u32 bytes = size * (u32)sizeof(xhci_trb_t);
    u32 pages = (bytes + PAGE_SIZE - 1u) / PAGE_SIZE;
    r->phys = pmm_alloc_pages(pages);
    if (!r->phys) return false;
    r->trbs = (xhci_trb_t *)vmm_phys_to_virt(r->phys);
    memset(r->trbs, 0, (usize)pages * PAGE_SIZE);
    r->size = size;
    r->idx = 0;
    r->cycle = cycle;
    (void)c;
    return true;
}

static void xhci_ring_push(xhci_ring_t *r, xhci_trb_t *t) {
    t->dw3 |= r->cycle;
    r->trbs[r->idx] = *t;
    r->idx++;
    if (r->idx >= r->size - 1u) {
        xhci_trb_t link;
        memset(&link, 0, sizeof(link));
        link.dw0 = (u32)(r->phys & 0xFFFFFFF0u);
        link.dw1 = (u32)(r->phys >> 32);
        link.dw3 = (TRB_LINK << 10) | (1u << 1) | r->cycle; /* TC */
        r->trbs[r->size - 1u] = link;
        r->idx = 0;
        r->cycle ^= 1u;
    }
}

static bool xhci_event_pop(xhci_ctrl_t *c, xhci_trb_t *out) {
    volatile u32 *e = (volatile u32 *)((u8 *)c->evt.trbs + (usize)c->evt_idx * 16u);
    u32 dw3 = __atomic_load_n(&e[3], __ATOMIC_ACQUIRE);
    if ((dw3 & 1u) != c->evt_cycle) return false;
    out->dw0 = e[0];
    out->dw1 = e[1];
    out->dw2 = e[2];
    out->dw3 = dw3;
    c->evt_idx++;
    if (c->evt_idx >= XHCI_EVT_SIZE) {
        c->evt_idx = 0;
        c->evt_cycle ^= 1u;
    }
    u64 erdp = c->evt_phys + (u64)c->evt_idx * 16u;
    xhci_w64(c, c->rtsoff + 0x20u + 0x18u, erdp | (1ULL << 3)); /* EHB */
    return true;
}

static int xhci_wait_event(xhci_ctrl_t *c, u32 want_type, u8 want_slot,
                           xhci_trb_t *out, u32 spins) {
    for (u32 i = 0; i < spins; i++) {
        xhci_trb_t ev;
        if (xhci_event_pop(c, &ev)) {
            u32 type = (ev.dw3 >> 10) & 0x3Fu;
            u8 slot = (u8)(ev.dw3 >> 24);
            if (type == want_type && (want_slot == 0xFF || slot == want_slot)) {
                if (out) *out = ev;
                return 0;
            }
            continue;
        }
        __asm__ volatile ("pause");
    }
    return -1;
}

static int xhci_submit_cmd(xhci_ctrl_t *c, u32 type, u64 ptr, u32 dw2,
                           u8 slot, xhci_trb_t *ev_out) {
    xhci_trb_t t;
    memset(&t, 0, sizeof(t));
    t.dw0 = (u32)(ptr & 0xFFFFFFFFu);
    t.dw1 = (u32)(ptr >> 32);
    t.dw2 = dw2;
    t.dw3 = (type << 10) | ((u32)slot << 24);
    xhci_ring_push(&c->cmd, &t);
    xhci_mfence();
    xhci_doorbell(c, 0, 0);

    xhci_trb_t ev;
    if (xhci_wait_event(c, TRB_EVENT_CMD, 0xFF, &ev, XHCI_SPIN_EVENT) != 0) {
        c->errors++;
        g_xhci_error_count++;
        kprintf("[XHCI] command type=%u timeout\n", (unsigned)type);
        return -1;
    }
    u32 cc = (ev.dw2 >> 24) & 0xFFu;
    if (ev_out) *ev_out = ev;
    if (cc != XHCI_CC_SUCCESS) {
        c->errors++;
        g_xhci_error_count++;
        kprintf("[XHCI] command type=%u slot=%u completion=%u\n",
                (unsigned)type, (unsigned)slot, (unsigned)cc);
        return -1;
    }
    return 0;
}

/* -------------------------------------------------------------------------- */
/* Context helpers                                                            */
/* -------------------------------------------------------------------------- */

static void xhci_ctx_clear(xhci_ctrl_t *c) {
    memset(c->in_ctx, 0, PAGE_SIZE);
}

static u32 *xhci_ctx_slot(xhci_ctrl_t *c) {
    return (u32 *)(c->in_ctx + 32);
}

static u32 *xhci_ctx_ep(xhci_ctrl_t *c, u32 dci) {
    return (u32 *)(c->in_ctx + 32u * (dci + 1u));
}

static void xhci_ctx_icc_add(xhci_ctrl_t *c, u32 add_flags, u32 drop_flags) {
    u32 *icc = (u32 *)c->in_ctx;
    icc[0] = drop_flags;
    icc[1] = add_flags;
    icc[2] = 0;
    icc[3] = 0;
}

static void xhci_ctx_set_slot(xhci_ctrl_t *c, u8 speed, u8 port, u32 ctx_entries) {
    u32 *s = xhci_ctx_slot(c);
    memset(s, 0, 32);
    s[0] = ((u32)speed << 20) | ((ctx_entries & 0x1Fu) << 27);
    s[1] = ((u32)port << 16);
    s[2] = 0;
    s[3] = 0;
}

static void xhci_ctx_set_ep(xhci_ctrl_t *c, u32 dci, u8 ep_type, u16 mps,
                            u32 interval, u64 deq_phys, u32 avg_trb_len) {
    u32 *e = xhci_ctx_ep(c, dci);
    memset(e, 0, 32);
    e[0] = (interval & 0xFFu) << 16;
    e[1] = (3u << 1) | (((u32)ep_type & 0x7u) << 3) | ((u32)mps << 16);
    e[2] = (u32)(deq_phys & ~0xFu) | 1u; /* DCS */
    e[3] = (u32)(deq_phys >> 32);
    e[4] = avg_trb_len & 0xFFFFu;
}

/* -------------------------------------------------------------------------- */
/* Control & bulk transfers                                                   */
/* -------------------------------------------------------------------------- */

static int xhci_control(xhci_ctrl_t *c, xhci_dev_t *d, u8 req_type, u8 req,
                        u16 val, u16 idx, u16 len, void *data) {
    if (len > PAGE_SIZE) return -1;
    if (d->buf_phys == 0 || d->buf == NULL) return -1;
    if (len > 0 && data && (req_type & 0x80u) == 0) memcpy(d->buf, data, len);

    xhci_trb_t setup;
    memset(&setup, 0, sizeof(setup));
    u8 sp[8];
    sp[0] = req_type;
    sp[1] = req;
    sp[2] = (u8)(val & 0xFFu);
    sp[3] = (u8)(val >> 8);
    sp[4] = (u8)(idx & 0xFFu);
    sp[5] = (u8)(idx >> 8);
    sp[6] = (u8)(len & 0xFFu);
    sp[7] = (u8)(len >> 8);
    setup.dw0 = (u32)sp[0] | ((u32)sp[1] << 8) | ((u32)sp[2] << 16) | ((u32)sp[3] << 24);
    setup.dw1 = (u32)sp[4] | ((u32)sp[5] << 8) | ((u32)sp[6] << 16) | ((u32)sp[7] << 24);
    u32 trt = 0;
    if (len > 0) trt = (req_type & 0x80u) ? 3u : 2u;
    setup.dw2 = 8; /* TRB Transfer Length for the 8-byte setup packet */
    setup.dw3 = (TRB_SETUP << 10) | (trt << 16) | (1u << 6) /* IDT */;
    xhci_ring_push(&d->ep0, &setup);

    if (len > 0) {
        xhci_trb_t data_trb;
        memset(&data_trb, 0, sizeof(data_trb));
        data_trb.dw0 = (u32)(d->buf_phys & 0xFFFFFFFFu);
        data_trb.dw1 = (u32)(d->buf_phys >> 32);
        data_trb.dw2 = len;
        data_trb.dw3 = (TRB_DATA << 10) | ((req_type & 0x80u) ? (1u << 16) : 0u);
        xhci_ring_push(&d->ep0, &data_trb);
    }

    xhci_trb_t status;
    memset(&status, 0, sizeof(status));
    status.dw3 = (TRB_STATUS << 10) |
                 ((req_type & 0x80u) ? 0u : (1u << 16)) |
                 (1u << 5) /* IOC */;
    xhci_ring_push(&d->ep0, &status);
    xhci_mfence();
    xhci_doorbell(c, 1u, d->slot);

    xhci_trb_t ev;
    if (xhci_wait_event(c, TRB_EVENT_TRANSFER, d->slot, &ev, XHCI_SPIN_EVENT) != 0) {
        d->errors++;
        g_xhci_error_count++;
        return -1;
    }
    u32 cc = (ev.dw2 >> 24) & 0xFFu;
    if (cc != XHCI_CC_SUCCESS && cc != XHCI_CC_SHORT_PKT) {
        d->errors++;
        g_xhci_error_count++;
        return -1;
    }
    if (len > 0 && data && (req_type & 0x80u) != 0) memcpy(data, d->buf, len);
    return 0;
}

static int xhci_bulk(xhci_ctrl_t *c, xhci_dev_t *d, bool in, u8 dci,
                     void *data, u32 len, u32 *actual_out) {
    if (len > PAGE_SIZE) return -1;
    if (d->buf_phys == 0 || d->buf == NULL) return -1;
    if (!in && data && len > 0) memcpy(d->buf, data, len);

    xhci_ring_t *ring = in ? &d->ep_in : &d->ep_out;
    xhci_trb_t t;
    memset(&t, 0, sizeof(t));
    t.dw0 = (u32)(d->buf_phys & 0xFFFFFFFFu);
    t.dw1 = (u32)(d->buf_phys >> 32);
    t.dw2 = len;
    t.dw3 = (TRB_NORMAL << 10) | (1u << 5) /* IOC */;
    xhci_ring_push(ring, &t);
    xhci_mfence();
    xhci_doorbell(c, dci, d->slot);

    xhci_trb_t ev;
    if (xhci_wait_event(c, TRB_EVENT_TRANSFER, d->slot, &ev, XHCI_SPIN_EVENT) != 0) {
        d->errors++;
        g_xhci_error_count++;
        return -1;
    }
    u32 cc = (ev.dw2 >> 24) & 0xFFu;
    u32 resid = ev.dw2 & 0xFFFFFFu;
    if (cc != XHCI_CC_SUCCESS && cc != XHCI_CC_SHORT_PKT) {
        d->errors++;
        g_xhci_error_count++;
        return -1;
    }
    if (actual_out) *actual_out = (resid <= len) ? (len - resid) : 0;
    if (in && data && len > 0) memcpy(data, d->buf, len);
    return 0;
}

/* -------------------------------------------------------------------------- */
/* USB descriptor parsing                                                     */
/* -------------------------------------------------------------------------- */

static u16 rd16(const u8 *p) {
    return (u16)((u16)p[0] | ((u16)p[1] << 8));
}

static bool xhci_get_device_desc(xhci_ctrl_t *c, xhci_dev_t *d, u8 *out) {
    return xhci_control(c, d, 0x80, 6, (1u << 8), 0, 18, out) == 0;
}

static int xhci_get_config_desc(xhci_ctrl_t *c, xhci_dev_t *d, u8 *out, u32 max) {
    if (xhci_control(c, d, 0x80, 6, (2u << 8), 0, 9, out) != 0) return -1;
    u32 total = rd16(out + 2);
    if (total < 9 || total > max) return -1;
    if (xhci_control(c, d, 0x80, 6, (2u << 8), 0, (u16)total, out) != 0) return -1;
    return (int)total;
}

static u32 xhci_hid_interval(u8 speed, u8 binterval) {
    u32 v = binterval ? (u32)binterval : 1u;
    if (speed == 3u || speed == 4u) {
        return v > 1u ? v - 1u : 0u;
    }
    u32 iv = 1u;
    for (u32 i = 0; i + 1u < v && i < 15u; i++) iv <<= 1;
    iv *= 8u;
    return iv > 255u ? 255u : iv;
}

/* -------------------------------------------------------------------------- */
/* Mass storage BOT                                                           */
/* -------------------------------------------------------------------------- */

static int xhci_bot_cbw(xhci_ctrl_t *c, xhci_dev_t *d, u32 tag, u32 transfer_len,
                        bool dir_in, const u8 *cdb, u8 cdb_len) {
    u8 *b = d->buf;
    memset(b, 0, 31);
    b[0] = 'U'; b[1] = 'S'; b[2] = 'B'; b[3] = 'C';
    b[4] = (u8)(tag & 0xFFu);
    b[5] = (u8)((tag >> 8) & 0xFFu);
    b[6] = (u8)((tag >> 16) & 0xFFu);
    b[7] = (u8)((tag >> 24) & 0xFFu);
    b[8]  = (u8)(transfer_len & 0xFFu);
    b[9]  = (u8)((transfer_len >> 8) & 0xFFu);
    b[10] = (u8)((transfer_len >> 16) & 0xFFu);
    b[11] = (u8)((transfer_len >> 24) & 0xFFu);
    b[12] = dir_in ? 0x80u : 0x00u;
    b[13] = 0; /* LUN */
    b[14] = cdb_len;
    memcpy(b + 15, cdb, cdb_len);
    return xhci_bulk(c, d, false, d->ep_out_dci, b, 31, NULL);
}

static int xhci_bot_csw(xhci_ctrl_t *c, xhci_dev_t *d, u32 tag, u8 *status_out) {
    u8 *b = d->buf;
    memset(b, 0, 16);
    u32 actual = 0;
    if (xhci_bulk(c, d, true, d->ep_in_dci, b, 13, &actual) != 0) return -1;
    if (actual < 13) return -1;
    if (!(b[0] == 'U' && b[1] == 'S' && b[2] == 'B' && b[3] == 'S')) return -1;
    u32 rtag = (u32)b[4] | ((u32)b[5] << 8) | ((u32)b[6] << 16) | ((u32)b[7] << 24);
    if (rtag != tag) return -1;
    if (status_out) *status_out = b[12];
    return 0;
}

static int xhci_scsi_cmd(xhci_ctrl_t *c, xhci_dev_t *d, u32 tag,
                         const u8 *cdb, u8 cdb_len, bool dir_in,
                         void *data, u32 len) {
    if (xhci_bot_cbw(c, d, tag, len, dir_in, cdb, cdb_len) != 0) return -1;
    if (len > 0) {
        if (dir_in) {
            if (xhci_bulk(c, d, true, d->ep_in_dci, d->buf, len, NULL) != 0) return -1;
            if (data) memcpy(data, d->buf, len);
        } else {
            if (data) memcpy(d->buf, data, len);
            if (xhci_bulk(c, d, false, d->ep_out_dci, d->buf, len, NULL) != 0) return -1;
        }
    }
    u8 status = 1;
    if (xhci_bot_csw(c, d, tag, &status) != 0) return -1;
    return status == 0 ? 0 : -1;
}

static bool xhci_msc_probe(xhci_ctrl_t *c, xhci_dev_t *d) {
    static u32 g_bot_tag = 1;
    u8 cdb[16];
    u8 inquiry[36];
    memset(cdb, 0, sizeof(cdb));
    cdb[0] = 0x12; cdb[4] = sizeof(inquiry);
    if (xhci_scsi_cmd(c, d, g_bot_tag++, cdb, 6, true, inquiry, sizeof(inquiry)) != 0)
        return false;

    memset(cdb, 0, sizeof(cdb));
    cdb[0] = 0x00; /* TEST UNIT READY */
    (void)xhci_scsi_cmd(c, d, g_bot_tag++, cdb, 6, false, NULL, 0);

    u8 cap[8];
    memset(cdb, 0, sizeof(cdb));
    cdb[0] = 0x25; cdb[8] = sizeof(cap);
    if (xhci_scsi_cmd(c, d, g_bot_tag++, cdb, 10, true, cap, sizeof(cap)) != 0)
        return false;
    u32 last_lba = ((u32)cap[0] << 24) | ((u32)cap[1] << 16) |
                   ((u32)cap[2] << 8) | (u32)cap[3];
    u32 blk = ((u32)cap[4] << 24) | ((u32)cap[5] << 16) |
              ((u32)cap[6] << 8) | (u32)cap[7];
    if (blk < 512 || blk > 4096) blk = 512;
    d->sector_size = blk;
    d->sectors = (u64)last_lba + 1ULL;
    return d->sectors > 0;
}

static int xhci_msc_rw(block_device_t *dev, u64 lba, u32 count, void *buf, bool is_write) {
    xhci_dev_t *d = (xhci_dev_t *)dev->driver_data;
    if (!d || !d->ctrl || !buf || count == 0) return -1;
    if (!d->online || d->kind != XHCI_DEV_MSC || d->sector_size == 0) return -1;
    if (lba + (u64)count > d->sectors) return -1;

    xhci_ctrl_t *c = d->ctrl;
    u64 flags = spin_lock_irqsave(&c->lock);
    if (!d->online) {
        spin_unlock_irqrestore(&c->lock, flags);
        return -1;
    }
    u32 max_blocks = PAGE_SIZE / d->sector_size;
    if (max_blocks == 0) max_blocks = 1;
    u8 *p = (u8 *)buf;
    u32 done = 0;
    int rc = 0;
    static u32 g_bot_tag_rw = 0x10000;
    while (done < count) {
        u32 n = count - done;
        if (n > max_blocks) n = max_blocks;
        u8 cdb[10];
        memset(cdb, 0, sizeof(cdb));
        cdb[0] = is_write ? 0x2Au : 0x28u;
        cdb[2] = (u8)((lba >> 24) & 0xFFu);
        cdb[3] = (u8)((lba >> 16) & 0xFFu);
        cdb[4] = (u8)((lba >> 8) & 0xFFu);
        cdb[5] = (u8)(lba & 0xFFu);
        cdb[7] = (u8)((n >> 8) & 0xFFu);
        cdb[8] = (u8)(n & 0xFFu);
        u32 bytes = n * d->sector_size;
        if (xhci_scsi_cmd(c, d, g_bot_tag_rw++, cdb, 10, !is_write,
                          p + (usize)done * d->sector_size, bytes) != 0) {
            rc = -1;
            break;
        }
        done += n;
        lba += n;
    }
    if (rc == 0) {
        d->io_count++;
        g_xhci_io_count++;
    }
    spin_unlock_irqrestore(&c->lock, flags);
    return rc;
}

static int xhci_usb_read(block_device_t *dev, u64 lba, u32 count, void *buf) {
    return xhci_msc_rw(dev, lba, count, buf, false);
}

static int xhci_usb_write(block_device_t *dev, u64 lba, u32 count, const void *buf) {
    return xhci_msc_rw(dev, lba, count, (void *)buf, true);
}

static int xhci_usb_flush(block_device_t *dev) {
    xhci_dev_t *d = (xhci_dev_t *)dev->driver_data;
    if (!d || !d->online || d->kind != XHCI_DEV_MSC) return -1;
    xhci_ctrl_t *c = d->ctrl;
    u64 flags = spin_lock_irqsave(&c->lock);
    u8 cdb[10];
    memset(cdb, 0, sizeof(cdb));
    cdb[0] = 0x35; /* SYNCHRONIZE CACHE(10) */
    static u32 g_bot_tag_sync = 0x20000;
    int rc = xhci_scsi_cmd(c, d, g_bot_tag_sync++, cdb, 10, false, NULL, 0);
    spin_unlock_irqrestore(&c->lock, flags);
    return rc;
}

/* -------------------------------------------------------------------------- */
/* HID boot protocol                                                          */
/* -------------------------------------------------------------------------- */

static char xhci_hid_usage_ascii(u8 usage, bool shift) {
    static const char map_lo[32] = {
        0, 0, 0, 0, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l',
        'm', 'n', 'o', 'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z',
        '1', '2'
    };
    static const char map_lo_shift[32] = {
        0, 0, 0, 0, 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L',
        'M', 'N', 'O', 'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z',
        '!', '@'
    };
    if (usage >= 0x04u && usage <= 0x1Fu) {
        return shift ? map_lo_shift[usage - 0x04u] : map_lo[usage - 0x04u];
    }
    switch (usage) {
        case 0x28: return '\n';
        case 0x29: return 27;
        case 0x2A: return '\b';
        case 0x2B: return '\t';
        case 0x2C: return ' ';
        case 0x2D: return shift ? '_' : '-';
        case 0x2E: return shift ? '+' : '=';
        case 0x2F: return shift ? '{' : '[';
        case 0x30: return shift ? '}' : ']';
        case 0x31: return shift ? '|' : '\\';
        case 0x33: return shift ? ':' : ';';
        case 0x34: return shift ? '"' : '\'';
        case 0x35: return shift ? '~' : '`';
        case 0x36: return shift ? '<' : ',';
        case 0x37: return shift ? '>' : '.';
        case 0x38: return shift ? '?' : '/';
        default: break;
    }
    if (usage >= 0x1Eu && usage <= 0x27u) {
        static const char d0[10] = { '1', '2', '3', '4', '5', '6', '7', '8', '9', '0' };
        static const char d1[10] = { '!', '@', '#', '$', '%', '^', '&', '*', '(', ')' };
        return shift ? d1[usage - 0x1Eu] : d0[usage - 0x1Eu];
    }
    return 0;
}

static void xhci_hid_keyboard_report(xhci_dev_t *d, const u8 *rep, u32 len) {
    if (len < 8) return;
    u8 mods = rep[0];
    bool shift = (mods & 0x22u) != 0;
    bool lctrl = (mods & 0x01u) != 0;
    bool lalt  = (mods & 0x04u) != 0;
    (void)lctrl; (void)lalt;
    const u8 *keys = rep + 2;
    for (u32 i = 0; i < 6; i++) {
        u8 usage = keys[i];
        if (usage == 0) continue;
        bool was_down = false;
        for (u32 j = 0; j < 6; j++) {
            if (d->prev_keys[j] == usage) { was_down = true; break; }
        }
        if (was_down) continue;
        evdev_push_event(EV_KEY, usage, KEY_PRESSED);
        evdev_push_event(EV_SYN, 0, 0);
        char c = xhci_hid_usage_ascii(usage, shift);
        if (c) keyboard_inject_char(c);
    }
    for (u32 i = 0; i < 6; i++) {
        u8 usage = d->prev_keys[i];
        if (usage == 0) continue;
        bool still_down = false;
        for (u32 j = 0; j < 6; j++) {
            if (keys[j] == usage) { still_down = true; break; }
        }
        if (!still_down) evdev_push_event(EV_KEY, usage, KEY_RELEASED);
    }
    memcpy(d->prev_keys, keys, 6);
}

static void xhci_hid_mouse_report(xhci_dev_t *d, const u8 *rep, u32 len) {
    if (len < 3) return;
    u8 buttons = rep[0];
    i8 dx = (i8)rep[1];
    i8 dy = (i8)rep[2];
    if (dx != 0) evdev_push_event(EV_REL, REL_X, dx);
    if (dy != 0) evdev_push_event(EV_REL, REL_Y, dy);
    if (len >= 4) {
        i8 wheel = (i8)rep[3];
        if (wheel != 0) evdev_push_event(EV_REL, REL_WHEEL, wheel);
    }
    static const u16 btn_bits[3] = { BTN_LEFT, BTN_RIGHT, BTN_MIDDLE };
    for (u32 i = 0; i < 3; i++) {
        bool now = (buttons & (1u << i)) != 0;
        bool was = (d->prev_buttons & (1u << i)) != 0;
        if (now != was) evdev_push_event(EV_KEY, btn_bits[i], now ? KEY_PRESSED : KEY_RELEASED);
    }
    evdev_push_event(EV_SYN, 0, 0);
    d->prev_buttons = buttons;
}

static void xhci_hid_arm(xhci_dev_t *d) {
    if (!d->hid_armed) return;
    u16 len = d->hid_len ? d->hid_len : 8;
    if (len > PAGE_SIZE) len = PAGE_SIZE;
    memset(d->hid_buf, 0, len);
    xhci_trb_t t;
    memset(&t, 0, sizeof(t));
    t.dw0 = (u32)(d->hid_buf_phys & 0xFFFFFFFFu);
    t.dw1 = (u32)(d->hid_buf_phys >> 32);
    t.dw2 = len;
    t.dw3 = (TRB_NORMAL << 10) | (1u << 5);
    xhci_ring_push(&d->ep_in, &t);
    xhci_mfence();
    xhci_doorbell(d->ctrl, d->ep_in_dci, d->slot);
}

/* -------------------------------------------------------------------------- */
/* Slot / device enumeration                                                  */
/* -------------------------------------------------------------------------- */

static void xhci_slot_release(xhci_ctrl_t *c, xhci_dev_t *d) {
    if (d->slot > 0 && d->slot <= XHCI_MAX_SLOTS) {
        (void)xhci_submit_cmd(c, CMD_DISABLE_SLOT, 0, 0, d->slot, NULL);
        if (c->dcbaa) c->dcbaa[d->slot] = 0;
        if (c->out_ctx[d->slot]) {
            c->out_ctx[d->slot] = NULL;
            c->out_ctx_phys[d->slot] = 0;
        }
    }
    d->slot = 0;
    d->online = false;
    d->attached = false;
    d->hid_armed = false;
}

static bool xhci_port_reset(xhci_ctrl_t *c, u32 port, u32 *portsc_out) {
    u32 sc = xhci_portsc(c, port);
    if (!(sc & XHCI_PORTSC_CCS)) return false;
    /* Clear change bits (write-1-to-clear) and keep port powered. */
    xhci_portsc_wr(c, port, (sc & ~XHCI_PORTSC_CHANGE) | XHCI_PORTSC_PP);
    sc = xhci_portsc(c, port);
    xhci_portsc_wr(c, port, (sc & ~XHCI_PORTSC_CHANGE) | XHCI_PORTSC_PR | XHCI_PORTSC_PP);
    bool ok = false;
    for (u32 i = 0; i < XHCI_SPIN_PORT; i++) {
        sc = xhci_portsc(c, port);
        if (!(sc & XHCI_PORTSC_PR) && (sc & XHCI_PORTSC_PED)) { ok = true; break; }
        if (!(sc & XHCI_PORTSC_CCS)) break;
        __asm__ volatile ("pause");
    }
    if (!ok) return false;
    /* Acknowledge reset change bits. */
    xhci_portsc_wr(c, port, (sc & ~XHCI_PORTSC_CHANGE) | XHCI_PORTSC_PP);
    sc = xhci_portsc(c, port);
    if (portsc_out) *portsc_out = sc;
    return (sc & XHCI_PORTSC_CCS) != 0;
}

static void xhci_register_msc_block(xhci_ctrl_t *c, xhci_dev_t *d) {
    char name[BLOCK_DEVICE_NAME_MAX];
    ksnprintf(name, sizeof(name), "usb%u", (unsigned)d->dev_seq);
    if (d->registered) {
        block_device_t *bd = block_find(name);
        if (bd) {
            bd->sector_count = d->sectors;
            bd->sector_size  = d->sector_size;
        }
        kprintf("[XHCI] mass storage %s re-attached sectors=%lu sec_sz=%u\n",
                name, d->sectors, d->sector_size);
        return;
    }
    d->dev_seq = g_xhci_dev_seq++;
    ksnprintf(name, sizeof(name), "usb%u", (unsigned)d->dev_seq);
    block_device_t bdev;
    memset(&bdev, 0, sizeof(bdev));
    strncpy(bdev.name, name, sizeof(bdev.name) - 1);
    bdev.kind         = BLOCK_DEVICE_USB;
    bdev.sector_count = d->sectors;
    bdev.sector_size  = d->sector_size;
    bdev.read_only    = false;
    bdev.driver_data  = d;
    bdev.read         = xhci_usb_read;
    bdev.write        = xhci_usb_write;
    bdev.flush        = xhci_usb_flush;
    if (block_register(bdev) >= 0) {
        d->registered = true;
        kprintf("[XHCI] mass storage %s vid=%04x pid=%04x sectors=%lu sec_sz=%u\n",
                name, d->vid, d->pid, d->sectors, d->sector_size);
    }
    (void)c;
}

/* Parse config descriptor, select an interface + endpoints. */
static bool xhci_parse_config(xhci_ctrl_t *c, xhci_dev_t *d, const u8 *cfg, u32 total) {
    (void)c;
    u8 cfg_value = 0;
    u8 sel_iface = 0;
    u8 sel_class = 0, sel_proto = 0;
    bool found = false;
    u8 ep_in = 0, ep_out = 0;
    u16 mps_in = 0, mps_out = 0;
    u8 ep_in_attr = 0, ep_out_attr = 0;
    u8 ep_in_interval = 0, ep_out_interval = 0;
    u8 cur_iface = 0xFF, cur_class = 0, cur_sub = 0, cur_proto = 0;

    u32 off = 0;
    while (off + 2 <= total) {
        u8 blen = cfg[off];
        u8 dtype = cfg[off + 1];
        if (blen < 2 || off + blen > total) break;
        if (dtype == 2 && blen >= 9) {
            cfg_value = cfg[off + 5];
        } else if (dtype == 4 && blen >= 9) {
            cur_iface = cfg[off + 2];
            cur_class = cfg[off + 5];
            cur_sub   = cfg[off + 6];
            cur_proto = cfg[off + 7];
            bool is_msc = (cur_class == 8 && cur_sub == 6 && cur_proto == 0x50);
            bool is_hid = (cur_class == 3 && (cur_proto == 1 || cur_proto == 2));
            if (!found && (is_msc || is_hid)) {
                found = true;
                sel_iface = cur_iface;
                sel_class = cur_class;
                sel_proto = cur_proto;
            }
        } else if (dtype == 5 && blen >= 7 && found && cur_iface == sel_iface) {
            u8 addr = cfg[off + 2];
            u8 attr = cfg[off + 3] & 0x03u;
            u16 mps = rd16(cfg + off + 4) & 0x7FFu;
            u8 interval = cfg[off + 6];
            if (addr & 0x80u) {
                if (!ep_in) {
                    ep_in = addr; mps_in = mps; ep_in_attr = attr; ep_in_interval = interval;
                }
            } else {
                if (!ep_out) {
                    ep_out = addr; mps_out = mps; ep_out_attr = attr; ep_out_interval = interval;
                }
            }
        }
        off += blen;
    }
    if (!found || cfg_value == 0) return false;

    d->iface_num = sel_iface;
    if (sel_class == 8) {
        d->kind = XHCI_DEV_MSC;
        if (!ep_in || !ep_out) return false;
        d->ep_in_dci  = (u8)(((ep_in & 0x0Fu) << 1) | 1u);
        d->ep_out_dci = (u8)((ep_out & 0x0Fu) << 1);
        d->ep_in_mps = mps_in ? mps_in : 512;
        d->ep_out_mps = mps_out ? mps_out : 512;
        if (!xhci_ring_alloc(c, &d->ep_in, XHCI_RING_SIZE, 1)) return false;
        if (!xhci_ring_alloc(c, &d->ep_out, XHCI_RING_SIZE, 1)) return false;
        xhci_ctx_clear(c);
        xhci_ctx_icc_add(c, 1u | (1u << d->ep_in_dci) | (1u << d->ep_out_dci), 0);
        u32 max_dci = d->ep_in_dci > d->ep_out_dci ? d->ep_in_dci : d->ep_out_dci;
        xhci_ctx_set_slot(c, d->speed, d->port, max_dci);
        /* xHCI endpoint types: 2 = Bulk OUT, 6 = Bulk IN. */
        xhci_ctx_set_ep(c, d->ep_out_dci, 2, d->ep_out_mps, 0, d->ep_out.phys, d->ep_out_mps);
        xhci_ctx_set_ep(c, d->ep_in_dci, 6, d->ep_in_mps, 0, d->ep_in.phys, d->ep_in_mps);
        (void)ep_in_attr; (void)ep_out_attr;
        (void)ep_in_interval; (void)ep_out_interval;
    } else {
        if (!ep_in) return false;
        d->kind = (sel_proto == 2) ? XHCI_DEV_HID_MOUSE : XHCI_DEV_HID_KBD;
        d->ep_in_dci = (u8)(((ep_in & 0x0Fu) << 1) | 1u);
        d->ep_in_mps = mps_in ? mps_in : 8;
        d->hid_len = (u16)(d->kind == XHCI_DEV_HID_KBD ? 8 : 4);
        if (!xhci_ring_alloc(c, &d->ep_in, XHCI_RING_SIZE, 1)) return false;
        xhci_ctx_clear(c);
        xhci_ctx_icc_add(c, 1u | (1u << d->ep_in_dci), 0);
        xhci_ctx_set_slot(c, d->speed, d->port, d->ep_in_dci);
        u32 interval = xhci_hid_interval(d->speed, ep_in_interval);
        /* xHCI endpoint type 7 = Interrupt IN (HID boot keyboard/mouse). */
        xhci_ctx_set_ep(c, d->ep_in_dci, 7, d->ep_in_mps, interval,
                        d->ep_in.phys, d->ep_in_mps);
    }
    if (xhci_submit_cmd(c, CMD_CONFIGURE_EP, c->in_ctx_phys, 0, d->slot, NULL) != 0)
        return false;

    /* SET_CONFIGURATION */
    if (xhci_control(c, d, 0x00, 9, cfg_value, 0, 0, NULL) != 0) return false;
    if (sel_class == 3) {
        /* SET_PROTOCOL boot protocol (0) */
        (void)xhci_control(c, d, 0x21, 0x0B, 0, sel_iface, 0, NULL);
        (void)xhci_control(c, d, 0x21, 0x0A, 0, sel_iface, 0, NULL);
    }
    return true;
}

static bool xhci_enumerate_port(xhci_ctrl_t *c, u32 port, u8 dev_idx) {
    xhci_dev_t *d = &c->devs[dev_idx];
    bool was_registered = d->used && d->registered;
    u32 saved_seq = d->dev_seq;
    memset(d, 0, sizeof(*d));
    d->used = true;
    d->ctrl = c;
    d->registered = was_registered;
    d->dev_seq = saved_seq;
    d->port = (u8)port;
    d->ctrl_idx = (u8)(c - g_xhci_ctrls);

    u32 sc = 0;
    if (!xhci_port_reset(c, port, &sc)) {
        d->used = false;
        return false;
    }
    d->speed = (u8)((sc & XHCI_PORTSC_SPEED_MASK) >> 10);
    if (d->speed == 0) d->speed = 3;

    /* Enable Slot */
    xhci_trb_t ev;
    if (xhci_submit_cmd(c, CMD_ENABLE_SLOT, 0, 0, 0, &ev) != 0) {
        d->used = false;
        return false;
    }
    u8 slot = (u8)(ev.dw3 >> 24);
    if (slot == 0 || slot > XHCI_MAX_SLOTS || slot > c->max_slots) {
        d->used = false;
        return false;
    }
    d->slot = slot;

    /* Output device context for this slot. */
    u64 dc_phys = pmm_alloc_page();
    if (!dc_phys) { d->slot = 0; d->used = false; return false; }
    c->out_ctx_phys[slot] = dc_phys;
    c->out_ctx[slot] = (u8 *)vmm_phys_to_virt(dc_phys);
    memset(c->out_ctx[slot], 0, PAGE_SIZE);
    c->dcbaa[slot] = dc_phys;

    /* EP0 ring + control data buffer. */
    if (!xhci_ring_alloc(c, &d->ep0, XHCI_RING_SIZE, 1)) {
        (void)xhci_submit_cmd(c, CMD_DISABLE_SLOT, 0, 0, slot, NULL);
        d->slot = 0; d->used = false;
        return false;
    }
    d->buf_phys = pmm_alloc_page();
    if (!d->buf_phys) { d->slot = 0; d->used = false; return false; }
    d->buf = (u8 *)vmm_phys_to_virt(d->buf_phys);
    memset(d->buf, 0, PAGE_SIZE);

    u16 ep0_mps = 8;
    if (d->speed == 3) ep0_mps = 64;
    else if (d->speed == 4) ep0_mps = 512;

    xhci_ctx_clear(c);
    xhci_ctx_icc_add(c, 1u | (1u << 1), 0);
    xhci_ctx_set_slot(c, d->speed, (u8)port, 1);
    xhci_ctx_set_ep(c, 1, 4 /* Control */, ep0_mps, 0, d->ep0.phys, 8);
    if (xhci_submit_cmd(c, CMD_ADDRESS_DEVICE, c->in_ctx_phys, 0, slot, NULL) != 0) {
        d->slot = 0; d->used = false;
        return false;
    }

    /* Device descriptor */
    u8 dev_desc[18];
    memset(dev_desc, 0, sizeof(dev_desc));
    if (!xhci_get_device_desc(c, d, dev_desc)) {
        xhci_slot_release(c, d);
        d->used = false;
        return false;
    }
    d->vid = rd16(dev_desc + 8);
    d->pid = rd16(dev_desc + 10);

    u8 cfg[512];
    memset(cfg, 0, sizeof(cfg));
    int total = xhci_get_config_desc(c, d, cfg, sizeof(cfg));
    if (total < 9) {
        xhci_slot_release(c, d);
        d->used = false;
        return false;
    }
    if (!xhci_parse_config(c, d, cfg, (u32)total)) {
        xhci_slot_release(c, d);
        d->used = false;
        return false;
    }

    if (d->kind == XHCI_DEV_MSC) {
        if (!xhci_msc_probe(c, d)) {
            kprintf("[XHCI] port%u MSC probe failed (vid=%04x pid=%04x)\n",
                    (unsigned)port, d->vid, d->pid);
            xhci_slot_release(c, d);
            d->used = false;
            return false;
        }
        xhci_register_msc_block(c, d);
    } else {
        d->hid_buf_phys = pmm_alloc_page();
        if (!d->hid_buf_phys) {
            xhci_slot_release(c, d);
            d->used = false;
            return false;
        }
        d->hid_buf = (u8 *)vmm_phys_to_virt(d->hid_buf_phys);
        memset(d->hid_buf, 0, PAGE_SIZE);
        d->hid_armed = true;
        xhci_hid_arm(d);
    }

    d->attached = true;
    d->online = true;
    c->port_dev[port - 1u] = (u8)(dev_idx + 1u);
    kprintf("[XHCI] port%u slot=%u speed=%u kind=%s vid=%04x pid=%04x\n",
            (unsigned)port, (unsigned)slot, (unsigned)d->speed,
            d->kind == XHCI_DEV_MSC ? "msc" :
            (d->kind == XHCI_DEV_HID_MOUSE ? "hid-mouse" : "hid-kbd"),
            d->vid, d->pid);
    return true;
}

static void xhci_handle_removal(xhci_ctrl_t *c, xhci_dev_t *d, bool count_event) {
    if (!d->attached) return;
    kprintf("[XHCI] port%u slot=%u %s\n", (unsigned)d->port, (unsigned)d->slot,
            count_event ? "surprise removal" : "device detached");
    d->online = false;
    d->hid_armed = false;
    xhci_slot_release(c, d);
    d->attached = false;
    if (d->port >= 1 && d->port <= XHCI_MAX_PORTS)
        c->port_dev[d->port - 1u] = 0;
    if (count_event) {
        c->hotplug_events++;
        g_xhci_hotplug_events++;
    }
}

/* Drain transfer events for HID endpoints and re-arm. */
static void xhci_service_events(xhci_ctrl_t *c) {
    for (u32 guard = 0; guard < 64; guard++) {
        xhci_trb_t ev;
        if (!xhci_event_pop(c, &ev)) break;
        u32 type = (ev.dw3 >> 10) & 0x3Fu;
        u8 slot = (u8)(ev.dw3 >> 24);
        if (type == TRB_EVENT_PORT) {
            /* Port status change: handled by the port scan in xhci_poll(). */
            continue;
        }
        if (type != TRB_EVENT_TRANSFER) continue;
        for (u32 i = 0; i < XHCI_MAX_DEVS; i++) {
            xhci_dev_t *d = &c->devs[i];
            if (!d->used || !d->attached || d->slot != slot) continue;
            if (d->kind != XHCI_DEV_HID_KBD && d->kind != XHCI_DEV_HID_MOUSE) break;
            if (!d->hid_armed) break;
            u32 cc = (ev.dw2 >> 24) & 0xFFu;
            if (cc == XHCI_CC_SUCCESS || cc == XHCI_CC_SHORT_PKT) {
                u32 actual = ev.dw2 & 0xFFFFFFu;
                u32 len = d->hid_len ? d->hid_len : 8;
                if (actual <= len) len -= actual;
                if (d->kind == XHCI_DEV_HID_KBD)
                    xhci_hid_keyboard_report(d, d->hid_buf, len);
                else
                    xhci_hid_mouse_report(d, d->hid_buf, len);
            } else {
                d->errors++;
                g_xhci_error_count++;
            }
            xhci_hid_arm(d);
            break;
        }
    }
}

static void xhci_scan_ports(xhci_ctrl_t *c, bool runtime) {
    for (u32 port = 1; port <= c->max_ports && port <= XHCI_MAX_PORTS; port++) {
        u32 sc = xhci_portsc(c, port);
        u8 dev_idx_plus1 = c->port_dev[port - 1u];
        xhci_dev_t *d = dev_idx_plus1 ? &c->devs[dev_idx_plus1 - 1u] : NULL;
        bool ccs = (sc & XHCI_PORTSC_CCS) != 0;
        if (d && d->attached && !ccs) {
            xhci_handle_removal(c, d, runtime);
        } else if (!d && ccs) {
            u8 idx = XHCI_MAX_DEVS;
            for (u32 i = 0; i < XHCI_MAX_DEVS; i++) {
                if (!c->devs[i].used) { idx = (u8)i; break; }
            }
            if (idx == XHCI_MAX_DEVS) continue;
            bool ok = xhci_enumerate_port(c, port, idx);
            if (ok && runtime) {
                c->hotplug_events++;
                g_xhci_hotplug_events++;
                kprintf("[XHCI] hotplug attach port%u\n", (unsigned)port);
            }
        }
        /* Clear port change bits so new events keep arriving. */
        if (sc & XHCI_PORTSC_CHANGE) {
            xhci_portsc_wr(c, port, (sc & ~XHCI_PORTSC_CHANGE) | XHCI_PORTSC_PP);
        }
    }
}

/* -------------------------------------------------------------------------- */
/* Controller init                                                            */
/* -------------------------------------------------------------------------- */

static bool xhci_ctrl_start(xhci_ctrl_t *c) {
    /* Wait for CNR clear, then halt the controller if running. */
    for (u32 i = 0; i < XHCI_SPIN_PORT; i++) {
        if (!(xhci_r32(c, c->op_base + XHCI_OP_USBSTS) & XHCI_STS_CNR)) break;
        __asm__ volatile ("pause");
    }
    u32 cmd = xhci_r32(c, c->op_base + XHCI_OP_USBCMD);
    if (cmd & XHCI_CMD_RS) {
        xhci_w32(c, c->op_base + XHCI_OP_USBCMD, cmd & ~XHCI_CMD_RS);
        for (u32 i = 0; i < XHCI_SPIN_PORT; i++) {
            if (xhci_r32(c, c->op_base + XHCI_OP_USBSTS) & XHCI_STS_HCH) break;
            __asm__ volatile ("pause");
        }
    }
    /* Host controller reset */
    cmd = xhci_r32(c, c->op_base + XHCI_OP_USBCMD);
    xhci_w32(c, c->op_base + XHCI_OP_USBCMD, cmd | XHCI_CMD_HCRST);
    bool reset_ok = false;
    for (u32 i = 0; i < XHCI_SPIN_PORT; i++) {
        if (!(xhci_r32(c, c->op_base + XHCI_OP_USBCMD) & XHCI_CMD_HCRST)) {
            reset_ok = true;
            break;
        }
        __asm__ volatile ("pause");
    }
    if (!reset_ok) return false;
    for (u32 i = 0; i < XHCI_SPIN_PORT; i++) {
        if (!(xhci_r32(c, c->op_base + XHCI_OP_USBSTS) & XHCI_STS_CNR)) break;
        __asm__ volatile ("pause");
    }

    /* CONFIG: enable max slots */
    u32 cfg = xhci_r32(c, c->op_base + XHCI_OP_CONFIG);
    cfg = (cfg & ~0xFFu) | (c->max_slots & 0xFFu);
    xhci_w32(c, c->op_base + XHCI_OP_CONFIG, cfg);

    /* DCBAAP */
    c->dcbaa_phys = pmm_alloc_page();
    if (!c->dcbaa_phys) return false;
    c->dcbaa = (u64 *)vmm_phys_to_virt(c->dcbaa_phys);
    memset(c->dcbaa, 0, PAGE_SIZE);
    xhci_w64(c, c->op_base + XHCI_OP_DCBAAP, c->dcbaa_phys);

    /* Command ring */
    if (!xhci_ring_alloc(c, &c->cmd, XHCI_RING_SIZE, 1)) return false;
    xhci_w64(c, c->op_base + XHCI_OP_CRCR, c->cmd.phys | 1ULL /* RCS */);

    /* Event ring + ERST */
    if (!xhci_ring_alloc(c, &c->evt, XHCI_EVT_SIZE, 1)) return false;
    c->evt_phys = c->evt.phys;
    c->evt_idx = 0;
    c->evt_cycle = 1;
    c->erst_phys = pmm_alloc_page();
    if (!c->erst_phys) return false;
    c->erst = (xhci_erst_entry_t *)vmm_phys_to_virt(c->erst_phys);
    memset(c->erst, 0, PAGE_SIZE);
    c->erst[0].rsba = c->evt_phys;
    c->erst[0].erst_size = XHCI_EVT_SIZE;
    c->erst[0].rsvd = 0;

    u32 irq0 = c->rtsoff + 0x20u;
    xhci_w32(c, irq0 + 0x08u, 1u);            /* ERSTSZ = 1 segment */
    xhci_w64(c, irq0 + 0x10u, c->erst_phys);  /* ERSTBA */
    xhci_w64(c, irq0 + 0x18u, c->evt_phys);   /* ERDP */
    xhci_w32(c, irq0 + 0x00u, 0u);            /* IMAN: polled, IE=0 */
    xhci_w32(c, irq0 + 0x04u, 0u);            /* IMOD */

    /* Input context page */
    c->in_ctx_phys = pmm_alloc_page();
    if (!c->in_ctx_phys) return false;
    c->in_ctx = (u8 *)vmm_phys_to_virt(c->in_ctx_phys);
    memset(c->in_ctx, 0, PAGE_SIZE);

    /* Go */
    xhci_w32(c, c->op_base + XHCI_OP_USBCMD, XHCI_CMD_RS);
    for (u32 i = 0; i < XHCI_SPIN_PORT; i++) {
        if (!(xhci_r32(c, c->op_base + XHCI_OP_USBSTS) & XHCI_STS_HCH)) break;
        __asm__ volatile ("pause");
    }
    return true;
}

static bool xhci_probe_ctrl(pci_device_t *pci) {
    if (g_xhci_ctrl_count >= XHCI_MAX_CTRL) return false;
    pci_bar_t bar;
    if (!pci_read_bar(pci, 0, &bar) || bar.type == PCI_BAR_IO || !bar.base)
        return false;
    usize map_len = bar.size >= 0x10000 ? (usize)bar.size : 0x10000;
    volatile u8 *mmio = (volatile u8 *)vmm_iomap(bar.base, map_len);
    if (!mmio) return false;

    pci_enable_mmio(pci);
    pci_enable_bus_master(pci);

    xhci_ctrl_t *c = &g_xhci_ctrls[g_xhci_ctrl_count];
    memset(c, 0, sizeof(*c));
    c->pci  = pci;
    c->mmio = mmio;
    spin_init_ranked(&c->lock, LOCK_RANK_VBLK, "xhci");

    /* Capability registers are dword-access only (xHCI spec); QEMU rejects
     * byte reads, so pull CAPLENGTH/HCIVERSION from one 32-bit read. */
    u32 cap0 = xhci_r32(c, XHCI_CAP_CAPLENGTH);
    c->caplen = (u8)(cap0 & 0xFFu);
    c->hciversion = (u16)(cap0 >> 16);
    u32 hcsp1 = xhci_r32(c, XHCI_CAP_HCSPARAMS1);
    c->max_slots = hcsp1 & 0xFFu;
    c->max_ports = (hcsp1 >> 24) & 0xFFu;
    if (c->max_slots == 0) c->max_slots = 1;
    if (c->max_slots > XHCI_MAX_SLOTS) c->max_slots = XHCI_MAX_SLOTS;
    if (c->max_ports == 0) c->max_ports = 1;
    if (c->max_ports > XHCI_MAX_PORTS) c->max_ports = XHCI_MAX_PORTS;
    c->dboff  = xhci_r32(c, XHCI_CAP_DBOFF);
    c->rtsoff = xhci_r32(c, XHCI_CAP_RTSOFF);
    c->op_base = c->caplen;
    c->port_base = (u32)c->caplen + 0x400u;

    if (!xhci_ctrl_start(c)) {
        kprintf("[XHCI] ctrl pci=%02x:%02x.%u start failed\n",
                pci->bus, pci->slot, pci->func);
        return false;
    }

    u32 ctrl_idx = g_xhci_ctrl_count++;
    kprintf("[XHCI] ctrl%u pci=%02x:%02x.%u hciv=%04x slots=%u ports=%u\n",
            ctrl_idx, pci->bus, pci->slot, pci->func, c->hciversion,
            c->max_slots, c->max_ports);

    /* Initial root-port scan: attach existing devices without counting as hotplug. */
    xhci_scan_ports(c, false);
    return true;
}

void xhci_init_all(void) {
    g_xhci_ctrl_count = 0;
    g_xhci_dev_seq = 0;
    g_xhci_io_count = 0;
    g_xhci_error_count = 0;
    g_xhci_hotplug_events = 0;
    memset(g_xhci_ctrls, 0, sizeof(g_xhci_ctrls));

    for (u32 i = 0; i < pci_device_count(); i++) {
        pci_device_t *dev = pci_device_at(i);
        if (!dev) continue;
        if (dev->class_id == 0x0C && dev->subclass_id == 0x03 && dev->prog_if == 0x30)
            (void)xhci_probe_ctrl(dev);
    }
}

void xhci_poll(void) {
    for (u32 ci = 0; ci < g_xhci_ctrl_count; ci++) {
        xhci_ctrl_t *c = &g_xhci_ctrls[ci];
        u64 flags = spin_lock_irqsave(&c->lock);
        xhci_service_events(c);
        xhci_scan_ports(c, true);
        spin_unlock_irqrestore(&c->lock, flags);
    }
    /* Keep the AHCI hotplug scanner in sync with the same poll call. */
    ahci_hotplug_poll();
}

u32 xhci_controller_count(void) { return g_xhci_ctrl_count; }

u32 xhci_port_count(void) {
    u32 n = 0;
    for (u32 ci = 0; ci < g_xhci_ctrl_count; ci++) n += g_xhci_ctrls[ci].max_ports;
    return n;
}

u32 xhci_device_count(void) {
    u32 n = 0;
    for (u32 ci = 0; ci < g_xhci_ctrl_count; ci++)
        for (u32 i = 0; i < XHCI_MAX_DEVS; i++)
            if (g_xhci_ctrls[ci].devs[i].used && g_xhci_ctrls[ci].devs[i].attached) n++;
    return n;
}

u32 xhci_online_devices(void) {
    u32 n = 0;
    for (u32 ci = 0; ci < g_xhci_ctrl_count; ci++)
        for (u32 i = 0; i < XHCI_MAX_DEVS; i++)
            if (g_xhci_ctrls[ci].devs[i].used && g_xhci_ctrls[ci].devs[i].online) n++;
    return n;
}

u32 xhci_hid_count(void) {
    u32 n = 0;
    for (u32 ci = 0; ci < g_xhci_ctrl_count; ci++)
        for (u32 i = 0; i < XHCI_MAX_DEVS; i++) {
            xhci_dev_t *d = &g_xhci_ctrls[ci].devs[i];
            if (d->used && d->online &&
                (d->kind == XHCI_DEV_HID_KBD || d->kind == XHCI_DEV_HID_MOUSE)) n++;
        }
    return n;
}

u32 xhci_msc_count(void) {
    u32 n = 0;
    for (u32 ci = 0; ci < g_xhci_ctrl_count; ci++)
        for (u32 i = 0; i < XHCI_MAX_DEVS; i++) {
            xhci_dev_t *d = &g_xhci_ctrls[ci].devs[i];
            if (d->used && d->online && d->kind == XHCI_DEV_MSC) n++;
        }
    return n;
}

u64 xhci_io_count(void) { return g_xhci_io_count; }
u64 xhci_error_count(void) { return g_xhci_error_count; }
u64 xhci_hotplug_events(void) { return g_xhci_hotplug_events; }

u32 xhci_dev_info_count(void) {
    u32 n = 0;
    for (u32 ci = 0; ci < g_xhci_ctrl_count; ci++)
        for (u32 i = 0; i < XHCI_MAX_DEVS; i++)
            if (g_xhci_ctrls[ci].devs[i].used) n++;
    return n;
}

bool xhci_dev_info_at(u32 index, xhci_dev_info_t *out) {
    if (!out) return false;
    u32 n = 0;
    for (u32 ci = 0; ci < g_xhci_ctrl_count; ci++) {
        for (u32 i = 0; i < XHCI_MAX_DEVS; i++) {
            xhci_dev_t *d = &g_xhci_ctrls[ci].devs[i];
            if (!d->used) continue;
            if (n == index) {
                memset(out, 0, sizeof(*out));
                out->ctrl = (u8)ci;
                out->port = d->port;
                out->slot = d->slot;
                out->speed = d->speed;
                out->kind = d->kind;
                out->online = d->online ? 1 : 0;
                out->vid = d->vid;
                out->pid = d->pid;
                out->sector_size = d->sector_size;
                out->sectors = d->sectors;
                out->io_count = d->io_count;
                out->errors = d->errors;
                if (d->kind == XHCI_DEV_MSC)
                    ksnprintf(out->dev_name, sizeof(out->dev_name), "usb%u",
                              (unsigned)d->dev_seq);
                return true;
            }
            n++;
        }
    }
    return false;
}
