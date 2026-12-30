/* ============================================================================
 * YamKernel — IPMI KCS BMC Driver (ISA 0xCA2/0xCA3 & PCI 0x0C:0x07:0x01)
 * ============================================================================ */
#include "ipmi.h"
#include "../bus/pci.h"
#include "../../lib/kprintf.h"
#include "../../lib/spinlock.h"
#include "../../lib/string.h"

#define IPMI_KCS_DATA_DEF     0xCA2u
#define IPMI_KCS_CMD_DEF      0xCA3u

#define KCS_STATUS_OBF        (1u << 0)
#define KCS_STATUS_IBF        (1u << 1)
#define KCS_STATUS_STATE_MASK 0xC0u
#define KCS_STATE_IDLE        0x00u
#define KCS_STATE_READ        0x40u
#define KCS_STATE_WRITE       0x80u
#define KCS_STATE_ERROR       0xC0u

#define KCS_CMD_GET_STATUS    0x60u
#define KCS_CMD_WRITE_START   0x61u
#define KCS_CMD_WRITE_END     0x62u
#define KCS_CMD_READ_BYTE     0x68u

#define IPMI_NETFN_APP        0x06u
#define IPMI_CMD_GET_DEV_ID   0x01u
#define IPMI_CMD_SELF_TEST    0x04u
#define IPMI_CMD_RESET_WDT    0x22u
#define IPMI_CMD_SET_WDT      0x24u

static ipmi_info_t g_ipmi;
static u16 g_data_port;
static u16 g_cmd_port;
static spinlock_t g_ipmi_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_NIC, "ipmi_kcs");

static inline u8 kcs_inb(u16 port) {
    u8 v;
    __asm__ volatile("inb %1, %0" : "=a"(v) : "Nd"(port));
    return v;
}
static inline void kcs_outb(u16 port, u8 v) {
    __asm__ volatile("outb %0, %1" :: "a"(v), "Nd"(port));
}

static bool kcs_wait_ibf_clear(void) {
    for (u32 i = 0; i < 200000u; i++) {
        if ((kcs_inb(g_cmd_port) & KCS_STATUS_IBF) == 0u) return true;
        __asm__ volatile("pause");
    }
    return false;
}

static bool kcs_wait_obf_set(void) {
    for (u32 i = 0; i < 200000u; i++) {
        if ((kcs_inb(g_cmd_port) & KCS_STATUS_OBF) != 0u) return true;
        __asm__ volatile("pause");
    }
    return false;
}

static void kcs_drain_obf(void) {
    for (int i = 0; i < 64; i++) {
        if ((kcs_inb(g_cmd_port) & KCS_STATUS_OBF) == 0u) break;
        (void)kcs_inb(g_data_port);
    }
}

static int kcs_abort(void) {
    if (!kcs_wait_ibf_clear()) return -1;
    kcs_outb(g_cmd_port, KCS_CMD_GET_STATUS);
    if (!kcs_wait_ibf_clear()) return -1;
    kcs_drain_obf();
    kcs_outb(g_data_port, 0x00u);
    if (!kcs_wait_ibf_clear()) return -1;
    if (kcs_wait_obf_set()) (void)kcs_inb(g_data_port);
    return 0;
}

int ipmi_kcs_cmd(u8 netfn, u8 cmd, const u8 *req, usize req_len,
                 u8 *rsp, usize rsp_cap, usize *rsp_len) {
    if (!g_ipmi.present || req_len > 60u) return -1;
    u8 msg[64];
    msg[0] = (u8)((netfn & 0x3Fu) << 2);
    msg[1] = cmd;
    if (req && req_len > 0) memcpy(msg + 2, req, req_len);
    usize total = 2u + req_len;

    u64 flags = spin_lock_irqsave(&g_ipmi_lock);
    kcs_drain_obf();
    if (!kcs_wait_ibf_clear()) { spin_unlock_irqrestore(&g_ipmi_lock, flags); return -1; }
    if ((kcs_inb(g_cmd_port) & KCS_STATUS_STATE_MASK) == KCS_STATE_ERROR) (void)kcs_abort();

    /* WRITE_START */
    kcs_outb(g_cmd_port, KCS_CMD_WRITE_START);
    if (!kcs_wait_ibf_clear()) { spin_unlock_irqrestore(&g_ipmi_lock, flags); return -1; }
    if ((kcs_inb(g_cmd_port) & KCS_STATUS_STATE_MASK) != KCS_STATE_WRITE) {
        (void)kcs_abort();
        spin_unlock_irqrestore(&g_ipmi_lock, flags);
        return -1;
    }

    for (usize i = 0; i + 1u < total; i++) {
        kcs_drain_obf();
        kcs_outb(g_data_port, msg[i]);
        if (!kcs_wait_ibf_clear()) { spin_unlock_irqrestore(&g_ipmi_lock, flags); return -1; }
        if ((kcs_inb(g_cmd_port) & KCS_STATUS_STATE_MASK) != KCS_STATE_WRITE) {
            (void)kcs_abort();
            spin_unlock_irqrestore(&g_ipmi_lock, flags);
            return -1;
        }
    }

    /* WRITE_END + final byte */
    kcs_drain_obf();
    kcs_outb(g_cmd_port, KCS_CMD_WRITE_END);
    if (!kcs_wait_ibf_clear()) { spin_unlock_irqrestore(&g_ipmi_lock, flags); return -1; }
    kcs_outb(g_data_port, msg[total - 1u]);

    usize got = 0;
    for (int iter = 0; iter < 128; iter++) {
        if (!kcs_wait_ibf_clear()) break;
        u8 st = kcs_inb(g_cmd_port) & KCS_STATUS_STATE_MASK;
        if (st == KCS_STATE_READ) {
            if (!kcs_wait_obf_set()) break;
            u8 b = kcs_inb(g_data_port);
            if (rsp && got < rsp_cap) rsp[got] = b;
            got++;
            kcs_outb(g_data_port, KCS_CMD_READ_BYTE);
        } else if (st == KCS_STATE_IDLE) {
            if (kcs_wait_obf_set()) (void)kcs_inb(g_data_port);
            break;
        } else {
            (void)kcs_abort();
            spin_unlock_irqrestore(&g_ipmi_lock, flags);
            return -1;
        }
    }
    spin_unlock_irqrestore(&g_ipmi_lock, flags);
    if (rsp_len) *rsp_len = got;
    /* Response layout: [netfn+1<<2, cmd, completion_code, payload...] */
    return (got >= 3u && (!rsp || rsp[2] == 0x00u)) ? 0 : -1;
}

static bool ipmi_probe_ports(u16 data_port, u16 cmd_port) {
    u8 st = kcs_inb(cmd_port);
    if (st == 0xFFu) return false;
    g_data_port = data_port;
    g_cmd_port = cmd_port;
    g_ipmi.present = true;
    g_ipmi.io_base = data_port;

    u8 rsp[32];
    usize rlen = 0;
    memset(rsp, 0, sizeof(rsp));
    if (ipmi_kcs_cmd(IPMI_NETFN_APP, IPMI_CMD_GET_DEV_ID, NULL, 0, rsp, sizeof(rsp), &rlen) != 0 ||
        rlen < 8u) {
        g_ipmi.present = false;
        return false;
    }
    g_ipmi.device_id = rsp[3];
    g_ipmi.device_rev = rsp[4];
    g_ipmi.fw_major = rsp[5] & 0x7Fu;
    g_ipmi.fw_minor = rsp[6];
    g_ipmi.ipmi_ver = rsp[7];

    memset(rsp, 0, sizeof(rsp));
    rlen = 0;
    if (ipmi_kcs_cmd(IPMI_NETFN_APP, IPMI_CMD_SELF_TEST, NULL, 0, rsp, sizeof(rsp), &rlen) == 0 &&
        rlen >= 5u) {
        g_ipmi.self_test_result = rsp[3];
        g_ipmi.self_test_param = rsp[4];
    }
    return true;
}

int ipmi_wdt_set(u16 deciseconds, u8 action) {
    if (!g_ipmi.present) return -1;
    u8 req[6] = {
        0x04u, /* timer use = SMS/OS, don't stop */
        action,
        0x00u, /* pretimeout interval */
        0x10u, /* timer use expiration flag */
        (u8)(deciseconds & 0xFFu),
        (u8)((deciseconds >> 8) & 0xFFu),
    };
    u8 rsp[8];
    usize rlen = 0;
    int rc = ipmi_kcs_cmd(IPMI_NETFN_APP, IPMI_CMD_SET_WDT, req, sizeof(req), rsp, sizeof(rsp), &rlen);
    if (rc == 0) g_ipmi.wdt_active = (deciseconds > 0 && action != 0);
    return rc;
}

int ipmi_wdt_reset(void) {
    if (!g_ipmi.present) return -1;
    u8 rsp[8];
    usize rlen = 0;
    return ipmi_kcs_cmd(IPMI_NETFN_APP, IPMI_CMD_RESET_WDT, NULL, 0, rsp, sizeof(rsp), &rlen);
}

int ipmi_wdt_stop(void) {
    return ipmi_wdt_set(0, 0x00u);
}

void ipmi_init(void) {
    memset(&g_ipmi, 0, sizeof(g_ipmi));
    /* Try PCI IPMI KCS (class 0x0C, subclass 0x07, prog_if 0x01) first */
    for (u32 i = 0; i < pci_device_count(); i++) {
        pci_device_t *d = pci_device_at(i);
        if (!d || d->class_id != 0x0C || d->subclass_id != 0x07 || d->prog_if != 0x01) continue;
        pci_bar_t bar0;
        if (pci_read_bar(d, 0, &bar0) && bar0.type == PCI_BAR_IO && bar0.base) {
            if (ipmi_probe_ports((u16)bar0.base, (u16)(bar0.base + 1u))) break;
        }
    }
    /* Standard ISA IPMI KCS port pair (0xCA2/0xCA3) */
    if (!g_ipmi.present) {
        (void)ipmi_probe_ports(IPMI_KCS_DATA_DEF, IPMI_KCS_CMD_DEF);
    }
    if (g_ipmi.present) {
        kprintf("[IPMI] KCS ready io=0x%x dev_id=0x%02x fw=%u.%02x ipmi=%u.%u self_test=0x%02x\n",
                g_ipmi.io_base, g_ipmi.device_id,
                g_ipmi.fw_major, g_ipmi.fw_minor,
                (g_ipmi.ipmi_ver & 0x0Fu), (g_ipmi.ipmi_ver >> 4) & 0x0Fu,
                g_ipmi.self_test_result);
    } else {
        kprintf("[IPMI] no KCS BMC detected\n");
    }
}

bool ipmi_is_ready(void) { return g_ipmi.present; }
void ipmi_get_info(ipmi_info_t *out) { if (out) *out = g_ipmi; }
