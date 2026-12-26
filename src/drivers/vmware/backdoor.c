/* ============================================================================
 * YamKernel — VMware Backdoor Transport (Phase 2, p2-2)
 *
 * Implements the bounded low-bandwidth backdoor on I/O port 0x5658:
 *   - GETVERSION (10)
 *   - GETTIMEFULL (46) — host wall clock
 *   - MESSAGE (30) + GuestRPC/RPCI ("info-get"/"info-set" guestinfo keys)
 *
 * Register ABI follows open-vm-tools backdoor.c / message.c:
 *   EAX = magic 0x564D5868, ECX = (message_type << 16) | command,
 *   EDX = (channel_id << 16) | port, EBX = size/protocol/payload word,
 *   ESI/EDI = cookie high/low.
 * ============================================================================ */
#include "backdoor.h"
#include "../../lib/kprintf.h"
#include "../../lib/string.h"
#include "../../lib/spinlock.h"
#include <nexus/errno.h>

static spinlock_t g_bdoor_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_NIC, "vmware_bdoor");

static bool g_probed;
static bool g_present;
static u32  g_version;
static u32  g_vmx_type;

/* ---- Mock host (verify-vmware only; enabled by a privileged syscall op) ---- */
#define MOCK_MAX_ENTRIES 8
typedef struct {
    bool used;
    char key[VMWARE_INFO_KEY_MAX];
    char value[VMWARE_INFO_VAL_MAX];
} mock_kv_t;

static bool g_mock_allowed;
static bool g_mock_locked;
static bool g_mock_enabled;
static mock_kv_t g_mock_host[MOCK_MAX_ENTRIES];   /* host-provided guestinfo */
static mock_kv_t g_mock_pub[MOCK_MAX_ENTRIES];    /* values the guest published */
static u64 g_mock_time_sec;

/* ---- Raw port call ------------------------------------------------------- */
static u32 bdoor_call(u32 cmd, u32 *bx, u32 *cx, u32 *dx, u32 *si, u32 *di) {
    register u32 a __asm__("eax") = VMWARE_BDOOR_MAGIC;
    register u32 b __asm__("ebx") = bx ? *bx : 0;
    register u32 c __asm__("ecx") = ((cx ? *cx : 0) & 0xFFFF0000u) | (cmd & 0xFFFFu);
    register u32 d __asm__("edx") = ((dx ? *dx : 0) & 0xFFFF0000u) | VMWARE_BDOOR_PORT;
    register u32 s __asm__("esi") = si ? *si : 0;
    register u32 i __asm__("edi") = di ? *di : 0;

    __asm__ volatile("inl %%dx, %%eax"
                     : "+a"(a), "+b"(b), "+c"(c), "+d"(d), "+S"(s), "+D"(i)
                     :
                     : "memory");

    if (bx) *bx = b;
    if (cx) *cx = c;
    if (dx) *dx = d;
    if (si) *si = s;
    if (di) *di = i;
    return a;
}

static void bdoor_probe_locked(void) {
    if (g_probed) return;
    u32 bx = ~VMWARE_BDOOR_MAGIC;
    u32 cx = 0, dx = 0, si = 0, di = 0;
    u32 ax = bdoor_call(VMWARE_CMD_GETVERSION, &bx, &cx, &dx, &si, &di);
    if (bx == VMWARE_BDOOR_MAGIC && ax != 0xFFFFFFFFu && ax != 0) {
        g_present = true;
        g_version = ax;
        g_vmx_type = cx;
    }
    g_probed = true;
}

bool vmware_backdoor_present(void) {
    u64 f = spin_lock_irqsave(&g_bdoor_lock);
    bdoor_probe_locked();
    bool p = g_present;
    spin_unlock_irqrestore(&g_bdoor_lock, f);
    return p;
}

u32 vmware_backdoor_version(void) {
    u64 f = spin_lock_irqsave(&g_bdoor_lock);
    bdoor_probe_locked();
    u32 v = g_present ? g_version : 0;
    spin_unlock_irqrestore(&g_bdoor_lock, f);
    return v;
}

void vmware_backdoor_info(vmware_backdoor_info_t *out) {
    if (!out) return;
    u64 f = spin_lock_irqsave(&g_bdoor_lock);
    bdoor_probe_locked();
    out->present = g_present;
    out->mock = g_mock_enabled;
    out->version = g_version;
    out->vmx_type = g_vmx_type;
    spin_unlock_irqrestore(&g_bdoor_lock, f);
}

/* ---- GuestRPC message channel (low-bandwidth, 4 bytes per backdoor call) -- */
typedef struct {
    u16 id;
    u32 ck_hi;
    u32 ck_lo;
} msg_chan_t;

static u32 msg_status(u32 cx) {
    return (cx >> 16) & 0xFFFFu;
}

static int msg_open(msg_chan_t *ch) {
    for (int pass = 0; pass < 2; pass++) {
        u32 bx = VMWARE_RPCI_PROTOCOL | (pass == 0 ? VMWARE_MSG_FLAG_COOKIE : 0u);
        u32 cx = VMWARE_MSG_OPEN << 16;
        u32 dx = 0, si = 0, di = 0;
        (void)bdoor_call(VMWARE_CMD_MESSAGE, &bx, &cx, &dx, &si, &di);
        if (msg_status(cx) & VMWARE_MSG_STATUS_OK) {
            ch->id = (u16)(dx >> 16);
            ch->ck_hi = si;
            ch->ck_lo = di;
            return 0;
        }
    }
    return -ENODEV;
}

static int msg_send(msg_chan_t *ch, const u8 *buf, usize len) {
    if (len == 0 || len > VMWARE_RPC_MAX) return -EINVAL;
    u32 bx = (u32)len;
    u32 cx = VMWARE_MSG_SENDSIZE << 16;
    u32 dx = (u32)ch->id << 16, si = ch->ck_hi, di = ch->ck_lo;
    (void)bdoor_call(VMWARE_CMD_MESSAGE, &bx, &cx, &dx, &si, &di);
    if (!(msg_status(cx) & VMWARE_MSG_STATUS_OK)) return -EIO;

    for (usize off = 0; off < len; off += 4) {
        u32 word = 0;
        usize n = len - off;
        if (n > 4) n = 4;
        for (usize k = 0; k < n; k++) word |= (u32)buf[off + k] << (8 * k);
        bx = word;
        cx = VMWARE_MSG_SENDPAYLOAD << 16;
        dx = (u32)ch->id << 16;
        si = ch->ck_hi;
        di = ch->ck_lo;
        (void)bdoor_call(VMWARE_CMD_MESSAGE, &bx, &cx, &dx, &si, &di);
        if (!(msg_status(cx) & VMWARE_MSG_STATUS_OK)) return -EIO;
    }
    return 0;
}

static int msg_recv(msg_chan_t *ch, u8 *out, usize cap, usize *out_len) {
    *out_len = 0;
    u32 bx = 0;
    u32 cx = VMWARE_MSG_RECVSIZE << 16;
    u32 dx = (u32)ch->id << 16, si = ch->ck_hi, di = ch->ck_lo;
    (void)bdoor_call(VMWARE_CMD_MESSAGE, &bx, &cx, &dx, &si, &di);
    u32 st = msg_status(cx);
    if (!(st & VMWARE_MSG_STATUS_OK)) return -EIO;
    if (!(st & VMWARE_MSG_STATUS_RECV)) return 0;

    u32 rtype = dx >> 16;
    usize size = bx;
    if (rtype != VMWARE_MSG_SENDSIZE) return -EIO;
    if (size > cap) {
        /* Abort the transfer with a failed ack. */
        bx = 0;
        cx = VMWARE_MSG_RECVPAYLOAD << 16;
        dx = (u32)ch->id << 16;
        si = ch->ck_hi;
        di = ch->ck_lo;
        (void)bdoor_call(VMWARE_CMD_MESSAGE, &bx, &cx, &dx, &si, &di);
        return -EINVAL;
    }

    for (usize off = 0; off < size; off += 4) {
        bx = VMWARE_MSG_STATUS_OK;
        cx = VMWARE_MSG_RECVPAYLOAD << 16;
        dx = (u32)ch->id << 16;
        si = ch->ck_hi;
        di = ch->ck_lo;
        (void)bdoor_call(VMWARE_CMD_MESSAGE, &bx, &cx, &dx, &si, &di);
        if (!(msg_status(cx) & VMWARE_MSG_STATUS_OK)) return -EIO;
        if ((dx >> 16) != VMWARE_MSG_SENDPAYLOAD) return -EIO;
        usize n = size - off;
        if (n > 4) n = 4;
        for (usize k = 0; k < n; k++) out[off + k] = (u8)((bx >> (8 * k)) & 0xFF);
    }

    bx = VMWARE_MSG_STATUS_OK;
    cx = VMWARE_MSG_RECVSTATUS << 16;
    dx = (u32)ch->id << 16;
    si = ch->ck_hi;
    di = ch->ck_lo;
    (void)bdoor_call(VMWARE_CMD_MESSAGE, &bx, &cx, &dx, &si, &di);
    if (!(msg_status(cx) & VMWARE_MSG_STATUS_OK)) return -EIO;

    *out_len = size;
    return 0;
}

static void msg_close(msg_chan_t *ch) {
    u32 bx = 0;
    u32 cx = VMWARE_MSG_CLOSE << 16;
    u32 dx = (u32)ch->id << 16, si = ch->ck_hi, di = ch->ck_lo;
    (void)bdoor_call(VMWARE_CMD_MESSAGE, &bx, &cx, &dx, &si, &di);
}

/* ---- Key / value validation --------------------------------------------- */
static bool info_key_safe(const char *key) {
    if (!key) return false;
    usize n = strlen(key);
    if (n == 0 || n >= VMWARE_INFO_KEY_MAX) return false;
    if (strncmp(key, "guestinfo.", 10) != 0) return false;
    for (usize i = 0; i < n; i++) {
        char c = key[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!ok) return false;
    }
    return true;
}

static bool info_set_key_allowed(const char *key) {
    static const char *const allowed[] = {
        "guestinfo.ip",
        "guestinfo.hostname",
        "guestinfo.os",
        "guestinfo.yamos.version",
        "guestinfo.yamos.tools",
    };
    for (usize i = 0; i < sizeof(allowed) / sizeof(allowed[0]); i++) {
        if (strcmp(key, allowed[i]) == 0) return true;
    }
    return false;
}

static bool info_value_safe(const char *value) {
    if (!value) return false;
    usize n = strlen(value);
    if (n == 0 || n >= VMWARE_INFO_VAL_MAX) return false;
    if (value[0] == ' ' || value[n - 1] == ' ') return false;
    for (usize i = 0; i < n; i++) {
        u8 c = (u8)value[i];
        if (c < 0x20 || c > 0x7E) return false;
    }
    return true;
}

/* ---- Mock host RPCI handling -------------------------------------------- */
static mock_kv_t *mock_find(mock_kv_t *table, const char *key) {
    for (int i = 0; i < MOCK_MAX_ENTRIES; i++) {
        if (table[i].used && strcmp(table[i].key, key) == 0) return &table[i];
    }
    return NULL;
}

static mock_kv_t *mock_alloc(mock_kv_t *table, const char *key) {
    mock_kv_t *e = mock_find(table, key);
    if (e) return e;
    for (int i = 0; i < MOCK_MAX_ENTRIES; i++) {
        if (!table[i].used) {
            table[i].used = true;
            strncpy(table[i].key, key, sizeof(table[i].key) - 1);
            table[i].key[sizeof(table[i].key) - 1] = 0;
            table[i].value[0] = 0;
            return &table[i];
        }
    }
    return NULL;
}

static int mock_rpci(const char *req, char *reply, usize cap) {
    if (strncmp(req, "info-get ", 9) == 0) {
        const char *key = req + 9;
        mock_kv_t *e = mock_find(g_mock_host, key);
        if (!e) {
            strncpy(reply, "", cap - 1);
            reply[cap - 1] = 0;
            return -ENOENT;
        }
        ksnprintf(reply, cap, "%s", e->value);
        return 0;
    }
    if (strncmp(req, "info-set ", 9) == 0) {
        const char *p = req + 9;
        char key[VMWARE_INFO_KEY_MAX];
        usize klen = 0;
        while (*p && *p != ' ' && klen + 1 < sizeof(key)) key[klen++] = *p++;
        key[klen] = 0;
        if (*p != ' ') return -EINVAL;
        p++;
        if (!info_set_key_allowed(key) || !info_value_safe(p)) return -EINVAL;
        mock_kv_t *e = mock_alloc(g_mock_pub, key);
        if (!e) return -ENOSPC;
        strncpy(e->value, p, sizeof(e->value) - 1);
        e->value[sizeof(e->value) - 1] = 0;
        reply[0] = 0;
        return 0;
    }
    return -EOPNOTSUPP;
}

static int rpci_call(const char *req, usize req_len, char *reply, usize cap) {
    if (g_mock_enabled) {
        char reqz[VMWARE_RPC_MAX];
        if (req_len >= sizeof(reqz)) return -EINVAL;
        memcpy(reqz, req, req_len);
        reqz[req_len] = 0;
        return mock_rpci(reqz, reply, cap);
    }
    if (!g_present) return -ENODEV;

    msg_chan_t ch;
    int rc = msg_open(&ch);
    if (rc != 0) return rc;

    rc = msg_send(&ch, (const u8 *)req, req_len);
    if (rc == 0) {
        u8 buf[VMWARE_RPC_MAX];
        usize n = 0;
        rc = msg_recv(&ch, buf, sizeof(buf), &n);
        if (rc == 0) {
            if (n < 2 || buf[0] != '1' || buf[1] != ' ') {
                rc = (n >= 2 && buf[0] == '0') ? -ENOENT : -EIO;
            } else {
                usize plen = n - 2;
                if (plen >= cap) plen = cap - 1;
                memcpy(reply, buf + 2, plen);
                reply[plen] = 0;
            }
        }
    }
    msg_close(&ch);
    return rc;
}

/* ---- Public guestinfo bridge -------------------------------------------- */
int vmware_backdoor_info_get(const char *key, char *out, usize cap) {
    if (!out || cap == 0) return -EINVAL;
    out[0] = 0;
    if (!info_key_safe(key)) return -EINVAL;

    char req[VMWARE_RPC_MAX];
    int n = ksnprintf(req, sizeof(req), "info-get %s", key);
    if (n <= 0 || (usize)n >= sizeof(req)) return -EINVAL;

    char reply[VMWARE_RPC_MAX];
    u64 f = spin_lock_irqsave(&g_bdoor_lock);
    bdoor_probe_locked();
    int rc = rpci_call(req, (usize)n, reply, sizeof(reply));
    spin_unlock_irqrestore(&g_bdoor_lock, f);
    if (rc != 0) return rc;
    strncpy(out, reply, cap - 1);
    out[cap - 1] = 0;
    return 0;
}

int vmware_backdoor_info_set(const char *key, const char *value) {
    if (!info_key_safe(key) || !info_set_key_allowed(key)) return -EINVAL;
    if (!info_value_safe(value)) return -EINVAL;

    char req[VMWARE_RPC_MAX];
    int n = ksnprintf(req, sizeof(req), "info-set %s %s", key, value);
    if (n <= 0 || (usize)n >= sizeof(req)) return -EINVAL;

    char reply[VMWARE_RPC_MAX];
    u64 f = spin_lock_irqsave(&g_bdoor_lock);
    bdoor_probe_locked();
    int rc = rpci_call(req, (usize)n, reply, sizeof(reply));
    spin_unlock_irqrestore(&g_bdoor_lock, f);
    return rc;
}

int vmware_backdoor_host_time(u64 *sec, u32 *usec) {
    if (!sec) return -EINVAL;
    u64 f = spin_lock_irqsave(&g_bdoor_lock);
    bdoor_probe_locked();
    if (g_mock_enabled && g_mock_time_sec != 0) {
        *sec = g_mock_time_sec;
        if (usec) *usec = 0;
        spin_unlock_irqrestore(&g_bdoor_lock, f);
        return 0;
    }
    if (!g_present) {
        spin_unlock_irqrestore(&g_bdoor_lock, f);
        return -ENODEV;
    }
    u32 bx = 0, cx = 0, dx = 0, si = 0, di = 0;
    u32 ax = bdoor_call(VMWARE_CMD_GETTIMEFULL, &bx, &cx, &dx, &si, &di);
    spin_unlock_irqrestore(&g_bdoor_lock, f);
    if (ax != VMWARE_BDOOR_MAGIC) return -ENOTSUP;
    u64 secs = ((u64)si << 32) | (u64)dx;
    if (secs == 0) return -EIO;
    *sec = secs;
    if (usec) *usec = bx;
    return 0;
}

/* ---- Mock host control (test harness) ------------------------------------ */
void vmware_backdoor_mock_allow_boot(bool allow) {
    u64 f = spin_lock_irqsave(&g_bdoor_lock);
    if (!g_mock_locked) {
        g_mock_allowed = allow;
        g_mock_locked = true;
    }
    spin_unlock_irqrestore(&g_bdoor_lock, f);
}

bool vmware_backdoor_mock_allowed(void) {
    u64 f = spin_lock_irqsave(&g_bdoor_lock);
    bool a = g_mock_allowed;
    spin_unlock_irqrestore(&g_bdoor_lock, f);
    return a;
}

void vmware_backdoor_mock_reset(void) {
    u64 f = spin_lock_irqsave(&g_bdoor_lock);
    g_mock_enabled = false;
    g_mock_time_sec = 0;
    memset(g_mock_host, 0, sizeof(g_mock_host));
    memset(g_mock_pub, 0, sizeof(g_mock_pub));
    spin_unlock_irqrestore(&g_bdoor_lock, f);
}

void vmware_backdoor_mock_enable(bool on) {
    u64 f = spin_lock_irqsave(&g_bdoor_lock);
    bdoor_probe_locked();
    g_mock_enabled = on;
    spin_unlock_irqrestore(&g_bdoor_lock, f);
}

bool vmware_backdoor_mock_enabled(void) {
    u64 f = spin_lock_irqsave(&g_bdoor_lock);
    bool e = g_mock_enabled;
    spin_unlock_irqrestore(&g_bdoor_lock, f);
    return e;
}

int vmware_backdoor_mock_set_info(const char *key, const char *value) {
    if (!info_key_safe(key) || !info_value_safe(value)) return -EINVAL;
    u64 f = spin_lock_irqsave(&g_bdoor_lock);
    mock_kv_t *e = mock_alloc(g_mock_host, key);
    if (e) {
        strncpy(e->value, value, sizeof(e->value) - 1);
        e->value[sizeof(e->value) - 1] = 0;
    }
    spin_unlock_irqrestore(&g_bdoor_lock, f);
    return e ? 0 : -ENOSPC;
}

void vmware_backdoor_mock_set_time(u64 epoch_sec) {
    u64 f = spin_lock_irqsave(&g_bdoor_lock);
    g_mock_time_sec = epoch_sec;
    spin_unlock_irqrestore(&g_bdoor_lock, f);
}

int vmware_backdoor_mock_dump(char *out, usize cap) {
    if (!out || cap == 0) return -EINVAL;
    out[0] = 0;
    usize pos = 0;
    int count = 0;
    u64 f = spin_lock_irqsave(&g_bdoor_lock);
    for (int i = 0; i < MOCK_MAX_ENTRIES; i++) {
        if (!g_mock_pub[i].used) continue;
        int n = ksnprintf(out + pos, cap - pos, "%s=%s\n",
                          g_mock_pub[i].key, g_mock_pub[i].value);
        if (n <= 0 || (usize)n >= cap - pos) break;
        pos += (usize)n;
        count++;
    }
    spin_unlock_irqrestore(&g_bdoor_lock, f);
    return count;
}

/* ---- Kernel self-test ---------------------------------------------------- */
void vmware_backdoor_selftest(void) {
    /* Pure logic checks: key allow-list and value bounds must reject the
     * abuse cases from the threat model even without a hypervisor present. */
    bool ok = true;
    if (info_key_safe("guestinfo.ip") != true) ok = false;
    if (info_key_safe("guestinfo.a b") != false) ok = false;
    if (info_key_safe("notguestinfo.ip") != false) ok = false;
    if (info_set_key_allowed("guestinfo.ip") != true) ok = false;
    if (info_set_key_allowed("guestinfo.yamos.secret") != false) ok = false;
    if (info_set_key_allowed("guestinfo.password") != false) ok = false;
    if (info_value_safe("10.0.2.15") != true) ok = false;
    if (info_value_safe("YamOS 1.1.0 x86_64") != true) ok = false;
    if (info_value_safe("bad\nvalue") != false) ok = false;
    if (info_value_safe("") != false) ok = false;

    /* Mock host round-trip (self-contained, no I/O port touched). */
    vmware_backdoor_mock_reset();
    vmware_backdoor_mock_enable(true);
    char val[VMWARE_INFO_VAL_MAX];
    if (vmware_backdoor_mock_set_info("guestinfo.yamos.power", "shutdown") != 0) ok = false;
    if (vmware_backdoor_info_get("guestinfo.yamos.power", val, sizeof(val)) != 0) ok = false;
    if (strcmp(val, "shutdown") != 0) ok = false;
    if (vmware_backdoor_info_set("guestinfo.ip", "10.0.2.15") != 0) ok = false;
    if (vmware_backdoor_info_set("guestinfo.password", "x") == 0) ok = false;
    char dump[512];
    if (vmware_backdoor_mock_dump(dump, sizeof(dump)) != 1) ok = false;
    if (!strstr(dump, "guestinfo.ip=10.0.2.15")) ok = false;
    vmware_backdoor_mock_reset();

    kprintf_color(ok ? 0xFF00FF88 : 0xFFFF3333,
                  "[VMWARE] backdoor bounded-command self-test: %s\n",
                  ok ? "PASS" : "[ FAIL ]");
}
