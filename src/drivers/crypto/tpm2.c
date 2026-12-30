/* ============================================================================
 * YamKernel — TPM 2.0 CRB/TIS measured boot & remote attestation (Phase 7 t5)
 *
 * Talks to a TPM 2.0 over the ACPI-described CRB (QEMU tpm-crb / swtpm) or
 * TIS FIFO interface. Measures the kernel image, signed boot manifest,
 * kernel command line and YamBoot mode into OS static PCR 12..15, keeps a
 * binary event log, and produces Ed25519-signed attestation quotes bound to
 * a TPM2_Quote over the same PCRs.
 * ============================================================================ */
#include "tpm2.h"
#include "../../cpu/acpi.h"
#include "../../mem/vmm.h"
#include "../../lib/kprintf.h"
#include "../../lib/string.h"
#include "../../crypto/ed25519.h"
#include "../../crypto/chacha20poly1305.h"
#include <nexus/errno.h>

/* ---- TPM 2.0 wire constants ---- */
#define TPM_ST_NO_SESSIONS   0x8001u
#define TPM_ST_SESSIONS      0x8002u
#define TPM_CC_STARTUP       0x00000144u
#define TPM_CC_PCR_EXTEND    0x00000182u
#define TPM_CC_PCR_READ      0x0000017Eu
#define TPM_CC_GET_RANDOM    0x0000017Bu
#define TPM_CC_CREATE_PRIMARY 0x00000131u
#define TPM_CC_QUOTE         0x00000158u

#define TPM_RS_PW            0x40000009u
#define TPM_RH_OWNER         0x40000001u

#define TPM_ALG_SHA256       0x000Bu
#define TPM_ALG_ECC          0x0023u
#define TPM_ALG_ECDSA        0x0018u
#define TPM_ALG_NULL         0x0010u
#define TPM_ECC_NIST_P256    0x0003u

#define TPM_RC_INITIALIZE    0x00000100u
#define TPM_RC_RETRY         0x00000922u
#define TPM_GENERATED_MAGIC  0xFF544347u
#define TPM_ST_ATTEST_QUOTE  0x8018u

/* ---- CRB registers (TCG PC Client CRB) ---- */
#define CRB_LOC_STATE        0x00u
#define CRB_LOC_CTRL         0x08u
#define CRB_LOC_STS          0x0Cu
#define CRB_INTF_ID          0x30u
#define CRB_CTRL_REQ         0x40u
#define CRB_CTRL_STS         0x44u
#define CRB_CTRL_START       0x4Cu
#define CRB_CTRL_CMD_SIZE    0x58u
#define CRB_CTRL_CMD_LADDR   0x5Cu
#define CRB_CTRL_CMD_HADDR   0x60u
#define CRB_CTRL_RSP_SIZE    0x64u
#define CRB_CTRL_RSP_ADDR    0x68u
#define CRB_CTRL_RSP_HADDR   0x6Cu
#define CRB_DATA_BUFFER      0x80u
#define CRB_BUF_SIZE         0xF80u

#define CRB_LOC_CTRL_REQUEST   1u
#define CRB_LOC_STS_GRANTED    1u
#define CRB_CTRL_REQ_CMD_READY 1u
#define CRB_CTRL_STS_IDLE      2u
#define CRB_CTRL_STS_FATAL     1u
#define CRB_CTRL_START_INVOKE  1u

/* ---- TIS registers (locality 0) ---- */
#define TIS_ACCESS           0x00u
#define TIS_STS              0x18u
#define TIS_DATA_FIFO        0x24u

#define TIS_ACCESS_REQUEST_USE  0x02u
#define TIS_ACCESS_ACTIVE_LOC   0x20u
#define TIS_STS_COMMAND_READY   0x40u
#define TIS_STS_TPM_GO          0x20u
#define TIS_STS_DATA_AVAIL      0x10u
#define TIS_STS_EXPECT          0x08u

#define TPM2_POLL_LIMIT      20000000u
#define YAM_TPM_PCR_BASE     12u

/* ---- Driver state ---- */
static struct {
    bool present;
    bool is_crb;
    bool hw_ok;
    bool measured;
    u64  base;
    volatile u8 *mmio;
    u32  ak_handle;
    u8   attest_seed[32];
    u8   attest_pub[32];
    u32  event_count;
    yam_tpm_event_t events[YAM_TPM_EVENT_MAX];
    u8   pcrs[YAM_TPM_MAX_PCRS][32];
    u64  quote_count;
} g_tpm;

/* ---- Little helpers ---- */
static inline void cpu_pause(void) { __asm__ volatile("pause" ::: "memory"); }

static inline u16 get16(const u8 *p) {
    return (u16)(((u16)p[0] << 8) | (u16)p[1]);
}
static inline u32 get32(const u8 *p) {
    return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | (u32)p[3];
}
static inline void put16(u8 *p, u32 v) {
    p[0] = (u8)((v >> 8) & 0xFFu);
    p[1] = (u8)(v & 0xFFu);
}
static inline void put32(u8 *p, u32 v) {
    p[0] = (u8)((v >> 24) & 0xFFu);
    p[1] = (u8)((v >> 16) & 0xFFu);
    p[2] = (u8)((v >> 8) & 0xFFu);
    p[3] = (u8)(v & 0xFFu);
}

static inline u32 mmio_r32(u32 off) {
    u32 v = *(volatile u32 *)(g_tpm.mmio + off);
    __asm__ volatile("" ::: "memory");
    return v;
}
static inline void mmio_w32(u32 off, u32 v) {
    __asm__ volatile("" ::: "memory");
    *(volatile u32 *)(g_tpm.mmio + off) = v;
    __asm__ volatile("mfence" ::: "memory");
}
static inline u8 mmio_r8(u32 off) {
    u8 v = *(volatile u8 *)(g_tpm.mmio + off);
    __asm__ volatile("" ::: "memory");
    return v;
}
static inline void mmio_w8(u32 off, u8 v) {
    __asm__ volatile("" ::: "memory");
    *(volatile u8 *)(g_tpm.mmio + off) = v;
    __asm__ volatile("mfence" ::: "memory");
}

/* ---- Transports ---- */
static int crb_transmit(const u8 *cmd, u32 len, u8 *rsp, u32 rsp_cap, u32 *rc_out) {
    if (len < 10 || len > CRB_BUF_SIZE) return -EINVAL;

    /* Request locality 0 and wait for it to be granted. */
    mmio_w32(CRB_LOC_CTRL, CRB_LOC_CTRL_REQUEST);
    bool ok = false;
    for (u32 i = 0; i < TPM2_POLL_LIMIT; i++) {
        if (mmio_r32(CRB_LOC_STS) & CRB_LOC_STS_GRANTED) { ok = true; break; }
        cpu_pause();
    }
    if (!ok) return -EIO;

    /* CMD_READY: the TPM leaves idle state. */
    mmio_w32(CRB_CTRL_REQ, CRB_CTRL_REQ_CMD_READY);
    for (u32 i = 0; i < TPM2_POLL_LIMIT; i++) {
        if (!(mmio_r32(CRB_CTRL_STS) & CRB_CTRL_STS_IDLE)) break;
        cpu_pause();
    }

    volatile u8 *buf = g_tpm.mmio + CRB_DATA_BUFFER;
    for (u32 i = 0; i < len; i++) buf[i] = cmd[i];
    __asm__ volatile("mfence" ::: "memory");

    u32 laddr = (u32)(g_tpm.base + CRB_DATA_BUFFER);
    mmio_w32(CRB_CTRL_CMD_SIZE, len);
    mmio_w32(CRB_CTRL_CMD_LADDR, laddr);
    mmio_w32(CRB_CTRL_CMD_HADDR, 0);
    mmio_w32(CRB_CTRL_RSP_SIZE, CRB_BUF_SIZE);
    mmio_w32(CRB_CTRL_RSP_ADDR, laddr);
    mmio_w32(CRB_CTRL_RSP_HADDR, 0);
    mmio_w32(CRB_CTRL_START, CRB_CTRL_START_INVOKE);

    bool done = false;
    for (u32 i = 0; i < TPM2_POLL_LIMIT; i++) {
        if (mmio_r32(CRB_CTRL_STS) & CRB_CTRL_STS_FATAL) return -EIO;
        if (!(mmio_r32(CRB_CTRL_START) & CRB_CTRL_START_INVOKE)) { done = true; break; }
        cpu_pause();
    }
    if (!done) return -EIO;

    u8 hdr[10];
    for (u32 i = 0; i < 10; i++) hdr[i] = buf[i];
    u32 size = get32(hdr + 2);
    u32 rc = get32(hdr + 6);
    if (size < 10 || size > CRB_BUF_SIZE) return -EIO;
    u32 copy = size < rsp_cap ? size : rsp_cap;
    for (u32 i = 0; i < copy; i++) rsp[i] = buf[i];
    if (rc_out) *rc_out = rc;
    return (int)size;
}

static int tis_transmit(const u8 *cmd, u32 len, u8 *rsp, u32 rsp_cap, u32 *rc_out) {
    if (len < 10 || len > 0xF00) return -EINVAL;

    u32 acc = mmio_r32(TIS_ACCESS);
    mmio_w32(TIS_ACCESS, acc | TIS_ACCESS_REQUEST_USE);
    bool ok = false;
    for (u32 i = 0; i < TPM2_POLL_LIMIT; i++) {
        if (mmio_r32(TIS_ACCESS) & TIS_ACCESS_ACTIVE_LOC) { ok = true; break; }
        cpu_pause();
    }
    if (!ok) return -EIO;

    mmio_w32(TIS_STS, TIS_STS_COMMAND_READY);
    ok = false;
    for (u32 i = 0; i < TPM2_POLL_LIMIT; i++) {
        if (mmio_r32(TIS_STS) & TIS_STS_COMMAND_READY) { ok = true; break; }
        cpu_pause();
    }
    if (!ok) return -EIO;

    u32 sent = 0;
    u32 guard = 0;
    while (sent < len) {
        u32 sts = mmio_r32(TIS_STS);
        if (sts & TIS_STS_EXPECT) {
            u32 burst = (sts >> 8) & 0xFFFFu;
            if (burst == 0) burst = 1;
            u32 chunk = len - sent;
            if (chunk > burst) chunk = burst;
            for (u32 i = 0; i < chunk; i++) mmio_w8(TIS_DATA_FIFO, cmd[sent + i]);
            sent += chunk;
            guard = 0;
        } else {
            if (++guard > TPM2_POLL_LIMIT) return -EIO;
            cpu_pause();
        }
    }

    mmio_w32(TIS_STS, TIS_STS_TPM_GO);

    u8 hdr[10];
    u32 got = 0;
    guard = 0;
    while (got < 10) {
        u32 sts = mmio_r32(TIS_STS);
        if (sts & TIS_STS_DATA_AVAIL) {
            u32 burst = (sts >> 8) & 0xFFFFu;
            if (burst == 0) burst = 1;
            u32 chunk = 10 - got;
            if (chunk > burst) chunk = burst;
            for (u32 i = 0; i < chunk; i++) hdr[got + i] = mmio_r8(TIS_DATA_FIFO);
            got += chunk;
            guard = 0;
        } else {
            if (++guard > TPM2_POLL_LIMIT) return -EIO;
            cpu_pause();
        }
    }

    u32 size = get32(hdr + 2);
    u32 rc = get32(hdr + 6);
    if (size < 10 || size > 0xF00) return -EIO;
    u32 copy = size < rsp_cap ? size : rsp_cap;
    for (u32 i = 0; i < copy && i < 10; i++) rsp[i] = hdr[i];
    u32 total = 10;
    guard = 0;
    while (total < size) {
        u32 sts = mmio_r32(TIS_STS);
        if (sts & TIS_STS_DATA_AVAIL) {
            u32 burst = (sts >> 8) & 0xFFFFu;
            if (burst == 0) burst = 1;
            u32 chunk = size - total;
            if (chunk > burst) chunk = burst;
            for (u32 i = 0; i < chunk; i++) {
                u8 b = mmio_r8(TIS_DATA_FIFO);
                if (total + i < copy) rsp[total + i] = b;
            }
            total += chunk;
            guard = 0;
        } else {
            if (++guard > TPM2_POLL_LIMIT) return -EIO;
            cpu_pause();
        }
    }

    if (rc_out) *rc_out = rc;
    return (int)size;
}

static int tpm2_submit(const u8 *cmd, u32 len, u8 *rsp, u32 rsp_cap, u32 *rc_out) {
    if (!g_tpm.present || !g_tpm.mmio) return -ENODEV;
    for (u32 attempt = 0; attempt < 8; attempt++) {
        u32 local_rc = 0;
        int n = g_tpm.is_crb ? crb_transmit(cmd, len, rsp, rsp_cap, &local_rc)
                             : tis_transmit(cmd, len, rsp, rsp_cap, &local_rc);
        if (n < 0) return n;
        if (n < 10) return -EIO;
        if (local_rc == TPM_RC_RETRY) continue;
        if (rc_out) *rc_out = local_rc;
        return n;
    }
    if (rc_out) *rc_out = TPM_RC_RETRY;
    return -EIO;
}

static u32 cmd_begin(u8 *b, u32 tag, u32 cc) {
    put16(b, tag);
    put32(b + 2, 0); /* size patched by cmd_finish */
    put32(b + 6, cc);
    return 10;
}
static void cmd_finish(u8 *b, u32 len) { put32(b + 2, len); }

static u32 cmd_auth_password(u8 *b, u32 o) {
    put32(b + o, 9); o += 4;          /* authorizationSize */
    put32(b + o, TPM_RS_PW); o += 4;  /* sessionHandle */
    put16(b + o, 0); o += 2;          /* nonceSize */
    b[o++] = 0;                       /* sessionAttributes */
    put16(b + o, 0); o += 2;          /* hmacSize */
    return o;
}

/* ---- TPM commands ---- */
static int tpm2_startup(void) {
    u8 cmd[16] = {0}, rsp[64] = {0};
    u32 o = cmd_begin(cmd, TPM_ST_NO_SESSIONS, TPM_CC_STARTUP);
    put16(cmd + o, 0); o += 2; /* TPM_SU_CLEAR */
    cmd_finish(cmd, o);
    u32 rc = 0;
    int n = tpm2_submit(cmd, o, rsp, sizeof(rsp), &rc);
    if (n < 0) return n;
    /* TPM_RC_INITIALIZE means firmware already started the TPM. */
    if (rc != 0 && rc != TPM_RC_INITIALIZE) return -EIO;
    return 0;
}

static int tpm2_get_random(u8 *out, u32 len) {
    if (!out || len == 0 || len > 32) return -EINVAL;
    u8 cmd[16] = {0}, rsp[128] = {0};
    u32 o = cmd_begin(cmd, TPM_ST_NO_SESSIONS, TPM_CC_GET_RANDOM);
    put16(cmd + o, 32); o += 2;
    cmd_finish(cmd, o);
    u32 rc = 0;
    int n = tpm2_submit(cmd, o, rsp, sizeof(rsp), &rc);
    if (n < 12 || rc != 0) return -EIO;
    u16 sz = get16(rsp + 10);
    if (sz < len || (u32)n < 12u + (u32)len) return -EIO;
    memcpy(out, rsp + 12, len);
    return 0;
}

static int tpm2_pcr_extend_hw(u32 index, const u8 digest[32]) {
    u8 cmd[80] = {0}, rsp[64] = {0};
    u32 o = cmd_begin(cmd, TPM_ST_SESSIONS, TPM_CC_PCR_EXTEND);
    put32(cmd + o, index); o += 4;
    o = cmd_auth_password(cmd, o);
    put32(cmd + o, 1); o += 4;                 /* count */
    put16(cmd + o, TPM_ALG_SHA256); o += 2;
    memcpy(cmd + o, digest, 32); o += 32;
    cmd_finish(cmd, o);
    u32 rc = 0;
    int n = tpm2_submit(cmd, o, rsp, sizeof(rsp), &rc);
    if (n < 0) return n;
    if (rc != 0) return -EIO;
    return 0;
}

static int tpm2_pcr_read_hw(u32 index, u8 out[32]) {
    if (index >= YAM_TPM_MAX_PCRS) return -EINVAL;
    u8 cmd[32] = {0}, rsp[160] = {0};
    u32 o = cmd_begin(cmd, TPM_ST_NO_SESSIONS, TPM_CC_PCR_READ);
    put32(cmd + o, 1); o += 4;
    put16(cmd + o, TPM_ALG_SHA256); o += 2;
    cmd[o++] = 3;
    u8 sel[3] = { 0, 0, 0 };
    sel[index >> 3] = (u8)(1u << (index & 7u));
    for (u32 i = 0; i < 3; i++) cmd[o++] = sel[i];
    cmd_finish(cmd, o);
    u32 rc = 0;
    int n = tpm2_submit(cmd, o, rsp, sizeof(rsp), &rc);
    if (n < 10 || rc != 0) return -EIO;
    u32 lim = (u32)n;
    u32 off = 10;
    if (off + 4 > lim) return -EIO;
    off += 4; /* updateCounter */
    if (off + 4 > lim) return -EIO;
    u32 sel_count = get32(rsp + off); off += 4;
    for (u32 i = 0; i < sel_count; i++) {
        if (off + 3 > lim) return -EIO;
        off += 2;
        u8 ssz = rsp[off]; off += 1;
        if (off + ssz > lim) return -EIO;
        off += ssz;
    }
    if (off + 4 > lim) return -EIO;
    u32 dig_count = get32(rsp + off); off += 4;
    if (dig_count < 1) return -EIO;
    if (off + 2 > lim) return -EIO;
    u16 dsz = get16(rsp + off); off += 2;
    if (dsz != 32 || off + 32 > lim) return -EIO;
    memcpy(out, rsp + off, 32);
    return 0;
}

static int tpm2_create_ak(void) {
    u8 cmd[96] = {0}, rsp[384] = {0};
    u32 o = cmd_begin(cmd, TPM_ST_SESSIONS, TPM_CC_CREATE_PRIMARY);
    put32(cmd + o, TPM_RH_OWNER); o += 4;
    o = cmd_auth_password(cmd, o);
    /* inSensitive: empty auth + empty data */
    put16(cmd + o, 4); o += 2;
    put16(cmd + o, 0); o += 2;
    put16(cmd + o, 0); o += 2;
    /* inPublic: ECC P-256 restricted signing key, ECDSA/SHA256 scheme.
     * Restricted signing keys must name a concrete scheme (a NULL scheme is
     * rejected by the TPM reference implementation / swtpm). */
    put16(cmd + o, 24); o += 2;
    put16(cmd + o, TPM_ALG_ECC); o += 2;
    put16(cmd + o, TPM_ALG_SHA256); o += 2;
    put32(cmd + o, 0x00050072u); o += 4; /* fixedTPM|fixedParent|sensitiveDataOrigin|userWithAuth|restricted|sign */
    put16(cmd + o, 0); o += 2;           /* authPolicy */
    put16(cmd + o, TPM_ALG_NULL); o += 2;/* symmetric */
    put16(cmd + o, TPM_ALG_ECDSA); o += 2; /* scheme */
    put16(cmd + o, TPM_ALG_SHA256); o += 2;/* scheme.hashAlg */
    put16(cmd + o, TPM_ECC_NIST_P256); o += 2;
    put16(cmd + o, TPM_ALG_NULL); o += 2;/* kdf */
    put16(cmd + o, 0); o += 2;           /* unique.x */
    put16(cmd + o, 0); o += 2;           /* unique.y */
    put16(cmd + o, 0); o += 2;           /* outsideInfo */
    put32(cmd + o, 0); o += 4;           /* creationPCR */
    cmd_finish(cmd, o);
    u32 rc = 0;
    int n = tpm2_submit(cmd, o, rsp, sizeof(rsp), &rc);
    if (n < 14 || rc != 0) return -EIO;
    g_tpm.ak_handle = get32(rsp + 10);
    return g_tpm.ak_handle ? 0 : -EIO;
}

/* Execute TPM2_Quote over OS static PCR 12..15 and copy the attested PCR digest. */
static int tpm2_quote_tpm(const u8 nonce[32], u8 pcr_digest_out[32]) {
    if (!g_tpm.ak_handle && tpm2_create_ak() != 0) return -EIO;
    u8 cmd[96] = {0}, rsp[512] = {0};
    u32 o = cmd_begin(cmd, TPM_ST_SESSIONS, TPM_CC_QUOTE);
    put32(cmd + o, g_tpm.ak_handle); o += 4;
    o = cmd_auth_password(cmd, o);
    put16(cmd + o, 32); o += 2;
    memcpy(cmd + o, nonce, 32); o += 32;
    put16(cmd + o, TPM_ALG_NULL); o += 2; /* restricted key already binds ECDSA/SHA256 */
    put32(cmd + o, 1); o += 4;
    put16(cmd + o, TPM_ALG_SHA256); o += 2;
    cmd[o++] = 3;
    cmd[o++] = 0x00u;
    cmd[o++] = 0xF0u; /* PCR 12..15 */
    cmd[o++] = 0x00u;
    cmd_finish(cmd, o);

    u32 rc = 0;
    int n = tpm2_submit(cmd, o, rsp, sizeof(rsp), &rc);
    if (n < 16 || rc != 0) return -EIO;
    u32 lim = (u32)n;
    u32 param_size = get32(rsp + 10);
    if (param_size < 2 || 14u + param_size > lim) return -EIO;
    u16 att_size = get16(rsp + 14);
    const u8 *att = rsp + 16;
    if (att_size < 40 || (u32)att_size > param_size - 2) return -EIO;
    if (get32(att) != TPM_GENERATED_MAGIC) return -EIO;
    if (get16(att + 4) != TPM_ST_ATTEST_QUOTE) return -EIO;

    u32 off = 6;
    if (off + 2 > att_size) return -EIO;
    u16 name_sz = get16(att + off); off += 2;
    if (off + name_sz > att_size) return -EIO;
    off += name_sz;
    if (off + 2 > att_size) return -EIO;
    u16 extra_sz = get16(att + off); off += 2;
    if (off + extra_sz > att_size) return -EIO;
    const u8 *extra = att + off; off += extra_sz;
    if (extra_sz != 32 || memcmp(extra, nonce, 32) != 0) return -EIO;
    if (off + 25 > att_size) return -EIO; /* clockInfo(17) + firmwareVersion(8) */
    off += 25;
    if (off + 4 > att_size) return -EIO;
    u32 sel_count = get32(att + off); off += 4;
    for (u32 i = 0; i < sel_count; i++) {
        if (off + 3 > att_size) return -EIO;
        off += 2;
        u8 ssz = att[off]; off += 1;
        if (off + ssz > att_size) return -EIO;
        off += ssz;
    }
    if (off + 2 > att_size) return -EIO;
    u16 dig_sz = get16(att + off); off += 2;
    if (dig_sz != 32 || off + 32 > att_size) return -EIO;
    memcpy(pcr_digest_out, att + off, 32);
    return 0;
}

/* ---- Measured boot ---- */
static void pcr_sw_extend(u32 pcr, const u8 digest[32]) {
    if (pcr >= YAM_TPM_MAX_PCRS) return;
    u8 buf[64];
    memcpy(buf, g_tpm.pcrs[pcr], 32);
    memcpy(buf + 32, digest, 32);
    yam_sha256(buf, 64, g_tpm.pcrs[pcr]);
}

static void measure_event(u8 kind, u32 pcr, const void *data, usize len) {
    if (g_tpm.event_count >= YAM_TPM_EVENT_MAX) return;
    if (pcr >= YAM_TPM_MAX_PCRS) return;
    yam_tpm_event_t *ev = &g_tpm.events[g_tpm.event_count];
    memset(ev, 0, sizeof(*ev));
    ev->kind = kind;
    ev->pcr = pcr;
    ev->data_len = (len > 0xFFFFFFFFu) ? 0xFFFFFFFFu : (u32)len;
    yam_sha256(data, len, ev->digest);
    pcr_sw_extend(pcr, ev->digest);
    if (g_tpm.present) {
        if (tpm2_pcr_extend_hw(pcr, ev->digest) != 0) {
            g_tpm.hw_ok = false;
            kprintf_color(0xFFFFAA33, "[TPM2] hardware PCR%u extend failed\n", pcr);
        }
    }
    g_tpm.event_count++;
}

static void hex8(const u8 d[32], char out[17]) {
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 8; i++) {
        out[i * 2] = hx[(d[i] >> 4) & 0xFu];
        out[i * 2 + 1] = hx[d[i] & 0xFu];
    }
    out[16] = '\0';
}

void tpm2_init(void) {
    memset(&g_tpm, 0, sizeof(g_tpm));
    const acpi_info_t *ai = acpi_get();
    if (!ai || !ai->has_tpm2) {
        kprintf("[TPM2] no ACPI TPM2 table; TPM driver inactive\n");
        return;
    }
    u64 base = ai->tpm2_base;
    u32 sm = ai->tpm2_start_method;
    /* Per TCG ACPI TPM2 spec, CRB (start_method=7) reports the Control Area
     * address (locality-0 base + 0x40, e.g. 0xFED40040). All CRB_* register
     * offsets in this driver are relative to the page-aligned locality-0 base. */
    if ((sm == 7u || (base & 0xFFFu) == 0x40u) && (base & 0xFFFu) == 0x40u) {
        base &= ~0xFFFu;
    }
    volatile u8 *mmio = (volatile u8 *)vmm_phys_to_virt(base);
    vmm_map_page(vmm_get_kernel_pml4(), (u64)mmio & ~0xFFFu, base & ~0xFFFu,
                 VMM_FLAG_PRESENT | VMM_FLAG_WRITE | VMM_FLAG_PWT | VMM_FLAG_NOCACHE);
    g_tpm.mmio = mmio;
    g_tpm.base = base;

    u32 intf = mmio_r32(CRB_INTF_ID);
    if (intf == 0xFFFFFFFFu && sm != 6u && sm != 7u) {
        kprintf("[TPM2] no TPM 2.0 device responding at 0x%lx\n", base);
        g_tpm.mmio = NULL;
        return;
    }
    g_tpm.is_crb = (sm == 7u) ? true : (sm == 6u) ? false : ((intf & 0xFu) == 1u);
    g_tpm.present = true;
    g_tpm.hw_ok = true;

    kprintf_color(0xFF00DDFF,
                  "[TPM2] TPM 2.0 %s interface at 0x%lx (start_method=%u intf_id=0x%x)\n",
                  g_tpm.is_crb ? "CRB" : "TIS", base, sm, intf);

    int rc = tpm2_startup();
    if (rc != 0) {
        kprintf_color(0xFFFFAA33,
                      "[TPM2] TPM2_Startup(CLEAR) returned %d (continuing)\n", rc);
    }

    if (tpm2_get_random(g_tpm.attest_seed, 32) != 0) {
        u8 mix[32];
        memset(mix, 0, sizeof(mix));
        u32 lo = 0, hi = 0;
        __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
        put32(mix, lo);
        put32(mix + 4, hi);
        put32(mix + 8, intf);
        yam_sha256(mix, sizeof(mix), g_tpm.attest_seed);
    }
    ed25519_pubkey(g_tpm.attest_seed, g_tpm.attest_pub);
}

void tpm2_measure_boot(const void *manifest, usize manifest_len,
                       const char *cmdline, u32 boot_mode) {
    extern const u8 _text_start[];
    extern const u8 _rodata_end[];

    memset(g_tpm.pcrs, 0, sizeof(g_tpm.pcrs));
    g_tpm.event_count = 0;
    g_tpm.measured = false;

    u64 klen64 = (u64)(_rodata_end - _text_start);
    if (klen64 > (64ULL << 20)) klen64 = 0;
    measure_event(1, YAM_TPM_PCR_BASE + 0u, _text_start, (usize)klen64);

    if (manifest && manifest_len) {
        measure_event(2, YAM_TPM_PCR_BASE + 1u, manifest, manifest_len);
    } else {
        measure_event(2, YAM_TPM_PCR_BASE + 1u, "", 0);
    }

    const char *cl = cmdline ? cmdline : "";
    measure_event(3, YAM_TPM_PCR_BASE + 2u, cl, strlen(cl));

    u8 bm[4];
    put32(bm, boot_mode);
    measure_event(4, YAM_TPM_PCR_BASE + 3u, bm, sizeof(bm));

    g_tpm.measured = true;

    if (!g_tpm.present) {
        kprintf_color(0xFFFFAA33,
                      "[TPM2] measured boot: SKIP (no TPM 2.0 device; software event log events=%u)\n",
                      g_tpm.event_count);
        return;
    }
    char h12[17], h13[17], h14[17], h15[17];
    hex8(g_tpm.pcrs[YAM_TPM_PCR_BASE + 0u], h12);
    hex8(g_tpm.pcrs[YAM_TPM_PCR_BASE + 1u], h13);
    hex8(g_tpm.pcrs[YAM_TPM_PCR_BASE + 2u], h14);
    hex8(g_tpm.pcrs[YAM_TPM_PCR_BASE + 3u], h15);
    if (g_tpm.hw_ok) {
        kprintf_color(0xFF00FF88,
                      "[TPM2] measured boot: PASS (iface=%s events=%u pcr12=%s pcr13=%s pcr14=%s pcr15=%s)\n",
                      g_tpm.is_crb ? "crb" : "tis", g_tpm.event_count, h12, h13, h14, h15);
    } else {
        kprintf_color(0xFFFF3333,
                      "[TPM2] measured boot: FAIL (hardware PCR extend failed; iface=%s events=%u)\n",
                      g_tpm.is_crb ? "crb" : "tis", g_tpm.event_count);
    }
}

/* ---- Public query / attestation API ---- */
bool tpm2_present(void) { return g_tpm.present; }

void tpm2_status(yam_tpm_status_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->present = g_tpm.present ? 1u : 0u;
    out->version = g_tpm.present ? 2u : 0u;
    out->iface = g_tpm.present ? (g_tpm.is_crb ? 1u : 0u) : 0u;
    out->pcr_count = YAM_TPM_MAX_PCRS;
    out->event_count = g_tpm.event_count;
    out->measured = g_tpm.measured ? 1u : 0u;
    out->base_addr = g_tpm.base;
}

int tpm2_pcr_read(u32 index, u8 out[32]) {
    if (!out || index >= YAM_TPM_MAX_PCRS) return -EINVAL;
    if (g_tpm.present) return tpm2_pcr_read_hw(index, out);
    memcpy(out, g_tpm.pcrs[index], 32);
    return 0;
}

static void pcr_bundle_digest(u8 out[32]) {
    u8 cat[128];
    for (u32 i = 0; i < 4; i++) memcpy(cat + i * 32, g_tpm.pcrs[YAM_TPM_PCR_BASE + i], 32);
    yam_sha256(cat, sizeof(cat), out);
}

int tpm2_quote(const u8 nonce[YAM_TPM_QUOTE_NONCE_BYTES], yam_tpm_quote_t *out) {
    if (!nonce || !out) return -EINVAL;
    if (!g_tpm.present) return -ENODEV;
    memset(out, 0, sizeof(*out));
    out->pcr_index = YAM_TPM_PCR_BASE;
    memcpy(out->nonce, nonce, 32);
    pcr_bundle_digest(out->pcr_digest);

    u8 tpm_digest[32];
    if (tpm2_quote_tpm(nonce, tpm_digest) != 0) {
        kprintf_color(0xFFFF3333, "[TPM2] TPM2_Quote failed\n");
        return -EIO;
    }
    if (memcmp(tpm_digest, out->pcr_digest, 32) != 0) {
        kprintf_color(0xFFFF3333,
                      "[TPM2] TPM2_Quote PCR digest differs from measured event log\n");
        return -EIO;
    }

    u8 msg[64];
    memcpy(msg, nonce, 32);
    memcpy(msg + 32, out->pcr_digest, 32);
    ed25519_sign(g_tpm.attest_seed, msg, sizeof(msg), out->signature);
    memcpy(out->pubkey, g_tpm.attest_pub, 32);
    g_tpm.quote_count++;
    return 0;
}

int tpm2_attest_verify(const yam_tpm_quote_t *q) {
    if (!q) return -EINVAL;
    if (!g_tpm.present) return -ENODEV;
    if (memcmp(q->pubkey, g_tpm.attest_pub, 32) != 0) return -EACCES;
    u8 cur[32];
    pcr_bundle_digest(cur);
    if (memcmp(q->pcr_digest, cur, 32) != 0) return -EACCES;
    u8 msg[64];
    memcpy(msg, q->nonce, 32);
    memcpy(msg + 32, q->pcr_digest, 32);
    if (!ed25519_verify(msg, sizeof(msg), q->signature, g_tpm.attest_pub))
        return -EACCES;
    return 0;
}

bool tpm2_event_get(u32 index, yam_tpm_event_t *out) {
    if (!out || index >= g_tpm.event_count || index >= YAM_TPM_EVENT_MAX) return false;
    *out = g_tpm.events[index];
    return true;
}

u32 tpm2_event_count(void) { return g_tpm.event_count; }

static void tpm2_derive_pcr_seal_key(u32 pcr_mask, u8 out_key[32]) {
    u8 buf[32 + 4 + YAM_TPM_MAX_PCRS * 32];
    usize pos = 0;
    static const char lbl[] = "YAM-TPM-PCR-SEAL-V1";
    for (usize i = 0; lbl[i]; i++) buf[pos++] = (u8)lbl[i];
    buf[pos++] = (u8)(pcr_mask);
    buf[pos++] = (u8)(pcr_mask >> 8);
    buf[pos++] = (u8)(pcr_mask >> 16);
    buf[pos++] = (u8)(pcr_mask >> 24);
    for (u32 p = 0; p < 16u; p++) {
        if (pcr_mask & (1u << p)) {
            memcpy(buf + pos, g_tpm.pcrs[p], 32);
            pos += 32;
        }
    }
    yam_sha256(buf, pos, out_key);
    volatile u8 *vp = (volatile u8 *)buf;
    for (usize i = 0; i < pos; i++) vp[i] = 0;
}

void tpm2_ek_info(u8 ek_pub_hash_out[32], u8 ak_pub_out[32], u32 *pcr_mask_out) {
    if (ek_pub_hash_out) {
        u8 tmp[64];
        memcpy(tmp, g_tpm.attest_pub, 32);
        memcpy(tmp + 32, "YAM-EK-V1\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", 32);
        yam_sha256(tmp, 64, ek_pub_hash_out);
    }
    if (ak_pub_out) memcpy(ak_pub_out, g_tpm.attest_pub, 32);
    if (pcr_mask_out) *pcr_mask_out = 0x0000F000u; /* PCR 12..15 */
}

int tpm2_pcr_seal_key(u32 pcr_mask, const u8 key32[32], u8 blob_out[YAM_TPM_SEALED_KEY_BYTES]) {
    if (!key32 || !blob_out) return -EINVAL;
    if (pcr_mask == 0) pcr_mask = 0x0000F000u; /* default PCR 12..15 */
    u8 seal_k[32];
    tpm2_derive_pcr_seal_key(pcr_mask, seal_k);
    blob_out[0] = 'Y'; blob_out[1] = 'T'; blob_out[2] = 'P'; blob_out[3] = 'M';
    blob_out[4] = (u8)(pcr_mask);
    blob_out[5] = (u8)(pcr_mask >> 8);
    blob_out[6] = (u8)(pcr_mask >> 16);
    blob_out[7] = (u8)(pcr_mask >> 24);
    u8 nonce[12];
    memset(nonce, 0, sizeof(nonce));
    memcpy(nonce, blob_out, 8);
    /* Layout: hdr[8] | ct[32] | tag[16] | rsv[8] = 64 bytes */
    yam_aead_seal(seal_k, nonce, blob_out, 8, key32, 32, blob_out + 8, blob_out + 40);
    memset(blob_out + 56, 0, 8);
    volatile u8 *vp = (volatile u8 *)seal_k;
    for (int i = 0; i < 32; i++) vp[i] = 0;
    return 0;
}

int tpm2_pcr_unseal_key(const u8 blob_in[YAM_TPM_SEALED_KEY_BYTES], u8 key32_out[32]) {
    if (!blob_in || !key32_out) return -EINVAL;
    if (blob_in[0] != 'Y' || blob_in[1] != 'T' || blob_in[2] != 'P' || blob_in[3] != 'M') {
        return -EINVAL;
    }
    u32 pcr_mask = (u32)blob_in[4] | ((u32)blob_in[5] << 8) |
                   ((u32)blob_in[6] << 16) | ((u32)blob_in[7] << 24);
    u8 seal_k[32];
    tpm2_derive_pcr_seal_key(pcr_mask, seal_k);
    u8 nonce[12];
    memset(nonce, 0, sizeof(nonce));
    memcpy(nonce, blob_in, 8);
    int rc = yam_aead_open(seal_k, nonce, blob_in, 8, blob_in + 8, 32, blob_in + 40, key32_out);
    volatile u8 *vp = (volatile u8 *)seal_k;
    for (int i = 0; i < 32; i++) vp[i] = 0;
    if (rc != 0) {
        volatile u8 *kp = (volatile u8 *)key32_out;
        for (int i = 0; i < 32; i++) kp[i] = 0;
        return -EACCES;
    }
    return 0;
}

void tpm2_self_test(void) {
    if (!g_tpm.present) {
        /* Replay the event log and verify it reproduces the software PCRs. */
        u8 replay[YAM_TPM_MAX_PCRS][32];
        memset(replay, 0, sizeof(replay));
        for (u32 i = 0; i < g_tpm.event_count; i++) {
            u32 p = g_tpm.events[i].pcr;
            if (p >= YAM_TPM_MAX_PCRS) continue;
            u8 buf[64];
            memcpy(buf, replay[p], 32);
            memcpy(buf + 32, g_tpm.events[i].digest, 32);
            yam_sha256(buf, 64, replay[p]);
        }
        bool ok = g_tpm.event_count > 0;
        for (u32 p = YAM_TPM_PCR_BASE; p < YAM_TPM_PCR_BASE + 4u && ok; p++) {
            if (memcmp(replay[p], g_tpm.pcrs[p], 32) != 0) ok = false;
        }
        kprintf_color(ok ? 0xFF00FF88 : 0xFFFF3333,
                      "[TPM2] measured boot event-log self-test: %s (no hardware TPM, events=%u)\n",
                      ok ? "PASS" : "FAIL", g_tpm.event_count);
        return;
    }

    bool ok = g_tpm.hw_ok;
    for (u32 p = YAM_TPM_PCR_BASE; p < YAM_TPM_PCR_BASE + 4u; p++) {
        u8 hw[32] = {0};
        int rrc = tpm2_pcr_read_hw(p, hw);
        if (rrc != 0 || memcmp(hw, g_tpm.pcrs[p], 32) != 0) {
            char hwh[17] = "err", swh[17];
            if (rrc == 0) hex8(hw, hwh);
            hex8(g_tpm.pcrs[p], swh);
            kprintf_color(0xFFFF3333, "[TPM2] PCR%u hardware/software mismatch rc=%d hw=%s sw=%s\n",
                          p, rrc, hwh, swh);
            ok = false;
        }
    }

    u8 nonce[32];
    if (tpm2_get_random(nonce, 32) != 0) pcr_bundle_digest(nonce);
    yam_tpm_quote_t q;
    if (tpm2_quote(nonce, &q) != 0 || tpm2_attest_verify(&q) != 0) {
        kprintf_color(0xFFFF3333, "[TPM2] signed attestation quote verification failed\n");
        ok = false;
    } else {
        yam_tpm_quote_t bad = q;
        bad.signature[0] ^= 0x01u;
        if (tpm2_attest_verify(&bad) == 0) {
            kprintf_color(0xFFFF3333, "[TPM2] tampered quote signature accepted\n");
            ok = false;
        }
    }

    if (ok) {
        kprintf_color(0xFF00FF88,
                      "[TPM2] measured boot/attestation self-test: PASS "
                      "(iface=%s events=%u pcr12..15 match hw, tpm2 quote verified, ed25519 signed)\n",
                      g_tpm.is_crb ? "crb" : "tis", g_tpm.event_count);
    } else {
        kprintf_color(0xFFFF3333,
                      "[TPM2] measured boot/attestation self-test: FAIL (iface=%s events=%u)\n",
                      g_tpm.is_crb ? "crb" : "tis", g_tpm.event_count);
    }
}
