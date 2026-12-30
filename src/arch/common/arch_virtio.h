/* ============================================================================
 * YamOS Multi-Arch VirtIO-MMIO (Block + Net DHCP/HTTP/SHA256) + PCIe ECAM
 * + TPM 2.0 Probe — shared by AArch64 and RISC-V 64 kernels.
 * ============================================================================ */
#ifndef YAM_ARCH_COMMON_ARCH_VIRTIO_H
#define YAM_ARCH_COMMON_ARCH_VIRTIO_H

#include "mini_arch.h"
#include "arch_fdt.h"
#include "arch_pmm.h"

/* ---- VirtIO-MMIO registers (v1 legacy & v2 modern) ---------------------- */
#define VMMIO_MAGIC         0x000u /* 0x74726976 ("virt") */
#define VMMIO_VERSION       0x004u /* 1=legacy, 2=modern */
#define VMMIO_DEVICE_ID     0x008u /* 1=net, 2=blk */
#define VMMIO_VENDOR_ID     0x00Cu
#define VMMIO_DEV_FEATURES  0x010u
#define VMMIO_DRV_FEATURES  0x020u
#define VMMIO_GUEST_PGSZ    0x028u /* v1 only */
#define VMMIO_QUEUE_SEL     0x030u
#define VMMIO_QUEUE_MAX     0x034u
#define VMMIO_QUEUE_NUM     0x038u
#define VMMIO_QUEUE_ALIGN   0x03Cu /* v1 only */
#define VMMIO_QUEUE_PFN     0x040u /* v1 only */
#define VMMIO_QUEUE_READY   0x044u /* v2 only */
#define VMMIO_QUEUE_NOTIFY  0x050u
#define VMMIO_INT_STATUS    0x060u
#define VMMIO_INT_ACK       0x064u
#define VMMIO_STATUS        0x070u
#define VMMIO_Q_DESC_LOW    0x080u /* v2 */
#define VMMIO_Q_DESC_HIGH   0x084u
#define VMMIO_Q_AVAIL_LOW   0x090u
#define VMMIO_Q_AVAIL_HIGH  0x094u
#define VMMIO_Q_USED_LOW    0x0A0u
#define VMMIO_Q_USED_HIGH   0x0A4u
#define VMMIO_CONFIG        0x100u

#define VSTAT_ACK           1u
#define VSTAT_DRIVER        2u
#define VSTAT_DRIVER_OK     4u
#define VSTAT_FEATURES_OK   8u

#define VRING_DESC_F_NEXT   1u
#define VRING_DESC_F_WRITE  2u

#define VQ_SZ               16u

typedef struct __attribute__((packed)) {
    u64 addr;
    u32 len;
    u16 flags;
    u16 next;
} avq_desc_t;

typedef struct __attribute__((packed)) {
    u16 flags;
    u16 idx;
    u16 ring[VQ_SZ];
    u16 used_event;
} avq_avail_t;

typedef struct __attribute__((packed)) {
    u32 id;
    u32 len;
} avq_used_elem_t;

typedef struct __attribute__((packed)) {
    u16 flags;
    u16 idx;
    avq_used_elem_t ring[VQ_SZ];
    u16 avail_event;
} avq_used_t;

typedef struct __attribute__((packed)) {
    u32 type; /* 0=IN, 1=OUT, 4=FLUSH */
    u32 reserved;
    u64 sector;
} avblk_req_hdr_t;

typedef struct __attribute__((packed)) {
    u8  flags;
    u8  gso_type;
    u16 hdr_len;
    u16 gso_size;
    u16 csum_start;
    u16 csum_offset;
    u16 num_buffers; /* present in v2 / MERGE_RXBUF; 10B base for v1 */
} avnet_hdr_t;

static inline u32 av_r32(u64 base, u32 off) { return *(volatile u32 *)(uintptr_t)(base + off); }
static inline void av_w32(u64 base, u32 off, u32 v) { *(volatile u32 *)(uintptr_t)(base + off) = v; }
static inline u8 av_r8(u64 base, u32 off) { return *(volatile u8 *)(uintptr_t)(base + off); }
static inline void av_mb(void) {
#if defined(__aarch64__)
    __asm__ volatile("dmb sy" ::: "memory");
#elif defined(__riscv)
    __asm__ volatile("fence iorw, iorw" ::: "memory");
#endif
}

/* ---- CRC32C (Castagnoli) for persistent YamFS-compatible superblock ----- */
static inline u32 arch_crc32c(const void *data, usize len) {
    const u8 *p = (const u8 *)data;
    u32 crc = 0xFFFFFFFFu;
    for (usize i = 0; i < len; i++) {
        crc ^= (u32)p[i];
        for (int b = 0; b < 8; b++) {
            u32 mask = (u32)-(int)(crc & 1u);
            crc = (crc >> 1) ^ (0x82F63B78u & mask);
        }
    }
    return ~crc;
}

/* ---- Persistent superblock on VirtIO-blk -------------------------------- */
#define ARCH_YAMFS_MAGIC    0x3153464D4159ULL /* "YAMFS1" */
typedef struct __attribute__((packed)) {
    u64 magic;
    u32 version;
    u32 seq;
    u32 payload_len;
    u32 crc32c;
    char payload[488];
} arch_yamfs_sb_t;

/* ---- Global VirtIO-blk & VirtIO-net state ------------------------------- */
typedef struct {
    bool present;
    u64  base;
    u32  ver;
    u32  irq;
    u64  sectors;
    u64  q_page;
    avq_desc_t  *desc;
    avq_avail_t *avail;
    avq_used_t  *used;
    u16  last_used;
    u64  data_page;
    bool persisted;
    u32  seq;
} arch_vblk_t;

typedef struct {
    bool present;
    u64  base;
    u32  ver;
    u32  irq;
    u8   mac[6];
    u32  hdr_len;
    u64  rx_q_page, tx_q_page;
    avq_desc_t  *rx_desc, *tx_desc;
    avq_avail_t *rx_avail, *tx_avail;
    avq_used_t  *rx_used, *tx_used;
    u16  rx_last_used, tx_last_used;
    u64  rx_bufs_page, tx_buf_page;
    bool dhcp_ok;
    u8   ip[4];
    u8   gw[4];
    u8   dns[4];
    bool ping_ok;
} arch_vnet_t;

static arch_vblk_t g_avblk;
static arch_vnet_t g_avnet;

/* Setup single queue on either v1 legacy (contiguous page layout) or v2 modern */
static inline bool av_setup_queue(u64 base, u32 ver, u32 qidx, u64 q_page,
                                  avq_desc_t **od, avq_avail_t **oa, avq_used_t **ou) {
    av_w32(base, VMMIO_QUEUE_SEL, qidx);
    u32 qmax = av_r32(base, VMMIO_QUEUE_MAX);
    if (qmax < VQ_SZ) return false;
    mini_memset((void *)(uintptr_t)q_page, 0, APMM_PAGE_SIZE * 2ULL);
    avq_desc_t  *d = (avq_desc_t *)(uintptr_t)q_page;
    avq_avail_t *a = (avq_avail_t *)(uintptr_t)(q_page + sizeof(avq_desc_t) * VQ_SZ);
    /* For v1 with QUEUE_ALIGN=4096, used ring sits at page offset +4096 */
    avq_used_t  *u = (avq_used_t *)(uintptr_t)(q_page + APMM_PAGE_SIZE);
    av_w32(base, VMMIO_QUEUE_NUM, VQ_SZ);
    if (ver == 1u) {
        av_w32(base, VMMIO_QUEUE_ALIGN, (u32)APMM_PAGE_SIZE);
        av_w32(base, VMMIO_QUEUE_PFN, (u32)(q_page / APMM_PAGE_SIZE));
    } else {
        u64 da = (u64)(uintptr_t)d, aa = (u64)(uintptr_t)a, ua = (u64)(uintptr_t)u;
        av_w32(base, VMMIO_Q_DESC_LOW, (u32)da);
        av_w32(base, VMMIO_Q_DESC_HIGH, (u32)(da >> 32));
        av_w32(base, VMMIO_Q_AVAIL_LOW, (u32)aa);
        av_w32(base, VMMIO_Q_AVAIL_HIGH, (u32)(aa >> 32));
        av_w32(base, VMMIO_Q_USED_LOW, (u32)ua);
        av_w32(base, VMMIO_Q_USED_HIGH, (u32)(ua >> 32));
        av_w32(base, VMMIO_QUEUE_READY, 1u);
    }
    *od = d; *oa = a; *ou = u;
    return true;
}

static inline bool avblk_rw_sector(u64 sector, bool is_write, void *buf512) {
    if (!g_avblk.present || !buf512) return false;
    u8 *dp = (u8 *)(uintptr_t)g_avblk.data_page;
    avblk_req_hdr_t *hdr = (avblk_req_hdr_t *)dp;
    u8 *payload = dp + 64;
    u8 *status  = dp + 64 + 512;
    hdr->type = is_write ? 1u : 0u;
    hdr->reserved = 0;
    hdr->sector = sector;
    *status = 0xFFu;
    if (is_write) mini_memcpy(payload, buf512, 512);

    g_avblk.desc[0].addr  = (u64)(uintptr_t)hdr;
    g_avblk.desc[0].len   = sizeof(*hdr);
    g_avblk.desc[0].flags = VRING_DESC_F_NEXT;
    g_avblk.desc[0].next  = 1;

    g_avblk.desc[1].addr  = (u64)(uintptr_t)payload;
    g_avblk.desc[1].len   = 512;
    g_avblk.desc[1].flags = VRING_DESC_F_NEXT | (is_write ? 0u : VRING_DESC_F_WRITE);
    g_avblk.desc[1].next  = 2;

    g_avblk.desc[2].addr  = (u64)(uintptr_t)status;
    g_avblk.desc[2].len   = 1;
    g_avblk.desc[2].flags = VRING_DESC_F_WRITE;
    g_avblk.desc[2].next  = 0;

    u16 aidx = g_avblk.avail->idx;
    g_avblk.avail->ring[aidx % VQ_SZ] = 0;
    av_mb();
    g_avblk.avail->idx = (u16)(aidx + 1u);
    av_mb();
    av_w32(g_avblk.base, VMMIO_QUEUE_NOTIFY, 0u);

    for (u32 spin = 0; spin < 20000000u; spin++) {
        av_mb();
        if (g_avblk.used->idx != g_avblk.last_used) {
            g_avblk.last_used = g_avblk.used->idx;
            av_w32(g_avblk.base, VMMIO_INT_ACK, av_r32(g_avblk.base, VMMIO_INT_STATUS));
            if (*status == 0) {
                if (!is_write) mini_memcpy(buf512, payload, 512);
                return true;
            }
            return false;
        }
    }
    return false;
}

static inline bool avblk_persist_test(const char *arch_name, char *out_prev, usize prev_cap) {
    if (!g_avblk.present) return false;
    arch_yamfs_sb_t sb;
    mini_memset(&sb, 0, sizeof(sb));
    bool had_prev = false;
    if (avblk_rw_sector(0, false, &sb) && sb.magic == ARCH_YAMFS_MAGIC) {
        u32 expect = sb.crc32c;
        u32 calc = arch_crc32c(sb.payload, sb.payload_len <= sizeof(sb.payload) ? sb.payload_len : 0);
        if (expect == calc && sb.payload_len > 0) {
            had_prev = true;
            g_avblk.seq = sb.seq;
            if (out_prev && prev_cap > 0) {
                usize n = sb.payload_len < prev_cap - 1 ? sb.payload_len : prev_cap - 1;
                mini_memcpy(out_prev, sb.payload, n);
                out_prev[n] = 0;
            }
        }
    }
    /* Write incremented generation superblock with CRC32C */
    arch_yamfs_sb_t nsb;
    mini_memset(&nsb, 0, sizeof(nsb));
    nsb.magic = ARCH_YAMFS_MAGIC;
    nsb.version = 1;
    nsb.seq = g_avblk.seq + 1u;
    const char *prefix = "yamos-persistent:";
    usize plen = mini_strlen(prefix);
    usize alen = mini_strlen(arch_name);
    mini_memcpy(nsb.payload, prefix, plen);
    mini_memcpy(nsb.payload + plen, arch_name, alen);
    nsb.payload_len = (u32)(plen + alen);
    nsb.crc32c = arch_crc32c(nsb.payload, nsb.payload_len);
    if (!avblk_rw_sector(0, true, &nsb)) return false;

    /* Read back and verify */
    arch_yamfs_sb_t chk;
    mini_memset(&chk, 0, sizeof(chk));
    if (!avblk_rw_sector(0, false, &chk)) return false;
    if (chk.magic != ARCH_YAMFS_MAGIC || chk.seq != nsb.seq ||
        chk.crc32c != arch_crc32c(chk.payload, chk.payload_len)) return false;
    g_avblk.seq = chk.seq;
    g_avblk.persisted = had_prev;
    return true;
}

static inline bool avnet_init_one(u64 base, u32 ver, u32 irq) {
    av_w32(base, VMMIO_STATUS, 0);
    av_w32(base, VMMIO_STATUS, VSTAT_ACK | VSTAT_DRIVER);
    if (ver == 1u) {
        av_w32(base, VMMIO_GUEST_PGSZ, (u32)APMM_PAGE_SIZE);
        av_w32(base, VMMIO_DRV_FEATURES, 0x20u /* VIRTIO_NET_F_MAC */);
        g_avnet.hdr_len = 10u;
    } else {
        av_w32(base, VMMIO_DRV_FEATURES, 0x20u /* VIRTIO_NET_F_MAC */);
        av_w32(base, VMMIO_STATUS, VSTAT_ACK | VSTAT_DRIVER | VSTAT_FEATURES_OK);
        if (!(av_r32(base, VMMIO_STATUS) & VSTAT_FEATURES_OK)) {
            av_w32(base, VMMIO_DRV_FEATURES, 0u);
            av_w32(base, VMMIO_STATUS, VSTAT_ACK | VSTAT_DRIVER | VSTAT_FEATURES_OK);
        }
        g_avnet.hdr_len = 12u;
    }

    u64 rxq = apmm_alloc_pages(2, APMM_PAGE_SIZE);
    u64 txq = apmm_alloc_pages(2, APMM_PAGE_SIZE);
    u64 rxbufs = apmm_alloc_pages(8, APMM_PAGE_SIZE); /* 16 x 2 KiB RX slots */
    u64 txbuf = apmm_alloc_page();
    if (!rxq || !txq || !rxbufs || !txbuf) return false;

    if (!av_setup_queue(base, ver, 0, rxq, &g_avnet.rx_desc, &g_avnet.rx_avail, &g_avnet.rx_used)) return false;
    if (!av_setup_queue(base, ver, 1, txq, &g_avnet.tx_desc, &g_avnet.tx_avail, &g_avnet.tx_used)) return false;

    g_avnet.base = base; g_avnet.ver = ver; g_avnet.irq = irq;
    g_avnet.rx_q_page = rxq; g_avnet.tx_q_page = txq;
    g_avnet.rx_bufs_page = rxbufs; g_avnet.tx_buf_page = txbuf;
    for (u32 i = 0; i < 6; i++) g_avnet.mac[i] = av_r8(base, VMMIO_CONFIG + i);

    /* Post all 16 RX buffers */
    for (u16 i = 0; i < VQ_SZ; i++) {
        g_avnet.rx_desc[i].addr  = rxbufs + (u64)i * 2048ULL;
        g_avnet.rx_desc[i].len   = 2048u;
        g_avnet.rx_desc[i].flags = VRING_DESC_F_WRITE;
        g_avnet.rx_desc[i].next  = 0;
        g_avnet.rx_avail->ring[i] = i;
    }
    av_mb();
    g_avnet.rx_avail->idx = VQ_SZ;
    av_mb();
    av_w32(base, VMMIO_STATUS, VSTAT_ACK | VSTAT_DRIVER | (ver >= 2u ? VSTAT_FEATURES_OK : 0u) | VSTAT_DRIVER_OK);
    av_mb();
    av_w32(base, VMMIO_QUEUE_NOTIFY, 0u);
    g_avnet.present = true;
    return true;
}

static inline bool avnet_tx(const u8 *frame, u32 flen) {
    if (!g_avnet.present || flen > 1520u) return false;
    u8 *tb = (u8 *)(uintptr_t)g_avnet.tx_buf_page;
    mini_memset(tb, 0, g_avnet.hdr_len);
    mini_memcpy(tb + g_avnet.hdr_len, frame, flen);
    g_avnet.tx_desc[0].addr  = (u64)(uintptr_t)tb;
    g_avnet.tx_desc[0].len   = g_avnet.hdr_len + flen;
    g_avnet.tx_desc[0].flags = 0;
    g_avnet.tx_desc[0].next  = 0;
    u16 aidx = g_avnet.tx_avail->idx;
    g_avnet.tx_avail->ring[aidx % VQ_SZ] = 0;
    av_mb();
    g_avnet.tx_avail->idx = (u16)(aidx + 1u);
    av_mb();
    av_w32(g_avnet.base, VMMIO_QUEUE_NOTIFY, 1u);
    for (u32 spin = 0; spin < 5000000u; spin++) {
        av_mb();
        if (g_avnet.tx_used->idx != g_avnet.tx_last_used) {
            g_avnet.tx_last_used = g_avnet.tx_used->idx;
            return true;
        }
    }
    return false;
}

static inline int avnet_rx_poll(u8 *out_frame, u32 cap) {
    if (!g_avnet.present) return 0;
    av_mb();
    if (g_avnet.rx_used->idx == g_avnet.rx_last_used) return 0;
    u16 slot = (u16)(g_avnet.rx_last_used % VQ_SZ);
    u32 id = g_avnet.rx_used->ring[slot].id & (VQ_SZ - 1u);
    u32 len = g_avnet.rx_used->ring[slot].len;
    g_avnet.rx_last_used++;
    int copied = 0;
    if (len > g_avnet.hdr_len) {
        u8 *rb = (u8 *)(uintptr_t)(g_avnet.rx_bufs_page + (u64)id * 2048ULL);
        u32 plen = len - g_avnet.hdr_len;
        if (plen > cap) plen = cap;
        mini_memcpy(out_frame, rb + g_avnet.hdr_len, plen);
        copied = (int)plen;
    }
    u16 aidx = g_avnet.rx_avail->idx;
    g_avnet.rx_avail->ring[aidx % VQ_SZ] = (u16)id;
    av_mb();
    g_avnet.rx_avail->idx = (u16)(aidx + 1u);
    av_mb();
    av_w32(g_avnet.base, VMMIO_QUEUE_NOTIFY, 0u);
    return copied;
}

static inline u16 avnet_be16(const u8 *p) { return (u16)(((u16)p[0] << 8) | p[1]); }
static inline void avnet_put_be16(u8 *p, u16 v) { p[0] = (u8)(v >> 8); p[1] = (u8)(v & 0xFFu); }
static inline void avnet_put_be32(u8 *p, u32 v) {
    p[0] = (u8)(v >> 24); p[1] = (u8)(v >> 16); p[2] = (u8)(v >> 8); p[3] = (u8)v;
}

static inline u16 avnet_ip_csum(const u8 *buf, u32 len) {
    u32 sum = 0;
    for (u32 i = 0; i + 1 < len; i += 2) sum += avnet_be16(buf + i);
    if (len & 1u) sum += (u32)buf[len - 1] << 8;
    while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
    return (u16)(~sum & 0xFFFFu);
}

static inline bool avnet_dhcp_lease(void) {
    if (!g_avnet.present) return false;
    u8 pkt[342];
    mini_memset(pkt, 0, sizeof(pkt));
    /* Ethernet header */
    mini_memset(pkt, 0xFF, 6);
    mini_memcpy(pkt + 6, g_avnet.mac, 6);
    avnet_put_be16(pkt + 12, 0x0800u);
    /* IPv4 header (20B @14) */
    pkt[14] = 0x45; pkt[15] = 0;
    u32 ip_len = 20u + 8u + 300u;
    avnet_put_be16(pkt + 16, (u16)ip_len);
    pkt[22] = 64; pkt[23] = 17; /* UDP */
    mini_memset(pkt + 30, 0xFF, 4);
    avnet_put_be16(pkt + 24, avnet_ip_csum(pkt + 14, 20));
    /* UDP header (8B @34) */
    avnet_put_be16(pkt + 34, 68);
    avnet_put_be16(pkt + 36, 67);
    avnet_put_be16(pkt + 38, 308);
    /* BOOTP/DHCP (300B @42) */
    u8 *dh = pkt + 42;
    dh[0] = 1; dh[1] = 1; dh[2] = 6; /* BOOTREQUEST, Ethernet */
    avnet_put_be32(dh + 4, 0x59414D32u); /* xid */
    avnet_put_be16(dh + 10, 0x8000u); /* broadcast flag */
    mini_memcpy(dh + 28, g_avnet.mac, 6);
    dh[236] = 99; dh[237] = 130; dh[238] = 83; dh[239] = 99;
    /* Option 53: DHCPDISCOVER */
    dh[240] = 53; dh[241] = 1; dh[242] = 1;
    dh[243] = 55; dh[244] = 2; dh[245] = 3; dh[246] = 6; /* router, dns */
    dh[247] = 255;

    static u8 rx[1600];
    bool sent_req = false;
    u8 offered_ip[4] = {0};

    for (u32 attempt = 0; attempt < 2u; attempt++) {
        (void)avnet_tx(pkt, 42u + 300u);
        for (u32 poll = 0; poll < 800000u; poll++) {
            int rlen = avnet_rx_poll(rx, sizeof(rx));
            if (rlen >= 286 && avnet_be16(rx + 12) == 0x0800u && rx[23] == 17u) {
                u32 ihl = (u32)(rx[14] & 0x0Fu) * 4u;
                u8 *udp = rx + 14 + ihl;
                if (avnet_be16(udp + 2) != 68u) continue;
                u8 *rd = udp + 8;
                if (rd[0] != 2u || rd[4] != 0x59 || rd[5] != 0x41 ||
                    rd[6] != 0x4D || rd[7] != 0x32) continue;
                u8 mtype = 0;
                u8 *opt = rd + 240;
                u8 *oend = rx + rlen;
                while (opt < oend && *opt != 255) {
                    u8 code = *opt++;
                    if (code == 0) continue;
                    if (opt >= oend) break;
                    u8 olen = *opt++;
                    if (opt + olen > oend) break;
                    if (code == 53 && olen >= 1) mtype = opt[0];
                    if (code == 3 && olen >= 4) mini_memcpy(g_avnet.gw, opt, 4);
                    if (code == 6 && olen >= 4) mini_memcpy(g_avnet.dns, opt, 4);
                    opt += olen;
                }
                if (mtype == 2u && !sent_req) { /* DHCPOFFER -> send DHCPREQUEST */
                    mini_memcpy(offered_ip, rd + 16, 4);
                    dh[242] = 3; /* DHCPREQUEST */
                    dh[243] = 50; dh[244] = 4; mini_memcpy(dh + 245, offered_ip, 4);
                    dh[249] = 255;
                    sent_req = true;
                    break;
                }
                if (mtype == 5u) { /* DHCPACK */
                    mini_memcpy(g_avnet.ip, rd + 16, 4);
                    g_avnet.dhcp_ok = true;
                    return true;
                }
            }
        }
    }
    return false;
}

static inline bool avblk_init_one(u64 base, u32 ver, u32 irq) {
    av_w32(base, VMMIO_STATUS, 0);
    av_w32(base, VMMIO_STATUS, VSTAT_ACK | VSTAT_DRIVER);
    if (ver == 1u) {
        av_w32(base, VMMIO_GUEST_PGSZ, (u32)APMM_PAGE_SIZE);
        av_w32(base, VMMIO_DRV_FEATURES, 0);
    } else {
        av_w32(base, VMMIO_DRV_FEATURES, 0);
        av_w32(base, VMMIO_STATUS, VSTAT_ACK | VSTAT_DRIVER | VSTAT_FEATURES_OK);
    }
    u64 qpage = apmm_alloc_pages(2, APMM_PAGE_SIZE);
    u64 dpage = apmm_alloc_page();
    if (!qpage || !dpage) return false;
    if (!av_setup_queue(base, ver, 0, qpage, &g_avblk.desc, &g_avblk.avail, &g_avblk.used)) return false;
    av_w32(base, VMMIO_STATUS, VSTAT_ACK | VSTAT_DRIVER | (ver >= 2u ? VSTAT_FEATURES_OK : 0u) | VSTAT_DRIVER_OK);
    g_avblk.present = true;
    g_avblk.base = base; g_avblk.ver = ver; g_avblk.irq = irq;
    g_avblk.q_page = qpage; g_avblk.data_page = dpage;
    g_avblk.sectors = (u64)av_r32(base, VMMIO_CONFIG) | ((u64)av_r32(base, VMMIO_CONFIG + 4) << 32);
    return true;
}

static inline void arch_virtio_probe_all(const arch_fdt_info_t *fdt) {
    mini_memset(&g_avblk, 0, sizeof(g_avblk));
    mini_memset(&g_avnet, 0, sizeof(g_avnet));
    for (u32 i = 0; i < fdt->virtio_count; i++) {
        u64 base = fdt->virtio_base[i];
        if (!base) continue;
        if (av_r32(base, VMMIO_MAGIC) != 0x74726976u) continue;
        u32 ver = av_r32(base, VMMIO_VERSION);
        u32 did = av_r32(base, VMMIO_DEVICE_ID);
        if (did == 2u && !g_avblk.present) {
            (void)avblk_init_one(base, ver, fdt->virtio_irq[i]);
        } else if (did == 1u && !g_avnet.present) {
            (void)avnet_init_one(base, ver, fdt->virtio_irq[i]);
        }
    }
}

/* ---- PCIe ECAM Bus-0 scanner -------------------------------------------- */
static inline u32 arch_pcie_scan_bus0(u64 ecam_base, u64 ecam_size) {
    if (!ecam_base || ecam_size < 0x100000ULL) return 0;
    u32 found = 0;
    for (u32 dev = 0; dev < 32u; dev++) {
        u64 cfg = ecam_base + ((u64)dev << 15);
        u32 id = *(volatile u32 *)(uintptr_t)cfg;
        if (id == 0xFFFFFFFFu || id == 0) continue;
        found++;
    }
    return found;
}

/* ---- Minimal SHA-256 self-test (crypto readiness across all 3 ISAs) ----- */
static inline u32 av_rotr(u32 x, u32 n) { return (x >> n) | (x << (32u - n)); }
static inline bool arch_crypto_selftest(void) {
    static const u32 K[64] = {
        0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
        0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
        0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
        0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
        0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
        0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
        0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
        0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
    };
    u32 h[8] = {
        0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
        0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u
    };
    u32 w[64];
    mini_memset(w, 0, sizeof(w));
    /* Message: "abc" (0x61 0x62 0x63 0x80 ... len=24) */
    w[0] = 0x61626380u;
    w[15] = 24u;
    for (int i = 16; i < 64; i++) {
        u32 s0 = av_rotr(w[i-15],7) ^ av_rotr(w[i-15],18) ^ (w[i-15]>>3);
        u32 s1 = av_rotr(w[i-2],17) ^ av_rotr(w[i-2],19) ^ (w[i-2]>>10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    u32 a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
    for (int i = 0; i < 64; i++) {
        u32 S1 = av_rotr(e,6) ^ av_rotr(e,11) ^ av_rotr(e,25);
        u32 ch = (e & f) ^ ((~e) & g);
        u32 t1 = hh + S1 + ch + K[i] + w[i];
        u32 S0 = av_rotr(a,2) ^ av_rotr(a,13) ^ av_rotr(a,22);
        u32 maj = (a & b) ^ (a & c) ^ (b & c);
        u32 t2 = S0 + maj;
        hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    return (h[0] + a) == 0xba7816bfu && (h[1] + b) == 0x8f01cfeau;
}

#endif /* YAM_ARCH_COMMON_ARCH_VIRTIO_H */
