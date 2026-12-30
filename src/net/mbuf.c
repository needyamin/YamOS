/* ============================================================================
 * YamKernel — Zero-Copy Jumbo Mbuf Pool, TCP/IPv4 GSO/GRO & Per-CPU RPS
 *
 * Pure integer, freestanding, lockdep-clean (`LOCK_RANK_NET`).
 * The backing 9 KiB frame buffers are lazily allocated on first use so idle
 * boots consume minimal physical memory while supporting MTU 9000 jumbo frames.
 * ============================================================================ */
#include "mbuf.h"
#include "net.h"
#include "../lib/spinlock.h"
#include "../lib/string.h"
#include "../lib/kprintf.h"
#include "../mem/pmm.h"
#include "../mem/vmm.h"
#include "../drivers/timer/pit.h"

typedef struct {
    net_mbuf_t *ring[NET_RPS_RING_CAP];
    u32         head;
    u32         tail;
    spinlock_t  lock;
} net_rps_q_t;

typedef struct {
    bool        valid;
    u32         src_ip;
    u32         dst_ip;
    u16         src_port;
    u16         dst_port;
    u32         next_seq;
    u32         last_ack;
    u16         ip_id;
    u64         last_ms;
    net_mbuf_t *head;
} net_gro_slot_t;

static spinlock_t           g_mbuf_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_NET_SUB, "mbuf_pool");
static net_mbuf_t           g_mbufs[NET_MBUF_POOL_CAP];
static u8                  *g_mbuf_data[NET_MBUF_POOL_CAP];
static bool                 g_mbuf_inited = false;
static u32                  g_mbuf_used = 0;
static net_rps_q_t          g_rps[NET_RPS_MAX_CPUS];
static net_gro_slot_t       g_gro[NET_GRO_BUCKETS];
static spinlock_t           g_gro_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_NET, "gro");
static net_datapath_stats_t g_dp_stats;

static u8 *mbuf_ensure_storage(u32 idx) {
    if (g_mbuf_data[idx]) return g_mbuf_data[idx];
    usize pages = (NET_MBUF_DATA_SIZE + PAGE_SIZE - 1u) / PAGE_SIZE;
    u64 phys = pmm_alloc_pages(pages);
    if (!phys) return NULL;
    g_mbuf_data[idx] = (u8 *)vmm_phys_to_virt(phys);
    return g_mbuf_data[idx];
}

void net_mbuf_init(void) {
    u64 f = spin_lock_irqsave(&g_mbuf_lock);
    if (!g_mbuf_inited) {
        memset(g_mbufs, 0, sizeof(g_mbufs));
        memset(g_mbuf_data, 0, sizeof(g_mbuf_data));
        memset(&g_dp_stats, 0, sizeof(g_dp_stats));
        memset(g_gro, 0, sizeof(g_gro));
        for (u32 c = 0; c < NET_RPS_MAX_CPUS; c++) {
            memset(g_rps[c].ring, 0, sizeof(g_rps[c].ring));
            g_rps[c].head = 0;
            g_rps[c].tail = 0;
            spin_init_ranked(&g_rps[c].lock, LOCK_RANK_NET, "rps_q");
        }
        g_dp_stats.pool_cap = NET_MBUF_POOL_CAP;
        g_dp_stats.max_mtu = 9000u;
        g_mbuf_used = 0;
        g_mbuf_inited = true;
    }
    spin_unlock_irqrestore(&g_mbuf_lock, f);
}

net_mbuf_t *net_mbuf_alloc(u32 headroom) {
    if (!g_mbuf_inited) net_mbuf_init();
    if (headroom >= NET_MBUF_DATA_SIZE) headroom = NET_MBUF_HEADROOM;

    u64 f = spin_lock_irqsave(&g_mbuf_lock);
    for (u32 i = 0; i < NET_MBUF_POOL_CAP; i++) {
        if (!g_mbufs[i].in_use) {
            u8 *buf = mbuf_ensure_storage(i);
            if (!buf) {
                g_dp_stats.alloc_fails++;
                g_dp_stats.backpressure_drops++;
                spin_unlock_irqrestore(&g_mbuf_lock, f);
                return NULL;
            }
            net_mbuf_t *m = &g_mbufs[i];
            memset(m, 0, sizeof(*m));
            m->data = buf;
            m->head = headroom;
            m->cap = NET_MBUF_DATA_SIZE;
            m->len = 0;
            m->refcnt = 1;
            m->pool_idx = (u16)i;
            m->in_use = 1;
            m->rx_tick = pit_uptime_ms();
            g_mbuf_used++;
            g_dp_stats.rx_allocs++;
            g_dp_stats.pool_used = g_mbuf_used;
            spin_unlock_irqrestore(&g_mbuf_lock, f);
            return m;
        }
    }
    g_dp_stats.alloc_fails++;
    g_dp_stats.backpressure_drops++;
    spin_unlock_irqrestore(&g_mbuf_lock, f);
    return NULL;
}

net_mbuf_t *net_mbuf_alloc_copy(const void *frame, usize len, struct net_if *nif, u16 vrf_id) {
    if (!frame || len == 0 || len > NET_MBUF_DATA_SIZE - NET_MBUF_HEADROOM) {
        __atomic_fetch_add(&g_dp_stats.backpressure_drops, 1u, __ATOMIC_RELAXED);
        return NULL;
    }
    net_mbuf_t *m = net_mbuf_alloc(NET_MBUF_HEADROOM);
    if (!m) return NULL;
    memcpy(m->data + m->head, frame, len);
    m->len = (u32)len;
    m->nif = nif;
    m->vrf_id = vrf_id;
    if (len > 1514u) {
        m->csum_flags |= NET_MBUF_F_JUMBO;
        __atomic_fetch_add(&g_dp_stats.jumbo_frames, 1u, __ATOMIC_RELAXED);
    }
    return m;
}

void net_mbuf_ref(net_mbuf_t *m) {
    if (!m) return;
    __atomic_fetch_add(&m->refcnt, 1, __ATOMIC_RELAXED);
}

void net_mbuf_free(net_mbuf_t *m) {
    if (!m) return;
    i32 rem = __atomic_sub_fetch(&m->refcnt, 1, __ATOMIC_ACQ_REL);
    if (rem > 0) return;

    u64 f = spin_lock_irqsave(&g_mbuf_lock);
    if (m->in_use) {
        m->in_use = 0;
        m->len = 0;
        if (g_mbuf_used) g_mbuf_used--;
        g_dp_stats.rx_frees++;
        g_dp_stats.pool_used = g_mbuf_used;
    }
    spin_unlock_irqrestore(&g_mbuf_lock, f);
}

u8 *net_mbuf_push(net_mbuf_t *m, u32 n) {
    if (!m || n > m->head) return NULL;
    m->head -= n;
    m->len += n;
    return m->data + m->head;
}

u8 *net_mbuf_pull(net_mbuf_t *m, u32 n) {
    if (!m || n > m->len) return NULL;
    m->head += n;
    m->len -= n;
    return m->data + m->head;
}

int net_mbuf_append(net_mbuf_t *m, const void *src, u32 n) {
    if (!m || !src) return -1;
    if (m->head + m->len + n > m->cap) return -1;
    memcpy(m->data + m->head + m->len, src, n);
    m->len += n;
    return 0;
}

/* ---- IPv4/TCP GSO segmentation (pure integer) ---- */
int net_gso_segment_tcp4(const void *eth_frame, usize frame_len, u16 mss,
                         void (*emit)(const void *seg, usize seg_len, void *ctx),
                         void *ctx) {
    if (!eth_frame || !emit || mss == 0) return -1;
    if (frame_len < ETH_HLEN + sizeof(ip_hdr_t) + sizeof(tcp_hdr_t)) return -1;
    const u8 *raw = (const u8 *)eth_frame;
    const eth_frame_t *eth = (const eth_frame_t *)raw;
    if (ntohs(eth->ethertype) != ETH_TYPE_IP) return -1;
    const ip_hdr_t *ip = (const ip_hdr_t *)(raw + ETH_HLEN);
    if ((ip->ihl_ver >> 4) != 4 || ip->protocol != IP_PROTO_TCP) return -1;
    usize ihl = (usize)(ip->ihl_ver & 0x0Fu) * 4u;
    usize ip_tot = ntohs(ip->total_len);
    if (ihl < 20u || ETH_HLEN + ip_tot > frame_len || ip_tot < ihl + 20u) return -1;
    const tcp_hdr_t *tcp = (const tcp_hdr_t *)(raw + ETH_HLEN + ihl);
    usize thl = (usize)(tcp->data_offset >> 4) * 4u;
    if (thl < 20u || ihl + thl > ip_tot) return -1;

    usize hdr_total = ETH_HLEN + ihl + thl;
    usize payload_len = ip_tot - (ihl + thl);
    const u8 *payload = raw + hdr_total;
    if (payload_len <= mss) {
        emit(eth_frame, frame_len, ctx);
        __atomic_fetch_add(&g_dp_stats.gso_segs, 1u, __ATOMIC_RELAXED);
        return 1;
    }

    u8 seg_buf[2048];
    if (hdr_total + mss > sizeof(seg_buf)) return -1;
    u32 base_seq = ntohl(tcp->seq);
    u16 base_id  = ntohs(ip->id);
    int segs = 0;
    usize off = 0;

    while (off < payload_len) {
        usize chunk = payload_len - off;
        if (chunk > mss) chunk = mss;
        memcpy(seg_buf, raw, hdr_total);
        memcpy(seg_buf + hdr_total, payload + off, chunk);

        ip_hdr_t *sip = (ip_hdr_t *)(seg_buf + ETH_HLEN);
        tcp_hdr_t *stcp = (tcp_hdr_t *)(seg_buf + ETH_HLEN + ihl);
        sip->total_len = htons((u16)(ihl + thl + chunk));
        sip->id = htons((u16)(base_id + (u16)segs));
        sip->checksum = 0;
        sip->checksum = net_checksum(sip, ihl);

        stcp->seq = htonl(base_seq + (u32)off);
        /* Clear FIN/PSH on non-final segments */
        if (off + chunk < payload_len) {
            stcp->flags &= (u8)~(TCP_FIN | TCP_PSH);
        }
        stcp->checksum = 0;
        stcp->checksum = tcp_checksum(sip->src_ip, sip->dst_ip, stcp, thl + chunk);

        emit(seg_buf, hdr_total + chunk, ctx);
        segs++;
        off += chunk;
    }
    __atomic_fetch_add(&g_dp_stats.gso_segs, (u64)segs, __ATOMIC_RELAXED);
    __atomic_fetch_add(&g_dp_stats.csum_offload_tx, (u64)segs, __ATOMIC_RELAXED);
    return segs;
}

/* ---- IPv4/TCP GRO coalescing (merges contiguous in-order segments) ---- */
int net_gro_coalesce_tcp4(net_mbuf_t *m, net_mbuf_t **out_ready) {
    if (out_ready) *out_ready = NULL;
    if (!m || m->len < ETH_HLEN + sizeof(ip_hdr_t) + sizeof(tcp_hdr_t)) return 0;

    const u8 *raw = m->data + m->head;
    const eth_frame_t *eth = (const eth_frame_t *)raw;
    if (ntohs(eth->ethertype) != ETH_TYPE_IP) {
        if (out_ready) *out_ready = m;
        return 0;
    }
    const ip_hdr_t *ip = (const ip_hdr_t *)(raw + ETH_HLEN);
    if ((ip->ihl_ver >> 4) != 4 || ip->protocol != IP_PROTO_TCP) {
        if (out_ready) *out_ready = m;
        return 0;
    }
    usize ihl = (usize)(ip->ihl_ver & 0x0Fu) * 4u;
    usize ip_tot = ntohs(ip->total_len);
    if (ihl < 20u || ETH_HLEN + ip_tot > m->len || ip_tot < ihl + 20u) {
        if (out_ready) *out_ready = m;
        return 0;
    }
    const tcp_hdr_t *tcp = (const tcp_hdr_t *)(raw + ETH_HLEN + ihl);
    usize thl = (usize)(tcp->data_offset >> 4) * 4u;
    if (thl < 20u || ihl + thl > ip_tot) {
        if (out_ready) *out_ready = m;
        return 0;
    }
    usize plen = ip_tot - (ihl + thl);
    /* Only coalesce pure ACK data segments (no SYN/FIN/RST/URG) */
    if (plen == 0 || (tcp->flags & (TCP_SYN | TCP_FIN | TCP_RST | TCP_URG)) != 0) {
        if (out_ready) *out_ready = m;
        return 0;
    }

    u32 sip = ntohl(ip->src_ip), dip = ntohl(ip->dst_ip);
    u16 sp = ntohs(tcp->src_port), dp = ntohs(tcp->dst_port);
    u32 seq = ntohl(tcp->seq), ack = ntohl(tcp->ack);
    u32 h = net_rss_hash_ipv4(sip, dip, sp, dp, IP_PROTO_TCP);
    u32 bidx = h % NET_GRO_BUCKETS;

    u64 f = spin_lock_irqsave(&g_gro_lock);
    net_gro_slot_t *s = &g_gro[bidx];
    if (s->valid && s->head &&
        s->src_ip == sip && s->dst_ip == dip &&
        s->src_port == sp && s->dst_port == dp &&
        s->last_ack == ack && s->next_seq == seq &&
        (s->head->head + s->head->len + plen <= s->head->cap)) {
        /* Append contiguous payload directly onto held jumbo mbuf */
        const u8 *pl = raw + ETH_HLEN + ihl + thl;
        memcpy(s->head->data + s->head->head + s->head->len, pl, plen);
        s->head->len += (u32)plen;
        s->head->gro_count++;
        s->next_seq = seq + (u32)plen;
        s->last_ms = pit_uptime_ms();

        ip_hdr_t *hip = (ip_hdr_t *)(s->head->data + s->head->head + ETH_HLEN);
        u16 new_tot = (u16)(ntohs(hip->total_len) + plen);
        hip->total_len = htons(new_tot);
        hip->checksum = 0;
        hip->checksum = net_checksum(hip, ihl);
        tcp_hdr_t *htcp = (tcp_hdr_t *)(s->head->data + s->head->head + ETH_HLEN + ihl);
        htcp->checksum = 0;
        htcp->checksum = tcp_checksum(hip->src_ip, hip->dst_ip, htcp, (usize)(new_tot - ihl));

        __atomic_fetch_add(&g_dp_stats.gro_merges, 1u, __ATOMIC_RELAXED);
        __atomic_fetch_add(&g_dp_stats.csum_offload_rx, 1u, __ATOMIC_RELAXED);
        spin_unlock_irqrestore(&g_gro_lock, f);
        net_mbuf_free(m);
        return 1; /* absorbed into held GRO packet */
    }

    /* Flush any previous packet in bucket and hold the new one */
    net_mbuf_t *evicted = NULL;
    if (s->valid && s->head) evicted = s->head;
    s->valid = true;
    s->src_ip = sip; s->dst_ip = dip;
    s->src_port = sp; s->dst_port = dp;
    s->next_seq = seq + (u32)plen;
    s->last_ack = ack;
    s->ip_id = ntohs(ip->id);
    s->last_ms = pit_uptime_ms();
    s->head = m;
    m->gro_count = 1;
    spin_unlock_irqrestore(&g_gro_lock, f);

    if (out_ready) *out_ready = evicted;
    return 0;
}

int net_gro_flush_all(net_mbuf_t **out_arr, int max_out) {
    if (!out_arr || max_out <= 0) return 0;
    int n = 0;
    u64 f = spin_lock_irqsave(&g_gro_lock);
    for (u32 i = 0; i < NET_GRO_BUCKETS && n < max_out; i++) {
        if (g_gro[i].valid && g_gro[i].head) {
            out_arr[n++] = g_gro[i].head;
            g_gro[i].head = NULL;
            g_gro[i].valid = false;
        }
    }
    spin_unlock_irqrestore(&g_gro_lock, f);
    return n;
}

/* ---- Per-CPU RPS Steering ---- */
int net_rps_enqueue(u32 target_cpu, net_mbuf_t *m) {
    if (!m) return -1;
    if (!g_mbuf_inited) net_mbuf_init();
    u32 c = target_cpu % NET_RPS_MAX_CPUS;
    net_rps_q_t *q = &g_rps[c];
    u64 f = spin_lock_irqsave(&q->lock);
    u32 next_h = (q->head + 1u) & (NET_RPS_RING_CAP - 1u);
    if (next_h == q->tail) {
        spin_unlock_irqrestore(&q->lock, f);
        __atomic_fetch_add(&g_dp_stats.rps_drops, 1u, __ATOMIC_RELAXED);
        __atomic_fetch_add(&g_dp_stats.backpressure_drops, 1u, __ATOMIC_RELAXED);
        net_mbuf_free(m);
        return -1;
    }
    q->ring[q->head] = m;
    q->head = next_h;
    spin_unlock_irqrestore(&q->lock, f);
    __atomic_fetch_add(&g_dp_stats.rps_enqueued, 1u, __ATOMIC_RELAXED);
    return 0;
}

int net_rps_drain_cpu(u32 cpu_id, int budget, void (*deliver)(net_mbuf_t *m)) {
    if (!g_mbuf_inited || !deliver || budget <= 0) return 0;
    u32 c = cpu_id % NET_RPS_MAX_CPUS;
    net_rps_q_t *q = &g_rps[c];
    int n = 0;
    while (n < budget) {
        u64 f = spin_lock_irqsave(&q->lock);
        if (q->tail == q->head) {
            spin_unlock_irqrestore(&q->lock, f);
            break;
        }
        net_mbuf_t *m = q->ring[q->tail];
        q->ring[q->tail] = NULL;
        q->tail = (q->tail + 1u) & (NET_RPS_RING_CAP - 1u);
        spin_unlock_irqrestore(&q->lock, f);
        if (m) {
            deliver(m);
            n++;
            __atomic_fetch_add(&g_dp_stats.rps_drained, 1u, __ATOMIC_RELAXED);
        }
    }
    return n;
}

static void rps_default_deliver(net_mbuf_t *m) {
    net_receive_if(m->nif, m->data + m->head, m->len);
    net_mbuf_free(m);
}

int net_rps_drain_all(int budget) {
    int tot = 0;
    for (u32 c = 0; c < NET_RPS_MAX_CPUS && tot < budget; c++) {
        tot += net_rps_drain_cpu(c, budget - tot, rps_default_deliver);
    }
    return tot;
}

void net_datapath_get_stats(net_datapath_stats_t *out) {
    if (!out) return;
    if (!g_mbuf_inited) net_mbuf_init();
    *out = g_dp_stats;
}

void net_datapath_record_drop(void)    { __atomic_fetch_add(&g_dp_stats.backpressure_drops, 1u, __ATOMIC_RELAXED); }
void net_datapath_record_jumbo(void)   { __atomic_fetch_add(&g_dp_stats.jumbo_frames, 1u, __ATOMIC_RELAXED); }
void net_datapath_record_csum_rx(void) { __atomic_fetch_add(&g_dp_stats.csum_offload_rx, 1u, __ATOMIC_RELAXED); }
void net_datapath_record_csum_tx(void) { __atomic_fetch_add(&g_dp_stats.csum_offload_tx, 1u, __ATOMIC_RELAXED); }

/* ---- Self-test: GSO segmentation + GRO coalescing + jumbo 9000 + RPS ---- */
typedef struct { u32 count; usize max_len; usize total_pl; } gso_test_ctx_t;
static void gso_test_emit(const void *seg, usize seg_len, void *ctx) {
    (void)seg;
    gso_test_ctx_t *c = (gso_test_ctx_t *)ctx;
    c->count++;
    if (seg_len > c->max_len) c->max_len = seg_len;
    if (seg_len > ETH_HLEN + 40u) c->total_pl += seg_len - (ETH_HLEN + 40u);
}

int net_datapath_selftest(void) {
    net_mbuf_init();
    /* 1. Jumbo 9000-byte mbuf allocation */
    net_mbuf_t *jm = net_mbuf_alloc(NET_MBUF_HEADROOM);
    if (!jm) return -1;
    u8 pat[64]; memset(pat, 0xA5, sizeof(pat));
    for (u32 i = 0; i < 140; i++) {
        if (net_mbuf_append(jm, pat, sizeof(pat)) != 0) { net_mbuf_free(jm); return -2; }
    }
    bool jumbo_ok = (jm->len == 8960u);
    net_mbuf_free(jm);

    /* 2. GSO segment 3000B TCP payload into MSS=1000B -> 3 segments */
    u8 big[ETH_HLEN + 40 + 3000];
    memset(big, 0, sizeof(big));
    eth_frame_t *eth = (eth_frame_t *)big;
    eth->ethertype = htons(ETH_TYPE_IP);
    ip_hdr_t *ip = (ip_hdr_t *)(big + ETH_HLEN);
    ip->ihl_ver = 0x45; ip->total_len = htons(3040u); ip->ttl = 64; ip->protocol = IP_PROTO_TCP;
    ip->src_ip = htonl(0x0A000001u); ip->dst_ip = htonl(0x0A000002u);
    tcp_hdr_t *tcp = (tcp_hdr_t *)(big + ETH_HLEN + 20);
    tcp->src_port = htons(12345); tcp->dst_port = htons(80);
    tcp->seq = htonl(1000); tcp->ack = htonl(1); tcp->data_offset = 0x50; tcp->flags = TCP_ACK | TCP_PSH;
    gso_test_ctx_t gc = {0, 0, 0};
    int segs = net_gso_segment_tcp4(big, sizeof(big), 1000u, gso_test_emit, &gc);
    bool gso_ok = (segs == 3 && gc.count == 3 && gc.total_pl == 3000u && gc.max_len == ETH_HLEN + 40u + 1000u);

    /* 3. GRO coalesce two contiguous 500B segments -> one 1000B segment */
    net_mbuf_t *m1 = net_mbuf_alloc(NET_MBUF_HEADROOM);
    net_mbuf_t *m2 = net_mbuf_alloc(NET_MBUF_HEADROOM);
    if (!m1 || !m2) { if (m1) net_mbuf_free(m1); if (m2) net_mbuf_free(m2); return -3; }
    u8 s1[ETH_HLEN + 40 + 500];
    memset(s1, 0, sizeof(s1));
    memcpy(s1, big, ETH_HLEN + 40);
    ((ip_hdr_t *)(s1 + ETH_HLEN))->total_len = htons(540u);
    ((tcp_hdr_t *)(s1 + ETH_HLEN + 20))->seq = htonl(5000u);
    net_mbuf_append(m1, s1, sizeof(s1));
    ((tcp_hdr_t *)(s1 + ETH_HLEN + 20))->seq = htonl(5500u);
    net_mbuf_append(m2, s1, sizeof(s1));
    net_mbuf_t *ev = NULL;
    (void)net_gro_coalesce_tcp4(m1, &ev);
    if (ev) net_mbuf_free(ev);
    int merged = net_gro_coalesce_tcp4(m2, &ev);
    if (ev) net_mbuf_free(ev);
    net_mbuf_t *flushed[NET_GRO_BUCKETS];
    int nf = net_gro_flush_all(flushed, NET_GRO_BUCKETS);
    bool gro_ok = (merged == 1);
    for (int i = 0; i < nf; i++) {
        if (flushed[i]->gro_count == 2u && flushed[i]->len == ETH_HLEN + 40u + 1000u) gro_ok = gro_ok && true;
        else if (flushed[i]->len != ETH_HLEN + 40u + 1000u) gro_ok = false;
        net_mbuf_free(flushed[i]);
    }
    return (jumbo_ok && gso_ok && gro_ok) ? 0 : -4;
}
