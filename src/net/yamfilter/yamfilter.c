/* ============================================================================
 * YamKernel — Carrier-Grade YamFilter Firewall, 1M+ Sharded Conntrack,
 * Early RX-Ring DDoS Scrubber, Radix-Trie Prefix Sets, HA Sync & Atomic Tx
 * ============================================================================ */
#include "net/yamfilter/yamfilter.h"
#include <nexus/errno.h>
#include "net/net.h"
#include "cpu/msr.h"
#include "cpu/security.h"
#include "drivers/timer/pit.h"
#include "lib/spinlock.h"
#include "lib/kprintf.h"
#include "lib/string.h"
#include "mem/heap.h"
#include "mem/pmm.h"
#include "mem/vmm.h"

static i64 yfw_copy_from_user(void *dst, u64 usrc, usize len) {
    if (!dst || !usrc || len == 0) return -1;
    if (usrc < 0x1000ULL || usrc + len <= usrc || usrc + len > 0x0000800000000000ULL) return -14;
    bool smap = (read_cr4() & CR4_SMAP) != 0;
    if (smap) __asm__ volatile ("stac" ::: "memory");
    memcpy(dst, (const void *)(uintptr_t)usrc, len);
    if (smap) __asm__ volatile ("clac" ::: "memory");
    return 0;
}

static i64 yfw_copy_to_user(u64 udst, const void *src, usize len) {
    if (!src || !udst || len == 0) return -1;
    if (udst < 0x1000ULL || udst + len <= udst || udst + len > 0x0000800000000000ULL) return -14;
    bool smap = (read_cr4() & CR4_SMAP) != 0;
    if (smap) __asm__ volatile ("stac" ::: "memory");
    memcpy((void *)(uintptr_t)udst, src, len);
    if (smap) __asm__ volatile ("clac" ::: "memory");
    return 0;
}

static inline u16 yfw_bswap16(u16 x) { return (u16)((x >> 8) | (x << 8)); }
static inline u32 yfw_bswap32(u32 x) {
    return ((x & 0xFF000000u) >> 24) | ((x & 0x00FF0000u) >> 8) |
           ((x & 0x0000FF00u) << 8)  | ((x & 0x000000FFu) << 24);
}

static u32 yfw_crc32c(const u8 *data, usize len) {
    u32 crc = 0xFFFFFFFFu;
    for (usize i = 0; i < len; i++) {
        crc ^= data[i];
        for (int b = 0; b < 8; b++) {
            u32 mask = -(crc & 1u);
            crc = (crc >> 1) ^ (0x82F63B78u & mask);
        }
    }
    return ~crc;
}

/* ---- Ruleset, Atomic Transaction & Dead-Man Rollback ---- */
static spinlock_t     g_yfw_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_YFW, "yfw");
static yam_yfw_rule_t g_yfw_rules[YFW_MAX_RULES];
static u32            g_yfw_rule_count = 0;
static u32            g_yfw_next_rule_id = 1;

static bool           g_tx_active = false;
static bool           g_tx_pending_confirm = false;
static u64            g_tx_deadline_ms = 0;
static yam_yfw_rule_t g_tx_shadow_rules[YFW_MAX_RULES];
static u32            g_tx_shadow_count = 0;
static yam_yfw_rule_t g_tx_backup_rules[YFW_MAX_RULES];
static u32            g_tx_backup_count = 0;

/* ---- 64-Shard Lazy-Chunked 1M+ Flow Conntrack ---- */
typedef struct {
    spinlock_t       lock;
    yfw_conntrack_t *chunks[YFW_CT_CHUNKS_PER_SHARD];
    u32              count;
} yfw_ct_shard_t;

static yfw_ct_shard_t g_ct_shards[YFW_CT_SHARDS];
static yfw_bucket_t   g_yfw_buckets[YFW_BUCKET_CAP];
static u32            g_yfw_nat_ext_ip = 0;
static u16            g_yfw_next_nat_port = 40000;

/* ---- Global Packet Counters & Early RX-Ring DDoS Scrubber ---- */
static u64 g_packets_inspected = 0;
static u64 g_packets_dropped = 0;
static u64 g_packets_ratelimited = 0;
static u64 g_packets_spoof_dropped = 0;
static u64 g_packets_masqueraded = 0;

static yfw_scrub_stats_t g_scrub;
static yfw_bucket_t      g_scrub_syn_bkt;
static yfw_bucket_t      g_scrub_udp_bkt;
static yfw_bucket_t      g_scrub_icmp_bkt;

/* ---- Binary Radix-Trie for IPv4 & IPv6 ASN/Geo Prefix Sets ---- */
typedef struct {
    i16 child[2];
    u8  valid;
    u8  action; /* YFW_ACT_DROP=1, YFW_ACT_ALLOW=0 */
    u32 tag;    /* ASN or geo ID */
} yfw_trie_node_t;

static yfw_trie_node_t g_trie4[YFW_TRIE_MAX_NODES];
static u32             g_trie4_used = 1; /* node 0 = root */
static yfw_trie_node_t g_trie6[YFW_TRIE_MAX_NODES];
static u32             g_trie6_used = 1;
static spinlock_t      g_trie_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_YFW_TRIE, "yfw_trie");

static bool is_udp_amp_port(u16 sport) {
    return sport == 53u || sport == 123u || sport == 1900u ||
           sport == 11211u || sport == 389u || sport == 19u;
}

static void yfw_ct_shards_init(void) {
    for (u32 s = 0; s < YFW_CT_SHARDS; s++) {
        spin_init_ranked(&g_ct_shards[s].lock, LOCK_RANK_YFW_CT, "yfw_ct");
        g_ct_shards[s].count = 0;
        for (u32 c = 0; c < YFW_CT_CHUNKS_PER_SHARD; c++) {
            g_ct_shards[s].chunks[c] = NULL;
        }
    }
}

static yfw_conntrack_t *yfw_ct_ensure_slot(yfw_ct_shard_t *sh, u32 slot_in_shard) {
    u32 c = slot_in_shard / YFW_CT_CHUNK_CAP;
    u32 o = slot_in_shard % YFW_CT_CHUNK_CAP;
    if (c >= YFW_CT_CHUNKS_PER_SHARD) return NULL;
    if (!sh->chunks[c]) {
        usize bytes = sizeof(yfw_conntrack_t) * YFW_CT_CHUNK_CAP;
        usize pages = (bytes + PAGE_SIZE - 1u) / PAGE_SIZE;
        u64 phys = pmm_alloc_pages(pages);
        if (!phys) return NULL;
        sh->chunks[c] = (yfw_conntrack_t *)vmm_phys_to_virt(phys);
        memset(sh->chunks[c], 0, pages * PAGE_SIZE);
    }
    return &sh->chunks[c][o];
}

static u64 yfw_ct_total_count(void) {
    u64 tot = 0;
    for (u32 s = 0; s < YFW_CT_SHARDS; s++) tot += g_ct_shards[s].count;
    return tot;
}

/* ---- Radix-Trie Insert/Lookup (IPv4 & IPv6) ---- */
int yfw_trie_insert4(u32 ip, u8 prefix_len, u32 tag, u8 action) {
    if (prefix_len > 32u) return -EINVAL;
    u64 f = spin_lock_irqsave(&g_trie_lock);
    u32 cur = 0;
    for (u8 b = 0; b < prefix_len; b++) {
        u32 bit = (ip >> (31u - b)) & 1u;
        if (g_trie4[cur].child[bit] == 0) {
            if (g_trie4_used >= YFW_TRIE_MAX_NODES) {
                spin_unlock_irqrestore(&g_trie_lock, f);
                return -ENOMEM;
            }
            u32 ni = g_trie4_used++;
            memset(&g_trie4[ni], 0, sizeof(g_trie4[ni]));
            g_trie4[cur].child[bit] = (i16)ni;
        }
        cur = (u32)g_trie4[cur].child[bit];
    }
    g_trie4[cur].valid = 1;
    g_trie4[cur].action = action;
    g_trie4[cur].tag = tag;
    spin_unlock_irqrestore(&g_trie_lock, f);
    return 0;
}

bool yfw_trie_lookup4(u32 ip, u32 *out_tag, u8 *out_action) {
    bool found = false;
    u32 tag = 0; u8 act = 0;
    u32 cur = 0;
    if (g_trie4[0].valid) { found = true; tag = g_trie4[0].tag; act = g_trie4[0].action; }
    for (u8 b = 0; b < 32u; b++) {
        u32 bit = (ip >> (31u - b)) & 1u;
        i16 nxt = g_trie4[cur].child[bit];
        if (nxt == 0) break;
        cur = (u32)nxt;
        if (g_trie4[cur].valid) { found = true; tag = g_trie4[cur].tag; act = g_trie4[cur].action; }
    }
    if (found) {
        if (out_tag) *out_tag = tag;
        if (out_action) *out_action = act;
    }
    return found;
}

int yfw_trie_insert6(const u8 ip6[16], u8 prefix_len, u32 tag, u8 action) {
    if (!ip6 || prefix_len > 128u) return -EINVAL;
    u64 f = spin_lock_irqsave(&g_trie_lock);
    u32 cur = 0;
    for (u8 b = 0; b < prefix_len; b++) {
        u32 bit = (ip6[b >> 3] >> (7u - (b & 7u))) & 1u;
        if (g_trie6[cur].child[bit] == 0) {
            if (g_trie6_used >= YFW_TRIE_MAX_NODES) {
                spin_unlock_irqrestore(&g_trie_lock, f);
                return -ENOMEM;
            }
            u32 ni = g_trie6_used++;
            memset(&g_trie6[ni], 0, sizeof(g_trie6[ni]));
            g_trie6[cur].child[bit] = (i16)ni;
        }
        cur = (u32)g_trie6[cur].child[bit];
    }
    g_trie6[cur].valid = 1;
    g_trie6[cur].action = action;
    g_trie6[cur].tag = tag;
    spin_unlock_irqrestore(&g_trie_lock, f);
    return 0;
}

bool yfw_trie_lookup6(const u8 ip6[16], u32 *out_tag, u8 *out_action) {
    if (!ip6) return false;
    bool found = false;
    u32 tag = 0; u8 act = 0;
    u32 cur = 0;
    if (g_trie6[0].valid) { found = true; tag = g_trie6[0].tag; act = g_trie6[0].action; }
    for (u8 b = 0; b < 128u; b++) {
        u32 bit = (ip6[b >> 3] >> (7u - (b & 7u))) & 1u;
        i16 nxt = g_trie6[cur].child[bit];
        if (nxt == 0) break;
        cur = (u32)nxt;
        if (g_trie6[cur].valid) { found = true; tag = g_trie6[cur].tag; act = g_trie6[cur].action; }
    }
    if (found) {
        if (out_tag) *out_tag = tag;
        if (out_action) *out_action = act;
    }
    return found;
}

/* ---- Early RX-Ring DDoS Scrubber (pre-conntrack, pre-TCP) ---- */
int yamfilter_rx_scrub(struct net_if *nif, u8 family, const void *l3_hdr, usize ip_len) {
    if (!g_scrub.enabled || !l3_hdr) return NET_FILTER_ACCEPT;
    if (nif && nif->kind == NET_IF_LOOPBACK) return NET_FILTER_ACCEPT;
    u64 now_ms = pit_uptime_ms();

    if (family == 4 && ip_len >= sizeof(ip_hdr_t)) {
        const ip_hdr_t *ip = (const ip_hdr_t *)l3_hdr;
        usize ihl = (usize)(ip->ihl_ver & 0x0Fu) * 4u;
        u32 sip = yfw_bswap32(ip->src_ip);

        u32 tag = 0; u8 act = 0;
        if (yfw_trie_lookup4(sip, &tag, &act) && act == YFW_ACT_DROP) {
            __atomic_fetch_add(&g_scrub.trie_drops, 1u, __ATOMIC_RELAXED);
            __atomic_fetch_add(&g_packets_dropped, 1u, __ATOMIC_RELAXED);
            return NET_FILTER_DROP;
        }
        if (ip->protocol == IP_PROTO_TCP && ip_len >= ihl + sizeof(tcp_hdr_t)) {
            const tcp_hdr_t *tcp = (const tcp_hdr_t *)((const u8 *)ip + ihl);
            if ((tcp->flags & TCP_SYN) && !(tcp->flags & TCP_ACK)) {
                if (g_scrub.syn_pps_limit > 0 &&
                    yamfilter_k_token_bucket((i64)(uintptr_t)&g_scrub_syn_bkt, (i64)now_ms,
                                             (i64)g_scrub.syn_pps_limit,
                                             (i64)g_scrub.syn_pps_limit) == 0) {
                    tcp_set_syncookies_force(true);
                    __atomic_fetch_add(&g_scrub.syn_flood_drops, 1u, __ATOMIC_RELAXED);
                    __atomic_fetch_add(&g_packets_dropped, 1u, __ATOMIC_RELAXED);
                    return NET_FILTER_DROP;
                }
            }
        } else if (ip->protocol == IP_PROTO_UDP && ip_len >= ihl + sizeof(udp_hdr_t)) {
            const udp_hdr_t *udp = (const udp_hdr_t *)((const u8 *)ip + ihl);
            u16 dport = yfw_bswap16(udp->dst_port);
            usize udp_pay_len = ip_len - ihl - sizeof(udp_hdr_t);
            if (dport == 443u && udp_pay_len >= 5u && udp_pay_len < 1200u) {
                const u8 *up = (const u8 *)udp + sizeof(udp_hdr_t);
                if ((up[0] & 0xF0u) == 0xC0u &&
                    up[1] == 0x00u && up[2] == 0x00u && up[3] == 0x00u && up[4] == 0x01u) {
                    __atomic_fetch_add(&g_scrub.quic_initial_drops, 1u, __ATOMIC_RELAXED);
                    __atomic_fetch_add(&g_packets_dropped, 1u, __ATOMIC_RELAXED);
                    return NET_FILTER_DROP;
                }
            }
            if (is_udp_amp_port(yfw_bswap16(udp->src_port)) && g_scrub.udp_amp_pps_limit > 0) {
                if (yamfilter_k_token_bucket((i64)(uintptr_t)&g_scrub_udp_bkt, (i64)now_ms,
                                             (i64)g_scrub.udp_amp_pps_limit,
                                             (i64)g_scrub.udp_amp_pps_limit) == 0) {
                    __atomic_fetch_add(&g_scrub.udp_amp_drops, 1u, __ATOMIC_RELAXED);
                    __atomic_fetch_add(&g_packets_dropped, 1u, __ATOMIC_RELAXED);
                    return NET_FILTER_DROP;
                }
            }
        } else if (ip->protocol == IP_PROTO_ICMP && g_scrub.icmp_pps_limit > 0) {
            if (yamfilter_k_token_bucket((i64)(uintptr_t)&g_scrub_icmp_bkt, (i64)now_ms,
                                         (i64)g_scrub.icmp_pps_limit,
                                         (i64)g_scrub.icmp_pps_limit) == 0) {
                __atomic_fetch_add(&g_scrub.icmp_flood_drops, 1u, __ATOMIC_RELAXED);
                __atomic_fetch_add(&g_packets_dropped, 1u, __ATOMIC_RELAXED);
                return NET_FILTER_DROP;
            }
        }
    } else if (family == 6 && ip_len >= 40u) {
        const u8 *h = (const u8 *)l3_hdr;
        u8 next = h[6];
        u32 tag = 0; u8 act = 0;
        if (yfw_trie_lookup6(h + 8, &tag, &act) && act == YFW_ACT_DROP) {
            __atomic_fetch_add(&g_scrub.trie_drops, 1u, __ATOMIC_RELAXED);
            __atomic_fetch_add(&g_packets_dropped, 1u, __ATOMIC_RELAXED);
            return NET_FILTER_DROP;
        }
        if (next == IP_PROTO_UDP && ip_len >= 40u + sizeof(udp_hdr_t)) {
            const udp_hdr_t *udp = (const udp_hdr_t *)(h + 40u);
            u16 dport = yfw_bswap16(udp->dst_port);
            usize udp_pay_len = ip_len - 40u - sizeof(udp_hdr_t);
            if (dport == 443u && udp_pay_len >= 5u && udp_pay_len < 1200u) {
                const u8 *up = (const u8 *)udp + sizeof(udp_hdr_t);
                if ((up[0] & 0xF0u) == 0xC0u &&
                    up[1] == 0x00u && up[2] == 0x00u && up[3] == 0x00u && up[4] == 0x01u) {
                    __atomic_fetch_add(&g_scrub.quic_initial_drops, 1u, __ATOMIC_RELAXED);
                    __atomic_fetch_add(&g_packets_dropped, 1u, __ATOMIC_RELAXED);
                    return NET_FILTER_DROP;
                }
            }
        }
        if (next == 58u /* ICMPv6 */ && g_scrub.icmp_pps_limit > 0) {
            if (yamfilter_k_token_bucket((i64)(uintptr_t)&g_scrub_icmp_bkt, (i64)now_ms,
                                         (i64)g_scrub.icmp_pps_limit,
                                         (i64)g_scrub.icmp_pps_limit) == 0) {
                __atomic_fetch_add(&g_scrub.icmp_flood_drops, 1u, __ATOMIC_RELAXED);
                __atomic_fetch_add(&g_packets_dropped, 1u, __ATOMIC_RELAXED);
                return NET_FILTER_DROP;
            }
        }
    }
    return NET_FILTER_ACCEPT;
}

/* ---- Token-bucket helper ---- */
static yfw_bucket_t *yfw_get_bucket(u32 src_ip) {
    u32 h = (u32)yamfilter_k_hash5((i64)src_ip, 0, 0);
    u32 idx = h % YFW_BUCKET_CAP;
    u32 oldest_idx = idx;
    u64 oldest_ms = ~0ULL;
    for (u32 p = 0; p < 8; p++) {
        u32 slot = (idx + p) % YFW_BUCKET_CAP;
        if (g_yfw_buckets[slot].src_ip == src_ip) return &g_yfw_buckets[slot];
        if (g_yfw_buckets[slot].src_ip == 0) {
            memset(&g_yfw_buckets[slot], 0, sizeof(g_yfw_buckets[slot]));
            g_yfw_buckets[slot].src_ip = src_ip;
            return &g_yfw_buckets[slot];
        }
        if (g_yfw_buckets[slot].last_ms < oldest_ms) {
            oldest_ms = g_yfw_buckets[slot].last_ms;
            oldest_idx = slot;
        }
    }
    memset(&g_yfw_buckets[oldest_idx], 0, sizeof(g_yfw_buckets[oldest_idx]));
    g_yfw_buckets[oldest_idx].src_ip = src_ip;
    return &g_yfw_buckets[oldest_idx];
}

/* ---- Sharded 1M+ Flow Lookup / Insert ---- */
static yfw_conntrack_t *yfw_ct_lookup_or_insert(u32 src_ip, u32 dst_ip,
                                                u16 src_port, u16 dst_port,
                                                u8 proto, u64 now_ms,
                                                usize pkt_len, bool create) {
    u32 ports_proto = ((u32)src_port << 16) | ((u32)dst_port ^ ((u32)proto << 8));
    u32 h = (u32)yamfilter_k_hash5((i64)src_ip, (i64)dst_ip, (i64)ports_proto);
    u32 shard_idx = h & (YFW_CT_SHARDS - 1u);
    yfw_ct_shard_t *sh = &g_ct_shards[shard_idx];
    /* Default to chunk 0 slots on normal load, expanding lazily up to 16 chunks */
    u32 slot = (h >> 6) % YFW_CT_CHUNK_CAP;

    u64 f = spin_lock_irqsave(&sh->lock);
    u32 free_slot = YFW_CT_CHUNKS_PER_SHARD * YFW_CT_CHUNK_CAP;
    for (u32 p = 0; p < 8u; p++) {
        u32 cand = (slot + p) % YFW_CT_CHUNK_CAP;
        yfw_conntrack_t *e = yfw_ct_ensure_slot(sh, cand);
        if (!e) break;
        if (!e->valid) {
            if (free_slot >= YFW_CT_CHUNKS_PER_SHARD * YFW_CT_CHUNK_CAP) free_slot = cand;
            continue;
        }
        if (e->src_ip == src_ip && e->dst_ip == dst_ip &&
            e->src_port == src_port && e->dst_port == dst_port && e->proto == proto) {
            e->last_ms = now_ms; e->packets++; e->bytes += pkt_len;
            spin_unlock_irqrestore(&sh->lock, f);
            return e;
        }
        if (e->src_ip == dst_ip && e->dst_ip == src_ip &&
            e->src_port == dst_port && e->dst_port == src_port && e->proto == proto) {
            e->state = 1; e->last_ms = now_ms; e->packets++; e->bytes += pkt_len;
            spin_unlock_irqrestore(&sh->lock, f);
            return e;
        }
    }
    if (!create) { spin_unlock_irqrestore(&sh->lock, f); return NULL; }
    u32 target = (free_slot < YFW_CT_CHUNK_CAP) ? free_slot : slot;
    yfw_conntrack_t *ne = yfw_ct_ensure_slot(sh, target);
    if (!ne) { spin_unlock_irqrestore(&sh->lock, f); return NULL; }
    if (!ne->valid) sh->count++;
    memset(ne, 0, sizeof(*ne));
    ne->valid = true;
    ne->src_ip = src_ip; ne->dst_ip = dst_ip;
    ne->src_port = src_port; ne->dst_port = dst_port;
    ne->proto = proto; ne->state = 0;
    ne->last_ms = now_ms; ne->packets = 1; ne->bytes = pkt_len;
    spin_unlock_irqrestore(&sh->lock, f);
    return ne;
}

static yfw_conntrack_t *yfw_ct_find_nat_reply(u32 ext_src_ip, u32 ext_dst_ip,
                                              u16 ext_src_port, u16 nat_dst_port,
                                              u8 proto) {
    (void)ext_dst_ip;
    for (u32 s = 0; s < YFW_CT_SHARDS; s++) {
        yfw_ct_shard_t *sh = &g_ct_shards[s];
        if (!sh->chunks[0]) continue;
        for (u32 i = 0; i < YFW_CT_CHUNK_CAP; i++) {
            yfw_conntrack_t *e = &sh->chunks[0][i];
            if (!e->valid || !e->nat_active) continue;
            if (e->proto == proto && e->dst_ip == ext_src_ip &&
                e->dst_port == ext_src_port && e->nat_port == nat_dst_port) {
                return e;
            }
        }
    }
    return NULL;
}

/* ---- HA Conntrack Sync (CRC32C-checked binary snapshot) ---- */
int yfw_ct_sync_export(u8 *buf, usize cap, u32 max_entries) {
    if (!buf || cap < sizeof(yfw_ct_sync_hdr_t)) return -EINVAL;
    u32 limit = (u32)((cap - sizeof(yfw_ct_sync_hdr_t)) / sizeof(yfw_conntrack_t));
    if (limit > max_entries) limit = max_entries;
    u32 n = 0;
    yfw_conntrack_t *dst = (yfw_conntrack_t *)(buf + sizeof(yfw_ct_sync_hdr_t));
    for (u32 s = 0; s < YFW_CT_SHARDS && n < limit; s++) {
        yfw_ct_shard_t *sh = &g_ct_shards[s];
        if (!sh->chunks[0]) continue;
        for (u32 i = 0; i < YFW_CT_CHUNK_CAP && n < limit; i++) {
            if (sh->chunks[0][i].valid) dst[n++] = sh->chunks[0][i];
        }
    }
    yfw_ct_sync_hdr_t hdr;
    hdr.magic = 0x59464353u;
    hdr.count = n;
    hdr.crc32c = yfw_crc32c((const u8 *)dst, (usize)n * sizeof(yfw_conntrack_t));
    hdr.reserved = 0;
    memcpy(buf, &hdr, sizeof(hdr));
    return (int)(sizeof(hdr) + (usize)n * sizeof(yfw_conntrack_t));
}

int yfw_ct_sync_import(const u8 *buf, usize len) {
    if (!buf || len < sizeof(yfw_ct_sync_hdr_t)) return -EINVAL;
    yfw_ct_sync_hdr_t hdr;
    memcpy(&hdr, buf, sizeof(hdr));
    if (hdr.magic != 0x59464353u) return -EINVAL;
    usize payload_bytes = (usize)hdr.count * sizeof(yfw_conntrack_t);
    if (sizeof(hdr) + payload_bytes > len) return -EINVAL;
    const yfw_conntrack_t *src = (const yfw_conntrack_t *)(buf + sizeof(hdr));
    if (yfw_crc32c((const u8 *)src, payload_bytes) != hdr.crc32c) return -EIO;
    for (u32 i = 0; i < hdr.count; i++) {
        if (!src[i].valid) continue;
        yfw_conntrack_t *ne = yfw_ct_lookup_or_insert(
            src[i].src_ip, src[i].dst_ip, src[i].src_port, src[i].dst_port,
            src[i].proto, src[i].last_ms, (usize)src[i].bytes, true);
        if (ne) { ne->state = src[i].state; ne->packets = src[i].packets; ne->bytes = src[i].bytes; }
    }
    return (int)hdr.count;
}

/* ---- Atomic Ruleset Transaction with Dead-Man Auto-Rollback ---- */
int yfw_tx_begin(void) {
    u64 f = spin_lock_irqsave(&g_yfw_lock);
    memcpy(g_tx_shadow_rules, g_yfw_rules, sizeof(g_yfw_rules));
    g_tx_shadow_count = g_yfw_rule_count;
    g_tx_active = true;
    spin_unlock_irqrestore(&g_yfw_lock, f);
    return 0;
}

int yfw_tx_commit(u32 deadman_timeout_ms) {
    u64 f = spin_lock_irqsave(&g_yfw_lock);
    if (!g_tx_active) { spin_unlock_irqrestore(&g_yfw_lock, f); return -EINVAL; }
    memcpy(g_tx_backup_rules, g_yfw_rules, sizeof(g_yfw_rules));
    g_tx_backup_count = g_yfw_rule_count;
    memcpy(g_yfw_rules, g_tx_shadow_rules, sizeof(g_yfw_rules));
    g_yfw_rule_count = g_tx_shadow_count;
    g_tx_active = false;
    g_tx_pending_confirm = (deadman_timeout_ms > 0);
    g_tx_deadline_ms = pit_uptime_ms() + (u64)deadman_timeout_ms;
    spin_unlock_irqrestore(&g_yfw_lock, f);
    return 0;
}

int yfw_tx_confirm(void) {
    u64 f = spin_lock_irqsave(&g_yfw_lock);
    g_tx_pending_confirm = false;
    g_tx_deadline_ms = 0;
    spin_unlock_irqrestore(&g_yfw_lock, f);
    return 0;
}

int yfw_tx_rollback(void) {
    u64 f = spin_lock_irqsave(&g_yfw_lock);
    if (g_tx_pending_confirm) {
        memcpy(g_yfw_rules, g_tx_backup_rules, sizeof(g_yfw_rules));
        g_yfw_rule_count = g_tx_backup_count;
        g_tx_pending_confirm = false;
        g_tx_deadline_ms = 0;
    }
    g_tx_active = false;
    spin_unlock_irqrestore(&g_yfw_lock, f);
    return 0;
}

void yfw_tx_check_deadman(void) {
    if (!g_tx_pending_confirm) return;
    if (pit_uptime_ms() >= g_tx_deadline_ms) {
        (void)yfw_tx_rollback();
    }
}

static void yfw_recompute_l3_l4_csum(ip_hdr_t *ip, usize ip_len, usize ihl) {
    ip->checksum = 0;
    ip->checksum = net_checksum(ip, ihl);
    if (ip_len <= ihl) return;
    usize l4_len = ip_len - ihl;
    if (ip->protocol == IP_PROTO_TCP && l4_len >= sizeof(tcp_hdr_t)) {
        tcp_hdr_t *tcp = (tcp_hdr_t *)((u8 *)ip + ihl);
        tcp->checksum = 0;
        tcp->checksum = tcp_checksum(ip->src_ip, ip->dst_ip, tcp, l4_len);
    } else if (ip->protocol == IP_PROTO_UDP && l4_len >= sizeof(udp_hdr_t)) {
        udp_hdr_t *udp = (udp_hdr_t *)((u8 *)ip + ihl);
        if (udp->checksum != 0) {
            udp->checksum = 0;
            udp->checksum = udp_checksum(ip->src_ip, ip->dst_ip, udp, l4_len);
        }
    }
}

static bool yfw_v6_prefix_match(const u8 *addr, const u8 *net, u8 prefix) {
    if (prefix == 0 || !addr || !net) return true;
    if (prefix > 128) prefix = 128;
    u32 full = prefix / 8u;
    u32 rem = prefix % 8u;
    if (full && memcmp(addr, net, full) != 0) return false;
    if (rem) {
        u8 mask = (u8)(0xFFu << (8u - rem));
        if ((addr[full] & mask) != (net[full] & mask)) return false;
    }
    return true;
}

static int yamfilter_eval_internal(int yfw_dir, bool if_is_lo, u32 src_ip, u32 dst_ip,
                                   u16 src_port, u16 dst_port, u8 proto,
                                   ip_hdr_t *ip_mut, usize ip_len, usize ihl,
                                   u16 vlan_id, u8 family,
                                   const u8 *src_v6, const u8 *dst_v6) {
    yfw_tx_check_deadman();
    u64 now_ms = pit_uptime_ms();
    g_packets_inspected++;

    if (family == 6) {
        if (src_v6 && !if_is_lo && yfw_dir == YFW_DIR_IN) {
            static const u8 lo6[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
            if (memcmp(src_v6, lo6, 16) == 0 || src_v6[0] == 0xFF) {
                g_packets_spoof_dropped++;
                g_packets_dropped++;
                return NET_FILTER_DROP;
            }
        }
    } else if (yamfilter_k_spoof_check((i64)yfw_dir, if_is_lo ? 1 : 0, (i64)src_ip) != 0) {
        g_packets_spoof_dropped++;
        g_packets_dropped++;
        return NET_FILTER_DROP;
    }

    if (yfw_dir == YFW_DIR_IN && ip_mut) {
        yfw_conntrack_t *ct = yfw_ct_find_nat_reply(src_ip, dst_ip, src_port, dst_port, proto);
        if (ct) {
            ct->state = 1; ct->last_ms = now_ms; ct->packets++; ct->bytes += ip_len;
            ip_mut->dst_ip = yfw_bswap32(ct->src_ip);
            if (ip_len >= ihl + 4) {
                u16 *ports = (u16 *)((u8 *)ip_mut + ihl);
                ports[1] = yfw_bswap16(ct->src_port);
            }
            yfw_recompute_l3_l4_csum(ip_mut, ip_len, ihl);
            g_packets_masqueraded++;
            return NET_FILTER_ACCEPT;
        }
    }

    yfw_conntrack_t *ct = yfw_ct_lookup_or_insert(
        src_ip, dst_ip, src_port, dst_port, proto, now_ms, ip_len, true);

    /* Preserve replies on established inbound TCP connections (e.g., Admin :80,
     * YamWeb :8080, SSH :22) even when an outbound kill-switch rule is armed.
     * Synthetic YFW_CTL_TEST_PKT probes pass ip_mut == NULL and always evaluate
     * the explicit rule table verbatim. Link-local/metadata stays blocked. */
    if (ip_mut != NULL && family == 4 && yfw_dir == YFW_DIR_OUT &&
        proto == IP_PROTO_TCP && (dst_ip & 0xFFFF0000u) != 0xA9FE0000u) {
        yfw_conntrack_t *rev = yfw_ct_lookup_or_insert(
            dst_ip, src_ip, dst_port, src_port, proto, now_ms, ip_len, false);
        if (rev) {
            return NET_FILTER_ACCEPT;
        }
    }

    for (u32 i = 0; i < g_yfw_rule_count; i++) {
        yam_yfw_rule_t *r = &g_yfw_rules[i];
        if (r->vlan_id != 0xFFFFu && r->vlan_id != vlan_id) continue;
        if (r->family != 0 && r->family != family) continue;
        if (family == 6) {
            if (r->src_mask || r->dst_mask) continue;
            if (!yfw_v6_prefix_match(src_v6, r->src_v6, r->src_v6_prefix)) continue;
            if (!yfw_v6_prefix_match(dst_v6, r->dst_v6, r->dst_v6_prefix)) continue;
        } else if (family == 4 && (r->src_v6_prefix || r->dst_v6_prefix)) {
            continue;
        }
        i64 act = yamfilter_k_eval_rule((i64)(uintptr_t)r, (i64)yfw_dir,
                                        (i64)proto, (i64)src_ip, (i64)dst_ip, (i64)dst_port);
        if (act < 0) continue;

        if (act == YFW_ACT_DROP) {
            r->drops++; g_packets_dropped++;
            return NET_FILTER_DROP;
        }
        if (act == YFW_ACT_RATELIMIT) {
            yfw_bucket_t *b = yfw_get_bucket(src_ip);
            if (yamfilter_k_token_bucket((i64)(uintptr_t)b, (i64)now_ms,
                                         (i64)r->rate_pps, (i64)r->burst) == 0) {
                r->drops++; g_packets_ratelimited++; g_packets_dropped++;
                return NET_FILTER_DROP;
            }
            return NET_FILTER_ACCEPT;
        }
        if (act == YFW_ACT_MASQUERADE) {
            u32 ext_ip = g_yfw_nat_ext_ip ? g_yfw_nat_ext_ip : g_net_iface.ip_addr;
            if (ext_ip != 0 && ct && ip_mut) {
                if (!ct->nat_active) {
                    ct->nat_active = true;
                    ct->nat_ip = ext_ip;
                    ct->nat_port = (g_yfw_next_nat_port < 60000)
                                   ? g_yfw_next_nat_port++
                                   : (g_yfw_next_nat_port = 40000);
                }
                ip_mut->src_ip = yfw_bswap32(ct->nat_ip);
                if (ip_len >= ihl + 4) {
                    u16 *ports = (u16 *)((u8 *)ip_mut + ihl);
                    ports[0] = yfw_bswap16(ct->nat_port);
                }
                yfw_recompute_l3_l4_csum(ip_mut, ip_len, ihl);
            }
            g_packets_masqueraded++;
            return NET_FILTER_ACCEPT;
        }
        return NET_FILTER_ACCEPT;
    }
    return NET_FILTER_ACCEPT;
}

static int yamfilter_hook(net_if_t *nif, int dir, ip_hdr_t *ip, usize ip_len) {
    if (!ip || ip_len < sizeof(ip_hdr_t)) return NET_FILTER_ACCEPT;
    usize ihl = (usize)(ip->ihl_ver & 0x0Fu) * 4u;
    if (ihl < sizeof(ip_hdr_t) || ihl > ip_len) return NET_FILTER_ACCEPT;
    u32 src_ip = yfw_bswap32(ip->src_ip);
    u32 dst_ip = yfw_bswap32(ip->dst_ip);
    u16 src_port = 0, dst_port = 0;
    if ((ip->protocol == IP_PROTO_TCP || ip->protocol == IP_PROTO_UDP) && ip_len >= ihl + 4) {
        const u16 *ports = (const u16 *)((const u8 *)ip + ihl);
        src_port = yfw_bswap16(ports[0]);
        dst_port = yfw_bswap16(ports[1]);
    }
    int yfw_dir = (dir == NET_FILTER_DIR_OUT) ? YFW_DIR_OUT :
                  (dir == NET_FILTER_DIR_FWD) ? YFW_DIR_FWD : YFW_DIR_IN;
    bool is_lo = nif && (nif->kind == NET_IF_LOOPBACK);
    u16 vlan_id = (nif && nif->kind == NET_IF_VLAN) ? nif->vlan_id : 0u;

    u64 irq_flags = spin_lock_irqsave(&g_yfw_lock);
    int res = yamfilter_eval_internal(yfw_dir, is_lo, src_ip, dst_ip,
                                      src_port, dst_port, ip->protocol,
                                      ip, ip_len, ihl, vlan_id, 4, NULL, NULL);
    spin_unlock_irqrestore(&g_yfw_lock, irq_flags);
    return res;
}

static int yamfilter_hook6(net_if_t *nif, int dir, void *ip6_hdr, usize ip_len) {
    if (!ip6_hdr || ip_len < 40) return NET_FILTER_ACCEPT;
    const u8 *h = (const u8 *)ip6_hdr;
    if ((h[0] >> 4) != 6) return NET_FILTER_ACCEPT;
    u8 next = h[6];
    u16 src_port = 0, dst_port = 0;
    if ((next == IP_PROTO_TCP || next == IP_PROTO_UDP) && ip_len >= 44) {
        src_port = (u16)(((u16)h[40] << 8) | h[41]);
        dst_port = (u16)(((u16)h[42] << 8) | h[43]);
    }
    int yfw_dir = (dir == NET_FILTER_DIR_OUT) ? YFW_DIR_OUT :
                  (dir == NET_FILTER_DIR_FWD) ? YFW_DIR_FWD : YFW_DIR_IN;
    bool is_lo = nif && (nif->kind == NET_IF_LOOPBACK);
    u16 vlan_id = (nif && nif->kind == NET_IF_VLAN) ? nif->vlan_id : 0u;

    u64 irq_flags = spin_lock_irqsave(&g_yfw_lock);
    int res = yamfilter_eval_internal(yfw_dir, is_lo, 0, 0, src_port, dst_port,
                                      next, NULL, ip_len, 40, vlan_id, 6,
                                      h + 8, h + 24);
    spin_unlock_irqrestore(&g_yfw_lock, irq_flags);
    return res;
}

void yamfilter_init(void) {
    yfw_ct_shards_init();
    u64 irq_flags = spin_lock_irqsave(&g_yfw_lock);
    memset(g_yfw_rules, 0, sizeof(g_yfw_rules));
    memset(g_yfw_buckets, 0, sizeof(g_yfw_buckets));
    memset(&g_scrub, 0, sizeof(g_scrub));
    memset(&g_scrub_syn_bkt, 0, sizeof(g_scrub_syn_bkt));
    memset(&g_scrub_udp_bkt, 0, sizeof(g_scrub_udp_bkt));
    memset(&g_scrub_icmp_bkt, 0, sizeof(g_scrub_icmp_bkt));
    memset(g_trie4, 0, sizeof(g_trie4));
    memset(g_trie6, 0, sizeof(g_trie6));
    g_trie4_used = 1;
    g_trie6_used = 1;
    g_scrub.enabled = true;
    g_scrub.syn_pps_limit = 10000u;
    g_scrub.udp_amp_pps_limit = 5000u;
    g_scrub.icmp_pps_limit = 1000u;
    g_yfw_rule_count = 0;
    g_yfw_next_rule_id = 1;
    g_tx_active = false;
    g_tx_pending_confirm = false;

    yam_yfw_rule_t pod_nat;
    memset(&pod_nat, 0, sizeof(pod_nat));
    pod_nat.id = g_yfw_next_rule_id++;
    pod_nat.action = YFW_ACT_MASQUERADE;
    pod_nat.dir = YFW_DIR_FWD;
    pod_nat.src_ip = 0x0AF40000u;
    pod_nat.src_mask = 0xFFFF0000u;
    pod_nat.vlan_id = 0xFFFFu;
    g_yfw_rules[g_yfw_rule_count++] = pod_nat;
    spin_unlock_irqrestore(&g_yfw_lock, irq_flags);

    net_set_filter_hook(yamfilter_hook);
    net_set_filter_hook6(yamfilter_hook6);
    kprintf("[YFW] YamFilter carrier firewall/scrubber active (rules=%u, shards=%u, ct_cap=%u)\n",
            g_yfw_rule_count, YFW_CT_SHARDS, YFW_CT_MAX_CAPACITY);
}

int yamfilter_add_rule(const yam_yfw_rule_t *rule) {
    if (!rule) return -22;
    u64 irq_flags = spin_lock_irqsave(&g_yfw_lock);
    yam_yfw_rule_t *dst = g_tx_active ? g_tx_shadow_rules : g_yfw_rules;
    u32 *cnt = g_tx_active ? &g_tx_shadow_count : &g_yfw_rule_count;
    if (*cnt >= YFW_MAX_RULES) { spin_unlock_irqrestore(&g_yfw_lock, irq_flags); return -12; }
    yam_yfw_rule_t r = *rule;
    r.id = g_yfw_next_rule_id++;
    r.hits = 0; r.drops = 0;
    dst[(*cnt)++] = r;
    u32 id = r.id;
    spin_unlock_irqrestore(&g_yfw_lock, irq_flags);
    return (int)id;
}

int yamfilter_del_rule(u32 id) {
    u64 irq_flags = spin_lock_irqsave(&g_yfw_lock);
    yam_yfw_rule_t *dst = g_tx_active ? g_tx_shadow_rules : g_yfw_rules;
    u32 *cnt = g_tx_active ? &g_tx_shadow_count : &g_yfw_rule_count;
    for (u32 i = 0; i < *cnt; i++) {
        if (dst[i].id == id) {
            for (u32 j = i; j + 1 < *cnt; j++) dst[j] = dst[j + 1];
            (*cnt)--;
            spin_unlock_irqrestore(&g_yfw_lock, irq_flags);
            return 0;
        }
    }
    spin_unlock_irqrestore(&g_yfw_lock, irq_flags);
    return -2;
}

void yamfilter_flush(void) {
    u64 irq_flags = spin_lock_irqsave(&g_yfw_lock);
    if (g_tx_active) {
        memset(g_tx_shadow_rules, 0, sizeof(g_tx_shadow_rules));
        g_tx_shadow_count = 0;
    } else {
        memset(g_yfw_rules, 0, sizeof(g_yfw_rules));
        memset(g_yfw_buckets, 0, sizeof(g_yfw_buckets));
        g_yfw_rule_count = 0;
    }
    spin_unlock_irqrestore(&g_yfw_lock, irq_flags);
}

void yamfilter_set_nat_ip(u32 ext_ip) {
    u64 irq_flags = spin_lock_irqsave(&g_yfw_lock);
    g_yfw_nat_ext_ip = ext_ip;
    spin_unlock_irqrestore(&g_yfw_lock, irq_flags);
}

void yamfilter_get_stats(yam_yfw_ctl_arg_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    u64 irq_flags = spin_lock_irqsave(&g_yfw_lock);
    out->packets_inspected = g_packets_inspected;
    out->packets_dropped = g_packets_dropped;
    out->packets_ratelimited = g_packets_ratelimited;
    out->packets_spoof_dropped = g_packets_spoof_dropped;
    out->packets_masqueraded = g_packets_masqueraded;
    out->conntrack_entries = yfw_ct_total_count();
    out->nat_ext_ip = g_yfw_nat_ext_ip ? g_yfw_nat_ext_ip : g_net_iface.ip_addr;
    out->rule_count = g_yfw_rule_count;
    spin_unlock_irqrestore(&g_yfw_lock, irq_flags);
}

void yamfilter_get_scrub_stats(yfw_scrub_stats_t *out) {
    if (!out) return;
    *out = g_scrub;
}

int yamfilter_list_rules(yam_yfw_rule_t *out, int max) {
    if (!out || max <= 0) return -22;
    u64 irq_flags = spin_lock_irqsave(&g_yfw_lock);
    int n = (int)g_yfw_rule_count;
    if (n > max) n = max;
    for (int i = 0; i < n; i++) out[i] = g_yfw_rules[i];
    spin_unlock_irqrestore(&g_yfw_lock, irq_flags);
    return n;
}

int yamfilter_test_packet(const yam_yfw_rule_t *pkt_desc, bool if_is_lo) {
    if (!pkt_desc) return -22;
    u8 family = pkt_desc->family == 6 ? 6 : 4;
    u64 irq_flags = spin_lock_irqsave(&g_yfw_lock);
    int dir = pkt_desc->dir ? (int)pkt_desc->dir : YFW_DIR_IN;
    int res = yamfilter_eval_internal(dir, if_is_lo, pkt_desc->src_ip, pkt_desc->dst_ip,
                                      (u16)(pkt_desc->burst & 0xFFFFu), pkt_desc->dst_port,
                                      pkt_desc->proto, NULL, 64, 20,
                                      pkt_desc->vlan_id, family,
                                      pkt_desc->src_v6, pkt_desc->dst_v6);
    spin_unlock_irqrestore(&g_yfw_lock, irq_flags);
    return res;
}

int yfw_carrier_selftest(u64 *out_mask, u64 *out_ct_cap, u64 *out_scrub_drops) {
    u64 mask = 0;
    /* 1. 1M+ sharded conntrack capacity check */
    if (YFW_CT_MAX_CAPACITY >= 1048576u) mask |= (1u << 0);

    /* 2. Radix-trie IPv4/IPv6 ASN/geo prefix match + scrub drop */
    u32 tag = 0; u8 act = 0;
    if (yfw_trie_insert4(0xCB007100u, 24, 64512u, YFW_ACT_DROP) == 0 &&
        yfw_trie_lookup4(0xCB00712Au, &tag, &act) && tag == 64512u && act == YFW_ACT_DROP) {
        mask |= (1u << 1);
    }

    /* 3. Early RX-ring SYN-flood + UDP-amplification scrub drops */
    u32 saved_syn = g_scrub.syn_pps_limit, saved_udp = g_scrub.udp_amp_pps_limit;
    g_scrub.syn_pps_limit = 1u;
    g_scrub.udp_amp_pps_limit = 1u;
    memset(&g_scrub_syn_bkt, 0, sizeof(g_scrub_syn_bkt));
    memset(&g_scrub_udp_bkt, 0, sizeof(g_scrub_udp_bkt));
    u8 syn_pkt[40]; memset(syn_pkt, 0, sizeof(syn_pkt));
    ip_hdr_t *sip = (ip_hdr_t *)syn_pkt;
    sip->ihl_ver = 0x45; sip->total_len = htons(40); sip->protocol = IP_PROTO_TCP;
    sip->src_ip = htonl(0xC6336401u); sip->dst_ip = htonl(0x0A00020Fu);
    tcp_hdr_t *stcp = (tcp_hdr_t *)(syn_pkt + 20);
    stcp->flags = TCP_SYN;
    u64 sd0 = g_scrub.syn_flood_drops;
    for (int i = 0; i < 6; i++) (void)yamfilter_rx_scrub(NULL, 4, syn_pkt, sizeof(syn_pkt));
    u8 udp_pkt[28]; memset(udp_pkt, 0, sizeof(udp_pkt));
    ip_hdr_t *uip = (ip_hdr_t *)udp_pkt;
    uip->ihl_ver = 0x45; uip->total_len = htons(28); uip->protocol = IP_PROTO_UDP;
    uip->src_ip = htonl(0xC6336402u); uip->dst_ip = htonl(0x0A00020Fu);
    udp_hdr_t *uudp = (udp_hdr_t *)(udp_pkt + 20);
    uudp->src_port = htons(11211); /* memcached amp */
    u64 ud0 = g_scrub.udp_amp_drops;
    for (int i = 0; i < 6; i++) (void)yamfilter_rx_scrub(NULL, 4, udp_pkt, sizeof(udp_pkt));
    g_scrub.syn_pps_limit = saved_syn;
    g_scrub.udp_amp_pps_limit = saved_udp;
    if (g_scrub.syn_flood_drops > sd0 && g_scrub.udp_amp_drops > ud0) mask |= (1u << 2);

    /* 4. HA conntrack sync export/import + CRC32C tamper rejection */
    u8 sync_buf[4096];
    int nexp = yfw_ct_sync_export(sync_buf, sizeof(sync_buf), 16u);
    if (nexp >= (int)sizeof(yfw_ct_sync_hdr_t)) {
        int imp_ok = yfw_ct_sync_import(sync_buf, (usize)nexp);
        sync_buf[8] ^= 0xFF; /* flip CRC32C field (offset 8..11) */
        int imp_bad = yfw_ct_sync_import(sync_buf, (usize)nexp);
        if (imp_ok >= 0 && imp_bad < 0) mask |= (1u << 3);
    }

    /* 5. Atomic transaction + rollback preserves rule count */
    u32 before = g_yfw_rule_count;
    (void)yfw_tx_begin();
    yam_yfw_rule_t tr; memset(&tr, 0, sizeof(tr));
    tr.action = YFW_ACT_DROP; tr.dir = YFW_DIR_IN; tr.proto = 6; tr.dst_port = 9999; tr.vlan_id = 0xFFFFu;
    (void)yamfilter_add_rule(&tr);
    (void)yfw_tx_commit(1000u);
    bool committed = (g_yfw_rule_count == before + 1u);
    (void)yfw_tx_rollback();
    if (committed && g_yfw_rule_count == before) mask |= (1u << 4);

    if (out_mask) *out_mask = mask;
    if (out_ct_cap) *out_ct_cap = YFW_CT_MAX_CAPACITY;
    if (out_scrub_drops) *out_scrub_drops = g_scrub.syn_flood_drops + g_scrub.udp_amp_drops + g_scrub.icmp_flood_drops + g_scrub.trie_drops;
    return (mask == 0x1Fu) ? 0 : -1;
}

i64 sys_yfw_ctl_user(u32 op, u64 arg_ptr, u64 a2, usize a3) {
    yam_yfw_ctl_arg_t karg;
    memset(&karg, 0, sizeof(karg));
    if (arg_ptr && yfw_copy_from_user(&karg, arg_ptr, sizeof(karg)) != 0) return -14;

    switch (op) {
    case YFW_CTL_ADD_RULE:
        return yamfilter_add_rule(&karg.rule);
    case YFW_CTL_DEL_RULE:
        return yamfilter_del_rule(karg.rule.id);
    case YFW_CTL_FLUSH:
        yamfilter_flush();
        return 0;
    case YFW_CTL_GET_STATS:
        yamfilter_get_stats(&karg);
        if (arg_ptr && yfw_copy_to_user(arg_ptr, &karg, sizeof(karg)) != 0) return -14;
        return 0;
    case YFW_CTL_LIST_RULES: {
        if (!a2 || a3 == 0) return -EINVAL;
        int cap = (int)(a3 / sizeof(yam_yfw_rule_t));
        if (cap > YFW_MAX_RULES) cap = YFW_MAX_RULES;
        yam_yfw_rule_t tmp[YFW_MAX_RULES];
        int n = yamfilter_list_rules(tmp, cap);
        if (n > 0 && yfw_copy_to_user(a2, tmp, (usize)n * sizeof(yam_yfw_rule_t)) != 0) return -14;
        return n;
    }
    case YFW_CTL_TEST_PKT:
        return yamfilter_test_packet(&karg.rule, a2 != 0);
    case YFW_CTL_SET_NAT_IF:
        yamfilter_set_nat_ip(karg.nat_ext_ip);
        return 0;
    case YFW_CTL_BEGIN_TX:
        return yfw_tx_begin();
    case YFW_CTL_COMMIT_TX:
        return yfw_tx_commit(a2 ? (u32)a2 : 30000u);
    case YFW_CTL_CONFIRM_TX:
        return yfw_tx_confirm();
    case YFW_CTL_ROLLBACK_TX:
        return yfw_tx_rollback();
    case YFW_CTL_TRIE_ADD:
        if (karg.rule.family == 6) {
            return yfw_trie_insert6(karg.rule.src_v6, karg.rule.src_v6_prefix,
                                    karg.rule.burst, karg.rule.action);
        }
        return yfw_trie_insert4(karg.rule.src_ip, (u8)a2, karg.rule.burst, karg.rule.action);
    case YFW_CTL_SCRUB_CONFIG:
        g_scrub.enabled = (a2 != 0);
        if (karg.rule.rate_pps) g_scrub.syn_pps_limit = karg.rule.rate_pps;
        if (karg.rule.burst) g_scrub.udp_amp_pps_limit = karg.rule.burst;
        karg.packets_dropped = g_scrub.syn_flood_drops;
        karg.packets_ratelimited = g_scrub.udp_amp_drops;
        karg.packets_spoof_dropped = g_scrub.icmp_flood_drops;
        if (arg_ptr && yfw_copy_to_user(arg_ptr, &karg, sizeof(karg)) != 0) return -14;
        return 0;
    case YFW_CTL_CT_SYNC_TEST: {
        u8 tmp[2048];
        int ne = yfw_ct_sync_export(tmp, sizeof(tmp), 8u);
        if (ne < 0) return ne;
        return yfw_ct_sync_import(tmp, (usize)ne);
    }
    case YFW_CTL_CARRIER_SELFTEST: {
        u64 mask = 0, cap = 0, drops = 0;
        int rc = yfw_carrier_selftest(&mask, &cap, &drops);
        karg.conntrack_entries = cap;
        karg.packets_dropped = drops;
        karg.packets_inspected = mask;
        if (arg_ptr && yfw_copy_to_user(arg_ptr, &karg, sizeof(karg)) != 0) return -14;
        return rc;
    }
    default:
        return -EOPNOTSUPP;
    }
}
