/* ============================================================================
 * YamKernel — YamFilter Stateful Firewall, Conntrack, NAT & DDoS Limiter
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
#include "mem/vmm.h"

static i64 yfw_copy_from_user(void *dst, u64 usrc, usize len) {
    if (!dst || !usrc || len == 0) return -1;
    if (usrc < 0x1000ULL || usrc + len <= usrc || usrc + len > 0x0000800000000000ULL) return -14;
    bool smap = (read_cr4() & CR4_SMAP) != 0;
    if (smap) __asm__ volatile ("stac");
    memcpy(dst, (const void *)(uintptr_t)usrc, len);
    if (smap) __asm__ volatile ("clac");
    return 0;
}

static i64 yfw_copy_to_user(u64 udst, const void *src, usize len) {
    if (!src || !udst || len == 0) return -1;
    if (udst < 0x1000ULL || udst + len <= udst || udst + len > 0x0000800000000000ULL) return -14;
    bool smap = (read_cr4() & CR4_SMAP) != 0;
    if (smap) __asm__ volatile ("stac");
    memcpy((void *)(uintptr_t)udst, src, len);
    if (smap) __asm__ volatile ("clac");
    return 0;
}

static inline u16 yfw_bswap16(u16 x) {
    return (u16)((x >> 8) | (x << 8));
}

static inline u32 yfw_bswap32(u32 x) {
    return ((x & 0xFF000000u) >> 24) |
           ((x & 0x00FF0000u) >> 8)  |
           ((x & 0x0000FF00u) << 8)  |
           ((x & 0x000000FFu) << 24);
}

static spinlock_t       g_yfw_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_YFW, "yfw");
static yam_yfw_rule_t   g_yfw_rules[YFW_MAX_RULES];
static u32              g_yfw_rule_count = 0;
static u32              g_yfw_next_rule_id = 1;
static yfw_conntrack_t *g_yfw_ct = NULL;
static u32              g_yfw_ct_count = 0;
static yfw_bucket_t     g_yfw_buckets[YFW_BUCKET_CAP];
static u32              g_yfw_nat_ext_ip = 0;
static u16              g_yfw_next_nat_port = 40000;

static u64 g_packets_inspected = 0;
static u64 g_packets_dropped = 0;
static u64 g_packets_ratelimited = 0;
static u64 g_packets_spoof_dropped = 0;
static u64 g_packets_masqueraded = 0;

static yfw_bucket_t *yfw_get_bucket(u32 src_ip) {
    u32 h = (u32)yamfilter_k_hash5((i64)src_ip, 0, 0);
    u32 idx = h % YFW_BUCKET_CAP;
    u32 oldest_idx = idx;
    u64 oldest_ms = ~0ULL;

    for (u32 p = 0; p < 8; p++) {
        u32 slot = (idx + p) % YFW_BUCKET_CAP;
        if (g_yfw_buckets[slot].src_ip == src_ip) {
            return &g_yfw_buckets[slot];
        }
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

static yfw_conntrack_t *yfw_ct_lookup_or_insert(u32 src_ip, u32 dst_ip,
                                                u16 src_port, u16 dst_port,
                                                u8 proto, u64 now_ms,
                                                usize pkt_len, bool create) {
    if (!g_yfw_ct) return NULL;
    u32 ports_proto = ((u32)src_port << 16) | ((u32)dst_port ^ ((u32)proto << 8));
    u32 h = (u32)yamfilter_k_hash5((i64)src_ip, (i64)dst_ip, (i64)ports_proto);
    u32 start = h % YFW_CT_CAP;
    u32 free_slot = YFW_CT_CAP;
    u32 oldest_slot = start;
    u64 oldest_ms = ~0ULL;

    for (u32 p = 0; p < 16; p++) {
        u32 idx = (start + p) % YFW_CT_CAP;
        yfw_conntrack_t *e = &g_yfw_ct[idx];
        if (!e->valid) {
            if (free_slot == YFW_CT_CAP) free_slot = idx;
            continue;
        }
        if (e->src_ip == src_ip && e->dst_ip == dst_ip &&
            e->src_port == src_port && e->dst_port == dst_port &&
            e->proto == proto) {
            e->last_ms = now_ms;
            e->packets++;
            e->bytes += pkt_len;
            return e;
        }
        /* Match reverse flow too for ESTABLISHED tracking */
        if (e->src_ip == dst_ip && e->dst_ip == src_ip &&
            e->src_port == dst_port && e->dst_port == src_port &&
            e->proto == proto) {
            e->state = 1; /* ESTABLISHED */
            e->last_ms = now_ms;
            e->packets++;
            e->bytes += pkt_len;
            return e;
        }
        if (e->last_ms < oldest_ms) {
            oldest_ms = e->last_ms;
            oldest_slot = idx;
        }
    }

    if (!create) return NULL;
    u32 target = (free_slot < YFW_CT_CAP) ? free_slot : oldest_slot;
    yfw_conntrack_t *ne = &g_yfw_ct[target];
    if (!ne->valid) g_yfw_ct_count++;
    memset(ne, 0, sizeof(*ne));
    ne->valid = true;
    ne->src_ip = src_ip;
    ne->dst_ip = dst_ip;
    ne->src_port = src_port;
    ne->dst_port = dst_port;
    ne->proto = proto;
    ne->state = 0;
    ne->last_ms = now_ms;
    ne->packets = 1;
    ne->bytes = pkt_len;
    return ne;
}

static yfw_conntrack_t *yfw_ct_find_nat_reply(u32 ext_src_ip, u32 ext_dst_ip,
                                              u16 ext_src_port, u16 nat_dst_port,
                                              u8 proto) {
    if (!g_yfw_ct) return NULL;
    (void)ext_dst_ip;
    for (u32 i = 0; i < YFW_CT_CAP; i++) {
        yfw_conntrack_t *e = &g_yfw_ct[i];
        if (!e->valid || !e->nat_active) continue;
        if (e->proto == proto && e->dst_ip == ext_src_ip &&
            e->dst_port == ext_src_port && e->nat_port == nat_dst_port) {
            return e;
        }
    }
    return NULL;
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
    u64 now_ms = pit_uptime_ms();
    g_packets_inspected++;

    if (family == 6) {
        /* IPv6 anti-spoof: reject ::1 / multicast source from non-loopback ingress */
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

    /* Reply un-NAT on ingress */
    if (yfw_dir == YFW_DIR_IN && ip_mut) {
        yfw_conntrack_t *ct = yfw_ct_find_nat_reply(src_ip, dst_ip, src_port, dst_port, proto);
        if (ct) {
            ct->state = 1;
            ct->last_ms = now_ms;
            ct->packets++;
            ct->bytes += ip_len;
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

    for (u32 i = 0; i < g_yfw_rule_count; i++) {
        yam_yfw_rule_t *r = &g_yfw_rules[i];
        /* Phase 9 t1/t2: VLAN ID, address-family and IPv6 prefix matching.
         * Checked before the Spid3r engine so non-matching extended rules do
         * not accumulate hit counters. */
        if (r->vlan_id != 0xFFFFu && r->vlan_id != vlan_id) continue;
        if (r->family != 0 && r->family != family) continue;
        if (family == 6) {
            if (r->src_mask || r->dst_mask) continue; /* IPv4-only rule */
            if (!yfw_v6_prefix_match(src_v6, r->src_v6, r->src_v6_prefix)) continue;
            if (!yfw_v6_prefix_match(dst_v6, r->dst_v6, r->dst_v6_prefix)) continue;
        } else if (family == 4 && (r->src_v6_prefix || r->dst_v6_prefix)) {
            continue; /* IPv6-only rule */
        }
        i64 act = yamfilter_k_eval_rule((i64)(uintptr_t)r, (i64)yfw_dir,
                                        (i64)proto, (i64)src_ip, (i64)dst_ip, (i64)dst_port);
        if (act < 0) continue;

        if (act == YFW_ACT_DROP) {
            r->drops++;
            g_packets_dropped++;
            return NET_FILTER_DROP;
        }
        if (act == YFW_ACT_RATELIMIT) {
            yfw_bucket_t *b = yfw_get_bucket(src_ip);
            if (yamfilter_k_token_bucket((i64)(uintptr_t)b, (i64)now_ms,
                                         (i64)r->rate_pps, (i64)r->burst) == 0) {
                r->drops++;
                g_packets_ratelimited++;
                g_packets_dropped++;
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

    int yfw_dir = YFW_DIR_IN;
    if (dir == NET_FILTER_DIR_OUT) yfw_dir = YFW_DIR_OUT;
    else if (dir == NET_FILTER_DIR_FWD) yfw_dir = YFW_DIR_FWD;

    bool is_lo = nif && (nif->kind == NET_IF_LOOPBACK);
    u16 vlan_id = (nif && nif->kind == NET_IF_VLAN) ? nif->vlan_id : 0u;

    u64 irq_flags = spin_lock_irqsave(&g_yfw_lock);
    int res = yamfilter_eval_internal(yfw_dir, is_lo, src_ip, dst_ip,
                                      src_port, dst_port, ip->protocol,
                                      ip, ip_len, ihl, vlan_id, 4, NULL, NULL);
    spin_unlock_irqrestore(&g_yfw_lock, irq_flags);
    return res;
}

/* Phase 9 t1: IPv6 YamFilter hook. The header layout is parsed directly so
 * this file stays independent of the IPv6 transport implementation. */
static int yamfilter_hook6(net_if_t *nif, int dir, void *ip6_hdr, usize ip_len) {
    if (!ip6_hdr || ip_len < 40) return NET_FILTER_ACCEPT;
    const u8 *h = (const u8 *)ip6_hdr;
    if ((h[0] >> 4) != 6) return NET_FILTER_ACCEPT;
    const u8 *src_v6 = h + 8;
    const u8 *dst_v6 = h + 24;
    u8 next = h[6];
    u16 src_port = 0, dst_port = 0;
    if ((next == IP_PROTO_TCP || next == IP_PROTO_UDP) && ip_len >= 44) {
        src_port = (u16)(((u16)h[40] << 8) | h[41]);
        dst_port = (u16)(((u16)h[42] << 8) | h[43]);
    }
    int yfw_dir = YFW_DIR_IN;
    if (dir == NET_FILTER_DIR_OUT) yfw_dir = YFW_DIR_OUT;
    else if (dir == NET_FILTER_DIR_FWD) yfw_dir = YFW_DIR_FWD;
    bool is_lo = nif && (nif->kind == NET_IF_LOOPBACK);
    u16 vlan_id = (nif && nif->kind == NET_IF_VLAN) ? nif->vlan_id : 0u;

    u64 irq_flags = spin_lock_irqsave(&g_yfw_lock);
    int res = yamfilter_eval_internal(yfw_dir, is_lo, 0, 0, src_port, dst_port,
                                      next, NULL, ip_len, 40, vlan_id, 6,
                                      src_v6, dst_v6);
    spin_unlock_irqrestore(&g_yfw_lock, irq_flags);
    return res;
}

void yamfilter_init(void) {
    u64 irq_flags = spin_lock_irqsave(&g_yfw_lock);
    if (!g_yfw_ct) {
        g_yfw_ct = (yfw_conntrack_t *)kmalloc(sizeof(yfw_conntrack_t) * YFW_CT_CAP);
        if (g_yfw_ct) memset(g_yfw_ct, 0, sizeof(yfw_conntrack_t) * YFW_CT_CAP);
    }
    memset(g_yfw_rules, 0, sizeof(g_yfw_rules));
    memset(g_yfw_buckets, 0, sizeof(g_yfw_buckets));
    g_yfw_rule_count = 0;
    g_yfw_next_rule_id = 1;
    g_yfw_ct_count = 0;

    /* Default YamFilter policy: Masquerade pod subnet 10.244.0.0/16 on FORWARD */
    yam_yfw_rule_t pod_nat;
    memset(&pod_nat, 0, sizeof(pod_nat));
    pod_nat.id = g_yfw_next_rule_id++;
    pod_nat.action = YFW_ACT_MASQUERADE;
    pod_nat.dir = YFW_DIR_FWD;
    pod_nat.proto = 0;
    pod_nat.src_ip = 0x0AF40000u;   /* 10.244.0.0 */
    pod_nat.src_mask = 0xFFFF0000u; /* /16 */
    pod_nat.vlan_id = 0xFFFFu;      /* match any VLAN (untagged or tagged) */
    g_yfw_rules[g_yfw_rule_count++] = pod_nat;

    spin_unlock_irqrestore(&g_yfw_lock, irq_flags);
    net_set_filter_hook(yamfilter_hook);
    net_set_filter_hook6(yamfilter_hook6);
    kprintf("[YFW] YamFilter Spid3r firewall/conntrack/NAT active (rules=%u, ct_cap=%u)\n",
            g_yfw_rule_count, YFW_CT_CAP);
}

int yamfilter_add_rule(const yam_yfw_rule_t *rule) {
    if (!rule) return -22;
    u64 irq_flags = spin_lock_irqsave(&g_yfw_lock);
    if (g_yfw_rule_count >= YFW_MAX_RULES) {
        spin_unlock_irqrestore(&g_yfw_lock, irq_flags);
        return -12;
    }
    yam_yfw_rule_t r = *rule;
    r.id = g_yfw_next_rule_id++;
    r.hits = 0;
    r.drops = 0;
    g_yfw_rules[g_yfw_rule_count++] = r;
    u32 id = r.id;
    spin_unlock_irqrestore(&g_yfw_lock, irq_flags);
    return (int)id;
}

int yamfilter_del_rule(u32 id) {
    u64 irq_flags = spin_lock_irqsave(&g_yfw_lock);
    for (u32 i = 0; i < g_yfw_rule_count; i++) {
        if (g_yfw_rules[i].id == id) {
            for (u32 j = i; j + 1 < g_yfw_rule_count; j++) {
                g_yfw_rules[j] = g_yfw_rules[j + 1];
            }
            g_yfw_rule_count--;
            spin_unlock_irqrestore(&g_yfw_lock, irq_flags);
            return 0;
        }
    }
    spin_unlock_irqrestore(&g_yfw_lock, irq_flags);
    return -2;
}

void yamfilter_flush(void) {
    u64 irq_flags = spin_lock_irqsave(&g_yfw_lock);
    memset(g_yfw_rules, 0, sizeof(g_yfw_rules));
    memset(g_yfw_buckets, 0, sizeof(g_yfw_buckets));
    g_yfw_rule_count = 0;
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
    out->conntrack_entries = g_yfw_ct_count;
    out->nat_ext_ip = g_yfw_nat_ext_ip ? g_yfw_nat_ext_ip : g_net_iface.ip_addr;
    out->rule_count = g_yfw_rule_count;
    spin_unlock_irqrestore(&g_yfw_lock, irq_flags);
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

i64 sys_yfw_ctl_user(u32 op, u64 arg_ptr, u64 a2, usize a3) {
    yam_yfw_ctl_arg_t karg;
    memset(&karg, 0, sizeof(karg));
    if (arg_ptr) {
        if (yfw_copy_from_user(&karg, arg_ptr, sizeof(karg)) != 0) return -14;
    }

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
        if (n > 0 && yfw_copy_to_user(a2, tmp, (usize)n * sizeof(yam_yfw_rule_t)) != 0) {
            return -14;
        }
        return n;
    }
    case YFW_CTL_TEST_PKT:
        return yamfilter_test_packet(&karg.rule, a2 != 0);
    case YFW_CTL_SET_NAT_IF:
        yamfilter_set_nat_ip(karg.nat_ext_ip);
        return 0;
    default:
        return -EOPNOTSUPP;
    }
}
