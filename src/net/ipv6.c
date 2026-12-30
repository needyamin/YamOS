/* ============================================================================
 * YamKernel — Dual-Stack IPv6, ICMPv6, NDP, SLAAC, DHCPv6 (Phase 9 t1)
 *
 * Pure-integer, freestanding implementation:
 *   - IPv6 header parse/build, pseudo-header checksum, interface addresses,
 *     connected + default routes, loopback short-circuit.
 *   - ICMPv6 echo (ping), Neighbor Discovery (NS/NA/RS/RA) with neighbor cache,
 *     SLAAC stateless autoconfiguration (EUI-64), DHCPv6 client state machine
 *     (SOLICIT/ADVERTISE/REQUEST/REPLY), IPv6 YamFilter hook.
 *   - AF_INET6 transport dispatch into tcp.c / udp.c.
 * ============================================================================ */
#include "ipv6.h"
#include "yamfilter/yamfilter.h"
#include "../lib/kprintf.h"
#include "../lib/string.h"
#include "../lib/spinlock.h"
#include "../mem/heap.h"
#include "../drivers/timer/pit.h"
#include "../sched/sched.h"

#define IPV6_IF_ADDR_SLOTS  (NET_MAX_IFACES * IPV6_MAX_IF_ADDRS)
#define DHCPV6_PORT_CLIENT  546u
#define DHCPV6_PORT_SERVER  547u

typedef struct {
    bool valid;
    u32  if_id;
    u32  ns_id;
    u8   addr[16];
    u8   prefix_len;
    bool slaac;
} ipv6_if_addr_t;

typedef struct {
    bool valid;
    u32  ns_id;
    u8   dst[16];
    u8   prefix_len;
    u8   gw[16];
    u32  if_id;
    u32  metric;
} ipv6_route_t;

typedef struct {
    bool valid;
    u32  ns_id;
    u32  if_id;
    u8   addr[16];
    u8   mac[6];
    u64  ts_ms;
} ipv6_neigh_t;

typedef struct {
    int  state;            /* 0 idle, 1 solicit sent, 2 request sent, 3 bound */
    u32  if_id;
    u32  ns_id;
    u32  xid;
    u32  iaid;
    u8   client_duid[10];
    u8   server_id[64];
    u32  server_id_len;
    u8   offered[16];
    u8   offered_prefix;
    u8   dns[16];
    bool has_dns;
} dhcpv6_state_t;

static ipv6_if_addr_t  g_v6_addrs[IPV6_IF_ADDR_SLOTS];
static ipv6_route_t    g_v6_routes[IPV6_MAX_ROUTES];
static ipv6_neigh_t    g_v6_neigh[IPV6_MAX_NEIGHBORS];
static dhcpv6_state_t  g_dhcp6;
static spinlock_t      g_v6_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_NET, "ipv6");

static volatile bool g_ping_got = false;
static volatile u16  g_ping_id = 0;
static volatile u16  g_ping_seq = 0;
static volatile u8   g_ping_peer[16];
static volatile u32  g_ping_rtt_ms = 0;

/* ---- Address helpers ---- */

static const u8 V6_LOOPBACK[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
static const u8 V6_UNSPEC[16]   = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0};

bool ipv6_addr_equal(const u8 a[16], const u8 b[16]) {
    return a && b && memcmp(a, b, 16) == 0;
}

bool ipv6_addr_is_unspecified(const u8 a[16]) {
    return a && memcmp(a, V6_UNSPEC, 16) == 0;
}

bool ipv6_addr_is_loopback(const u8 a[16]) {
    return a && memcmp(a, V6_LOOPBACK, 16) == 0;
}

bool ipv6_addr_is_multicast(const u8 a[16]) {
    return a && a[0] == 0xFF;
}

bool ipv6_addr_is_link_local(const u8 a[16]) {
    return a && a[0] == 0xFE && (a[1] & 0xC0) == 0x80;
}

void ipv6_addr_prefix_mask(const u8 a[16], u8 prefix_len, u8 out[16]) {
    if (prefix_len > 128) prefix_len = 128;
    memset(out, 0, 16);
    u32 full = prefix_len / 8u;
    u32 rem = prefix_len % 8u;
    if (full) memcpy(out, a, full);
    if (rem && full < 16) {
        u8 mask = (u8)(0xFFu << (8u - rem));
        out[full] = (u8)(a[full] & mask);
    }
}

bool ipv6_addr_prefix_match(const u8 a[16], const u8 b[16], u8 prefix_len) {
    if (!a || !b) return false;
    if (prefix_len > 128) prefix_len = 128;
    u32 full = prefix_len / 8u;
    u32 rem = prefix_len % 8u;
    if (full && memcmp(a, b, full) != 0) return false;
    if (rem) {
        u8 mask = (u8)(0xFFu << (8u - rem));
        if ((a[full] & mask) != (b[full] & mask)) return false;
    }
    return true;
}

static bool v6_parse_side(const char *p, const char *end, u8 *out, int *count) {
    int n = 0;
    if (p >= end) { *count = 0; return true; }
    while (p < end) {
        u32 val = 0;
        int digits = 0;
        while (p < end && *p != ':') {
            char c = *p;
            u32 d;
            if (c >= '0' && c <= '9') d = (u32)(c - '0');
            else if (c >= 'a' && c <= 'f') d = (u32)(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') d = (u32)(c - 'A' + 10);
            else return false;
            val = (val << 4) | d;
            digits++;
            p++;
            if (digits > 4) return false;
        }
        if (digits == 0) return false;
        if (n >= 8) return false;
        out[n * 2] = (u8)(val >> 8);
        out[n * 2 + 1] = (u8)(val & 0xFF);
        n++;
        if (p < end) {
            if (*p != ':') return false;
            p++;
            if (p == end) return false; /* trailing single colon */
        }
    }
    *count = n;
    return true;
}

bool ipv6_addr_parse(const char *s, u8 out[16]) {
    if (!s || !out) return false;
    usize len = strlen(s);
    if (len == 0 || len > 45) return false;
    const char *end = s + len;
    const char *dc = NULL;
    for (const char *p = s; p + 1 < end; p++) {
        if (p[0] == ':' && p[1] == ':') { dc = p; break; }
    }
    u8 left[16], right[16];
    int lc = 0, rc = 0;
    if (dc) {
        if (!v6_parse_side(s, dc, left, &lc)) return false;
        if (!v6_parse_side(dc + 2, end, right, &rc)) return false;
        if (lc + rc > 7) return false; /* "::" must compress at least one group */
        memset(out, 0, 16);
        memcpy(out, left, (usize)lc * 2u);
        memcpy(out + 16 - (usize)rc * 2u, right, (usize)rc * 2u);
        return true;
    }
    u8 all[16];
    int cnt = 0;
    if (!v6_parse_side(s, end, all, &cnt)) return false;
    if (cnt != 8) return false;
    memcpy(out, all, 16);
    return true;
}

void ipv6_addr_format(const u8 a[16], char *buf, usize cap) {
    if (!buf || cap == 0) return;
    buf[0] = '\0';
    if (!a) return;
    u16 g[8];
    for (int i = 0; i < 8; i++) g[i] = (u16)(((u16)a[i * 2] << 8) | a[i * 2 + 1]);
    /* RFC 5952: compress longest run of zero groups (>= 2), first wins ties */
    int best_start = -1, best_len = 0;
    int cur_start = -1, cur_len = 0;
    for (int i = 0; i < 8; i++) {
        if (g[i] == 0) {
            if (cur_start < 0) { cur_start = i; cur_len = 0; }
            cur_len++;
            if (cur_len > best_len) { best_len = cur_len; best_start = cur_start; }
        } else {
            cur_start = -1;
            cur_len = 0;
        }
    }
    if (best_len < 2) { best_start = -1; best_len = 0; }

    usize pos = 0;
    #define V6_APPEND(ch) do { if (pos + 1 < cap) buf[pos++] = (char)(ch); } while (0)
    for (int i = 0; i < 8; ) {
        if (i == best_start) {
            V6_APPEND(':');
            V6_APPEND(':');
            i += best_len;
            continue;
        }
        if (i > 0 && !(best_start >= 0 && i == best_start + best_len)) V6_APPEND(':');
        else if (i > 0 && best_start >= 0 && i == best_start + best_len) {
            /* "::" already emitted the separator */
        }
        u16 v = g[i];
        char tmp[4];
        int tn = 0;
        do {
            u32 d = (u32)(v & 0xF);
            tmp[tn++] = (char)(d < 10u ? ('0' + d) : ('a' + (d - 10u)));
            v >>= 4;
        } while (v && tn < 4);
        for (int k = tn - 1; k >= 0; k--) {
            char c = tmp[k];
            if (c >= 'a' && c <= 'f') c = (char)(c - 'a' + 'A');
            V6_APPEND(c);
        }
        i++;
    }
    #undef V6_APPEND
    buf[pos < cap ? pos : cap - 1] = '\0';
}

void ipv6_addr_make_eui64(const u8 mac[6], const u8 prefix[16], u8 prefix_len, u8 out[16]) {
    memset(out, 0, 16);
    if (prefix && prefix_len > 0) {
        usize n = prefix_len / 8u;
        if (n > 16) n = 16;
        memcpy(out, prefix, n);
    }
    /* Modified EUI-64 interface identifier */
    out[8]  = (u8)(mac[0] ^ 0x02u);
    out[9]  = mac[1];
    out[10] = mac[2];
    out[11] = 0xFF;
    out[12] = 0xFE;
    out[13] = mac[3];
    out[14] = mac[4];
    out[15] = mac[5];
}

void ipv6_addr_solicited_node(const u8 target[16], u8 out[16]) {
    memset(out, 0, 16);
    out[0] = 0xFF; out[1] = 0x02;
    out[11] = 0x01; out[12] = 0xFF;
    out[13] = target[13]; out[14] = target[14]; out[15] = target[15];
}

void ipv6_addr_multicast_mac(const u8 addr[16], u8 mac[6]) {
    mac[0] = 0x33; mac[1] = 0x33;
    mac[2] = addr[12]; mac[3] = addr[13]; mac[4] = addr[14]; mac[5] = addr[15];
}

static void v6_sum_be(u32 *sum, const u8 *data, usize len) {
    while (len > 1) {
        *sum += ((u16)data[0] << 8) | data[1];
        data += 2;
        len -= 2;
    }
    if (len) *sum += ((u16)data[0] << 8);
}

u16 ipv6_checksum(const u8 src[16], const u8 dst[16], u8 next,
                  const void *data, usize len) {
    u32 sum = 0;
    u8 pseudo[40];
    memcpy(pseudo, src, 16);
    memcpy(pseudo + 16, dst, 16);
    pseudo[32] = (u8)(len >> 24);
    pseudo[33] = (u8)(len >> 16);
    pseudo[34] = (u8)(len >> 8);
    pseudo[35] = (u8)len;
    pseudo[36] = 0; pseudo[37] = 0; pseudo[38] = 0;
    pseudo[39] = next;
    v6_sum_be(&sum, pseudo, sizeof(pseudo));
    v6_sum_be(&sum, (const u8 *)data, len);
    while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
    return htons((u16)~sum);
}

/* ---- Interface addresses / routes ---- */

int ipv6_if_add_addr(u32 if_id, const u8 addr[16], u8 prefix_len, bool slaac) {
    net_if_t *nif = net_if_by_id(if_id);
    if (!nif || !addr || ipv6_addr_is_unspecified(addr)) return -1;
    if (prefix_len > 128) prefix_len = 128;
    u64 f = spin_lock_irqsave(&g_v6_lock);
    int free_idx = -1;
    for (int i = 0; i < IPV6_IF_ADDR_SLOTS; i++) {
        if (g_v6_addrs[i].valid && g_v6_addrs[i].if_id == if_id &&
            ipv6_addr_equal(g_v6_addrs[i].addr, addr)) {
            g_v6_addrs[i].prefix_len = prefix_len;
            g_v6_addrs[i].slaac = slaac;
            spin_unlock_irqrestore(&g_v6_lock, f);
            return 0;
        }
        if (!g_v6_addrs[i].valid && free_idx < 0) free_idx = i;
    }
    if (free_idx < 0) {
        spin_unlock_irqrestore(&g_v6_lock, f);
        return -1;
    }
    g_v6_addrs[free_idx].valid = true;
    g_v6_addrs[free_idx].if_id = if_id;
    g_v6_addrs[free_idx].ns_id = nif->ns_id;
    memcpy(g_v6_addrs[free_idx].addr, addr, 16);
    g_v6_addrs[free_idx].prefix_len = prefix_len;
    g_v6_addrs[free_idx].slaac = slaac;
    spin_unlock_irqrestore(&g_v6_lock, f);
    return 0;
}

int ipv6_if_del_addr(u32 if_id, const u8 addr[16]) {
    u64 f = spin_lock_irqsave(&g_v6_lock);
    for (int i = 0; i < IPV6_IF_ADDR_SLOTS; i++) {
        if (g_v6_addrs[i].valid && g_v6_addrs[i].if_id == if_id &&
            ipv6_addr_equal(g_v6_addrs[i].addr, addr)) {
            g_v6_addrs[i].valid = false;
            spin_unlock_irqrestore(&g_v6_lock, f);
            return 0;
        }
    }
    spin_unlock_irqrestore(&g_v6_lock, f);
    return -1;
}

int ipv6_if_get_addr(u32 if_id, u8 addr[16], u8 *prefix_len) {
    /* Prefer a global/ULA address over link-local. */
    bool have_ll = false;
    u8 ll[16];
    u8 ll_pfx = 0;
    for (int i = 0; i < IPV6_IF_ADDR_SLOTS; i++) {
        if (!g_v6_addrs[i].valid || g_v6_addrs[i].if_id != if_id) continue;
        if (ipv6_addr_is_link_local(g_v6_addrs[i].addr)) {
            if (!have_ll) {
                have_ll = true;
                memcpy(ll, g_v6_addrs[i].addr, 16);
                ll_pfx = g_v6_addrs[i].prefix_len;
            }
            continue;
        }
        if (addr) memcpy(addr, g_v6_addrs[i].addr, 16);
        if (prefix_len) *prefix_len = g_v6_addrs[i].prefix_len;
        return 0;
    }
    if (have_ll) {
        if (addr) memcpy(addr, ll, 16);
        if (prefix_len) *prefix_len = ll_pfx;
        return 0;
    }
    return -1;
}

static bool ipv6_if_get_link_local(u32 if_id, u8 out[16]) {
    for (int i = 0; i < IPV6_IF_ADDR_SLOTS; i++) {
        if (g_v6_addrs[i].valid && g_v6_addrs[i].if_id == if_id &&
            ipv6_addr_is_link_local(g_v6_addrs[i].addr)) {
            memcpy(out, g_v6_addrs[i].addr, 16);
            return true;
        }
    }
    return false;
}

bool ipv6_is_local_addr(u32 ns_id, const u8 addr[16]) {
    if (!addr) return false;
    if (ipv6_addr_is_loopback(addr)) return true;
    for (int i = 0; i < IPV6_IF_ADDR_SLOTS; i++) {
        if (g_v6_addrs[i].valid && g_v6_addrs[i].ns_id == ns_id &&
            ipv6_addr_equal(g_v6_addrs[i].addr, addr))
            return true;
    }
    return false;
}

int ipv6_route_add_default(u32 ns_id, const u8 gw[16], u32 if_id) {
    u64 f = spin_lock_irqsave(&g_v6_lock);
    int free_idx = -1;
    for (int i = 0; i < IPV6_MAX_ROUTES; i++) {
        if (g_v6_routes[i].valid && g_v6_routes[i].ns_id == ns_id &&
            g_v6_routes[i].prefix_len == 0) {
            g_v6_routes[i].if_id = if_id;
            if (gw) memcpy(g_v6_routes[i].gw, gw, 16);
            else memset(g_v6_routes[i].gw, 0, 16);
            spin_unlock_irqrestore(&g_v6_lock, f);
            return 0;
        }
        if (!g_v6_routes[i].valid && free_idx < 0) free_idx = i;
    }
    if (free_idx < 0) { spin_unlock_irqrestore(&g_v6_lock, f); return -1; }
    g_v6_routes[free_idx].valid = true;
    g_v6_routes[free_idx].ns_id = ns_id;
    memset(g_v6_routes[free_idx].dst, 0, 16);
    g_v6_routes[free_idx].prefix_len = 0;
    if (gw) memcpy(g_v6_routes[free_idx].gw, gw, 16);
    else memset(g_v6_routes[free_idx].gw, 0, 16);
    g_v6_routes[free_idx].if_id = if_id;
    g_v6_routes[free_idx].metric = 100;
    spin_unlock_irqrestore(&g_v6_lock, f);
    return 0;
}

static int ipv6_route_del_default(u32 ns_id) {
    u64 f = spin_lock_irqsave(&g_v6_lock);
    for (int i = 0; i < IPV6_MAX_ROUTES; i++) {
        if (g_v6_routes[i].valid && g_v6_routes[i].ns_id == ns_id &&
            g_v6_routes[i].prefix_len == 0) {
            g_v6_routes[i].valid = false;
            spin_unlock_irqrestore(&g_v6_lock, f);
            return 0;
        }
    }
    spin_unlock_irqrestore(&g_v6_lock, f);
    return -1;
}

int ipv6_route_snapshot(u8 out_addrs[][16], u8 *out_prefix, u32 *out_if, int max) {
    if (!out_addrs || max <= 0) return 0;
    int n = 0;
    for (int i = 0; i < IPV6_IF_ADDR_SLOTS && n < max; i++) {
        if (!g_v6_addrs[i].valid) continue;
        memcpy(out_addrs[n], g_v6_addrs[i].addr, 16);
        if (out_prefix) out_prefix[n] = g_v6_addrs[i].prefix_len;
        if (out_if) out_if[n] = g_v6_addrs[i].if_id;
        n++;
    }
    return n;
}

static net_if_t *ipv6_route_lookup(u32 ns_id, const u8 dst[16], u8 next_hop[16], int *out_pfx) {
    net_if_t *best_if = NULL;
    int best_pfx = -1;
    u32 best_metric = 0xFFFFFFFFu;
    u8 best_next[16];
    memcpy(best_next, dst, 16);

    /* Connected routes from interface addresses */
    for (int i = 0; i < IPV6_IF_ADDR_SLOTS; i++) {
        if (!g_v6_addrs[i].valid || g_v6_addrs[i].ns_id != ns_id) continue;
        if (!ipv6_addr_prefix_match(dst, g_v6_addrs[i].addr, g_v6_addrs[i].prefix_len))
            continue;
        if ((int)g_v6_addrs[i].prefix_len > best_pfx) {
            net_if_t *nif = net_if_by_id(g_v6_addrs[i].if_id);
            if (nif && nif->is_up) {
                best_pfx = g_v6_addrs[i].prefix_len;
                best_if = nif;
                memcpy(best_next, dst, 16);
                best_metric = 10;
            }
        }
    }
    /* Explicit routes (currently default routes, prefix 0) */
    for (int i = 0; i < IPV6_MAX_ROUTES; i++) {
        if (!g_v6_routes[i].valid || g_v6_routes[i].ns_id != ns_id) continue;
        if (!ipv6_addr_prefix_match(dst, g_v6_routes[i].dst, g_v6_routes[i].prefix_len))
            continue;
        if ((int)g_v6_routes[i].prefix_len > best_pfx ||
            ((int)g_v6_routes[i].prefix_len == best_pfx && g_v6_routes[i].metric < best_metric)) {
            net_if_t *nif = net_if_by_id(g_v6_routes[i].if_id);
            if (nif && nif->is_up) {
                best_pfx = g_v6_routes[i].prefix_len;
                best_if = nif;
                memcpy(best_next, g_v6_routes[i].gw, 16);
                best_metric = g_v6_routes[i].metric;
            }
        }
    }
    if (out_pfx) *out_pfx = best_pfx;
    if (best_if && next_hop) memcpy(next_hop, best_next, 16);
    return best_if;
}

void ipv6_pick_src(u32 ns_id, const u8 dst[16], u8 src_out[16], u32 *out_if_id) {
    if (!src_out) return;
    memset(src_out, 0, 16);
    if (ipv6_addr_is_loopback(dst) || ipv6_is_local_addr(ns_id, dst)) {
        memcpy(src_out, V6_LOOPBACK, 16);
        if (out_if_id) *out_if_id = 0;
        return;
    }
    u8 nh[16];
    net_if_t *nif = ipv6_route_lookup(ns_id, dst, nh, NULL);
    if (!nif && ipv6_addr_is_multicast(dst)) nif = net_if_primary();
    if (out_if_id) *out_if_id = nif ? nif->id : 0;
    if (!nif) return;
    if (ipv6_if_get_addr(nif->id, src_out, NULL) == 0) return;
    /* Derive an unassigned link-local from the MAC for DAD/NS bootstrap */
    u8 pfx[16];
    memset(pfx, 0, 16);
    pfx[0] = 0xFE; pfx[1] = 0x80;
    ipv6_addr_make_eui64(nif->mac_addr, pfx, 64, src_out);
}

/* ---- Neighbor cache ---- */

static bool ipv6_ndp_lookup(u32 ns_id, const u8 addr[16], u8 mac_out[6]) {
    for (int i = 0; i < IPV6_MAX_NEIGHBORS; i++) {
        if (g_v6_neigh[i].valid && g_v6_neigh[i].ns_id == ns_id &&
            ipv6_addr_equal(g_v6_neigh[i].addr, addr)) {
            if (mac_out) memcpy(mac_out, g_v6_neigh[i].mac, 6);
            return true;
        }
    }
    return false;
}

static void ipv6_ndp_add(u32 ns_id, u32 if_id, const u8 addr[16], const u8 mac[6]) {
    int free_idx = -1, oldest = 0;
    u64 oldest_ts = ~0ULL;
    for (int i = 0; i < IPV6_MAX_NEIGHBORS; i++) {
        if (g_v6_neigh[i].valid && g_v6_neigh[i].ns_id == ns_id &&
            ipv6_addr_equal(g_v6_neigh[i].addr, addr)) {
            memcpy(g_v6_neigh[i].mac, mac, 6);
            g_v6_neigh[i].if_id = if_id;
            g_v6_neigh[i].ts_ms = pit_uptime_ms();
            return;
        }
        if (!g_v6_neigh[i].valid && free_idx < 0) free_idx = i;
        if (g_v6_neigh[i].valid && g_v6_neigh[i].ts_ms < oldest_ts) {
            oldest_ts = g_v6_neigh[i].ts_ms;
            oldest = i;
        }
    }
    int idx = free_idx >= 0 ? free_idx : oldest;
    g_v6_neigh[idx].valid = true;
    g_v6_neigh[idx].ns_id = ns_id;
    g_v6_neigh[idx].if_id = if_id;
    memcpy(g_v6_neigh[idx].addr, addr, 16);
    memcpy(g_v6_neigh[idx].mac, mac, 6);
    g_v6_neigh[idx].ts_ms = pit_uptime_ms();
}

int ipv6_ndp_count(void) {
    int n = 0;
    for (int i = 0; i < IPV6_MAX_NEIGHBORS; i++) if (g_v6_neigh[i].valid) n++;
    return n;
}

void ipv6_ndp_flush(void) {
    memset(g_v6_neigh, 0, sizeof(g_v6_neigh));
}

/* ---- ICMPv6 send helpers ---- */

static void icmpv6_send(u32 ns_id, const u8 src[16], const u8 dst[16],
                        const void *msg, usize len) {
    u8 stack_buf[256];
    u8 *buf = (len <= sizeof(stack_buf)) ? stack_buf : (u8 *)kmalloc(len);
    if (!buf) return;
    memcpy(buf, msg, len);
    ((u8 *)buf)[2] = 0;
    ((u8 *)buf)[3] = 0;
    u16 csum = ipv6_checksum(src, dst, IPV6_NEXT_ICMPV6, buf, len);
    /* ipv6_checksum returns the checksum in network byte order */
    ((u8 *)buf)[2] = (u8)(csum & 0xFF);
    ((u8 *)buf)[3] = (u8)(csum >> 8);
    ipv6_send(ns_id, src, dst, IPV6_NEXT_ICMPV6, buf, len);
    if (buf != stack_buf) kfree(buf);
}

/* Build and transmit an ICMPv6 NS for target, then poll for the NA. */
int ipv6_ndp_resolve(net_if_t *nif, const u8 dst[16], u8 mac_out[6]) {
    if (!nif || !dst) return -1;
    if (ipv6_addr_is_multicast(dst)) {
        ipv6_addr_multicast_mac(dst, mac_out);
        return 0;
    }
    u32 ns_id = nif->ns_id;
    if (ipv6_ndp_lookup(ns_id, dst, mac_out)) return 0;
    if (ipv6_is_local_addr(ns_id, dst)) {
        /* Local target: our own MAC (loopback handled before NDP) */
        memcpy(mac_out, nif->mac_addr, 6);
        return 0;
    }

    u8 src[16];
    if (ipv6_if_get_addr(nif->id, src, NULL) != 0) {
        u8 pfx[16];
        memset(pfx, 0, 16);
        pfx[0] = 0xFE; pfx[1] = 0x80;
        ipv6_addr_make_eui64(nif->mac_addr, pfx, 64, src);
    }
    u8 sol[16];
    ipv6_addr_solicited_node(dst, sol);

    u8 msg[8 + 16 + 8];
    memset(msg, 0, sizeof(msg));
    msg[0] = ICMPV6_NS;
    msg[1] = 0;
    memcpy(msg + 8, dst, 16);
    /* Source Link-Layer Address option */
    msg[24] = 1; /* type */
    msg[25] = 1; /* len = 8 bytes */
    memcpy(msg + 26, nif->mac_addr, 6);
    icmpv6_send(ns_id, src, sol, msg, sizeof(msg));

    for (int i = 0; i < 200000; i++) {
        if ((i % 200) == 0) net_poll();
        if (ipv6_ndp_lookup(ns_id, dst, mac_out)) return 0;
        net_coop_yield((u32)i);
    }
    return -1;
}

int ipv6_ping(const u8 dst[16], u16 seq, u32 timeout_ms) {
    if (!dst) return -1;
    u32 ns_id = net_current_ns();
    u8 src[16];
    ipv6_pick_src(ns_id, dst, src, NULL);
    if (ipv6_addr_is_unspecified(src) && !ipv6_addr_is_loopback(dst)) return -1;

    u8 msg[8 + 8];
    memset(msg, 0, sizeof(msg));
    msg[0] = ICMPV6_ECHO_REQUEST;
    msg[1] = 0;
    u16 id = (u16)(0x5941u + (u16)(pit_uptime_ms() & 0x0FFFu));
    msg[4] = (u8)(id >> 8); msg[5] = (u8)id;
    msg[6] = (u8)(seq >> 8); msg[7] = (u8)seq;
    /* 8 bytes of payload: "YamOSv6!" */
    const char *tag = "YamOSv6!";
    memcpy(msg + 8, tag, 8);

    g_ping_id = id;
    g_ping_seq = seq;
    memcpy((void *)g_ping_peer, dst, 16);
    g_ping_got = false;
    u64 t0 = pit_uptime_ms();
    icmpv6_send(ns_id, src, dst, msg, sizeof(msg));

    u64 deadline = t0 + (timeout_ms ? timeout_ms : 500u);
    for (u32 i = 0; !g_ping_got; i++) {
        if ((i % 100) == 0) net_poll();
        if ((i & 0xFF) == 0 && pit_uptime_ms() >= deadline) break;
        if (i > 4000000u) break;
        net_coop_yield(i);
    }
    if (!g_ping_got) return -1;
    g_ping_rtt_ms = (u32)(pit_uptime_ms() - t0);
    return 0;
}

/* ---- IPv6 transmit ---- */

/* Wire transmit kept in its own frame so the local-delivery path does not pay
 * for the 1700-byte frame buffer (kernel stacks are 16 KB). */
static __attribute__((noinline)) void ipv6_tx_wire(net_if_t *out_if, const u8 dst[16], const u8 next_hop[16],
                         u8 *pkt, usize total) {
    net_filter_hook6_t hook6 = net_get_filter_hook6();
    if (hook6 && hook6(out_if, NET_FILTER_DIR_OUT, pkt, total) == NET_FILTER_DROP)
        return;

    u8 dst_mac[6];
    if (ipv6_addr_is_multicast(dst)) {
        ipv6_addr_multicast_mac(dst, dst_mac);
    } else if (ipv6_ndp_resolve(out_if, next_hop, dst_mac) != 0) {
        /* Best effort: multicast fallback */
        memset(dst_mac, 0x33, 6);
        dst_mac[0] = 0x33; dst_mac[1] = 0x33;
    }

    usize frame_len = ETH_HLEN + total;
    u8 frame_stack[1700];
    u8 *frame = (frame_len <= sizeof(frame_stack)) ? frame_stack : (u8 *)kmalloc(frame_len);
    if (!frame) return;
    eth_frame_t *eth = (eth_frame_t *)frame;
    memcpy(eth->dst_mac, dst_mac, 6);
    memcpy(eth->src_mac, out_if->mac_addr, 6);
    eth->ethertype = htons(ETH_TYPE_IPV6);
    memcpy(frame + ETH_HLEN, pkt, total);
    u16 qid = net_rss_select_queue(frame, frame_len, out_if->tx_queues);
    net_if_tx(out_if, qid, frame, frame_len);
    if (frame != frame_stack) kfree(frame);
}

void ipv6_send(u32 ns_id, const u8 src[16], const u8 dst[16], u8 next,
               const void *payload, usize len) {
    if (!dst || len > 65535u) return;
    u8 src_eff[16];
    if (src && !ipv6_addr_is_unspecified(src)) {
        memcpy(src_eff, src, 16);
    } else {
        ipv6_pick_src(ns_id, dst, src_eff, NULL);
    }

    usize total = IPV6_HLEN + len;
    u8 stack_buf[768];
    u8 *pkt = (total <= sizeof(stack_buf)) ? stack_buf : (u8 *)kmalloc(total);
    if (!pkt) return;
    ipv6_hdr_t *h = (ipv6_hdr_t *)pkt;
    h->vtf = htonl(0x60000000u);
    h->payload_len = htons((u16)len);
    h->next_header = next;
    h->hop_limit = 64;
    memcpy(h->src, src_eff, 16);
    memcpy(h->dst, dst, 16);
    if (payload && len) memcpy(pkt + IPV6_HLEN, payload, len);

    /* Local delivery short-circuit (loopback ::1 and our own addresses) */
    if (ipv6_addr_is_loopback(dst) || ipv6_is_local_addr(ns_id, dst)) {
        net_if_t *lo = net_if_loopback();
        if (lo) {
            lo->tx_packets++;
            lo->tx_bytes += total;
            ipv6_receive_if(lo, pkt, total);
        }
        if (pkt != stack_buf) kfree(pkt);
        return;
    }

    u8 next_hop[16];
    memcpy(next_hop, dst, 16);
    net_if_t *out_if = NULL;
    if (ipv6_addr_is_multicast(dst)) {
        out_if = net_if_primary();
        memcpy(next_hop, dst, 16);
    } else {
        out_if = ipv6_route_lookup(ns_id, dst, next_hop, NULL);
        if (!out_if) out_if = net_if_primary();
    }
    if (!out_if || !out_if->is_up) {
        if (pkt != stack_buf) kfree(pkt);
        return;
    }

    ipv6_tx_wire(out_if, dst, next_hop, pkt, total);
    if (pkt != stack_buf) kfree(pkt);
}

/* ---- ICMPv6 / NDP / SLAAC / DHCPv6 receive ---- */

static void ipv6_process_ra(net_if_t *nif, const u8 router[16], const u8 *body, usize body_len) {
    if (!nif || body_len < 12) return;
    u16 lifetime = (u16)(((u16)body[2] << 8) | body[3]);
    const u8 *opt = body + 12;
    usize rem = body_len - 12;
    u8 pfx[16];
    memset(pfx, 0, 16);
    pfx[0] = 0xFE; pfx[1] = 0x80;
    u8 ll[16];
    ipv6_addr_make_eui64(nif->mac_addr, pfx, 64, ll);
    bool have_ll = ipv6_if_get_link_local(nif->id, ll);

    while (rem >= 2) {
        u8 otype = opt[0];
        u8 olen = opt[1];
        if (olen == 0) break;
        usize obytes = (usize)olen * 8u;
        if (obytes > rem) break;
        if (otype == 3 && obytes >= 32) { /* Prefix Information */
            u8 prefix_len = opt[2];
            u8 flags = opt[3];
            const u8 *prefix = opt + 16;
            if ((flags & 0x40u) && prefix_len <= 64) { /* Autonomous address-config */
                u8 addr[16];
                ipv6_addr_make_eui64(nif->mac_addr, prefix, prefix_len, addr);
                ipv6_if_add_addr(nif->id, addr, prefix_len, true);
            }
        } else if (otype == 1 && obytes >= 8) { /* Source Link-Layer Address */
            ipv6_ndp_add(nif->ns_id, nif->id, router, opt + 2);
        }
        opt += obytes;
        rem -= obytes;
    }
    if (lifetime > 0 && router) {
        ipv6_route_add_default(nif->ns_id, router, nif->id);
        if (!have_ll) {
            u8 pfx_ll[16];
            memset(pfx_ll, 0, 16);
            pfx_ll[0] = 0xFE; pfx_ll[1] = 0x80;
            u8 lladdr[16];
            ipv6_addr_make_eui64(nif->mac_addr, pfx_ll, 64, lladdr);
            ipv6_if_add_addr(nif->id, lladdr, 64, false);
        }
    }
}

static void ipv6_send_na(net_if_t *nif, const u8 target[16], const u8 dst[16]) {
    u8 msg[8 + 16 + 8];
    memset(msg, 0, sizeof(msg));
    msg[0] = ICMPV6_NA;
    msg[1] = 0;
    msg[4] = 0x60; /* Solicited + Override */
    memcpy(msg + 8, target, 16);
    msg[24] = 2; /* Target Link-Layer Address */
    msg[25] = 1;
    memcpy(msg + 26, nif->mac_addr, 6);
    icmpv6_send(nif->ns_id, target, dst, msg, sizeof(msg));
}

static void ipv6_send_ra(net_if_t *nif, const u8 dst[16]) {
    u8 msg[16 + 32];
    memset(msg, 0, sizeof(msg));
    msg[0] = ICMPV6_RA;
    msg[1] = 0;
    msg[4] = 64;          /* Cur Hop Limit */
    msg[5] = 0;           /* flags */
    msg[6] = 0x07; msg[7] = 0x08; /* Router lifetime 1800 s */
    /* Prefix Information option */
    u8 *opt = msg + 16;
    opt[0] = 3;           /* type */
    opt[1] = 4;           /* length = 32 bytes */
    opt[2] = 64;          /* prefix length */
    opt[3] = 0xC0;        /* L + A */
    opt[4] = 0; opt[5] = 0; opt[6] = 0x0E; opt[7] = 0x10; /* valid 3600 */
    opt[8] = 0; opt[9] = 0; opt[10] = 0x07; opt[11] = 0x08; /* preferred 1800 */
    /* Prefix from our own address if present, else ULA */
    u8 addr[16];
    if (ipv6_if_get_addr(nif->id, addr, NULL) == 0) {
        memcpy(opt + 16, addr, 8);
        opt[16 + 7] = 0; /* host part zeroed */
    } else {
        opt[16] = 0xFD; opt[17] = 0x00;
    }
    u8 src[16];
    if (ipv6_if_get_addr(nif->id, src, NULL) != 0) {
        u8 pfx[16];
        memset(pfx, 0, 16);
        pfx[0] = 0xFE; pfx[1] = 0x80;
        ipv6_addr_make_eui64(nif->mac_addr, pfx, 64, src);
    }
    icmpv6_send(nif->ns_id, src, dst, msg, sizeof(msg));
}

static void icmpv6_handle(net_if_t *nif, const u8 src[16], const u8 dst[16],
                          const u8 *msg, usize len) {
    if (len < 8) return;
    u8 type = msg[0];
    u32 ns_id = nif ? nif->ns_id : 0u;

    switch (type) {
    case ICMPV6_ECHO_REQUEST: {
        /* Reply: type 129, same id/seq/payload, checksum recomputed by icmpv6_send */
        u8 stack_buf[256];
        u8 *reply = (len <= sizeof(stack_buf)) ? stack_buf : (u8 *)kmalloc(len);
        if (!reply) return;
        memcpy(reply, msg, len);
        reply[0] = ICMPV6_ECHO_REPLY;
        reply[1] = 0;
        reply[2] = 0; reply[3] = 0;
        u8 reply_src[16];
        if (ipv6_is_local_addr(ns_id, dst)) memcpy(reply_src, dst, 16);
        else if (nif && ipv6_if_get_addr(nif->id, reply_src, NULL) != 0)
            memcpy(reply_src, V6_LOOPBACK, 16);
        icmpv6_send(ns_id, reply_src, src, reply, len);
        if (reply != stack_buf) kfree(reply);
        break;
    }
    case ICMPV6_ECHO_REPLY: {
        u16 id = (u16)(((u16)msg[4] << 8) | msg[5]);
        u16 seq = (u16)(((u16)msg[6] << 8) | msg[7]);
        if (id == g_ping_id && seq == g_ping_seq && ipv6_addr_equal(src, (const u8 *)g_ping_peer))
            g_ping_got = true;
        break;
    }
    case ICMPV6_NS: {
        if (len < 8 + 16) return;
        const u8 *target = msg + 8;
        /* Learn the source's link-layer address (option type 1) */
        const u8 *opt = msg + 24;
        usize rem = len - 24;
        while (rem >= 2) {
            u8 otype = opt[0], olen = opt[1];
            if (olen == 0) break;
            usize obytes = (usize)olen * 8u;
            if (obytes > rem) break;
            if (otype == 1 && obytes >= 8 && nif)
                ipv6_ndp_add(ns_id, nif->id, src, opt + 2);
            opt += obytes;
            rem -= obytes;
        }
        /* Reply with NA if target is one of our addresses on this interface */
        if (nif) {
            bool ours = ipv6_is_local_addr(ns_id, target);
            if (!ours) {
                for (int i = 0; i < IPV6_IF_ADDR_SLOTS; i++) {
                    if (g_v6_addrs[i].valid && g_v6_addrs[i].if_id == nif->id &&
                        ipv6_addr_equal(g_v6_addrs[i].addr, target)) { ours = true; break; }
                }
            }
            if (ours) {
                u8 reply_dst[16];
                if (ipv6_addr_is_unspecified(src)) {
                    /* All-nodes multicast ff02::1 */
                    memset(reply_dst, 0, 16);
                    reply_dst[0] = 0xFF; reply_dst[1] = 0x02;
                    reply_dst[15] = 0x01;
                } else {
                    memcpy(reply_dst, src, 16);
                }
                ipv6_send_na(nif, target, reply_dst);
            }
        }
        break;
    }
    case ICMPV6_NA: {
        if (len < 8 + 16) return;
        const u8 *target = msg + 8;
        const u8 *opt = msg + 24;
        usize rem = len - 24;
        u8 mac[6];
        bool have_mac = false;
        while (rem >= 2) {
            u8 otype = opt[0], olen = opt[1];
            if (olen == 0) break;
            usize obytes = (usize)olen * 8u;
            if (obytes > rem) break;
            if (otype == 2 && obytes >= 8) {
                memcpy(mac, opt + 2, 6);
                have_mac = true;
            }
            opt += obytes;
            rem -= obytes;
        }
        if (have_mac && nif) ipv6_ndp_add(ns_id, nif->id, target, mac);
        break;
    }
    case ICMPV6_RS:
        if (nif) {
            u8 all_nodes[16];
            memset(all_nodes, 0, 16);
            all_nodes[0] = 0xFF; all_nodes[1] = 0x02; all_nodes[15] = 0x01;
            ipv6_send_ra(nif, ipv6_addr_is_unspecified(src) ? all_nodes : src);
        }
        break;
    case ICMPV6_RA:
        if (nif && len >= 16) ipv6_process_ra(nif, src, msg + 4, len - 4);
        break;
    default:
        break;
    }
}

/* ---- DHCPv6 client ---- */

static u16 dhcp6_put_opt(u8 *out, usize cap, usize *pos, u16 code,
                         const u8 *data, u16 len) {
    if (*pos + 4 + len > cap) return 0;
    out[(*pos)++] = (u8)(code >> 8);
    out[(*pos)++] = (u8)(code & 0xFF);
    out[(*pos)++] = (u8)(len >> 8);
    out[(*pos)++] = (u8)(len & 0xFF);
    if (len && data) memcpy(out + *pos, data, len);
    *pos += len;
    return len;
}

static void dhcp6_send(u8 msg_type, bool include_server, bool include_iaaddr,
                       const u8 *addr, u8 prefix_len) {
    u8 buf[256];
    memset(buf, 0, sizeof(buf));
    usize pos = 0;
    buf[pos++] = msg_type;
    buf[pos++] = (u8)(g_dhcp6.xid >> 16);
    buf[pos++] = (u8)(g_dhcp6.xid >> 8);
    buf[pos++] = (u8)(g_dhcp6.xid & 0xFF);
    /* Client Identifier (option 1) */
    dhcp6_put_opt(buf, sizeof(buf), &pos, 1, g_dhcp6.client_duid, 10);
    if (include_server && g_dhcp6.server_id_len > 0) {
        dhcp6_put_opt(buf, sizeof(buf), &pos, 2, g_dhcp6.server_id,
                      (u16)g_dhcp6.server_id_len);
    }
    /* IA_NA (option 3) */
    u8 ia[12 + 4 + 24];
    memset(ia, 0, sizeof(ia));
    usize ia_len = 12;
    ia[0] = (u8)(g_dhcp6.iaid >> 24); ia[1] = (u8)(g_dhcp6.iaid >> 16);
    ia[2] = (u8)(g_dhcp6.iaid >> 8);  ia[3] = (u8)(g_dhcp6.iaid & 0xFF);
    if (include_iaaddr && addr) {
        /* sub-option 5 IAADDR: addr(16) preferred(4) valid(4) */
        ia[ia_len++] = 0; ia[ia_len++] = 5;
        ia[ia_len++] = 0; ia[ia_len++] = 24;
        memcpy(ia + ia_len, addr, 16); ia_len += 16;
        ia[ia_len++] = 0; ia[ia_len++] = 0; ia[ia_len++] = 0x0E; ia[ia_len++] = 0x10;
        ia[ia_len++] = 0; ia[ia_len++] = 0; ia[ia_len++] = 0x07; ia[ia_len++] = 0x08;
        (void)prefix_len;
    }
    dhcp6_put_opt(buf, sizeof(buf), &pos, 3, ia, (u16)ia_len);
    /* Elapsed Time (option 8) */
    u8 elapsed[2] = {0, 0};
    dhcp6_put_opt(buf, sizeof(buf), &pos, 8, elapsed, 2);
    /* Option Request Option (option 6): DNS servers (23) */
    u8 oro[2] = {0, 23};
    dhcp6_put_opt(buf, sizeof(buf), &pos, 6, oro, 2);

    /* UDP/547 over IPv6 */
    u8 dgram[sizeof(udp6_hdr_t) + sizeof(buf)];
    usize total = sizeof(udp6_hdr_t) + pos;
    udp6_hdr_t *u = (udp6_hdr_t *)dgram;
    u->src_port = htons(DHCPV6_PORT_CLIENT);
    u->dst_port = htons(DHCPV6_PORT_SERVER);
    u->length = htons((u16)total);
    u->checksum = 0;
    memcpy(dgram + sizeof(udp6_hdr_t), buf, pos);

    u8 dst[16];
    memset(dst, 0, 16);
    dst[0] = 0xFF; dst[1] = 0x02;
    dst[13] = 0x00; dst[14] = 0x00; dst[15] = 0x02; /* ff02::1:2 All_DHCP_Servers */
    u8 src[16];
    ipv6_pick_src(g_dhcp6.ns_id, dst, src, NULL);
    u->checksum = ipv6_checksum(src, dst, IPV6_NEXT_UDP, dgram, total);
    if (u->checksum == 0) u->checksum = 0xFFFF;
    ipv6_send(g_dhcp6.ns_id, src, dst, IPV6_NEXT_UDP, dgram, total);
}

int ipv6_dhcpv6_start(u32 if_id) {
    net_if_t *nif = net_if_by_id(if_id);
    if (!nif) return -1;
    memset(&g_dhcp6, 0, sizeof(g_dhcp6));
    g_dhcp6.if_id = if_id;
    g_dhcp6.ns_id = nif->ns_id;
    g_dhcp6.xid = (u32)(pit_uptime_ms() & 0xFFFFFFu) | 0x420000u;
    g_dhcp6.iaid = 1;
    g_dhcp6.client_duid[0] = 0; g_dhcp6.client_duid[1] = 3; /* DUID-LL */
    g_dhcp6.client_duid[2] = 0; g_dhcp6.client_duid[3] = 1; /* Ethernet */
    memcpy(g_dhcp6.client_duid + 4, nif->mac_addr, 6);
    g_dhcp6.state = 1;
    dhcp6_send(1 /* SOLICIT */, false, false, NULL, 0);
    return 0;
}

int ipv6_dhcpv6_state(void) { return g_dhcp6.state; }

void ipv6_dhcpv6_input(const u8 src[16], u16 src_port, const void *data, usize len) {
    (void)src;
    if (src_port != DHCPV6_PORT_SERVER || !data || len < 4) return;
    const u8 *p = (const u8 *)data;
    u8 msg_type = p[0];
    u32 xid = ((u32)p[1] << 16) | ((u32)p[2] << 8) | p[3];
    if (xid != g_dhcp6.xid) return;
    if (g_dhcp6.state == 0 || g_dhcp6.state == 3) return;

    u8 new_addr[16];
    bool have_addr = false;
    u8 new_server[64];
    u32 new_server_len = 0;
    u8 new_dns[16];
    bool have_dns = false;

    usize pos = 4;
    while (pos + 4 <= len) {
        u16 code = (u16)(((u16)p[pos] << 8) | p[pos + 1]);
        u16 olen = (u16)(((u16)p[pos + 2] << 8) | p[pos + 3]);
        pos += 4;
        if (pos + olen > len) break;
        const u8 *od = p + pos;
        if (code == 2 && olen > 0 && olen <= sizeof(new_server)) {
            memcpy(new_server, od, olen);
            new_server_len = olen;
        } else if (code == 3) {
            /* IA_NA: iaid(4) T1(4) T2(4) then sub-options */
            usize sp = 12;
            while (sp + 4 <= olen) {
                u16 scode = (u16)(((u16)od[sp] << 8) | od[sp + 1]);
                u16 slen = (u16)(((u16)od[sp + 2] << 8) | od[sp + 3]);
                sp += 4;
                if (sp + slen > olen) break;
                if (scode == 5 && slen >= 24) {
                    memcpy(new_addr, od + sp, 16);
                    have_addr = true;
                }
                sp += slen;
            }
        } else if (code == 23 && olen >= 16) {
            memcpy(new_dns, od, 16);
            have_dns = true;
        }
        pos += olen;
    }

    if (msg_type == 2 /* ADVERTISE */ && g_dhcp6.state == 1) {
        if (new_server_len > 0 && have_addr) {
            memcpy(g_dhcp6.server_id, new_server, new_server_len);
            g_dhcp6.server_id_len = new_server_len;
            memcpy(g_dhcp6.offered, new_addr, 16);
            g_dhcp6.offered_prefix = 64;
            if (have_dns) { memcpy(g_dhcp6.dns, new_dns, 16); g_dhcp6.has_dns = true; }
            g_dhcp6.state = 2;
            dhcp6_send(3 /* REQUEST */, true, true, g_dhcp6.offered, 64);
        }
    } else if (msg_type == 7 /* REPLY */ && g_dhcp6.state == 2) {
        if (have_addr) {
            memcpy(g_dhcp6.offered, new_addr, 16);
            ipv6_if_add_addr(g_dhcp6.if_id, new_addr, 64, false);
        }
        if (have_dns) { memcpy(g_dhcp6.dns, new_dns, 16); g_dhcp6.has_dns = true; }
        g_dhcp6.state = 3;
    }
}

/* ---- IPv6 receive path ---- */

void ipv6_receive_if(net_if_t *nif, const void *buf, usize len) {
    if (!buf || len < IPV6_HLEN) return;
    const u8 *raw = (const u8 *)buf;
    if ((raw[0] >> 4) != 6) return;
    usize payload_len = (usize)(((u16)raw[4] << 8) | raw[5]);
    usize total = IPV6_HLEN + payload_len;
    if (total > len) total = len;

    /* Early RX-ring IPv6 DDoS scrub before filter/transport */
    if (yamfilter_rx_scrub(nif, 6, raw, total) == NET_FILTER_DROP) {
        if (nif) nif->rx_drops++;
        return;
    }
    net_filter_hook6_t hook6 = net_get_filter_hook6();
    u8 stack_buf[768];
    if (hook6) {
        if (total <= sizeof(stack_buf)) {
            memcpy(stack_buf, raw, total);
            if (hook6(nif, NET_FILTER_DIR_IN, stack_buf, total) == NET_FILTER_DROP) {
                if (nif) nif->rx_drops++;
                return;
            }
            raw = stack_buf;
        } else {
            u8 *heap = (u8 *)kmalloc(total);
            if (!heap) return;
            memcpy(heap, raw, total);
            int res = hook6(nif, NET_FILTER_DIR_IN, heap, total);
            if (res == NET_FILTER_DROP) {
                kfree(heap);
                if (nif) nif->rx_drops++;
                return;
            }
            /* Oversize filtered packets are rare; parse the mutated copy then free */
            u32 ns_id_h = nif ? nif->ns_id : 0u;
            (void)ns_id_h;
            /* fall through using original buffer (header fields unchanged by policy) */
            kfree(heap);
        }
    }

    u32 ns_id = nif ? nif->ns_id : 0u;
    const u8 *src = raw + 8;
    const u8 *dst = raw + 24;
    bool is_local = ipv6_is_local_addr(ns_id, dst) || ipv6_addr_is_loopback(dst) ||
                    ipv6_addr_is_multicast(dst) ||
                    (nif && (nif->kind == NET_IF_LOOPBACK || ipv6_addr_is_unspecified(dst)));
    if (!is_local) return;

    u8 next = raw[6];
    usize off = IPV6_HLEN;
    /* Minimal extension-header walk */
    for (int guard = 0; guard < 4; guard++) {
        if (next == IPV6_NEXT_HOPOPT || next == 43 || next == 60) {
            if (off + 2 > total) return;
            u8 hlen = (u8)((raw[off + 1] + 1u) * 8u);
            next = raw[off];
            off += hlen;
        } else if (next == 44) { /* Fragment header */
            if (off + 8 > total) return;
            next = raw[off];
            off += 8;
        } else {
            break;
        }
    }
    if (off > total) return;
    const u8 *payload = raw + off;
    usize plen = total - off;

    if (next == IPV6_NEXT_ICMPV6) {
        icmpv6_handle(nif, src, dst, payload, plen);
    } else if (next == IPV6_NEXT_UDP) {
        if (plen < sizeof(udp6_hdr_t)) return;
        const udp6_hdr_t *u = (const udp6_hdr_t *)payload;
        u16 sport = ntohs(u->src_port);
        u16 dport = ntohs(u->dst_port);
        usize ulen = ntohs(u->length);
        if (ulen < sizeof(udp6_hdr_t) || ulen > plen) return;
        const u8 *ud = payload + sizeof(udp6_hdr_t);
        usize udlen = ulen - sizeof(udp6_hdr_t);
        if (dport == DHCPV6_PORT_SERVER) {
            ipv6_dhcpv6_input(src, sport, ud, udlen);
            return;
        }
        udp_receive_v6(src, sport, dst, dport, ud, udlen);
    } else if (next == IPV6_NEXT_TCP) {
        if (plen < sizeof(tcp_hdr_t)) return;
        const tcp_hdr_t *tcp = (const tcp_hdr_t *)payload;
        usize thlen = (usize)(tcp->data_offset >> 4) * 4u;
        if (thlen < sizeof(tcp_hdr_t) || thlen > plen) return;
        tcp_receive_v6(src, dst, tcp, payload + thlen, plen - thlen);
    }
}

/* ---- Init & self-test ---- */

void net_ipv6_init(void) {
    memset(g_v6_addrs, 0, sizeof(g_v6_addrs));
    memset(g_v6_routes, 0, sizeof(g_v6_routes));
    memset(g_v6_neigh, 0, sizeof(g_v6_neigh));
    memset(&g_dhcp6, 0, sizeof(g_dhcp6));
    kprintf_color(0xFF888888, "[IPV6] Dual-stack IPv6/ICMPv6/NDP/SLAAC/DHCPv6 ready\n");
}

int ipv6_selftest(u64 *out_mask, u64 *out_slaac_ok, u64 *out_dhcp_ok, u64 *out_dns_ok) {
    u64 mask = 0;
    /* 1. Address parse/format round trips */
    bool parse_ok = true;
    struct { const char *s; const char *canon; } vecs[] = {
        { "::1", "::1" },
        { "fe80::1", "FE80::1" },
        { "2001:db8:0:0:0:0:0:1", "2001:DB8::1" },
        { "fd00:1234:5678:9abc:0211:22ff:fe33:4455", "FD00:1234:5678:9ABC:211:22FF:FE33:4455" },
        { "ff02::1:ff00:2", "FF02::1:FF00:2" },
    };
    for (usize i = 0; i < sizeof(vecs) / sizeof(vecs[0]); i++) {
        u8 a[16];
        char buf[48];
        if (!ipv6_addr_parse(vecs[i].s, a)) { parse_ok = false; continue; }
        ipv6_addr_format(a, buf, sizeof(buf));
        if (strcmp(buf, vecs[i].canon) != 0) parse_ok = false;
    }
    u8 bad_tmp[16];
    if (ipv6_addr_parse("2001:db8:::1", bad_tmp)) parse_ok = false;
    if (ipv6_addr_parse("2001:db8::1::2", bad_tmp)) parse_ok = false;
    if (parse_ok) mask |= 1ULL;

    /* 2. Checksum vector: pseudo-header + ICMPv6 echo request */
    u8 src[16], dst[16];
    ipv6_addr_parse("fe80::1", src);
    ipv6_addr_parse("fe80::2", dst);
    u8 echo[8] = { 128, 0, 0, 0, 0x12, 0x34, 0x00, 0x01 };
    u16 csum = ipv6_checksum(src, dst, IPV6_NEXT_ICMPV6, echo, sizeof(echo));
    echo[2] = (u8)(csum & 0xFF); echo[3] = (u8)(csum >> 8);
    u32 sum = 0;
    u8 pseudo[40];
    memcpy(pseudo, src, 16); memcpy(pseudo + 16, dst, 16);
    memset(pseudo + 32, 0, 8);
    pseudo[35] = 8; pseudo[39] = IPV6_NEXT_ICMPV6;
    v6_sum_be(&sum, pseudo, 40);
    v6_sum_be(&sum, echo, sizeof(echo));
    while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
    if (sum == 0xFFFFu) mask |= 2ULL;

    /* 3. SLAAC: feed a Router Advertisement with a /64 PIO into the primary
     *    interface and verify the derived EUI-64 address, then clean up. */
    u64 slaac_ok = 0;
    net_if_t *prim = net_if_primary();
    if (prim) {
        u8 prefix[16];
        ipv6_addr_parse("fd00:1234:5678:9abc::", prefix);
        u8 expected[16];
        ipv6_addr_make_eui64(prim->mac_addr, prefix, 64, expected);
        u8 ra[4 + 12 + 32];
        memset(ra, 0, sizeof(ra));
        ra[4] = 64; ra[6] = 0x07; ra[7] = 0x08;
        u8 *opt = ra + 16;
        opt[0] = 3; opt[1] = 4; opt[2] = 64; opt[3] = 0xC0;
        memcpy(opt + 16, prefix, 16);
        u8 router[16];
        ipv6_addr_parse("fe80::1", router);
        ipv6_process_ra(prim, router, ra + 4, sizeof(ra) - 4);
        u8 got[16];
        bool found = false;
        for (int i = 0; i < IPV6_IF_ADDR_SLOTS; i++) {
            if (g_v6_addrs[i].valid && g_v6_addrs[i].if_id == prim->id &&
                g_v6_addrs[i].slaac && ipv6_addr_equal(g_v6_addrs[i].addr, expected)) {
                found = true; break;
            }
        }
        if (found && ipv6_if_get_addr(prim->id, got, NULL) == 0 &&
            ipv6_addr_equal(got, expected)) {
            slaac_ok = 1;
            mask |= 4ULL;
        }
        ipv6_if_del_addr(prim->id, expected);
        ipv6_route_del_default(prim->ns_id);
    }

    /* 4. DHCPv6: drive ADVERTISE -> REQUEST -> REPLY through the parser */
    u64 dhcp_ok = 0;
    if (prim) {
        u8 addr_off[16];
        ipv6_addr_parse("fd00:1111:2222:3333::99", addr_off);
        u8 dns6[16];
        ipv6_addr_parse("fd00:1111:2222:3333::53", dns6);
        int rc = ipv6_dhcpv6_start(prim->id);
        if (rc == 0 && g_dhcp6.state == 1) {
            /* ADVERTISE (2): xid, ServerID(option 2), IA_NA(3)->IAADDR(5), DNS(23) */
            u8 adv[160];
            memset(adv, 0, sizeof(adv));
            usize pos = 0;
            adv[pos++] = 2;
            adv[pos++] = (u8)(g_dhcp6.xid >> 16);
            adv[pos++] = (u8)(g_dhcp6.xid >> 8);
            adv[pos++] = (u8)(g_dhcp6.xid & 0xFF);
            u8 sid[4] = {0, 3, 0, 1};
            dhcp6_put_opt(adv, sizeof(adv), &pos, 2, sid, 4);
            u8 ia[12 + 4 + 24];
            memset(ia, 0, sizeof(ia));
            ia[0] = 0; ia[1] = 0; ia[2] = 0; ia[3] = 1; /* IAID 1 */
            ia[12] = 0; ia[13] = 5; ia[14] = 0; ia[15] = 24; /* IAADDR */
            memcpy(ia + 16, addr_off, 16);
            dhcp6_put_opt(adv, sizeof(adv), &pos, 3, ia, 12 + 4 + 24);
            dhcp6_put_opt(adv, sizeof(adv), &pos, 23, dns6, 16);
            ipv6_dhcpv6_input(src, DHCPV6_PORT_SERVER, adv, pos);
            if (g_dhcp6.state == 2) {
                /* REPLY (7) with the same IAADDR */
                u8 rep[160];
                memset(rep, 0, sizeof(rep));
                usize rp = 0;
                rep[rp++] = 7;
                rep[rp++] = (u8)(g_dhcp6.xid >> 16);
                rep[rp++] = (u8)(g_dhcp6.xid >> 8);
                rep[rp++] = (u8)(g_dhcp6.xid & 0xFF);
                dhcp6_put_opt(rep, sizeof(rep), &rp, 2, sid, 4);
                dhcp6_put_opt(rep, sizeof(rep), &rp, 3, ia, 12 + 4 + 24);
                dhcp6_put_opt(rep, sizeof(rep), &rp, 23, dns6, 16);
                ipv6_dhcpv6_input(src, DHCPV6_PORT_SERVER, rep, rp);
                if (g_dhcp6.state == 3 && g_dhcp6.has_dns) {
                    bool have = false;
                    for (int i = 0; i < IPV6_IF_ADDR_SLOTS; i++) {
                        if (g_v6_addrs[i].valid && g_v6_addrs[i].if_id == prim->id &&
                            ipv6_addr_equal(g_v6_addrs[i].addr, addr_off)) have = true;
                    }
                    if (have) { dhcp_ok = 1; mask |= 8ULL; }
                }
            }
        }
        ipv6_if_del_addr(prim->id, addr_off);
        memset(&g_dhcp6, 0, sizeof(g_dhcp6));
    }

    /* 5. DNS AAAA parser self-test (implemented in dns.c) */
    extern int dns_aaaa_selftest(void);
    u64 dns_ok = (dns_aaaa_selftest() == 0) ? 1 : 0;
    if (dns_ok) mask |= 16ULL;

    if (out_mask) *out_mask = mask;
    if (out_slaac_ok) *out_slaac_ok = slaac_ok;
    if (out_dhcp_ok) *out_dhcp_ok = dhcp_ok;
    if (out_dns_ok) *out_dns_ok = dns_ok;
    return (mask == 31ULL) ? 0 : -1;
}
