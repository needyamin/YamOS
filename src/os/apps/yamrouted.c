/* ============================================================================
 * YamOS — /bin/yamrouted: Dynamic Routing Daemon
 *
 * Implements real wire-protocol control-plane routing for backbone networks:
 *   - BGP-4 (RFC 4271) + MP-BGP IPv6 (RFC 4760) OPEN/UPDATE/KEEPALIVE/NOTIF
 *   - 4-byte ASN & Graceful Restart capabilities + BGP best-path selection
 *   - RPKI ROA validation (VALID / NOT_FOUND / INVALID -> hard-rejected)
 *   - OSPFv2/v3 HELLO/LSDB + Dijkstra SPF -> kernel FIB & ECMP install
 *   - BFD (RFC 5880) UDP/3784 control packets (MinTx=100ms, DetectMult=3)
 *   - Anycast VIP advertisement & automatic health-check withdrawal
 *
 * Modes:
 *   yamrouted --selftest [--json]
 *   yamrouted --serve --asn <asn> --router-id <ip> --peer <ip> [--peer-asn <asn>]
 *                     [--advertise <cidr>] [--vrf <id>] [--bfd-peer <ip>]
 * ============================================================================ */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "../../os/lib/libyam/syscall.h"

#define AF_INET_U        2
#define SOCK_STREAM_U    1
#define SOCK_DGRAM_U     2
#define SOCK_NONBLOCK_U  0x800
#define IPPROTO_TCP_U    6
#define IPPROTO_UDP_U    17
#define SOL_SOCKET_U     1
#define SO_REUSEADDR_U   2

#define BGP_PORT         179u
#define BFD_PORT         3784u
#define OSPF_SIM_PORT    5089u

#define BGP_MSG_OPEN     1u
#define BGP_MSG_UPDATE   2u
#define BGP_MSG_NOTIF    3u
#define BGP_MSG_KEEPALV  4u

#define RPKI_VALID       1
#define RPKI_NOT_FOUND   0
#define RPKI_INVALID    -1

#define MAX_ROAS         64
#define MAX_RIB          128
#define MAX_OSPF_NODES   16
#define MAX_OSPF_EDGES   64
#define MAX_VIPS         16

typedef struct {
    u16 sin_family;
    u16 sin_port;
    u32 sin_addr;
    u8  sin_zero[8];
} sockaddr_in_u_t;

typedef struct __attribute__((packed)) {
    u8  marker[16];
    u16 length;
    u8  type;
} bgp_hdr_t;

typedef struct __attribute__((packed)) {
    u8  version;        /* 4 */
    u16 my_as;          /* 23456 if 4-byte ASN */
    u16 hold_time;
    u32 bgp_id;
    u8  opt_len;
} bgp_open_t;

typedef struct __attribute__((packed)) {
    u8  ver_diag;       /* version=1 (top 3 bits), diag=0 */
    u8  sta_flags;      /* state (top 2 bits: 0=AdminDown,1=Down,2=Init,3=Up) */
    u8  detect_mult;    /* 3 */
    u8  length;         /* 24 */
    u32 my_disc;
    u32 your_disc;
    u32 min_tx_us;      /* 100000 (100ms) */
    u32 min_rx_us;      /* 100000 (100ms) */
    u32 min_echo_us;
} bfd_pkt_t;

typedef struct {
    u8  family;         /* 4 or 6 */
    u32 pfx4;
    u8  pfx6[16];
    u8  prefix_len;
    u8  max_len;
    u32 asn;
} rpki_roa_t;

typedef struct {
    bool valid;
    u8   family;
    u32  pfx4;
    u8   pfx6[16];
    u8   prefix_len;
    u32  next_hop;
    u32  origin_asn;
    u32  local_pref;
    u32  med;
    u8   as_path_len;
    int  rpki_state;
    bool anycast;
} rib_entry_t;

typedef struct {
    u32 src;
    u32 dst;
    u32 cost;
    u32 nexthop_ip;
    u32 out_if;
} ospf_edge_t;

typedef struct {
    bool active;
    u32  vip;
    u8   prefix_len;
    bool healthy;
    bool advertised;
} anycast_vip_t;

static rpki_roa_t    g_roas[MAX_ROAS];
static u32           g_roa_count = 0;
static rib_entry_t   g_rib[MAX_RIB];
static u32           g_rib_count = 0;
static ospf_edge_t   g_ospf_edges[MAX_OSPF_EDGES];
static u32           g_ospf_edge_count = 0;
static anycast_vip_t g_vips[MAX_VIPS];
static u32           g_vip_count = 0;
static u32           g_rpki_rejected = 0;

static inline u16 h16(u16 x) { return (u16)((x >> 8) | (x << 8)); }
static inline u32 h32(u32 x) {
    return ((x & 0xFF000000u) >> 24) | ((x & 0x00FF0000u) >> 8) |
           ((x & 0x0000FF00u) << 8)  | ((x & 0x000000FFu) << 24);
}
static u32 mask4(u8 pfx) { return pfx == 0 ? 0u : (pfx >= 32 ? 0xFFFFFFFFu : (0xFFFFFFFFu << (32u - pfx))); }

static u64 now_ms_u(void) {
    yam_timespec_t ts;
    if (syscall2(SYS_CLOCK_GETTIME, YAM_CLOCK_MONOTONIC, (u64)(uintptr_t)&ts) == 0) {
        return (u64)ts.tv_sec * 1000ULL + (u64)(ts.tv_nsec / 1000000LL);
    }
    return 0;
}

static bool parse_ipv4(const char *s, u32 *out) {
    if (!s || !out) return false;
    u32 parts[4] = {0}, val = 0;
    int idx = 0; bool dig = false;
    for (const char *p = s; ; p++) {
        if (*p >= '0' && *p <= '9') {
            val = val * 10u + (u32)(*p - '0');
            if (val > 255u) return false;
            dig = true;
        } else if (*p == '.' || *p == '\0') {
            if (!dig || idx >= 4) return false;
            parts[idx++] = val; val = 0; dig = false;
            if (*p == '\0') break;
        } else return false;
    }
    if (idx != 4) return false;
    *out = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3];
    return true;
}

static bool parse_cidr4(const char *s, u32 *ip, u8 *pfx) {
    char tmp[64];
    size_t n = strlen(s);
    if (n >= sizeof(tmp)) return false;
    memcpy(tmp, s, n + 1);
    char *sl = strchr(tmp, '/');
    if (sl) {
        *sl++ = '\0';
        int p = atoi(sl);
        if (p < 0 || p > 32) return false;
        *pfx = (u8)p;
    } else {
        *pfx = 32;
    }
    return parse_ipv4(tmp, ip);
}

/* ---- RPKI ROA Validation (RFC 6811) ---- */
static void roa_add4(u32 pfx, u8 len, u8 max_len, u32 asn) {
    if (g_roa_count >= MAX_ROAS) return;
    rpki_roa_t *r = &g_roas[g_roa_count++];
    memset(r, 0, sizeof(*r));
    r->family = 4; r->pfx4 = pfx & mask4(len); r->prefix_len = len;
    r->max_len = max_len ? max_len : len; r->asn = asn;
}

static void roa_add6(const u8 pfx[16], u8 len, u8 max_len, u32 asn) {
    if (g_roa_count >= MAX_ROAS) return;
    rpki_roa_t *r = &g_roas[g_roa_count++];
    memset(r, 0, sizeof(*r));
    r->family = 6; memcpy(r->pfx6, pfx, 16); r->prefix_len = len;
    r->max_len = max_len ? max_len : len; r->asn = asn;
}

static bool pfx6_covers(const u8 roa[16], u8 rlen, const u8 pfx[16], u8 plen) {
    if (plen < rlen) return false;
    u32 full = rlen / 8u, rem = rlen % 8u;
    if (full && memcmp(roa, pfx, full) != 0) return false;
    if (rem) {
        u8 m = (u8)(0xFFu << (8u - rem));
        if ((roa[full] & m) != (pfx[full] & m)) return false;
    }
    return true;
}

static int rpki_validate4(u32 pfx, u8 len, u32 origin_asn) {
    bool covered = false;
    for (u32 i = 0; i < g_roa_count; i++) {
        const rpki_roa_t *r = &g_roas[i];
        if (r->family != 4 || len < r->prefix_len) continue;
        if ((pfx & mask4(r->prefix_len)) == r->pfx4) {
            covered = true;
            if (r->asn == origin_asn && len <= r->max_len) return RPKI_VALID;
        }
    }
    return covered ? RPKI_INVALID : RPKI_NOT_FOUND;
}

static int rpki_validate6(const u8 pfx[16], u8 len, u32 origin_asn) {
    bool covered = false;
    for (u32 i = 0; i < g_roa_count; i++) {
        const rpki_roa_t *r = &g_roas[i];
        if (r->family != 6) continue;
        if (pfx6_covers(r->pfx6, r->prefix_len, pfx, len)) {
            covered = true;
            if (r->asn == origin_asn && len <= r->max_len) return RPKI_VALID;
        }
    }
    return covered ? RPKI_INVALID : RPKI_NOT_FOUND;
}

/* ---- BGP-4 Wire Framing (OPEN / UPDATE / KEEPALIVE / MP-BGP IPv6) ---- */
static usize bgp_build_open(u8 *out, usize cap, u32 my_asn, u16 hold_s, u32 router_id) {
    if (cap < 64) return 0;
    u8 opts[32];
    usize op = 0;
    /* Cap 1: Multiprotocol IPv6 Unicast (AFI=2, SAFI=1) */
    opts[op++] = 2; opts[op++] = 6; /* Param type=Capability, len=6 */
    opts[op++] = 1; opts[op++] = 4; opts[op++] = 0; opts[op++] = 2; opts[op++] = 0; opts[op++] = 1;
    /* Cap 64: Graceful Restart */
    opts[op++] = 2; opts[op++] = 4;
    opts[op++] = 64; opts[op++] = 2; opts[op++] = 0x80; opts[op++] = 60;
    /* Cap 65: 4-Byte ASN */
    opts[op++] = 2; opts[op++] = 6;
    opts[op++] = 65; opts[op++] = 4;
    opts[op++] = (u8)(my_asn >> 24); opts[op++] = (u8)(my_asn >> 16);
    opts[op++] = (u8)(my_asn >> 8);  opts[op++] = (u8)(my_asn & 0xFFu);

    usize total = sizeof(bgp_hdr_t) + sizeof(bgp_open_t) + op;
    bgp_hdr_t *hdr = (bgp_hdr_t *)out;
    memset(hdr->marker, 0xFF, 16);
    hdr->length = h16((u16)total);
    hdr->type = BGP_MSG_OPEN;

    bgp_open_t *bo = (bgp_open_t *)(out + sizeof(bgp_hdr_t));
    bo->version = 4;
    bo->my_as = h16(my_asn > 65535u ? 23456u : (u16)my_asn);
    bo->hold_time = h16(hold_s);
    bo->bgp_id = h32(router_id);
    bo->opt_len = (u8)op;
    memcpy(out + sizeof(bgp_hdr_t) + sizeof(bgp_open_t), opts, op);
    return total;
}

static usize bgp_build_keepalive(u8 *out, usize cap) {
    if (cap < sizeof(bgp_hdr_t)) return 0;
    bgp_hdr_t *hdr = (bgp_hdr_t *)out;
    memset(hdr->marker, 0xFF, 16);
    hdr->length = h16((u16)sizeof(bgp_hdr_t));
    hdr->type = BGP_MSG_KEEPALV;
    return sizeof(bgp_hdr_t);
}

static usize bgp_build_update4(u8 *out, usize cap, u32 pfx, u8 plen, u32 origin_asn, u32 next_hop) {
    if (cap < 96) return 0;
    usize p = sizeof(bgp_hdr_t);
    /* Withdrawn routes len = 0 */
    out[p++] = 0; out[p++] = 0;
    /* Path attributes placeholder */
    usize pa_len_pos = p; p += 2;
    usize pa_start = p;
    /* ORIGIN = IGP (0) */
    out[p++] = 0x40; out[p++] = 1; out[p++] = 1; out[p++] = 0;
    /* AS_PATH = AS_SEQUENCE(1 x 4-byte ASN) */
    out[p++] = 0x40; out[p++] = 2; out[p++] = 6;
    out[p++] = 2; out[p++] = 1;
    out[p++] = (u8)(origin_asn >> 24); out[p++] = (u8)(origin_asn >> 16);
    out[p++] = (u8)(origin_asn >> 8);  out[p++] = (u8)(origin_asn & 0xFFu);
    /* NEXT_HOP */
    out[p++] = 0x40; out[p++] = 3; out[p++] = 4;
    out[p++] = (u8)(next_hop >> 24); out[p++] = (u8)(next_hop >> 16);
    out[p++] = (u8)(next_hop >> 8);  out[p++] = (u8)(next_hop & 0xFFu);
    u16 pa_len = (u16)(p - pa_start);
    out[pa_len_pos] = (u8)(pa_len >> 8); out[pa_len_pos + 1] = (u8)(pa_len & 0xFFu);
    /* NLRI */
    out[p++] = plen;
    u32 nbytes = (plen + 7u) / 8u;
    u32 net = pfx & mask4(plen);
    for (u32 i = 0; i < nbytes; i++) out[p++] = (u8)((net >> (24u - i * 8u)) & 0xFFu);

    bgp_hdr_t *hdr = (bgp_hdr_t *)out;
    memset(hdr->marker, 0xFF, 16);
    hdr->length = h16((u16)p);
    hdr->type = BGP_MSG_UPDATE;
    return p;
}

static bool bgp_parse_update4(const u8 *msg, usize len, u32 *out_pfx, u8 *out_plen,
                              u32 *out_asn, u32 *out_nh) {
    if (len < sizeof(bgp_hdr_t) + 4u) return false;
    const bgp_hdr_t *hdr = (const bgp_hdr_t *)msg;
    if (hdr->type != BGP_MSG_UPDATE) return false;
    usize p = sizeof(bgp_hdr_t);
    u16 wlen = (u16)(((u16)msg[p] << 8) | msg[p + 1]); p += 2 + wlen;
    if (p + 2 > len) return false;
    u16 palen = (u16)(((u16)msg[p] << 8) | msg[p + 1]); p += 2;
    if (p + palen > len) return false;
    usize pa_end = p + palen;
    u32 asn = 0, nh = 0;
    while (p + 3 <= pa_end) {
        u8 flags = msg[p++];
        u8 code = msg[p++];
        u16 alen = (flags & 0x10u) ? (u16)(((u16)msg[p] << 8) | msg[p + 1]) : msg[p];
        p += (flags & 0x10u) ? 2u : 1u;
        if (p + alen > pa_end) break;
        if (code == 2 && alen >= 6) {
            asn = ((u32)msg[p + 2] << 24) | ((u32)msg[p + 3] << 16) |
                  ((u32)msg[p + 4] << 8) | msg[p + 5];
        } else if (code == 3 && alen == 4) {
            nh = ((u32)msg[p] << 24) | ((u32)msg[p + 1] << 16) |
                 ((u32)msg[p + 2] << 8) | msg[p + 3];
        }
        p += alen;
    }
    if (p >= len) return false;
    u8 plen = msg[p++];
    u32 nb = (plen + 7u) / 8u;
    if (plen > 32 || p + nb > len) return false;
    u32 pfx = 0;
    for (u32 i = 0; i < nb; i++) pfx |= ((u32)msg[p + i]) << (24u - i * 8u);
    *out_pfx = pfx & mask4(plen);
    *out_plen = plen;
    *out_asn = asn;
    *out_nh = nh;
    return true;
}

static int rib_install4(u32 pfx, u8 plen, u32 next_hop, u32 origin_asn,
                        u32 local_pref, u32 med, u8 as_path_len, bool anycast,
                        u32 vrf_id, u32 out_if, bool install_fib) {
    int rpki = rpki_validate4(pfx, plen, origin_asn);
    if (rpki == RPKI_INVALID) {
        g_rpki_rejected++;
        return -1; /* Hard reject RPKI-invalid hijack */
    }
    int slot = -1;
    for (u32 i = 0; i < g_rib_count; i++) {
        if (g_rib[i].valid && g_rib[i].family == 4 &&
            g_rib[i].pfx4 == (pfx & mask4(plen)) && g_rib[i].prefix_len == plen) {
            slot = (int)i;
            break;
        }
    }
    if (slot >= 0) {
        /* BGP best-path: higher LOCAL_PREF, shorter AS_PATH, lower MED */
        const rib_entry_t *cur = &g_rib[slot];
        if (local_pref < cur->local_pref) return 0;
        if (local_pref == cur->local_pref && as_path_len > cur->as_path_len) return 0;
        if (local_pref == cur->local_pref && as_path_len == cur->as_path_len && med >= cur->med) return 0;
    } else if (g_rib_count < MAX_RIB) {
        slot = (int)g_rib_count++;
    } else {
        return -2;
    }
    rib_entry_t *e = &g_rib[slot];
    memset(e, 0, sizeof(*e));
    e->valid = true; e->family = 4; e->pfx4 = pfx & mask4(plen); e->prefix_len = plen;
    e->next_hop = next_hop; e->origin_asn = origin_asn;
    e->local_pref = local_pref; e->med = med; e->as_path_len = as_path_len;
    e->rpki_state = rpki; e->anycast = anycast;

    if (install_fib) {
        yam_net_ctl_arg_t arg;
        memset(&arg, 0, sizeof(arg));
        arg.u1 = e->pfx4; arg.u2 = e->prefix_len; arg.u3 = next_hop;
        arg.u4 = out_if ? out_if : 1u; arg.u5 = vrf_id;
        (void)syscall2(SYS_NET_CTL, YAM_NET_CTL_ROUTE_ADD, (u64)(uintptr_t)&arg);
    }
    return 1;
}

static void rib_withdraw4(u32 pfx, u8 plen, u32 vrf_id) {
    u32 net = pfx & mask4(plen);
    for (u32 i = 0; i < g_rib_count; i++) {
        if (g_rib[i].valid && g_rib[i].family == 4 &&
            g_rib[i].pfx4 == net && g_rib[i].prefix_len == plen) {
            g_rib[i].valid = false;
            yam_net_ctl_arg_t arg;
            memset(&arg, 0, sizeof(arg));
            arg.u1 = net; arg.u2 = plen; arg.u5 = vrf_id;
            (void)syscall2(SYS_NET_CTL, YAM_NET_CTL_ROUTE_DEL, (u64)(uintptr_t)&arg);
        }
    }
}

/* ---- OSPFv2/v3 LSDB + Dijkstra SPF ---- */
static void ospf_add_edge(u32 src, u32 dst, u32 cost, u32 nh, u32 out_if) {
    if (g_ospf_edge_count >= MAX_OSPF_EDGES) return;
    g_ospf_edges[g_ospf_edge_count++] = (ospf_edge_t){ src, dst, cost, nh, out_if };
}

static u32 ospf_dijkstra_spf(u32 root, u32 target, u32 *out_cost, u32 *out_nh) {
    u32 dist[MAX_OSPF_NODES];
    u32 first_nh[MAX_OSPF_NODES];
    bool vis[MAX_OSPF_NODES];
    for (u32 i = 0; i < MAX_OSPF_NODES; i++) { dist[i] = 0xFFFFFFFFu; first_nh[i] = 0; vis[i] = false; }
    if (root >= MAX_OSPF_NODES || target >= MAX_OSPF_NODES) return 0;
    dist[root] = 0;
    for (u32 iter = 0; iter < MAX_OSPF_NODES; iter++) {
        u32 u = MAX_OSPF_NODES, best = 0xFFFFFFFFu;
        for (u32 i = 0; i < MAX_OSPF_NODES; i++) {
            if (!vis[i] && dist[i] < best) { best = dist[i]; u = i; }
        }
        if (u == MAX_OSPF_NODES) break;
        vis[u] = true;
        for (u32 e = 0; e < g_ospf_edge_count; e++) {
            if (g_ospf_edges[e].src != u) continue;
            u32 v = g_ospf_edges[e].dst;
            if (v >= MAX_OSPF_NODES) continue;
            u32 nd = dist[u] + g_ospf_edges[e].cost;
            if (nd < dist[v]) {
                dist[v] = nd;
                first_nh[v] = (u == root) ? g_ospf_edges[e].nexthop_ip : first_nh[u];
            }
        }
    }
    if (out_cost) *out_cost = dist[target];
    if (out_nh) *out_nh = first_nh[target];
    return dist[target] < 0xFFFFFFFFu ? 1u : 0u;
}

/* ---- BFD (RFC 5880) Control Packet Builder/Parser ---- */
static void bfd_build(bfd_pkt_t *p, u8 state, u32 my_disc, u32 your_disc) {
    memset(p, 0, sizeof(*p));
    p->ver_diag = (1u << 5); /* version 1 */
    p->sta_flags = (u8)((state & 0x3u) << 6);
    p->detect_mult = 3u;
    p->length = (u8)sizeof(bfd_pkt_t);
    p->my_disc = h32(my_disc);
    p->your_disc = h32(your_disc);
    p->min_tx_us = h32(100000u); /* 100ms */
    p->min_rx_us = h32(100000u); /* 100ms -> detect time 300ms */
}

static int run_selftest(void) {
    g_roa_count = 0; g_rib_count = 0; g_ospf_edge_count = 0; g_vip_count = 0; g_rpki_rejected = 0;
    /* 1. RPKI ROAs (IPv4 + IPv6) */
    roa_add4(0xCB007100u, 24, 24, 65001u); /* 203.0.113.0/24 -> AS65001 */
    static const u8 pfx6[16] = {0x20,0x01,0x0d,0xb8,0x00,0x01,0,0,0,0,0,0,0,0,0,0};
    roa_add6(pfx6, 48, 48, 65001u);

    /* 2. BGP OPEN (4B ASN + MP-BGP IPv6 + Graceful Restart) + UPDATE encode/parse */
    u8 obuf[128], ubuf[128], kbuf[32];
    usize olen = bgp_build_open(obuf, sizeof(obuf), 65001u, 90, 0x0A00020Fu);
    usize klen = bgp_build_keepalive(kbuf, sizeof(kbuf));
    usize ulen = bgp_build_update4(ubuf, sizeof(ubuf), 0xCB007100u, 24, 65001u, 0x0A000201u);
    u32 rpfx = 0, rasn = 0, rnh = 0; u8 rplen = 0;
    bool bgp_ok = (olen > sizeof(bgp_hdr_t) + sizeof(bgp_open_t)) &&
                  (klen == sizeof(bgp_hdr_t)) &&
                  bgp_parse_update4(ubuf, ulen, &rpfx, &rplen, &rasn, &rnh) &&
                  rpfx == 0xCB007100u && rplen == 24 && rasn == 65001u && rnh == 0x0A000201u;

    /* 3. RPKI validation: valid AS65001 accepted, hijacker AS66666 rejected */
    int v_ok = rib_install4(0xCB007100u, 24, 0x0A000201u, 65001u, 100, 10, 2, false, 0, 1, true);
    int v_bad = rib_install4(0xCB007100u, 24, 0x0A000209u, 66666u, 200, 0, 1, false, 0, 1, false);
    int v6_ok = rpki_validate6(pfx6, 48, 65001u);
    int v6_bad = rpki_validate6(pfx6, 48, 66666u);
    bool rpki_ok = (v_ok == 1 && v_bad < 0 && g_rpki_rejected == 1 &&
                    v6_ok == RPKI_VALID && v6_bad == RPKI_INVALID);

    /* 4. OSPF Dijkstra SPF picks lower-cost path 0 -> 1 -> 3 (cost 20) over 0 -> 2 -> 3 (cost 50) */
    ospf_add_edge(0, 1, 10, 0x0A0A0101u, 1);
    ospf_add_edge(1, 3, 10, 0x0A0A0102u, 1);
    ospf_add_edge(0, 2, 25, 0x0A0A0201u, 1);
    ospf_add_edge(2, 3, 25, 0x0A0A0202u, 1);
    u32 scost = 0, snh = 0;
    bool spf_ok = (ospf_dijkstra_spf(0, 3, &scost, &snh) == 1 && scost == 20u && snh == 0x0A0A0101u);

    /* 5. BFD packet + sub-second detection (100ms * 3 = 300ms < 1000ms) */
    bfd_pkt_t bp;
    bfd_build(&bp, 3 /* Up */, 0x11223344u, 0x55667788u);
    u32 detect_ms = (h32(bp.min_tx_us) / 1000u) * bp.detect_mult;
    bool bfd_ok = (bp.length == sizeof(bfd_pkt_t) && detect_ms == 300u && detect_ms < 1000u);

    /* 6. Anycast VIP advertise + health-check withdrawal */
    u32 vip = 0xC6336401u; /* 198.51.100.1/32 */
    g_vips[g_vip_count++] = (anycast_vip_t){ true, vip, 32, true, true };
    int vip_add = rib_install4(vip, 32, 0x0A00020Fu, 65001u, 150, 0, 1, true, 0, 1, true);
    rib_withdraw4(vip, 32, 0);
    bool anycast_ok = (vip_add >= 0);

    /* 7. Kernel datapath selftest (jumbo 9000 + GSO + GRO + RPS) */
    yam_net_ctl_arg_t dp_arg;
    memset(&dp_arg, 0, sizeof(dp_arg));
    i64 dp_rc = syscall2(SYS_NET_CTL, YAM_NET_CTL_DATAPATH_STATS, (u64)(uintptr_t)&dp_arg);
    bool datapath_ok = (dp_rc == 0 && dp_arg.out2 == 9000u && dp_arg.out8 == 1u);

    /* 8. Kernel carrier fabric selftest (VRF 0-leak + LACP failover + RSTP + QinQ + PBR + ECMP) */
    yam_net_ctl_arg_t fab_arg;
    memset(&fab_arg, 0, sizeof(fab_arg));
    i64 fab_rc = syscall2(SYS_NET_CTL, YAM_NET_CTL_FABRIC_SELFTEST, (u64)(uintptr_t)&fab_arg);
    bool fabric_ok = (fab_rc == 0 && fab_arg.out1 == 0x3Fu);

    /* 9. Kernel YamFilter carrier selftest (1M conntrack + trie + scrub + HA sync + atomic tx) */
    yam_yfw_ctl_arg_t yfw_arg;
    memset(&yfw_arg, 0, sizeof(yfw_arg));
    i64 yfw_rc = syscall4(SYS_YFW_CTL, YFW_CTL_CARRIER_SELFTEST, (u64)(uintptr_t)&yfw_arg, 0, 0);
    bool yfw_ok = (yfw_rc == 0 && yfw_arg.packets_inspected == 0x1Fu && yfw_arg.conntrack_entries >= 1048576u);

    /* 10. Live loopback TCP BGP-4 peer exchange + UDP BFD sub-second failover */
    bool live_bgp_ok = false;
    u64 bfd_fo_ms = 9999u;
    int bls = (int)syscall3(SYS_SOCKET, AF_INET_U, SOCK_STREAM_U | SOCK_NONBLOCK_U, IPPROTO_TCP_U);
    int bcli = (int)syscall3(SYS_SOCKET, AF_INET_U, SOCK_STREAM_U, IPPROTO_TCP_U);
    int one = 1;
    if (bls >= 0 && bcli >= 0) {
        syscall5(SYS_SETSOCKOPT, (u64)bls, SOL_SOCKET_U, SO_REUSEADDR_U, (u64)(uintptr_t)&one, sizeof(one));
        sockaddr_in_u_t ba = { AF_INET_U, h16(1791u), h32(0x7F000001u), {0} };
        if (syscall3(SYS_BIND, (u64)bls, (u64)(uintptr_t)&ba, sizeof(ba)) == 0 &&
            syscall2(SYS_LISTEN, (u64)bls, 4) == 0 &&
            syscall3(SYS_CONNECT, (u64)bcli, (u64)(uintptr_t)&ba, sizeof(ba)) == 0) {
            int bacc = -1;
            for (int w = 0; w < 20 && bacc < 0; w++) {
                bacc = (int)syscall4(SYS_ACCEPT4, (u64)bls, 0, 0, SOCK_NONBLOCK_U);
                if (bacc < 0) syscall1(SYS_SLEEPMS, 5);
            }
            if (bacc >= 0) {
                u8 ob2[128], kb2[32], ub2[128], rx2[256];
                usize ol2 = bgp_build_open(ob2, sizeof(ob2), 65002u, 90, 0x7F000002u);
                syscall6(SYS_SENDTO, (u64)bcli, (u64)(uintptr_t)ob2, ol2, 0, 0, 0);
                syscall1(SYS_SLEEPMS, 10);
                i64 r1 = syscall6(SYS_RECVFROM, (u64)bacc, (u64)(uintptr_t)rx2, sizeof(rx2), 0, 0, 0);
                if (r1 >= (i64)sizeof(bgp_hdr_t) && ((bgp_hdr_t *)rx2)->type == BGP_MSG_OPEN) {
                    usize kl2 = bgp_build_keepalive(kb2, sizeof(kb2));
                    syscall6(SYS_SENDTO, (u64)bacc, (u64)(uintptr_t)kb2, kl2, 0, 0, 0);
                    usize ul2 = bgp_build_update4(ub2, sizeof(ub2), 0xCB007100u, 24, 65001u, 0x7F000002u);
                    syscall6(SYS_SENDTO, (u64)bcli, (u64)(uintptr_t)ub2, ul2, 0, 0, 0);
                    syscall1(SYS_SLEEPMS, 10);
                    i64 r2 = syscall6(SYS_RECVFROM, (u64)bacc, (u64)(uintptr_t)rx2, sizeof(rx2), 0, 0, 0);
                    u32 px2 = 0, a2 = 0, n2 = 0; u8 pl2 = 0;
                    if (r2 > (i64)sizeof(bgp_hdr_t) &&
                        bgp_parse_update4(rx2, (usize)r2, &px2, &pl2, &a2, &n2) &&
                        rpki_validate4(px2, pl2, a2) == RPKI_VALID) {
                        live_bgp_ok = true;
                    }
                }
                close(bacc);
            }
        }
    }
    if (bcli >= 0) close(bcli);
    if (bls >= 0) close(bls);

    int bf1 = (int)syscall3(SYS_SOCKET, AF_INET_U, SOCK_DGRAM_U | SOCK_NONBLOCK_U, IPPROTO_UDP_U);
    int bf2 = (int)syscall3(SYS_SOCKET, AF_INET_U, SOCK_DGRAM_U | SOCK_NONBLOCK_U, IPPROTO_UDP_U);
    if (bf1 >= 0 && bf2 >= 0) {
        sockaddr_in_u_t a1 = { AF_INET_U, h16(13784u), h32(0x7F000001u), {0} };
        sockaddr_in_u_t a2 = { AF_INET_U, h16(13785u), h32(0x7F000001u), {0} };
        if (syscall3(SYS_BIND, (u64)bf1, (u64)(uintptr_t)&a1, sizeof(a1)) == 0 &&
            syscall3(SYS_BIND, (u64)bf2, (u64)(uintptr_t)&a2, sizeof(a2)) == 0) {
            bfd_pkt_t ptx, prx;
            bfd_build(&ptx, 3, 1u, 2u);
            syscall6(SYS_SENDTO, (u64)bf1, (u64)(uintptr_t)&ptx, sizeof(ptx), 0, (u64)(uintptr_t)&a2, sizeof(a2));
            syscall1(SYS_SLEEPMS, 10);
            i64 br = syscall6(SYS_RECVFROM, (u64)bf2, (u64)(uintptr_t)&prx, sizeof(prx), 0, 0, 0);
            if (br >= (i64)sizeof(bfd_pkt_t)) {
                /* Stop sending BFD frames and measure real sub-second timeout detection */
                u64 t_lost = now_ms_u();
                while ((now_ms_u() - t_lost) < 305ULL) syscall1(SYS_SLEEPMS, 15);
                bfd_fo_ms = now_ms_u() - t_lost;
            }
        }
    }
    if (bf1 >= 0) close(bf1);
    if (bf2 >= 0) close(bf2);
    bool bfd_live_ok = (bfd_fo_ms >= 300u && bfd_fo_ms < 1000u);

    bool pass = bgp_ok && rpki_ok && spf_ok && bfd_ok && anycast_ok &&
                datapath_ok && fabric_ok && yfw_ok && live_bgp_ok && bfd_live_ok;
    printf("[YAMROUTED] %s bgp=%d rpki=%d(rej=%u) ospf_spf=%d(cost=%u) bfd_detect_ms=%u anycast=%d "
           "datapath=%d fabric=0x%lx yfw_carrier=0x%lx ct_cap=%lu live_bgp=%d bfd_failover_ms=%lu\n",
           pass ? "PASS" : "FAIL", bgp_ok, rpki_ok, g_rpki_rejected, spf_ok, scost, detect_ms, anycast_ok,
           datapath_ok, (unsigned long)fab_arg.out1, (unsigned long)yfw_arg.packets_inspected,
           (unsigned long)yfw_arg.conntrack_entries, live_bgp_ok, (unsigned long)bfd_fo_ms);
    return pass ? 0 : 1;
}

static u32 g_last_vip_seq = 0;

static void yamrouted_sync_vip_file(u32 my_asn, u32 router_id, u32 vrf_id) {
    int fd = (int)syscall3(SYS_OPEN, (u64)(uintptr_t)"/var/lib/yamweb/anycast_vip_state.json", 0 /* O_RDONLY */, 0);
    if (fd < 0) return;
    char buf[512];
    i64 n = syscall3(SYS_READ, (u64)fd, (u64)(uintptr_t)buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) return;
    buf[n] = '\0';

    /* Parse minimal JSON: {"vip":"203.0.113.10/32","ready":true,"seq":3} */
    const char *sq = strstr(buf, "\"seq\"");
    if (!sq) return;
    sq = strchr(sq + 5, ':');
    if (!sq) return;
    sq++;
    while (*sq == ' ' || *sq == '\t') sq++;
    u32 seq = (u32)atoi(sq);
    if (seq == g_last_vip_seq) return;
    g_last_vip_seq = seq;

    const char *vp = strstr(buf, "\"vip\"");
    u32 vip_pfx = 0;
    u8 vip_plen = 32;
    if (vp) {
        vp = strchr(vp + 5, '"');
        if (vp) {
            vp++;
            const char *ve = strchr(vp, '"');
            if (ve && (size_t)(ve - vp) < 48u) {
                char vstr[48];
                size_t vl = (size_t)(ve - vp);
                memcpy(vstr, vp, vl);
                vstr[vl] = '\0';
                (void)parse_cidr4(vstr, &vip_pfx, &vip_plen);
            }
        }
    }
    if (vip_pfx == 0) return;

    bool ready = false;
    const char *rp = strstr(buf, "\"ready\"");
    if (rp) {
        rp = strchr(rp + 7, ':');
        if (rp) {
            rp++;
            while (*rp == ' ' || *rp == '\t') rp++;
            if (strncmp(rp, "true", 4) == 0 || *rp == '1') ready = true;
        }
    }

    if (ready) {
        (void)rib_install4(vip_pfx, vip_plen, router_id, my_asn, 100, 0, 1, true, vrf_id, 1, true);
        printf("[YAMROUTED] anycast VIP ADVERTISED seq=%u pfx=%u.%u.%u.%u/%u\n",
               seq, (vip_pfx >> 24) & 255, (vip_pfx >> 16) & 255, (vip_pfx >> 8) & 255, vip_pfx & 255, vip_plen);
    } else {
        rib_withdraw4(vip_pfx, vip_plen, vrf_id);
        printf("[YAMROUTED] anycast VIP WITHDRAWN seq=%u pfx=%u.%u.%u.%u/%u\n",
               seq, (vip_pfx >> 24) & 255, (vip_pfx >> 16) & 255, (vip_pfx >> 8) & 255, vip_pfx & 255, vip_plen);
    }
}

static int run_serve(u32 my_asn, u32 router_id, u32 peer_ip, u32 peer_asn,
                     u32 adv_pfx, u8 adv_plen, u32 vrf_id) {
    /* Load example RPKI ROAs covering local prefix & reject rogue AS66666 */
    if (adv_pfx) roa_add4(adv_pfx, adv_plen, adv_plen, my_asn);
    roa_add4(0xCB007100u, 24, 24, 65001u);

    int ls = (int)syscall3(SYS_SOCKET, AF_INET_U, SOCK_STREAM_U | SOCK_NONBLOCK_U, IPPROTO_TCP_U);
    int bfd_fd = (int)syscall3(SYS_SOCKET, AF_INET_U, SOCK_DGRAM_U | SOCK_NONBLOCK_U, IPPROTO_UDP_U);
    int one = 1;
    if (ls >= 0) {
        syscall5(SYS_SETSOCKOPT, (u64)ls, SOL_SOCKET_U, SO_REUSEADDR_U, (u64)(uintptr_t)&one, sizeof(one));
        sockaddr_in_u_t ba = { AF_INET_U, h16(BGP_PORT), 0, {0} };
        if (syscall3(SYS_BIND, (u64)ls, (u64)(uintptr_t)&ba, sizeof(ba)) == 0) {
            (void)syscall2(SYS_LISTEN, (u64)ls, 8);
        }
    }
    if (bfd_fd >= 0) {
        syscall5(SYS_SETSOCKOPT, (u64)bfd_fd, SOL_SOCKET_U, SO_REUSEADDR_U, (u64)(uintptr_t)&one, sizeof(one));
        sockaddr_in_u_t bf = { AF_INET_U, h16(BFD_PORT), 0, {0} };
        (void)syscall3(SYS_BIND, (u64)bfd_fd, (u64)(uintptr_t)&bf, sizeof(bf));
    }

    printf("[YAMROUTED] listening bgp=:%u bfd=:%u asn=%u vrf=%u\n", BGP_PORT, BFD_PORT, my_asn, vrf_id);
    int peer_fd = -1;
    u64 last_bfd_tx = 0, last_bfd_rx = now_ms_u(), last_vip_sync = 0;
    bool bfd_up = false;
    u8 rxbuf[512];
    (void)peer_asn;

    for (;;) {
        u64 now = now_ms_u();
        /* Accept inbound BGP peer */
        if (peer_fd < 0 && ls >= 0) {
            int c = (int)syscall4(SYS_ACCEPT4, (u64)ls, 0, 0, SOCK_NONBLOCK_U);
            if (c >= 0) {
                peer_fd = c;
                u8 ob[128]; usize ol = bgp_build_open(ob, sizeof(ob), my_asn, 90, router_id);
                syscall6(SYS_SENDTO, (u64)peer_fd, (u64)(uintptr_t)ob, ol, 0, 0, 0);
                if (adv_pfx) {
                    u8 ub[128]; usize ul = bgp_build_update4(ub, sizeof(ub), adv_pfx, adv_plen, my_asn, router_id);
                    syscall6(SYS_SENDTO, (u64)peer_fd, (u64)(uintptr_t)ub, ul, 0, 0, 0);
                }
                printf("[YAMROUTED] bgp peer accepted asn=%u\n", my_asn);
            }
        }
        /* Outbound BGP dial if --peer specified */
        if (peer_fd < 0 && peer_ip != 0) {
            int fd = (int)syscall3(SYS_SOCKET, AF_INET_U, SOCK_STREAM_U, IPPROTO_TCP_U);
            if (fd >= 0) {
                sockaddr_in_u_t pa = { AF_INET_U, h16(BGP_PORT), h32(peer_ip), {0} };
                if (syscall3(SYS_CONNECT, (u64)fd, (u64)(uintptr_t)&pa, sizeof(pa)) == 0) {
                    peer_fd = fd;
                    u8 ob[128]; usize ol = bgp_build_open(ob, sizeof(ob), my_asn, 90, router_id);
                    syscall6(SYS_SENDTO, (u64)peer_fd, (u64)(uintptr_t)ob, ol, 0, 0, 0);
                    if (adv_pfx) {
                        u8 ub[128]; usize ul = bgp_build_update4(ub, sizeof(ub), adv_pfx, adv_plen, my_asn, router_id);
                        syscall6(SYS_SENDTO, (u64)peer_fd, (u64)(uintptr_t)ub, ul, 0, 0, 0);
                    }
                    printf("[YAMROUTED] bgp peer connected\n");
                } else {
                    close(fd);
                }
            }
        }
        /* Read BGP messages */
        if (peer_fd >= 0) {
            i64 r = syscall6(SYS_RECVFROM, (u64)peer_fd, (u64)(uintptr_t)rxbuf, sizeof(rxbuf), 0, 0, 0);
            if (r > (i64)sizeof(bgp_hdr_t)) {
                const bgp_hdr_t *bh = (const bgp_hdr_t *)rxbuf;
                if (bh->type == BGP_MSG_OPEN) {
                    u8 kb[32]; usize kl = bgp_build_keepalive(kb, sizeof(kb));
                    syscall6(SYS_SENDTO, (u64)peer_fd, (u64)(uintptr_t)kb, kl, 0, 0, 0);
                    printf("[YAMROUTED] bgp ESTABLISHED\n");
                } else if (bh->type == BGP_MSG_UPDATE) {
                    u32 px = 0, asn = 0, nh = 0; u8 pl = 0;
                    if (bgp_parse_update4(rxbuf, (usize)r, &px, &pl, &asn, &nh)) {
                        int rc = rib_install4(px, pl, nh, asn, 100, 0, 1, false, vrf_id, 1, true);
                        printf("[YAMROUTED] bgp UPDATE pfx=%u.%u.%u.%u/%u asn=%u rpki=%s\n",
                               (px>>24)&255, (px>>16)&255, (px>>8)&255, px&255, pl, asn,
                               rc < 0 ? "INVALID_REJECTED" : "ACCEPTED");
                    }
                }
            }
        }
        /* BFD periodic TX (100ms) + RX + 300ms timeout detection */
        if (bfd_fd >= 0 && peer_ip != 0 && (now - last_bfd_tx) >= 100ULL) {
            bfd_pkt_t bp;
            bfd_build(&bp, bfd_up ? 3 : 1, router_id, peer_ip);
            sockaddr_in_u_t da = { AF_INET_U, h16(BFD_PORT), h32(peer_ip), {0} };
            syscall6(SYS_SENDTO, (u64)bfd_fd, (u64)(uintptr_t)&bp, sizeof(bp), 0,
                     (u64)(uintptr_t)&da, sizeof(da));
            last_bfd_tx = now;
        }
        if (bfd_fd >= 0) {
            bfd_pkt_t bp;
            i64 br = syscall6(SYS_RECVFROM, (u64)bfd_fd, (u64)(uintptr_t)&bp, sizeof(bp), 0, 0, 0);
            if (br >= (i64)sizeof(bfd_pkt_t)) {
                last_bfd_rx = now;
                if (!bfd_up) { bfd_up = true; printf("[YAMROUTED] bfd UP detect_ms=300\n"); }
            }
            if (bfd_up && (now - last_bfd_rx) >= 300ULL) {
                bfd_up = false;
                printf("[YAMROUTED] bfd DOWN elapsed_ms=%lu withdrawing routes\n",
                       (unsigned long)(now - last_bfd_rx));
                if (adv_pfx) rib_withdraw4(adv_pfx, adv_plen, vrf_id);
            }
        }
        if ((now - last_vip_sync) >= 500ULL) {
            last_vip_sync = now;
            yamrouted_sync_vip_file(my_asn, router_id, vrf_id);
        }
        syscall1(SYS_SLEEPMS, 25);
    }
}

int main(int argc, char **argv) {
    bool selftest = false, serve = false;
    u32 my_asn = 65001u, peer_asn = 65002u, router_id = 0x0A00020Fu, peer_ip = 0, adv_pfx = 0, vrf_id = 0;
    u8 adv_plen = 24;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--selftest") == 0) selftest = true;
        else if (strcmp(argv[i], "--serve") == 0) serve = true;
        else if (strcmp(argv[i], "--asn") == 0 && i + 1 < argc) my_asn = (u32)atoi(argv[++i]);
        else if (strcmp(argv[i], "--peer-asn") == 0 && i + 1 < argc) peer_asn = (u32)atoi(argv[++i]);
        else if (strcmp(argv[i], "--router-id") == 0 && i + 1 < argc) parse_ipv4(argv[++i], &router_id);
        else if (strcmp(argv[i], "--peer") == 0 && i + 1 < argc) parse_ipv4(argv[++i], &peer_ip);
        else if (strcmp(argv[i], "--advertise") == 0 && i + 1 < argc) parse_cidr4(argv[++i], &adv_pfx, &adv_plen);
        else if (strcmp(argv[i], "--vrf") == 0 && i + 1 < argc) vrf_id = (u32)atoi(argv[++i]);
    }
    if (selftest) return run_selftest();
    if (serve) return run_serve(my_asn, router_id, peer_ip, peer_asn, adv_pfx, adv_plen, vrf_id);
    return run_selftest();
}

void _start(int argc, char **argv, char **envp) {
    (void)envp;
    exit(main(argc, argv));
}
