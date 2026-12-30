/* ============================================================================
 * YamKernel — Networking Stack Framework (Phase 7)
 * Multi-interface registry, loopback (lo), LPM IPv4 routing, netns,
 * L2 software bridges with MAC FDB, container veth pairs, NAPI & Toeplitz RSS.
 * ============================================================================ */
#include "net.h"
#include "mbuf.h"
#include "fabric.h"
#include "ipv6.h"
#include "../drivers/net/virtio_net.h"
#include "../drivers/net/vmxnet3.h"
#include "../drivers/net/e1000.h"
#include "../drivers/net/igb.h"
#include "../drivers/net/ixgbe.h"
#include "../drivers/net/ice.h"
#include "../drivers/net/mlx5.h"
#include "../drivers/net/bnxt.h"
#include "../drivers/net/r8169.h"
#include "../lib/kprintf.h"
#include "../lib/string.h"
#include "../lib/spinlock.h"
#include "../mem/heap.h"
#include "../nexus/graph.h"
#include "../sched/sched.h"
#include "../sched/wait.h"

/* NIC probe order. virtio-net first, then cloud/legacy NICs. Each driver fills
 * g_net_iface (and registers its net_if_t) and returns true when it bound. */
bool virtio_net_init(void);
bool vmxnet3_init(void);
bool ena_init(void);
bool gvnic_init(void);
bool e1000_init(void);

typedef struct {
    const char *name;
    bool (*init)(void);
    u16  vendor;
    const char *devices;   /* comma-separated PCI device IDs */
    u32  speed_mbps;
    u16  max_queues;
    u8   support;          /* 0 = datapath, 1 = identify baseline */
} nic_driver_t;

/* Phase 10 t4: probe order and HCL catalog.  Order matters: the first driver
 * that matches a present PCI device binds.  Server NIC families (igb 1GbE,
 * ixgbe 10GbE, ice 25/100GbE) are appended after the existing drivers. */
static const nic_driver_t g_nics[] = {
    { "virtio-net", virtio_net_init, 0x1AF4, "1000,1041",        10000,   8, 0 },
    { "vmxnet3",    vmxnet3_init,    0x15AD, "07b0",             10000,   1, 0 },
    { "ena",        ena_init,        0x1D0F, "ec20,ec21",        25000,   8, 0 },
    { "gvnic",      gvnic_init,      0x1AE0, "0042",             10000,   8, 0 },
    { "e1000",      e1000_init,      0x8086, "100e,100f,1004",    1000,   1, 0 },
    { "igb",        igb_init,        0x8086, "10c9,10e6,10e7,10e8,150e,1521,1533,1539", 1000, 8, 0 },
    { "ixgbe",      ixgbe_init,      0x8086, "10b6,10db,10fb,10fc,1528,1563,15ac,15ad,15ae", 10000, 64, 0 },
    { "ice",        ice_init,        0x8086, "1592,1593,159b,1889", 100000, 256, 0 },
    { "mlx5",       mlx5_init,       0x15B3, "1017,1019,101b,101d,101f,1021", 200000, 128, 0 },
    { "bnxt",       bnxt_init,       0x14E4, "16d7,16d8,16de,1750,1751", 100000, 64, 0 },
    { "r8169",      r8169_init,      0x10EC, "8168,8169,8125,8126,8136", 2500, 4, 0 },
};

static const char *g_bound_nic = NULL;

const char *net_bound_driver(void) { return g_bound_nic; }

int net_hcl_count(void) {
    return (int)(sizeof(g_nics) / sizeof(g_nics[0]));
}

int net_hcl_get(u32 idx, net_hcl_info_t *out) {
    if (!out || idx >= (u32)(sizeof(g_nics) / sizeof(g_nics[0]))) return -1;
    const nic_driver_t *d = &g_nics[idx];
    memset(out, 0, sizeof(*out));
    strncpy(out->name, d->name, sizeof(out->name) - 1);
    strncpy(out->devices, d->devices, sizeof(out->devices) - 1);
    out->vendor = d->vendor;
    out->speed_mbps = d->speed_mbps;
    out->max_queues = d->max_queues;
    out->support = d->support;
    out->bound = (g_bound_nic && strcmp(g_bound_nic, d->name) == 0) ? 1 : 0;
    if (out->bound) {
        out->link_up = (g_net_iface.link_up && g_net_iface.link_up()) ? 1 : 0;
        memcpy(out->mac, g_net_iface.mac_addr, 6);
        u16 q = 1;
        if (strcmp(d->name, "virtio-net") == 0 && virtio_net_is_ready()) {
            q = virtio_net_queue_pairs();
        } else if (strcmp(d->name, "igb") == 0 && igb_is_ready()) {
            q = igb_active_queues();
        } else if (strcmp(d->name, "ixgbe") == 0 && ixgbe_is_ready()) {
            q = ixgbe_active_queues();
        } else if (strcmp(d->name, "ice") == 0 && ice_is_ready()) {
            q = ice_active_queues();
        } else if (strcmp(d->name, "mlx5") == 0 && mlx5_is_ready()) {
            q = mlx5_active_queues();
        } else if (strcmp(d->name, "bnxt") == 0 && bnxt_is_ready()) {
            q = bnxt_active_queues();
        } else if (strcmp(d->name, "r8169") == 0 && r8169_is_ready()) {
            q = r8169_queue_pairs();
        }
        out->rx_queues = q ? q : 1;
        out->tx_queues = q ? q : 1;
    }
    return 0;
}

/* ---- Multi-interface, NetNS, Route & Bridge Tables ---- */
typedef struct {
    bool active;
    u32  id;
    char name[24];
} net_ns_entry_t;

typedef struct {
    bool valid;
    u32  bridge_id;
    u8   mac[6];
    u32  port_if_id;
    u64  last_seen_tick;
} net_fdb_entry_t;

#define NET_MAX_NAPI 64

static net_if_t        g_ifaces[NET_MAX_IFACES];
static u32             g_next_if_id = 1;
static u32             g_primary_if_id = 0;
static u32             g_loopback_if_id = 0;
static net_route_t     g_routes[NET_MAX_ROUTES];
static net_ns_entry_t  g_netns[NET_MAX_NETNS];
static u32             g_next_ns_id = 1;
static net_fdb_entry_t g_fdb[NET_MAX_FDB];
static net_napi_t     *g_napis[NET_MAX_NAPI];
static u32             g_napi_count = 0;
static spinlock_t      g_net_tbl_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_NET, "net_tbl");

/* Toeplitz RSS 40-byte standard key (Microsoft / Intel / ENA / gVNIC) */
static const u8 g_rss_key[40] = {
    0x6D, 0x5A, 0x56, 0xDA, 0x25, 0x5B, 0x0E, 0xC2,
    0x41, 0x67, 0x25, 0x3D, 0x43, 0xA3, 0x8F, 0xB0,
    0xD0, 0xCA, 0x2B, 0xCB, 0xAE, 0x7B, 0x30, 0xB4,
    0x77, 0xCB, 0x2D, 0xA3, 0x80, 0x30, 0xF2, 0x0C,
    0x6A, 0x42, 0xB7, 0x3B, 0xBE, 0xAC, 0x01, 0xFA
};

u32 net_rss_hash_ipv4(u32 src_ip, u32 dst_ip, u16 src_port, u16 dst_port, u8 proto) {
    (void)proto;
    u8 input[12];
    input[0]  = (u8)(src_ip >> 24);
    input[1]  = (u8)(src_ip >> 16);
    input[2]  = (u8)(src_ip >> 8);
    input[3]  = (u8)src_ip;
    input[4]  = (u8)(dst_ip >> 24);
    input[5]  = (u8)(dst_ip >> 16);
    input[6]  = (u8)(dst_ip >> 8);
    input[7]  = (u8)dst_ip;
    input[8]  = (u8)(src_port >> 8);
    input[9]  = (u8)src_port;
    input[10] = (u8)(dst_port >> 8);
    input[11] = (u8)dst_port;

    u32 hash = 0;
    u32 key_word = ((u32)g_rss_key[0] << 24) | ((u32)g_rss_key[1] << 16) |
                   ((u32)g_rss_key[2] << 8)  | g_rss_key[3];
    for (usize i = 0; i < sizeof(input); i++) {
        u8 byte = input[i];
        u8 next_key_byte = (i + 4 < sizeof(g_rss_key)) ? g_rss_key[i + 4] : 0;
        for (int b = 7; b >= 0; b--) {
            if ((byte >> b) & 1u) {
                hash ^= key_word;
            }
            u8 kbit = (u8)((next_key_byte >> b) & 1u);
            key_word = (key_word << 1) | kbit;
        }
    }
    return hash;
}

u16 net_rss_select_queue(const void *eth_frame, usize len, u16 num_queues) {
    if (num_queues <= 1 || !eth_frame || len < ETH_HLEN + sizeof(ip_hdr_t)) return 0;
    const eth_frame_t *eth = (const eth_frame_t *)eth_frame;
    if (ntohs(eth->ethertype) != ETH_TYPE_IP) return 0;
    const ip_hdr_t *ip = (const ip_hdr_t *)((const u8 *)eth_frame + ETH_HLEN);
    if ((ip->ihl_ver >> 4) != 4) return 0;
    usize ihl = (usize)(ip->ihl_ver & 0x0Fu) * 4u;
    u16 sport = 0, dport = 0;
    if ((ip->protocol == IP_PROTO_TCP || ip->protocol == IP_PROTO_UDP) &&
        len >= ETH_HLEN + ihl + 4u) {
        const u8 *l4 = (const u8 *)ip + ihl;
        sport = (u16)(((u16)l4[0] << 8) | l4[1]);
        dport = (u16)(((u16)l4[2] << 8) | l4[3]);
    }
    u32 h = net_rss_hash_ipv4(ntohl(ip->src_ip), ntohl(ip->dst_ip), sport, dport, ip->protocol);
    return (u16)(h % num_queues);
}

/* ---- NAPI Polling Engine ---- */

void net_napi_init(net_napi_t *n, const char *name, u16 queue_id, u16 budget,
                   int (*poll_fn)(net_napi_t *, int budget),
                   void (*arm_fn)(net_napi_t *, bool enable), void *dev) {
    if (!n) return;
    memset(n, 0, sizeof(*n));
    n->active   = true;
    n->name     = name ? name : "napi";
    n->queue_id = queue_id;
    n->budget   = budget ? budget : NET_NAPI_BUDGET;
    n->poll_fn  = poll_fn;
    n->arm_fn   = arm_fn;
    n->dev      = dev;
}

void net_napi_register(net_napi_t *n) {
    if (!n) return;
    u64 f = spin_lock_irqsave(&g_net_tbl_lock);
    for (u32 i = 0; i < g_napi_count; i++) {
        if (g_napis[i] == n) {
            spin_unlock_irqrestore(&g_net_tbl_lock, f);
            return;
        }
    }
    if (g_napi_count < NET_MAX_NAPI) {
        g_napis[g_napi_count++] = n;
    }
    spin_unlock_irqrestore(&g_net_tbl_lock, f);
}

static wait_queue_t    g_napi_wq = WAIT_QUEUE_INIT;
static volatile bool   g_napi_wake_pending = false;

static void knet_napi_task(void *arg) {
    (void)arg;
    for (;;) {
        if (!__atomic_exchange_n(&g_napi_wake_pending, false, __ATOMIC_ACQ_REL)) {
            task_sleep_ms(10);
        }
        int work = net_napi_poll_all();
        work += net_rps_drain_all(NET_NAPI_BUDGET);
        if (work >= NET_NAPI_BUDGET) {
            __atomic_store_n(&g_napi_wake_pending, true, __ATOMIC_RELEASE);
            sched_yield();
        }
    }
}

void net_napi_wakeup(void) {
    __atomic_store_n(&g_napi_wake_pending, true, __ATOMIC_RELEASE);
    wq_wake_one(&g_napi_wq);
}

void net_napi_schedule(net_napi_t *n) {
    if (!n || !n->active) return;
    if (!__atomic_exchange_n(&n->scheduled, true, __ATOMIC_ACQ_REL)) {
        if (n->arm_fn) n->arm_fn(n, false);
    }
    net_napi_wakeup();
}

int net_napi_poll_all(void) {
    int total_work = 0;
    for (u32 i = 0; i < g_napi_count; i++) {
        net_napi_t *n = g_napis[i];
        if (!n || !n->active || !n->poll_fn) continue;
        if (!__atomic_load_n(&n->scheduled, __ATOMIC_ACQUIRE)) continue;

        int budget = (int)(n->budget ? n->budget : NET_NAPI_BUDGET);
        int work = n->poll_fn(n, budget);
        n->poll_count++;
        if (work > 0) {
            n->rx_packets += (u64)work;
            total_work += work;
        }
        if (work >= budget) {
            /* Budget exhausted: stay scheduled for next softirq/poll slice so
             * CPU cores cannot livelock under flood saturation. */
            n->budget_exhausted++;
        } else {
            __atomic_store_n(&n->scheduled, false, __ATOMIC_RELEASE);
            if (n->arm_fn) n->arm_fn(n, true);
        }
    }
    return total_work;
}

int net_napi_stats(net_napi_t *out, int max) {
    if (!out || max <= 0) return 0;
    int n = 0;
    for (u32 i = 0; i < g_napi_count && n < max; i++) {
        if (g_napis[i] && g_napis[i]->active) {
            out[n++] = *g_napis[i];
        }
    }
    return n;
}

/* ---- Network Namespaces ---- */

u32 net_current_ns(void) {
    percpu_t *pc = this_cpu();
    if (pc && pc->current) return pc->current->net_ns_id;
    return 0u;
}

int net_ns_create(const char *name) {
    if (!name || !*name) return -1;
    u64 f = spin_lock_irqsave(&g_net_tbl_lock);
    for (u32 i = 0; i < NET_MAX_NETNS; i++) {
        if (g_netns[i].active && strcmp(g_netns[i].name, name) == 0) {
            int id = (int)g_netns[i].id;
            spin_unlock_irqrestore(&g_net_tbl_lock, f);
            return id;
        }
    }
    for (u32 i = 0; i < NET_MAX_NETNS; i++) {
        if (!g_netns[i].active) {
            g_netns[i].active = true;
            g_netns[i].id = g_next_ns_id++;
            strncpy(g_netns[i].name, name, sizeof(g_netns[i].name) - 1);
            g_netns[i].name[sizeof(g_netns[i].name) - 1] = '\0';
            int id = (int)g_netns[i].id;
            spin_unlock_irqrestore(&g_net_tbl_lock, f);
            return id;
        }
    }
    spin_unlock_irqrestore(&g_net_tbl_lock, f);
    return -1;
}

int net_ns_find(const char *name) {
    if (!name) return -1;
    for (u32 i = 0; i < NET_MAX_NETNS; i++) {
        if (g_netns[i].active && strcmp(g_netns[i].name, name) == 0)
            return (int)g_netns[i].id;
    }
    return -1;
}

const char *net_ns_name(u32 ns_id) {
    for (u32 i = 0; i < NET_MAX_NETNS; i++) {
        if (g_netns[i].active && g_netns[i].id == ns_id)
            return g_netns[i].name;
    }
    return "default";
}

/* ---- Interface Registry ---- */

static void loopback_send_fn(net_if_t *nif, u16 qid, const void *buf, usize len) {
    (void)qid;
    if (!nif || !buf || len < ETH_HLEN) return;
    nif->tx_packets++;
    nif->tx_bytes += len;
    nif->rx_packets++;
    nif->rx_bytes += len;
    const eth_frame_t *eth = (const eth_frame_t *)buf;
    if (ntohs(eth->ethertype) == ETH_TYPE_IP && len >= ETH_HLEN + sizeof(ip_hdr_t)) {
        ip_receive_if(nif, (const ip_hdr_t *)((const u8 *)buf + ETH_HLEN), len - ETH_HLEN);
    }
}

static bool loopback_link_up_fn(net_if_t *nif) {
    return nif && nif->is_up;
}

static void primary_bridge_send_fn(net_if_t *nif, u16 qid, const void *buf, usize len) {
    (void)qid; (void)nif;
    if (g_net_iface.send) g_net_iface.send(buf, len);
}

static void primary_bridge_poll_fn(net_if_t *nif) {
    (void)nif;
    if (g_net_iface.poll) g_net_iface.poll();
}

static bool primary_bridge_link_fn(net_if_t *nif) {
    (void)nif;
    return g_net_iface.link_up ? g_net_iface.link_up() : false;
}

static void primary_bridge_stats_fn(net_if_t *nif, net_hw_stats_t *out) {
    (void)nif;
    if (g_net_iface.stats) g_net_iface.stats(out);
}

void net_sync_primary_iface(void) {
    net_if_t *p = net_if_by_id(g_primary_if_id);
    if (!p) return;

    /* Bidirectional sync: g_net_iface is often updated by dhcpd / `ip addr set` */
    if (g_net_iface.ip_addr != p->ip_addr ||
        g_net_iface.netmask != p->netmask ||
        g_net_iface.gateway != p->gateway ||
        g_net_iface.dns_server != p->dns_server ||
        g_net_iface.dhcp_done != p->dhcp_done ||
        g_net_iface.is_up != p->is_up) {
        p->ip_addr    = g_net_iface.ip_addr;
        p->netmask    = g_net_iface.netmask;
        p->gateway    = g_net_iface.gateway;
        p->dns_server = g_net_iface.dns_server;
        p->dhcp_done  = g_net_iface.dhcp_done;
        p->is_up      = g_net_iface.is_up;
        memcpy(p->mac_addr, g_net_iface.mac_addr, 6);

        if (p->ip_addr && p->netmask) {
            u8 pfx = net_prefix_from_mask(p->netmask);
            net_route_add(p->ns_id, p->ip_addr & p->netmask, pfx, 0, p->id, 10);
        }
        if (p->gateway) {
            net_route_add(p->ns_id, 0, 0, p->gateway, p->id, 100);
        }
    }
}

int net_if_register(const net_if_t *tmpl) {
    if (!tmpl) return -1;
    u64 f = spin_lock_irqsave(&g_net_tbl_lock);
    for (u32 i = 0; i < NET_MAX_IFACES; i++) {
        if (!g_ifaces[i].active) {
            g_ifaces[i] = *tmpl;
            g_ifaces[i].active = true;
            g_ifaces[i].id = g_next_if_id++;
            if (g_ifaces[i].mtu == 0) g_ifaces[i].mtu = 1500;
            if (g_ifaces[i].rx_queues == 0) g_ifaces[i].rx_queues = 1;
            if (g_ifaces[i].tx_queues == 0) g_ifaces[i].tx_queues = 1;
            int id = (int)g_ifaces[i].id;
            spin_unlock_irqrestore(&g_net_tbl_lock, f);
            return id;
        }
    }
    spin_unlock_irqrestore(&g_net_tbl_lock, f);
    return -1;
}

net_if_t *net_if_by_id(u32 id) {
    if (id == 0) return NULL;
    for (u32 i = 0; i < NET_MAX_IFACES; i++) {
        if (g_ifaces[i].active && g_ifaces[i].id == id) return &g_ifaces[i];
    }
    return NULL;
}

net_if_t *net_if_by_name(const char *name) {
    if (!name) return NULL;
    for (u32 i = 0; i < NET_MAX_IFACES; i++) {
        if (g_ifaces[i].active && strcmp(g_ifaces[i].name, name) == 0)
            return &g_ifaces[i];
    }
    return NULL;
}

net_if_t *net_if_by_ip(u32 ns_id, u32 ip) {
    if (ip == 0) return NULL;
    net_sync_primary_iface();
    for (u32 i = 0; i < NET_MAX_IFACES; i++) {
        if (!g_ifaces[i].active || g_ifaces[i].ns_id != ns_id) continue;
        if (g_ifaces[i].ip_addr == ip) return &g_ifaces[i];
    }
    if ((ip & 0xFF000000u) == 0x7F000000u) {
        for (u32 i = 0; i < NET_MAX_IFACES; i++) {
            if (g_ifaces[i].active && g_ifaces[i].kind == NET_IF_LOOPBACK &&
                g_ifaces[i].ns_id == ns_id)
                return &g_ifaces[i];
        }
        return net_if_loopback();
    }
    return NULL;
}

net_if_t *net_if_primary(void) {
    return net_if_by_id(g_primary_if_id);
}

net_if_t *net_if_loopback(void) {
    return net_if_by_id(g_loopback_if_id);
}

int net_if_snapshot(net_if_t *out, int max) {
    if (!out || max <= 0) return 0;
    net_sync_primary_iface();
    int n = 0;
    for (u32 i = 0; i < NET_MAX_IFACES && n < max; i++) {
        if (g_ifaces[i].active) {
            out[n++] = g_ifaces[i];
        }
    }
    return n;
}

int net_if_set_addr(u32 if_id, u32 ip, u8 prefix, u32 gw) {
    net_if_t *nif = net_if_by_id(if_id);
    if (!nif) return -1;
    nif->ip_addr = ip;
    nif->netmask = net_mask_from_prefix(prefix);
    nif->gateway = gw;
    nif->is_up = true;
    if (if_id == g_primary_if_id) {
        g_net_iface.ip_addr = ip;
        g_net_iface.netmask = nif->netmask;
        g_net_iface.gateway = gw;
        g_net_iface.is_up = true;
    }
    if (ip && nif->netmask) {
        net_route_add(nif->ns_id, ip & nif->netmask, prefix, 0, nif->id, 10);
    }
    if (gw) {
        net_route_add(nif->ns_id, 0, 0, gw, nif->id, 100);
    }
    return 0;
}

int net_if_set_ns(u32 if_id, u32 ns_id) {
    net_if_t *nif = net_if_by_id(if_id);
    if (!nif) return -1;
    nif->ns_id = ns_id;
    return 0;
}

int net_if_set_mtu(u32 if_id, u16 mtu) {
    net_if_t *nif = net_if_by_id(if_id);
    if (!nif || mtu < 68 || mtu > 9000) return -1;
    nif->mtu = mtu;
    return 0;
}

bool net_is_local_ip(u32 ns_id, u32 ip) {
    if (ip == 0) return false;
    if ((ip & 0xFF000000u) == 0x7F000000u) return true;
    return net_if_by_ip(ns_id, ip) != NULL;
}

/* ---- LPM IPv4 Routing Table ---- */

int net_route_add_vrf(u32 ns_id, u32 vrf_id, u32 dst, u8 prefix_len, u32 gateway, u32 if_id, u32 metric) {
    if (prefix_len > 32) return -1;
    u32 mask = net_mask_from_prefix(prefix_len);
    u32 net = dst & mask;
    u64 f = spin_lock_irqsave(&g_net_tbl_lock);
    int free_idx = -1;
    for (int i = 0; i < NET_MAX_ROUTES; i++) {
        if (g_routes[i].valid &&
            g_routes[i].ns_id == ns_id &&
            g_routes[i].vrf_id == vrf_id &&
            g_routes[i].dst == net &&
            g_routes[i].prefix_len == prefix_len &&
            g_routes[i].if_id == if_id) {
            g_routes[i].gateway = gateway;
            g_routes[i].metric = metric;
            spin_unlock_irqrestore(&g_net_tbl_lock, f);
            return 0;
        }
        if (!g_routes[i].valid && free_idx < 0) free_idx = i;
    }
    if (free_idx < 0) {
        spin_unlock_irqrestore(&g_net_tbl_lock, f);
        return -1;
    }
    g_routes[free_idx].valid = true;
    g_routes[free_idx].ns_id = ns_id;
    g_routes[free_idx].vrf_id = vrf_id;
    g_routes[free_idx].dst = net;
    g_routes[free_idx].prefix_len = prefix_len;
    g_routes[free_idx].mask = mask;
    g_routes[free_idx].gateway = gateway;
    g_routes[free_idx].if_id = if_id;
    g_routes[free_idx].metric = metric;
    spin_unlock_irqrestore(&g_net_tbl_lock, f);
    return 0;
}

int net_route_add(u32 ns_id, u32 dst, u8 prefix_len, u32 gateway, u32 if_id, u32 metric) {
    return net_route_add_vrf(ns_id, 0u, dst, prefix_len, gateway, if_id, metric);
}

int net_route_del(u32 ns_id, u32 dst, u8 prefix_len) {
    if (prefix_len > 32) return -1;
    u32 mask = net_mask_from_prefix(prefix_len);
    u32 net = dst & mask;
    u64 f = spin_lock_irqsave(&g_net_tbl_lock);
    int removed = 0;
    for (int i = 0; i < NET_MAX_ROUTES; i++) {
        if (g_routes[i].valid && g_routes[i].ns_id == ns_id &&
            g_routes[i].dst == net && g_routes[i].prefix_len == prefix_len) {
            g_routes[i].valid = false;
            removed++;
        }
    }
    spin_unlock_irqrestore(&g_net_tbl_lock, f);
    return removed > 0 ? 0 : -1;
}

bool net_route_lookup_vrf(u32 ns_id, u32 vrf_id, u32 dst_ip, net_if_t **out_if, u32 *out_nexthop) {
    net_sync_primary_iface();

    if (vrf_id == 0u && (dst_ip & 0xFF000000u) == 0x7F000000u) {
        net_if_t *lo = net_if_loopback();
        if (lo) {
            if (out_if) *out_if = lo;
            if (out_nexthop) *out_nexthop = dst_ip;
            return true;
        }
    }

    int best_idx = -1;
    int best_pfx = -1;
    u32 best_metric = 0xFFFFFFFFu;
    for (int i = 0; i < NET_MAX_ROUTES; i++) {
        if (!g_routes[i].valid || g_routes[i].ns_id != ns_id || g_routes[i].vrf_id != vrf_id) continue;
        if ((dst_ip & g_routes[i].mask) == g_routes[i].dst) {
            int pfx = (int)g_routes[i].prefix_len;
            if (pfx > best_pfx || (pfx == best_pfx && g_routes[i].metric < best_metric)) {
                best_pfx = pfx;
                best_metric = g_routes[i].metric;
                best_idx = i;
            }
        }
    }

    if (best_idx >= 0) {
        net_if_t *nif = net_if_by_id(g_routes[best_idx].if_id);
        if (nif && nif->is_up) {
            if (out_if) *out_if = nif;
            if (out_nexthop) *out_nexthop = g_routes[best_idx].gateway ? g_routes[best_idx].gateway : dst_ip;
            return true;
        }
    }

    /* Strict VRF isolation: non-default VRFs never fall back to primary NIC. */
    if (ns_id == 0 && vrf_id == 0) {
        net_if_t *prim = net_if_primary();
        if (prim && prim->is_up) {
            if (out_if) *out_if = prim;
            u32 nh = dst_ip;
            if (prim->netmask && (dst_ip & prim->netmask) != (prim->ip_addr & prim->netmask) && prim->gateway) {
                nh = prim->gateway;
            }
            if (out_nexthop) *out_nexthop = nh;
            return true;
        }
    }
    return false;
}

bool net_route_lookup(u32 ns_id, u32 dst_ip, net_if_t **out_if, u32 *out_nexthop) {
    return net_route_lookup_vrf(ns_id, 0u, dst_ip, out_if, out_nexthop);
}

int net_route_snapshot(u32 ns_id, net_route_t *out, int max) {
    if (!out || max <= 0) return 0;
    net_sync_primary_iface();
    int n = 0;
    for (int i = 0; i < NET_MAX_ROUTES && n < max; i++) {
        if (g_routes[i].valid && (ns_id == 0xFFFFFFFFu || g_routes[i].ns_id == ns_id)) {
            out[n++] = g_routes[i];
        }
    }
    return n;
}

/* ---- L2 Software Bridge & Container Veth ---- */

static void bridge_fdb_learn(u32 bridge_id, const u8 mac[6], u32 port_if_id) {
    if ((mac[0] & 1u) != 0) return; /* ignore multicast/broadcast source */
    int free_idx = -1;
    for (int i = 0; i < NET_MAX_FDB; i++) {
        if (g_fdb[i].valid && g_fdb[i].bridge_id == bridge_id &&
            memcmp(g_fdb[i].mac, mac, 6) == 0) {
            g_fdb[i].port_if_id = port_if_id;
            return;
        }
        if (!g_fdb[i].valid && free_idx < 0) free_idx = i;
    }
    if (free_idx >= 0) {
        g_fdb[free_idx].valid = true;
        g_fdb[free_idx].bridge_id = bridge_id;
        memcpy(g_fdb[free_idx].mac, mac, 6);
        g_fdb[free_idx].port_if_id = port_if_id;
    }
}

static u32 bridge_fdb_lookup(u32 bridge_id, const u8 mac[6]) {
    if ((mac[0] & 1u) != 0) return 0;
    for (int i = 0; i < NET_MAX_FDB; i++) {
        if (g_fdb[i].valid && g_fdb[i].bridge_id == bridge_id &&
            memcmp(g_fdb[i].mac, mac, 6) == 0) {
            return g_fdb[i].port_if_id;
        }
    }
    return 0;
}

static void bridge_forward_frame(net_if_t *br, u32 in_port_id, const void *buf, usize len) {
    if (!br || !buf || len < ETH_HLEN) return;
    const eth_frame_t *eth = (const eth_frame_t *)buf;
    if (in_port_id != 0) bridge_fdb_learn(br->id, eth->src_mac, in_port_id);

    u32 target_port = bridge_fdb_lookup(br->id, eth->dst_mac);
    bool is_local_mac = (memcmp(eth->dst_mac, br->mac_addr, 6) == 0);
    bool is_bcast = (eth->dst_mac[0] & 1u) != 0;

    if (target_port != 0 && target_port != in_port_id) {
        net_if_t *dst_port = net_if_by_id(target_port);
        if (dst_port && dst_port->is_up && dst_port->send_fn) {
            dst_port->send_fn(dst_port, 0, buf, len);
        }
    } else if (target_port == 0) {
        for (u32 i = 0; i < NET_MAX_IFACES; i++) {
            if (!g_ifaces[i].active || g_ifaces[i].bridge_id != br->id) continue;
            if (g_ifaces[i].id == in_port_id) continue;
            if (g_ifaces[i].is_up && g_ifaces[i].send_fn) {
                g_ifaces[i].send_fn(&g_ifaces[i], 0, buf, len);
            }
        }
    }

    /* Also deliver to host bridge IP stack if frame came from a port and is for bridge or bcast */
    if (in_port_id != 0 && (is_local_mac || is_bcast)) {
        br->rx_packets++;
        br->rx_bytes += len;
        u16 etype = ntohs(eth->ethertype);
        if (etype == ETH_TYPE_ARP) {
            arp_handle_if(br, (const u8 *)buf + ETH_HLEN, len - ETH_HLEN);
        } else if (etype == ETH_TYPE_IP && len >= ETH_HLEN + sizeof(ip_hdr_t)) {
            ip_receive_if(br, (const ip_hdr_t *)((const u8 *)buf + ETH_HLEN), len - ETH_HLEN);
        }
    }
}

static void bridge_send_fn(net_if_t *nif, u16 qid, const void *buf, usize len) {
    (void)qid;
    if (!nif || !buf || len < ETH_HLEN) return;
    nif->tx_packets++;
    nif->tx_bytes += len;
    bridge_forward_frame(nif, 0, buf, len);
}

static void veth_send_fn(net_if_t *nif, u16 qid, const void *buf, usize len) {
    (void)qid;
    if (!nif || !buf || len < ETH_HLEN) return;
    nif->tx_packets++;
    nif->tx_bytes += len;
    net_if_t *peer = net_if_by_id(nif->peer_if_id);
    if (!peer || !peer->is_up) {
        nif->tx_errors++;
        return;
    }
    net_receive_if(peer, buf, len);
}

static bool always_up_fn(net_if_t *nif) {
    return nif && nif->is_up;
}

int net_bridge_create(const char *name, u32 ns_id, u32 ip, u8 prefix) {
    if (!name || !*name) return -1;
    net_if_t *existing = net_if_by_name(name);
    if (existing) return (int)existing->id;

    net_if_t br;
    memset(&br, 0, sizeof(br));
    strncpy(br.name, name, sizeof(br.name) - 1);
    br.kind = NET_IF_BRIDGE;
    br.is_up = true;
    br.ns_id = ns_id;
    br.mtu = 1500;
    br.mac_addr[0] = 0x02; br.mac_addr[1] = 0x59; br.mac_addr[2] = 0x42;
    br.mac_addr[3] = 0x52; br.mac_addr[4] = 0x00; br.mac_addr[5] = (u8)g_next_if_id;
    br.ip_addr = ip;
    br.netmask = prefix ? net_mask_from_prefix(prefix) : 0;
    br.send_fn = bridge_send_fn;
    br.link_up_fn = always_up_fn;
    int id = net_if_register(&br);
    if (id > 0 && ip && br.netmask) {
        net_route_add(ns_id, ip & br.netmask, prefix, 0, (u32)id, 10);
    }
    return id;
}

int net_bridge_add_port(u32 br_id, u32 port_if_id) {
    net_if_t *br = net_if_by_id(br_id);
    net_if_t *port = net_if_by_id(port_if_id);
    if (!br || !port || br->kind != NET_IF_BRIDGE) return -1;
    port->bridge_id = br_id;
    return 0;
}

int net_veth_create_pair(const char *name_a, u32 ns_a, u32 ip_a, u8 pfx_a,
                          const char *name_b, u32 ns_b, u32 ip_b, u8 pfx_b) {
    if (!name_a || !name_b) return -1;
    u32 seed = g_next_if_id;

    net_if_t va, vb;
    memset(&va, 0, sizeof(va));
    memset(&vb, 0, sizeof(vb));
    strncpy(va.name, name_a, sizeof(va.name) - 1);
    strncpy(vb.name, name_b, sizeof(vb.name) - 1);
    va.kind = vb.kind = NET_IF_VETH;
    va.is_up = vb.is_up = true;
    va.ns_id = ns_a;
    vb.ns_id = ns_b;
    va.mtu = vb.mtu = 1500;
    va.mac_addr[0] = 0x02; va.mac_addr[1] = 0x59; va.mac_addr[2] = 0x56;
    va.mac_addr[3] = 0x45; va.mac_addr[4] = (u8)seed; va.mac_addr[5] = 0x01;
    vb.mac_addr[0] = 0x02; vb.mac_addr[1] = 0x59; vb.mac_addr[2] = 0x56;
    vb.mac_addr[3] = 0x45; vb.mac_addr[4] = (u8)seed; vb.mac_addr[5] = 0x02;
    va.ip_addr = ip_a;
    va.netmask = pfx_a ? net_mask_from_prefix(pfx_a) : 0;
    vb.ip_addr = ip_b;
    vb.netmask = pfx_b ? net_mask_from_prefix(pfx_b) : 0;
    va.send_fn = vb.send_fn = veth_send_fn;
    va.link_up_fn = vb.link_up_fn = always_up_fn;

    int id_a = net_if_register(&va);
    int id_b = net_if_register(&vb);
    if (id_a < 0 || id_b < 0) return -1;

    net_if_t *pa = net_if_by_id((u32)id_a);
    net_if_t *pb = net_if_by_id((u32)id_b);
    pa->peer_if_id = (u32)id_b;
    pb->peer_if_id = (u32)id_a;

    if (ip_a && va.netmask) net_route_add(ns_a, ip_a & va.netmask, pfx_a, 0, (u32)id_a, 10);
    if (ip_b && vb.netmask) net_route_add(ns_b, ip_b & vb.netmask, pfx_b, 0, (u32)id_b, 10);
    return id_a;
}

void net_if_tx(net_if_t *nif, u16 qid, const void *buf, usize len) {
    if (!nif || !nif->is_up || !buf || len == 0) return;
    if (nif->send_fn) {
        nif->tx_packets++;
        nif->tx_bytes += len;
        nif->send_fn(nif, qid, buf, len);
    } else if (nif->id == g_primary_if_id && g_net_iface.send) {
        nif->tx_packets++;
        nif->tx_bytes += len;
        g_net_iface.send(buf, len);
    }
}

/* ---- Phase 9 t2: IEEE 802.1Q VLAN virtual interfaces ---- */

static u64 g_vlan_tagged_tx = 0;
static u64 g_vlan_stripped_rx = 0;
static u64 g_vlan_unknown_drops = 0;

static net_if_t *net_vlan_find(u32 parent_id, u16 vid) {
    for (u32 i = 0; i < NET_MAX_IFACES; i++) {
        if (g_ifaces[i].active && g_ifaces[i].kind == NET_IF_VLAN &&
            g_ifaces[i].parent_if_id == parent_id && g_ifaces[i].vlan_id == vid)
            return &g_ifaces[i];
    }
    return NULL;
}

static void vlan_send_fn(net_if_t *nif, u16 qid, const void *buf, usize len) {
    if (!nif || !buf || len < ETH_HLEN) return;
    net_if_t *parent = net_if_by_id(nif->parent_if_id);
    if (!parent || !parent->is_up || !parent->send_fn) {
        nif->tx_errors++;
        return;
    }
    usize total = len + VLAN_HLEN;
    u8 stack_buf[1600];
    u8 *out = (total <= sizeof(stack_buf)) ? stack_buf : (u8 *)kmalloc(total);
    if (!out) { nif->tx_errors++; return; }
    /* dst MAC + src MAC, then 802.1Q tag, then original ethertype + payload */
    memcpy(out, buf, 12);
    out[12] = (u8)(ETH_TYPE_VLAN >> 8);
    out[13] = (u8)(ETH_TYPE_VLAN & 0xFF);
    u16 tci = (u16)(((u16)(nif->vlan_pcp & 0x7u) << 13) | (nif->vlan_id & 0x0FFFu));
    out[14] = (u8)(tci >> 8);
    out[15] = (u8)(tci & 0xFF);
    memcpy(out + 16, (const u8 *)buf + 12, len - 12);
    g_vlan_tagged_tx++;
    net_if_tx(parent, qid, out, total);
    if (out != stack_buf) kfree(out);
}

static bool vlan_link_up_fn(net_if_t *nif) {
    if (!nif || !nif->is_up) return false;
    net_if_t *parent = net_if_by_id(nif->parent_if_id);
    return parent && parent->is_up;
}

int net_vlan_create(u32 parent_if_id, u16 vid, const char *name_override) {
    if (vid < 1u || vid > VLAN_VID_MAX) return -1;
    net_if_t *parent = net_if_by_id(parent_if_id);
    if (!parent || !parent->active || parent->kind == NET_IF_VLAN) return -1;
    net_if_t *dup = net_vlan_find(parent_if_id, vid);
    if (dup) return (int)dup->id;

    net_if_t v;
    memset(&v, 0, sizeof(v));
    if (name_override && *name_override) {
        strncpy(v.name, name_override, sizeof(v.name) - 1);
    } else {
        usize plen = strlen(parent->name);
        if (plen > sizeof(v.name) - 8) plen = sizeof(v.name) - 8;
        memcpy(v.name, parent->name, plen);
        v.name[plen] = '.';
        /* decimal vid */
        char digits[8];
        int dn = 0;
        u16 x = vid;
        if (x == 0) digits[dn++] = '0';
        while (x > 0 && dn < 6) { digits[dn++] = (char)('0' + (x % 10u)); x /= 10u; }
        for (int i = 0; i < dn && plen + 1u + (usize)i + 1u < sizeof(v.name); i++)
            v.name[plen + 1u + (usize)i] = digits[dn - 1 - i];
        v.name[plen + 1u + (usize)dn] = '\0';
    }
    v.kind = NET_IF_VLAN;
    v.is_up = true;
    v.ns_id = parent->ns_id;
    v.mtu = parent->mtu ? parent->mtu : 1500;
    v.rx_queues = 1;
    v.tx_queues = 1;
    memcpy(v.mac_addr, parent->mac_addr, 6);
    v.parent_if_id = parent_if_id;
    v.vlan_id = vid;
    v.vlan_pcp = 0;
    v.send_fn = vlan_send_fn;
    v.link_up_fn = vlan_link_up_fn;
    return net_if_register(&v);
}

int net_vlan_delete(u32 if_id) {
    net_if_t *v = net_if_by_id(if_id);
    if (!v || v->kind != NET_IF_VLAN) return -1;
    v->active = false;
    v->is_up = false;
    return 0;
}

int net_vlan_snapshot(net_if_t *out, int max) {
    if (!out || max <= 0) return 0;
    int n = 0;
    for (u32 i = 0; i < NET_MAX_IFACES && n < max; i++) {
        if (g_ifaces[i].active && g_ifaces[i].kind == NET_IF_VLAN)
            out[n++] = g_ifaces[i];
    }
    return n;
}

void net_vlan_get_stats(u64 *tagged_tx, u64 *stripped_rx, u64 *unknown_drops) {
    if (tagged_tx) *tagged_tx = g_vlan_tagged_tx;
    if (stripped_rx) *stripped_rx = g_vlan_stripped_rx;
    if (unknown_drops) *unknown_drops = g_vlan_unknown_drops;
}

/* Self-contained end-to-end VLAN test: veth pair + eth0.100-style sub-interfaces,
 * a real 802.1Q-tagged ARP request/reply round trip, and an unknown-VID drop. */
int net_vlan_selftest(u64 *out_tx, u64 *out_rx, u64 *out_drop) {
    static u32 s_v0 = 0, s_v1 = 0, s_vlan0 = 0, s_vlan1 = 0;
    if (s_vlan0 == 0) {
        int ida = net_veth_create_pair("vl0", 0, 0, 0, "vl1", 0, 0, 0);
        if (ida <= 0) return -1;
        net_if_t *a = net_if_by_id((u32)ida);
        net_if_t *b = a ? net_if_by_id(a->peer_if_id) : NULL;
        if (!a || !b) return -1;
        s_v0 = a->id;
        s_v1 = b->id;
        int va = net_vlan_create(s_v0, 100, "vl0.100");
        int vb = net_vlan_create(s_v1, 100, "vl1.100");
        if (va <= 0 || vb <= 0) return -1;
        s_vlan0 = (u32)va;
        s_vlan1 = (u32)vb;
        net_if_set_addr(s_vlan0, 0x0A636401u, 24, 0); /* 10.99.100.1/24 */
        net_if_set_addr(s_vlan1, 0x0A636402u, 24, 0); /* 10.99.100.2/24 */
    }
    net_if_t *v0 = net_if_by_id(s_vlan0);
    net_if_t *v1 = net_if_by_id(s_vlan1);
    if (!v0 || !v1) return -1;
    u64 rx0_before = v0->rx_packets;
    u64 rx1_before = v1->rx_packets;

    /* Build ARP request: who-has 10.99.100.2 tell 10.99.100.1, sent from vlan0 */
    u8 frame[ETH_HLEN + sizeof(arp_pkt_t)];
    eth_frame_t *eth = (eth_frame_t *)frame;
    arp_pkt_t *arp = (arp_pkt_t *)(frame + ETH_HLEN);
    memset(eth->dst_mac, 0xFF, 6);
    memcpy(eth->src_mac, v0->mac_addr, 6);
    eth->ethertype = htons(ETH_TYPE_ARP);
    arp->htype = htons(1);
    arp->ptype = htons(ETH_TYPE_IP);
    arp->hlen = 6;
    arp->plen = 4;
    arp->oper = htons(1);
    memcpy(arp->sha, v0->mac_addr, 6);
    arp->spa = htonl(0x0A636401u);
    memset(arp->tha, 0, 6);
    arp->tpa = htonl(0x0A636402u);
    net_if_tx(v0, 0, frame, sizeof(frame));

    /* Send an unknown-VID tagged frame directly on the parent: must be dropped */
    u8 unknown[ETH_HLEN + VLAN_HLEN + 20];
    memset(unknown, 0, sizeof(unknown));
    memcpy(unknown, frame, 12);
    unknown[12] = (u8)(ETH_TYPE_VLAN >> 8);
    unknown[13] = (u8)(ETH_TYPE_VLAN & 0xFF);
    unknown[14] = (u8)((999u >> 8) & 0x0F);
    unknown[15] = (u8)(999u & 0xFF);
    memcpy(unknown + 16, frame + 12, 20);
    u64 drops_before = g_vlan_unknown_drops;
    net_receive_if(net_if_by_id(s_v0), unknown, sizeof(unknown));
    bool drop_ok = (g_vlan_unknown_drops == drops_before + 1u);

    u8 learned[6];
    bool arp_ok = arp_lookup(0x0A636401u, learned);
    bool rx_ok = v1->rx_packets > rx1_before && v0->rx_packets > rx0_before;
    if (out_tx) *out_tx = g_vlan_tagged_tx;
    if (out_rx) *out_rx = g_vlan_stripped_rx;
    if (out_drop) *out_drop = g_vlan_unknown_drops;
    return (arp_ok && rx_ok && drop_ok && g_vlan_tagged_tx >= 2u && g_vlan_stripped_rx >= 2u) ? 0 : -1;
}

void net_receive_if(net_if_t *nif, const void *buf, usize len) {
    if (!buf || len < ETH_HLEN) return;
    if (!nif) nif = net_if_primary();
    if (nif) {
        nif->rx_packets++;
        nif->rx_bytes += len;
        if (nif->bridge_id != 0) {
            net_if_t *br = net_if_by_id(nif->bridge_id);
            if (br && br->is_up) {
                bridge_forward_frame(br, nif->id, buf, len);
                return;
            }
        }
    }

    const eth_frame_t *eth = (const eth_frame_t *)buf;
    u16 type = ntohs(eth->ethertype);
    const u8 *payload = (const u8 *)buf + ETH_HLEN;
    usize payload_len = len - ETH_HLEN;

    if (len > 1514u) net_datapath_record_jumbo();

    /* IEEE 802.3ad LACP slow-protocol control frame */
    if (type == ETH_TYPE_LACP) {
        net_bond_handle_lacpdu(nif, payload, payload_len);
        return;
    }

    /* IEEE 802.1ad QinQ double-tag strip (0x88A8 + 0x8100) */
    if (type == ETH_TYPE_QINQ) {
        if (payload_len < 10u) {
            g_vlan_unknown_drops++;
            if (nif) nif->rx_drops++;
            return;
        }
        u16 s_vid = (u16)((((u16)payload[0] << 8) | payload[1]) & 0x0FFFu);
        u16 inner_et = (u16)(((u16)payload[2] << 8) | payload[3]);
        if (inner_et == ETH_TYPE_VLAN) {
            u16 c_vid = (u16)((((u16)payload[4] << 8) | payload[5]) & 0x0FFFu);
            u32 parent_id = nif ? nif->id : g_primary_if_id;
            net_if_t *qif = net_qinq_find(parent_id, s_vid, c_vid);
            if (!qif || len - 8u > 9216u) {
                g_vlan_unknown_drops++;
                if (nif) nif->rx_drops++;
                return;
            }
            u8 *stripped = (len - 8u <= 1600u) ? NULL : (u8 *)kmalloc(len - 8u);
            u8 sbuf[1600];
            u8 *dst = stripped ? stripped : sbuf;
            memcpy(dst, buf, 12);
            memcpy(dst + 12, payload + 6, len - ETH_HLEN - 6u);
            net_fabric_record_qinq_rx();
            net_receive_if(qif, dst, len - 8u);
            if (stripped) kfree(stripped);
            return;
        }
    }

    /* Phase 9 t2: 802.1Q tag strip + VLAN sub-interface dispatch */
    if (type == ETH_TYPE_VLAN) {
        if (payload_len < VLAN_HLEN + 2u) {
            g_vlan_unknown_drops++;
            if (nif) nif->rx_drops++;
            return;
        }
        u16 tci = (u16)(((u16)payload[0] << 8) | payload[1]);
        u16 vid = tci & 0x0FFFu;
        u32 parent_id = nif ? nif->id : g_primary_if_id;
        net_if_t *vif = net_vlan_find(parent_id, vid);
        if (!vif || len - VLAN_HLEN > 1600u) {
            g_vlan_unknown_drops++;
            if (nif) nif->rx_drops++;
            return;
        }
        u8 stripped[1600];
        memcpy(stripped, buf, 12);
        /* inner ethertype + payload move down by 4 bytes */
        memcpy(stripped + 12, payload + 2, len - ETH_HLEN - 2u);
        g_vlan_stripped_rx++;
        net_receive_if(vif, stripped, len - VLAN_HLEN);
        return;
    }

    if (type == ETH_TYPE_ARP) {
        arp_handle_if(nif, payload, payload_len);
    } else if (type == ETH_TYPE_IP) {
        if (payload_len >= sizeof(ip_hdr_t))
            ip_receive_if(nif, (const ip_hdr_t *)payload, payload_len);
    } else if (type == ETH_TYPE_IPV6) {
        ipv6_receive_if(nif, payload, payload_len);
    }
}

void net_receive(const void *buf, usize len) {
    net_receive_if(net_if_primary(), buf, len);
}

void net_init(void) {
    kprintf_color(0xFF00DDFF, "[NET] Initializing Network Protocol Stack...\n");
    memset(g_ifaces, 0, sizeof(g_ifaces));
    memset(g_routes, 0, sizeof(g_routes));
    memset(g_netns, 0, sizeof(g_netns));
    memset(g_fdb, 0, sizeof(g_fdb));
    memset(g_napis, 0, sizeof(g_napis));
    g_next_if_id = 1;
    g_next_ns_id = 1;
    g_napi_count = 0;

    /* Namespace 0 = default host netns */
    g_netns[0].active = true;
    g_netns[0].id = 0;
    strncpy(g_netns[0].name, "default", sizeof(g_netns[0].name) - 1);

    /* Register loopback interface `lo` (127.0.0.1/8) */
    net_if_t lo_tmpl;
    memset(&lo_tmpl, 0, sizeof(lo_tmpl));
    strncpy(lo_tmpl.name, "lo", sizeof(lo_tmpl.name) - 1);
    lo_tmpl.kind = NET_IF_LOOPBACK;
    lo_tmpl.is_up = true;
    lo_tmpl.ns_id = 0;
    lo_tmpl.ip_addr = 0x7F000001u; /* 127.0.0.1 */
    lo_tmpl.netmask = 0xFF000000u; /* /8 */
    lo_tmpl.mtu = 65535;
    lo_tmpl.send_fn = loopback_send_fn;
    lo_tmpl.link_up_fn = loopback_link_up_fn;
    int lo_id = net_if_register(&lo_tmpl);
    g_loopback_if_id = (lo_id > 0) ? (u32)lo_id : 0u;
    if (g_loopback_if_id) {
        net_route_add(0, 0x7F000000u, 8, 0, g_loopback_if_id, 1);
    }

    net_mbuf_init();
    net_fabric_init();
    net_arp_init();
    net_ip_init();
    net_tcp_init();
    net_udp_init();
    wireguard_init();
    net_icmp_init();
    net_dhcp_init();
    net_dns_init();
    net_ipv6_init();
    net_http_init();
    net_tls_init();

    /* Bind a NIC. The stack itself never calls a driver by name again — every
     * later packet goes through g_net_iface / net_if_t hooks. */
    bool bound = false;
    for (u32 i = 0; i < (u32)(sizeof(g_nics) / sizeof(g_nics[0])); i++) {
        if (g_nics[i].init()) {
            kprintf_color(0xFF00FF88, "[NET] nic bound: %s\n", g_nics[i].name);
            g_bound_nic = g_nics[i].name;
            bound = true;
            break;
        }
    }
    if (!bound)
        kprintf_color(0xFFFF3333, "[NET] no NIC bound; the stack is up but has no wire\n");

    net_if_t eth0_tmpl;
    memset(&eth0_tmpl, 0, sizeof(eth0_tmpl));
    strncpy(eth0_tmpl.name, "eth0", sizeof(eth0_tmpl.name) - 1);
    eth0_tmpl.kind = NET_IF_NIC;
    eth0_tmpl.is_up = g_net_iface.is_up;
    eth0_tmpl.dhcp_done = g_net_iface.dhcp_done;
    eth0_tmpl.ns_id = 0;
    memcpy(eth0_tmpl.mac_addr, g_net_iface.mac_addr, 6);
    eth0_tmpl.ip_addr = g_net_iface.ip_addr;
    eth0_tmpl.netmask = g_net_iface.netmask;
    eth0_tmpl.gateway = g_net_iface.gateway;
    eth0_tmpl.dns_server = g_net_iface.dns_server;
    eth0_tmpl.mtu = 1500;
    if (virtio_net_is_ready()) {
        u16 qp = virtio_net_queue_pairs();
        eth0_tmpl.rx_queues = qp ? qp : 1;
        eth0_tmpl.tx_queues = qp ? qp : 1;
    } else if (igb_is_ready()) {
        u16 qp = igb_queue_pairs();
        eth0_tmpl.rx_queues = qp ? qp : 1;
        eth0_tmpl.tx_queues = qp ? qp : 1;
    } else if (ixgbe_is_ready()) {
        u16 qp = ixgbe_queue_pairs();
        eth0_tmpl.rx_queues = qp ? qp : 1;
        eth0_tmpl.tx_queues = qp ? qp : 1;
    }
    eth0_tmpl.send_fn = primary_bridge_send_fn;
    eth0_tmpl.poll_fn = primary_bridge_poll_fn;
    eth0_tmpl.link_up_fn = primary_bridge_link_fn;
    eth0_tmpl.stats_fn = primary_bridge_stats_fn;
    int pid = net_if_register(&eth0_tmpl);
    g_primary_if_id = (pid > 0) ? (u32)pid : 0u;

    /* Register net in YamGraph */
    yam_node_id_t net_node = yamgraph_node_create(YAM_NODE_NAMESPACE, "net", NULL);
    yamgraph_edge_link(0, net_node, YAM_EDGE_OWNS, YAM_PERM_ALL);

    /* Launch interrupt-driven NAPI/RPS kernel worker */
    (void)sched_spawn("knet_napi", knet_napi_task, NULL, 1u);
}

void net_poll(void) {
    net_napi_poll_all();
    net_rps_drain_all(NET_NAPI_BUDGET);
    wireguard_poll();
    if (g_net_iface.poll) g_net_iface.poll();
}

void net_coop_yield(u32 spin_iter) {
    if (spin_iter > 64u && (spin_iter & 0x3FFu) == 0x3FFu) {
        task_sleep_ms(10);
    } else if ((spin_iter & 0x1Fu) == 0) {
        sched_yield();
    }
    __asm__ volatile("pause");
}
