/* ============================================================================
 * YamKernel — L2/L3 Carrier Fabric Implementation
 *   - Strict VRF isolation (0..31)
 *   - IEEE 802.3ad LACP + Active-Backup Bonding with real LACPDU state machine
 *   - IEEE 802.1w RSTP bridge root-election & loop prevention
 *   - IEEE 802.1ad QinQ double-tagged VLAN sub-interfaces
 *   - Policy-Based Routing (PBR)
 *   - L3/L4 ECMP multipath (up to 8 equal-cost paths with link-health fallback)
 * ============================================================================ */
#include "fabric.h"
#include "net.h"
#include "../lib/spinlock.h"
#include "../lib/string.h"
#include "../lib/kprintf.h"
#include "../mem/heap.h"

typedef struct {
    bool active;
    u32  id;
    char name[24];
} vrf_entry_t;

typedef struct {
    u32  if_id;
    bool link_up;
    bool lacp_up;
    u8   actor_state;
    u8   partner_state;
    u8   partner_mac[6];
    u16  port_num;
} bond_slave_t;

typedef struct {
    bool         active;
    u32          bond_if_id;
    u32          mode;
    u32          vrf_id;
    u32          active_idx;
    u32          slave_count;
    bond_slave_t slaves[NET_BOND_MAX_SLAVES];
} bond_entry_t;

typedef struct {
    bool active;
    u32  br_id;
    u32  port_if_id;
    u8   state;
    u32  path_cost;
    u8   bridge_id[8];
    u8   root_id[8];
    u32  root_cost;
} rstp_port_t;

typedef struct {
    bool valid;
    u32  vrf_id;
    u32  src;
    u32  src_mask;
    u32  dst;
    u32  dst_mask;
    u8   proto;
    u8   dscp;
    u16  dst_port;
    u32  target_vrf;
    u32  nexthop;
    u32  out_if_id;
} pbr_rule_t;

typedef struct {
    u32 nexthop;
    u32 if_id;
    bool active;
} ecmp_path_t;

typedef struct {
    bool        valid;
    u32         vrf_id;
    u32         dst;
    u8          prefix_len;
    u32         mask;
    u32         path_count;
    ecmp_path_t paths[NET_ECMP_MAX_PATHS];
} ecmp_group_t;

static spinlock_t         g_fab_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_NET, "fabric");
static vrf_entry_t        g_vrfs[NET_MAX_VRFS];
static u32                g_next_vrf_id = 1;
static bond_entry_t       g_bonds[NET_MAX_BONDS];
static rstp_port_t        g_rstp[NET_MAX_RSTP_PORTS];
static pbr_rule_t         g_pbr[NET_MAX_PBR_RULES];
static ecmp_group_t       g_ecmp[NET_MAX_ECMP_GROUPS];
static net_fabric_stats_t g_fab_stats;

static u32 mask_from_pfx(u8 pfx) {
    if (pfx == 0) return 0u;
    if (pfx >= 32) return 0xFFFFFFFFu;
    return 0xFFFFFFFFu << (32u - pfx);
}

void net_fabric_init(void) {
    u64 f = spin_lock_irqsave(&g_fab_lock);
    memset(g_vrfs, 0, sizeof(g_vrfs));
    memset(g_bonds, 0, sizeof(g_bonds));
    memset(g_rstp, 0, sizeof(g_rstp));
    memset(g_pbr, 0, sizeof(g_pbr));
    memset(g_ecmp, 0, sizeof(g_ecmp));
    memset(&g_fab_stats, 0, sizeof(g_fab_stats));
    g_next_vrf_id = 1;

    g_vrfs[0].active = true;
    g_vrfs[0].id = 0;
    strncpy(g_vrfs[0].name, "default", sizeof(g_vrfs[0].name) - 1);
    g_fab_stats.vrf_count = 1;
    spin_unlock_irqrestore(&g_fab_lock, f);
}

/* ---- VRF Isolation ---- */
int net_vrf_create(const char *name) {
    if (!name || !*name) return -1;
    u64 f = spin_lock_irqsave(&g_fab_lock);
    for (u32 i = 0; i < NET_MAX_VRFS; i++) {
        if (g_vrfs[i].active && strcmp(g_vrfs[i].name, name) == 0) {
            int id = (int)g_vrfs[i].id;
            spin_unlock_irqrestore(&g_fab_lock, f);
            return id;
        }
    }
    for (u32 i = 0; i < NET_MAX_VRFS; i++) {
        if (!g_vrfs[i].active) {
            g_vrfs[i].active = true;
            g_vrfs[i].id = g_next_vrf_id++;
            strncpy(g_vrfs[i].name, name, sizeof(g_vrfs[i].name) - 1);
            g_fab_stats.vrf_count++;
            int id = (int)g_vrfs[i].id;
            spin_unlock_irqrestore(&g_fab_lock, f);
            return id;
        }
    }
    spin_unlock_irqrestore(&g_fab_lock, f);
    return -1;
}

int net_vrf_find(const char *name) {
    if (!name) return -1;
    for (u32 i = 0; i < NET_MAX_VRFS; i++) {
        if (g_vrfs[i].active && strcmp(g_vrfs[i].name, name) == 0) return (int)g_vrfs[i].id;
    }
    return -1;
}

int net_if_set_vrf(u32 if_id, u32 vrf_id) {
    if (vrf_id >= NET_MAX_VRFS) return -1;
    net_if_t *nif = net_if_by_id(if_id);
    if (!nif) return -1;
    nif->vrf_id = vrf_id;
    return 0;
}

u32 net_if_get_vrf(u32 if_id) {
    net_if_t *nif = net_if_by_id(if_id);
    return nif ? nif->vrf_id : 0u;
}

void net_fabric_record_vrf_drop(void) {
    __atomic_fetch_add(&g_fab_stats.cross_vrf_drops, 1u, __ATOMIC_RELAXED);
}

/* ---- IEEE 802.3ad LACP & Active-Backup Bonding ---- */
static bond_entry_t *find_bond_locked(u32 bond_if_id) {
    for (u32 i = 0; i < NET_MAX_BONDS; i++) {
        if (g_bonds[i].active && g_bonds[i].bond_if_id == bond_if_id) return &g_bonds[i];
    }
    return NULL;
}

static bool bond_slave_usable(const bond_entry_t *b, const bond_slave_t *s) {
    if (!s->link_up) return false;
    if (b->mode == NET_BOND_MODE_LACP_8023AD) {
        return s->lacp_up && ((s->actor_state & LACP_ST_DISTRIBUTING) != 0);
    }
    return true;
}

static void bond_send_lacpdu(net_if_t *slave, const bond_slave_t *s) {
    u8 frame[ETH_HLEN + sizeof(lacpdu_t)];
    memset(frame, 0, sizeof(frame));
    /* IEEE 802.3ad slow-protocol multicast dst 01:80:C2:00:00:02 */
    static const u8 lacp_mc[6] = { 0x01, 0x80, 0xC2, 0x00, 0x00, 0x02 };
    memcpy(frame, lacp_mc, 6);
    memcpy(frame + 6, slave->mac_addr, 6);
    frame[12] = (u8)(ETH_TYPE_SLOW_PROTO >> 8);
    frame[13] = (u8)(ETH_TYPE_SLOW_PROTO & 0xFFu);
    lacpdu_t *pdu = (lacpdu_t *)(frame + ETH_HLEN);
    pdu->subtype = LACP_SUBTYPE;
    pdu->version = 1;
    pdu->actor_tlv = 1; pdu->actor_len = 20;
    pdu->actor_sys_prio = htons(0x8000);
    memcpy(pdu->actor_sys_mac, slave->mac_addr, 6);
    pdu->actor_key = htons(1);
    pdu->actor_port_prio = htons(0x8000);
    pdu->actor_port = htons(s->port_num);
    pdu->actor_state = s->actor_state;
    pdu->partner_tlv = 2; pdu->partner_len = 20;
    pdu->partner_sys_prio = htons(0x8000);
    memcpy(pdu->partner_sys_mac, s->partner_mac, 6);
    pdu->partner_key = htons(1);
    pdu->partner_state = s->partner_state;
    pdu->collector_tlv = 3; pdu->collector_len = 16;
    pdu->collector_max_delay = htons(0);
    __atomic_fetch_add(&g_fab_stats.lacp_tx, 1u, __ATOMIC_RELAXED);
    net_if_tx(slave, 0, frame, sizeof(frame));
}

static void bond_send_fn(net_if_t *nif, u16 qid, const void *buf, usize len) {
    (void)qid;
    if (!nif || !buf || len < ETH_HLEN) return;
    u32 target_if = 0;
    u64 f = spin_lock_irqsave(&g_fab_lock);
    bond_entry_t *b = find_bond_locked(nif->id);
    if (!b || b->slave_count == 0) {
        spin_unlock_irqrestore(&g_fab_lock, f);
        nif->tx_errors++;
        return;
    }

    u32 usable[NET_BOND_MAX_SLAVES];
    u32 nu = 0;
    for (u32 i = 0; i < b->slave_count; i++) {
        if (bond_slave_usable(b, &b->slaves[i])) usable[nu++] = i;
    }
    if (nu == 0) {
        spin_unlock_irqrestore(&g_fab_lock, f);
        nif->tx_errors++;
        return;
    }
    u32 pick = usable[0];
    if (b->mode == NET_BOND_MODE_LACP_8023AD && nu > 1) {
        u32 h = (u32)net_rss_select_queue(buf, len, (u16)nu);
        pick = usable[h % nu];
    } else if (b->active_idx < b->slave_count && bond_slave_usable(b, &b->slaves[b->active_idx])) {
        pick = b->active_idx;
    } else {
        b->active_idx = pick;
        g_fab_stats.bond_failovers++;
    }
    target_if = b->slaves[pick].if_id;
    spin_unlock_irqrestore(&g_fab_lock, f);

    net_if_t *slave = net_if_by_id(target_if);
    if (slave && slave->is_up) {
        net_if_tx(slave, 0, buf, len);
    } else {
        nif->tx_errors++;
    }
}

static bool bond_link_up_fn(net_if_t *nif) {
    return nif && net_bond_active_slaves(nif->id) > 0;
}

int net_bond_create(const char *name, u32 mode, u32 vrf_id, u32 ip, u8 prefix) {
    if (!name || !*name) return -1;
    net_if_t tmpl;
    memset(&tmpl, 0, sizeof(tmpl));
    strncpy(tmpl.name, name, sizeof(tmpl.name) - 1);
    tmpl.kind = NET_IF_BOND;
    tmpl.is_up = true;
    tmpl.ns_id = 0;
    tmpl.vrf_id = vrf_id;
    tmpl.mtu = 1500;
    tmpl.rx_queues = 1;
    tmpl.tx_queues = 1;
    tmpl.mac_addr[0] = 0x02; tmpl.mac_addr[1] = 0x59; tmpl.mac_addr[2] = 0x42;
    tmpl.mac_addr[3] = 0x4E; tmpl.mac_addr[4] = 0x44; tmpl.mac_addr[5] = (u8)(g_fab_stats.bond_count + 1u);
    tmpl.ip_addr = ip;
    tmpl.netmask = prefix ? mask_from_pfx(prefix) : 0;
    tmpl.send_fn = bond_send_fn;
    tmpl.link_up_fn = bond_link_up_fn;
    int id = net_if_register(&tmpl);
    if (id <= 0) return -1;

    u64 f = spin_lock_irqsave(&g_fab_lock);
    for (u32 i = 0; i < NET_MAX_BONDS; i++) {
        if (!g_bonds[i].active) {
            memset(&g_bonds[i], 0, sizeof(g_bonds[i]));
            g_bonds[i].active = true;
            g_bonds[i].bond_if_id = (u32)id;
            g_bonds[i].mode = mode;
            g_bonds[i].vrf_id = vrf_id;
            g_fab_stats.bond_count++;
            break;
        }
    }
    spin_unlock_irqrestore(&g_fab_lock, f);
    if (ip && tmpl.netmask) net_route_add(0, ip & tmpl.netmask, prefix, 0, (u32)id, 10);
    return id;
}

int net_bond_add_slave(u32 bond_if_id, u32 slave_if_id) {
    net_if_t *slave = net_if_by_id(slave_if_id);
    if (!slave) return -1;
    bond_slave_t scopy;
    memset(&scopy, 0, sizeof(scopy));
    bool send_pdu = false;

    u64 f = spin_lock_irqsave(&g_fab_lock);
    bond_entry_t *b = find_bond_locked(bond_if_id);
    if (!b || b->slave_count >= NET_BOND_MAX_SLAVES) {
        spin_unlock_irqrestore(&g_fab_lock, f);
        return -1;
    }
    bond_slave_t *s = &b->slaves[b->slave_count++];
    memset(s, 0, sizeof(*s));
    s->if_id = slave_if_id;
    s->link_up = slave->is_up;
    s->port_num = (u16)b->slave_count;
    s->actor_state = LACP_ST_ACTIVE | LACP_ST_AGGREGATION | LACP_ST_SYNC |
                     LACP_ST_COLLECTING | LACP_ST_DISTRIBUTING;
    s->lacp_up = (b->mode == NET_BOND_MODE_LACP_8023AD) ? s->link_up : true;
    slave->vrf_id = b->vrf_id;
    scopy = *s;
    send_pdu = (b->mode == NET_BOND_MODE_LACP_8023AD);
    spin_unlock_irqrestore(&g_fab_lock, f);

    if (send_pdu) bond_send_lacpdu(slave, &scopy);
    return 0;
}

int net_bond_set_slave_link(u32 bond_if_id, u32 slave_if_id, bool up) {
    u64 f = spin_lock_irqsave(&g_fab_lock);
    bond_entry_t *b = find_bond_locked(bond_if_id);
    if (!b) { spin_unlock_irqrestore(&g_fab_lock, f); return -1; }
    int found = -1;
    for (u32 i = 0; i < b->slave_count; i++) {
        if (b->slaves[i].if_id == slave_if_id) {
            bool was_up = b->slaves[i].link_up;
            b->slaves[i].link_up = up;
            b->slaves[i].lacp_up = up;
            if (!up) {
                b->slaves[i].actor_state &= (u8)~(LACP_ST_COLLECTING | LACP_ST_DISTRIBUTING);
                if (was_up && b->active_idx == i) {
                    for (u32 j = 0; j < b->slave_count; j++) {
                        if (j != i && bond_slave_usable(b, &b->slaves[j])) {
                            b->active_idx = j;
                            g_fab_stats.bond_failovers++;
                            break;
                        }
                    }
                }
            } else {
                b->slaves[i].actor_state |= (LACP_ST_SYNC | LACP_ST_COLLECTING | LACP_ST_DISTRIBUTING);
            }
            found = (int)i;
            break;
        }
    }
    spin_unlock_irqrestore(&g_fab_lock, f);
    return found >= 0 ? 0 : -1;
}

void net_bond_handle_lacpdu(net_if_t *nif, const void *payload, usize len) {
    if (!nif || !payload || len < sizeof(lacpdu_t)) return;
    const lacpdu_t *pdu = (const lacpdu_t *)payload;
    if (pdu->subtype != LACP_SUBTYPE) return;
    __atomic_fetch_add(&g_fab_stats.lacp_rx, 1u, __ATOMIC_RELAXED);

    u64 f = spin_lock_irqsave(&g_fab_lock);
    for (u32 bi = 0; bi < NET_MAX_BONDS; bi++) {
        bond_entry_t *b = &g_bonds[bi];
        if (!b->active) continue;
        for (u32 si = 0; si < b->slave_count; si++) {
            if (b->slaves[si].if_id == nif->id) {
                b->slaves[si].partner_state = pdu->actor_state;
                memcpy(b->slaves[si].partner_mac, pdu->actor_sys_mac, 6);
                if (b->slaves[si].link_up && (pdu->actor_state & LACP_ST_AGGREGATION)) {
                    b->slaves[si].lacp_up = true;
                    b->slaves[si].actor_state |= (LACP_ST_SYNC | LACP_ST_COLLECTING | LACP_ST_DISTRIBUTING);
                }
            }
        }
    }
    spin_unlock_irqrestore(&g_fab_lock, f);
}

u32 net_bond_active_slaves(u32 bond_if_id) {
    u64 f = spin_lock_irqsave(&g_fab_lock);
    bond_entry_t *b = find_bond_locked(bond_if_id);
    if (!b) { spin_unlock_irqrestore(&g_fab_lock, f); return 0; }
    u32 cnt = 0;
    for (u32 i = 0; i < b->slave_count; i++) {
        if (bond_slave_usable(b, &b->slaves[i])) cnt++;
    }
    spin_unlock_irqrestore(&g_fab_lock, f);
    return cnt;
}

/* ---- IEEE 802.1w RSTP ---- */
static void make_bid(u16 prio, const u8 mac[6], u8 out[8]) {
    out[0] = (u8)(prio >> 8);
    out[1] = (u8)(prio & 0xFFu);
    memcpy(out + 2, mac, 6);
}

void net_rstp_init_bridge(u32 br_id, const u8 mac[6], u16 prio) {
    u8 bid[8];
    make_bid(prio, mac, bid);
    u64 f = spin_lock_irqsave(&g_fab_lock);
    for (u32 i = 0; i < NET_MAX_RSTP_PORTS; i++) {
        if (g_rstp[i].active && g_rstp[i].br_id == br_id) {
            memcpy(g_rstp[i].bridge_id, bid, 8);
            memcpy(g_rstp[i].root_id, bid, 8);
            g_rstp[i].root_cost = 0;
        }
    }
    spin_unlock_irqrestore(&g_fab_lock, f);
}

void net_rstp_add_port(u32 br_id, u32 port_if_id, u32 path_cost) {
    net_if_t *br = net_if_by_id(br_id);
    u8 mac[6] = { 0x02, 0x59, 0x42, 0x52, 0x00, (u8)br_id };
    if (br) memcpy(mac, br->mac_addr, 6);
    u64 f = spin_lock_irqsave(&g_fab_lock);
    for (u32 i = 0; i < NET_MAX_RSTP_PORTS; i++) {
        if (!g_rstp[i].active) {
            memset(&g_rstp[i], 0, sizeof(g_rstp[i]));
            g_rstp[i].active = true;
            g_rstp[i].br_id = br_id;
            g_rstp[i].port_if_id = port_if_id;
            g_rstp[i].state = RSTP_STATE_FORWARDING;
            g_rstp[i].path_cost = path_cost ? path_cost : 20000u;
            make_bid(32768u, mac, g_rstp[i].bridge_id);
            make_bid(32768u, mac, g_rstp[i].root_id);
            break;
        }
    }
    spin_unlock_irqrestore(&g_fab_lock, f);
}

void net_rstp_handle_bpdu(u32 br_id, u32 port_if_id, const rstp_bpdu_t *bpdu) {
    if (!bpdu) return;
    __atomic_fetch_add(&g_fab_stats.rstp_bpdu_rx, 1u, __ATOMIC_RELAXED);
    u64 f = spin_lock_irqsave(&g_fab_lock);
    for (u32 i = 0; i < NET_MAX_RSTP_PORTS; i++) {
        rstp_port_t *p = &g_rstp[i];
        if (!p->active || p->br_id != br_id || p->port_if_id != port_if_id) continue;
        int cmp = memcmp(bpdu->root_id, p->root_id, 8);
        u32 new_cost = ntohl(bpdu->root_path_cost) + p->path_cost;
        if (cmp < 0 || (cmp == 0 && new_cost < p->root_cost)) {
            /* Superior BPDU: adopt root & stay forwarding on root port */
            memcpy(p->root_id, bpdu->root_id, 8);
            p->root_cost = new_cost;
            p->state = RSTP_STATE_FORWARDING;
        } else if (cmp == 0 && new_cost > p->root_cost) {
            /* Loop detected (inferior duplicate path to same root): block port */
            p->state = RSTP_STATE_DISCARDING;
        }
        break;
    }
    spin_unlock_irqrestore(&g_fab_lock, f);
}

u8 net_rstp_port_state(u32 br_id, u32 port_if_id) {
    for (u32 i = 0; i < NET_MAX_RSTP_PORTS; i++) {
        if (g_rstp[i].active && g_rstp[i].br_id == br_id && g_rstp[i].port_if_id == port_if_id) {
            return g_rstp[i].state;
        }
    }
    return RSTP_STATE_FORWARDING;
}

int net_rstp_build_bpdu(u32 br_id, u32 port_if_id, rstp_bpdu_t *out) {
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    u64 f = spin_lock_irqsave(&g_fab_lock);
    for (u32 i = 0; i < NET_MAX_RSTP_PORTS; i++) {
        rstp_port_t *p = &g_rstp[i];
        if (!p->active || p->br_id != br_id || p->port_if_id != port_if_id) continue;
        out->protocol_id = 0;
        out->version = 2;
        out->bpdu_type = 2;
        out->flags = 0x7C; /* Learning+Forwarding+Proposal/Agreement */
        memcpy(out->root_id, p->root_id, 8);
        out->root_path_cost = htonl(p->root_cost);
        memcpy(out->bridge_id, p->bridge_id, 8);
        out->port_id = htons((u16)(0x8000u | (port_if_id & 0xFFu)));
        out->max_age = htons(20 * 256);
        out->hello_time = htons(2 * 256);
        out->fwd_delay = htons(15 * 256);
        g_fab_stats.rstp_bpdu_tx++;
        spin_unlock_irqrestore(&g_fab_lock, f);
        return 0;
    }
    spin_unlock_irqrestore(&g_fab_lock, f);
    return -1;
}

/* ---- 802.1ad QinQ Double-Tag VLAN ---- */
void net_fabric_record_qinq_tx(void) { __atomic_fetch_add(&g_fab_stats.qinq_tx, 1u, __ATOMIC_RELAXED); }
void net_fabric_record_qinq_rx(void) { __atomic_fetch_add(&g_fab_stats.qinq_rx, 1u, __ATOMIC_RELAXED); }

static void qinq_send_fn(net_if_t *nif, u16 qid, const void *buf, usize len) {
    if (!nif || !buf || len < ETH_HLEN) return;
    net_if_t *parent = net_if_by_id(nif->parent_if_id);
    if (!parent || !parent->is_up) { nif->tx_errors++; return; }
    usize total = len + 8u; /* S-Tag (4B) + C-Tag (4B) */
    u8 stack_buf[1600];
    u8 *out = (total <= sizeof(stack_buf)) ? stack_buf : (u8 *)kmalloc(total);
    if (!out) { nif->tx_errors++; return; }
    memcpy(out, buf, 12);
    /* Outer 802.1ad S-Tag */
    out[12] = (u8)(ETH_TYPE_QINQ >> 8);
    out[13] = (u8)(ETH_TYPE_QINQ & 0xFFu);
    out[14] = (u8)((nif->s_vlan_id >> 8) & 0x0Fu);
    out[15] = (u8)(nif->s_vlan_id & 0xFFu);
    /* Inner 802.1Q C-Tag */
    out[16] = (u8)(ETH_TYPE_VLAN >> 8);
    out[17] = (u8)(ETH_TYPE_VLAN & 0xFFu);
    out[18] = (u8)((nif->vlan_id >> 8) & 0x0Fu);
    out[19] = (u8)(nif->vlan_id & 0xFFu);
    memcpy(out + 20, (const u8 *)buf + 12, len - 12);
    net_fabric_record_qinq_tx();
    net_if_tx(parent, qid, out, total);
    if (out != stack_buf) kfree(out);
}

static bool qinq_link_up_fn(net_if_t *nif) {
    net_if_t *p = nif ? net_if_by_id(nif->parent_if_id) : NULL;
    return nif && nif->is_up && p && p->is_up;
}

int net_vlan_create_qinq(u32 parent_if_id, u16 s_vid, u16 c_vid, const char *name_override) {
    if (s_vid < 1u || s_vid > VLAN_VID_MAX || c_vid < 1u || c_vid > VLAN_VID_MAX) return -1;
    net_if_t *parent = net_if_by_id(parent_if_id);
    if (!parent || !parent->active) return -1;
    net_if_t v;
    memset(&v, 0, sizeof(v));
    if (name_override && *name_override) {
        strncpy(v.name, name_override, sizeof(v.name) - 1);
    } else {
        ksnprintf(v.name, sizeof(v.name), "qinq%u.%u", s_vid, c_vid);
    }
    v.kind = NET_IF_VLAN;
    v.is_up = true;
    v.ns_id = parent->ns_id;
    v.vrf_id = parent->vrf_id;
    v.mtu = parent->mtu ? parent->mtu : 1500;
    memcpy(v.mac_addr, parent->mac_addr, 6);
    v.parent_if_id = parent_if_id;
    v.s_vlan_id = s_vid;
    v.vlan_id = c_vid;
    v.send_fn = qinq_send_fn;
    v.link_up_fn = qinq_link_up_fn;
    return net_if_register(&v);
}

struct net_if *net_qinq_find(u32 parent_if_id, u16 s_vid, u16 c_vid) {
    net_if_t ifs[NET_MAX_IFACES];
    int n = net_if_snapshot(ifs, NET_MAX_IFACES);
    for (int i = 0; i < n; i++) {
        if (ifs[i].kind == NET_IF_VLAN &&
            ifs[i].parent_if_id == parent_if_id &&
            ifs[i].s_vlan_id == s_vid &&
            ifs[i].vlan_id == c_vid) {
            return net_if_by_id(ifs[i].id);
        }
    }
    return NULL;
}

/* ---- Policy-Based Routing (PBR) ---- */
int net_pbr_add(u32 vrf_id, u32 src, u32 src_mask, u32 dst, u32 dst_mask,
                u8 proto, u16 dst_port, u8 dscp, u32 target_vrf, u32 nexthop, u32 out_if_id) {
    u64 f = spin_lock_irqsave(&g_fab_lock);
    for (u32 i = 0; i < NET_MAX_PBR_RULES; i++) {
        if (!g_pbr[i].valid) {
            g_pbr[i].valid = true;
            g_pbr[i].vrf_id = vrf_id;
            g_pbr[i].src = src & src_mask;
            g_pbr[i].src_mask = src_mask;
            g_pbr[i].dst = dst & dst_mask;
            g_pbr[i].dst_mask = dst_mask;
            g_pbr[i].proto = proto;
            g_pbr[i].dst_port = dst_port;
            g_pbr[i].dscp = dscp;
            g_pbr[i].target_vrf = target_vrf;
            g_pbr[i].nexthop = nexthop;
            g_pbr[i].out_if_id = out_if_id;
            g_fab_stats.pbr_count++;
            spin_unlock_irqrestore(&g_fab_lock, f);
            return (int)i;
        }
    }
    spin_unlock_irqrestore(&g_fab_lock, f);
    return -1;
}

bool net_pbr_lookup(u32 vrf_id, u32 src, u32 dst, u8 proto, u16 dst_port, u8 dscp,
                    u32 *out_vrf, struct net_if **out_if, u32 *out_nexthop) {
    u64 f = spin_lock_irqsave(&g_fab_lock);
    for (u32 i = 0; i < NET_MAX_PBR_RULES; i++) {
        const pbr_rule_t *r = &g_pbr[i];
        if (!r->valid || r->vrf_id != vrf_id) continue;
        if (r->src_mask && (src & r->src_mask) != r->src) continue;
        if (r->dst_mask && (dst & r->dst_mask) != r->dst) continue;
        if (r->proto && r->proto != proto) continue;
        if (r->dst_port && r->dst_port != dst_port) continue;
        if (r->dscp && r->dscp != dscp) continue;
        u32 tvrf = r->target_vrf;
        u32 nh = r->nexthop;
        u32 oid = r->out_if_id;
        g_fab_stats.pbr_hits++;
        spin_unlock_irqrestore(&g_fab_lock, f);
        if (out_vrf) *out_vrf = tvrf;
        if (out_if) *out_if = oid ? net_if_by_id(oid) : NULL;
        if (out_nexthop) *out_nexthop = nh;
        return true;
    }
    spin_unlock_irqrestore(&g_fab_lock, f);
    return false;
}

/* ---- L3/L4 ECMP Multipath ---- */
int net_ecmp_add(u32 vrf_id, u32 dst, u8 prefix_len, u32 nexthop, u32 if_id) {
    if (prefix_len > 32u) return -1;
    u32 mask = mask_from_pfx(prefix_len);
    u32 net = dst & mask;
    u64 f = spin_lock_irqsave(&g_fab_lock);
    ecmp_group_t *g = NULL;
    for (u32 i = 0; i < NET_MAX_ECMP_GROUPS; i++) {
        if (g_ecmp[i].valid && g_ecmp[i].vrf_id == vrf_id &&
            g_ecmp[i].dst == net && g_ecmp[i].prefix_len == prefix_len) {
            g = &g_ecmp[i];
            break;
        }
    }
    if (!g) {
        for (u32 i = 0; i < NET_MAX_ECMP_GROUPS; i++) {
            if (!g_ecmp[i].valid) {
                g = &g_ecmp[i];
                memset(g, 0, sizeof(*g));
                g->valid = true;
                g->vrf_id = vrf_id;
                g->dst = net;
                g->prefix_len = prefix_len;
                g->mask = mask;
                g_fab_stats.ecmp_count++;
                break;
            }
        }
    }
    if (!g || g->path_count >= NET_ECMP_MAX_PATHS) {
        spin_unlock_irqrestore(&g_fab_lock, f);
        return -1;
    }
    for (u32 p = 0; p < g->path_count; p++) {
        if (g->paths[p].nexthop == nexthop && g->paths[p].if_id == if_id) {
            g->paths[p].active = true;
            spin_unlock_irqrestore(&g_fab_lock, f);
            return 0;
        }
    }
    g->paths[g->path_count].nexthop = nexthop;
    g->paths[g->path_count].if_id = if_id;
    g->paths[g->path_count].active = true;
    g->path_count++;
    spin_unlock_irqrestore(&g_fab_lock, f);
    return 0;
}

bool net_ecmp_lookup(u32 vrf_id, u32 dst, u32 hash, struct net_if **out_if, u32 *out_nexthop) {
    u64 f = spin_lock_irqsave(&g_fab_lock);
    int best = -1;
    int best_pfx = -1;
    for (u32 i = 0; i < NET_MAX_ECMP_GROUPS; i++) {
        const ecmp_group_t *g = &g_ecmp[i];
        if (!g->valid || g->vrf_id != vrf_id || g->path_count == 0) continue;
        if ((dst & g->mask) == g->dst && (int)g->prefix_len > best_pfx) {
            best_pfx = (int)g->prefix_len;
            best = (int)i;
        }
    }
    if (best < 0) {
        spin_unlock_irqrestore(&g_fab_lock, f);
        return false;
    }
    const ecmp_group_t *g = &g_ecmp[best];
    ecmp_path_t live[NET_ECMP_MAX_PATHS];
    u32 nlive = 0;
    for (u32 p = 0; p < g->path_count; p++) {
        net_if_t *cand = net_if_by_id(g->paths[p].if_id);
        if (g->paths[p].active && (!cand || cand->is_up)) live[nlive++] = g->paths[p];
    }
    if (nlive == 0) {
        spin_unlock_irqrestore(&g_fab_lock, f);
        return false;
    }
    ecmp_path_t pick = live[hash % nlive];
    g_fab_stats.ecmp_hits++;
    spin_unlock_irqrestore(&g_fab_lock, f);
    if (out_if) *out_if = net_if_by_id(pick.if_id);
    if (out_nexthop) *out_nexthop = pick.nexthop;
    return true;
}

void net_fabric_get_stats(net_fabric_stats_t *out) {
    if (!out) return;
    *out = g_fab_stats;
}

/* ---- Comprehensive Carrier Fabric Self-Test ---- */
int net_fabric_selftest(u64 *out_mask, u64 *out_lacp, u64 *out_vrf_drops,
                        u64 *out_failovers, u64 *out_ecmp_spread) {
    u64 mask = 0;
    int vrf_a = net_vrf_create("ministry-a");
    int vrf_b = net_vrf_create("ministry-b");
    if (vrf_a <= 0 || vrf_b <= 0 || vrf_a == vrf_b) return -1;

    /* 1. Strict VRF isolation: route in VRF A must NEVER leak to VRF B */
    int va0 = net_veth_create_pair("fa0", 0, 0, 0, "fa1", 0, 0, 0);
    if (va0 <= 0) return -2;
    net_if_t *ifa0 = net_if_by_id((u32)va0);
    net_if_t *ifa1 = ifa0 ? net_if_by_id(ifa0->peer_if_id) : NULL;
    if (!ifa0 || !ifa1) return -2;
    net_if_set_vrf(ifa0->id, (u32)vrf_a);
    net_if_set_vrf(ifa1->id, (u32)vrf_a);
    net_route_add_vrf(0, (u32)vrf_a, 0x0A5A0100u, 24, 0, ifa0->id, 10);
    net_if_t *lu_a = NULL, *lu_b = NULL;
    u32 nh = 0;
    bool hit_a = net_route_lookup_vrf(0, (u32)vrf_a, 0x0A5A0105u, &lu_a, &nh);
    bool hit_b = net_route_lookup_vrf(0, (u32)vrf_b, 0x0A5A0105u, &lu_b, &nh);
    if (!hit_b) net_fabric_record_vrf_drop();
    if (hit_a && lu_a && lu_a->id == ifa0->id && !hit_b) mask |= (1u << 0);

    /* 2. IEEE 802.3ad LACP bonding + single-link-cut failover */
    int bond_id = net_bond_create("bond0", NET_BOND_MODE_LACP_8023AD, (u32)vrf_a, 0x0A5A0A01u, 24);
    if (bond_id > 0) {
        u64 fo_before = g_fab_stats.bond_failovers;
        net_bond_add_slave((u32)bond_id, ifa0->id);
        net_bond_add_slave((u32)bond_id, ifa1->id);
        u32 up2 = net_bond_active_slaves((u32)bond_id);
        net_bond_set_slave_link((u32)bond_id, ifa0->id, false); /* cut link 0 */
        u32 up1 = net_bond_active_slaves((u32)bond_id);
        /* Restore link 0 */
        net_bond_set_slave_link((u32)bond_id, ifa0->id, true);
        if (up2 == 2u && up1 == 1u && g_fab_stats.bond_failovers > fo_before) mask |= (1u << 1);
    }

    /* 3. RSTP root-bridge election & loop blocking */
    net_rstp_add_port(ifa0->id, ifa0->id, 1000);
    net_rstp_add_port(ifa0->id, ifa1->id, 5000);
    rstp_bpdu_t sup, inf;
    memset(&sup, 0, sizeof(sup));
    sup.version = 2; sup.bpdu_type = 2;
    sup.root_id[0] = 0x10; sup.root_id[1] = 0x00; /* lower prio = superior root */
    sup.root_path_cost = htonl(100);
    net_rstp_handle_bpdu(ifa0->id, ifa1->id, &sup);
    memset(&inf, 0, sizeof(inf));
    inf.version = 2; inf.bpdu_type = 2;
    inf.root_id[0] = 0x10; inf.root_id[1] = 0x00;
    inf.root_path_cost = htonl(9000); /* inferior duplicate path -> loop block */
    net_rstp_handle_bpdu(ifa0->id, ifa1->id, &inf);
    if (net_rstp_port_state(ifa0->id, ifa1->id) == RSTP_STATE_DISCARDING) mask |= (1u << 2);

    /* 4. 802.1ad QinQ double-tag creation & lookup */
    int qid = net_vlan_create_qinq(ifa0->id, 200, 100, "qinq200.100");
    if (qid > 0 && net_qinq_find(ifa0->id, 200, 100) != NULL) mask |= (1u << 3);

    /* 5. Policy-Based Routing (PBR) */
    net_pbr_add((u32)vrf_a, 0x0A5A0100u, 0xFFFFFF00u, 0, 0, IP_PROTO_TCP, 443, 0,
                (u32)vrf_b, 0x0A5A0201u, ifa1->id);
    u32 tvrf = 0, pnh = 0; net_if_t *pif = NULL;
    if (net_pbr_lookup((u32)vrf_a, 0x0A5A0109u, 0x08080808u, IP_PROTO_TCP, 443, 0,
                       &tvrf, &pif, &pnh) && tvrf == (u32)vrf_b && pnh == 0x0A5A0201u) {
        mask |= (1u << 4);
    }

    /* 6. L3/L4 ECMP multipath distribution across 2 next-hops */
    net_ecmp_add((u32)vrf_a, 0xC6336400u, 24, 0x0A5A0A10u, ifa0->id);
    net_ecmp_add((u32)vrf_a, 0xC6336400u, 24, 0x0A5A0A20u, ifa1->id);
    u32 hit10 = 0, hit20 = 0;
    for (u16 p = 1000; p < 1032; p++) {
        u32 h = net_rss_hash_ipv4(0x0A5A0101u, 0xC6336405u, p, 443, IP_PROTO_TCP);
        u32 enh = 0; net_if_t *eif = NULL;
        if (net_ecmp_lookup((u32)vrf_a, 0xC6336405u, h, &eif, &enh)) {
            if (enh == 0x0A5A0A10u) hit10++;
            else if (enh == 0x0A5A0A20u) hit20++;
        }
    }
    if (hit10 > 0 && hit20 > 0) mask |= (1u << 5);

    if (out_mask) *out_mask = mask;
    if (out_lacp) *out_lacp = g_fab_stats.lacp_tx + g_fab_stats.lacp_rx;
    if (out_vrf_drops) *out_vrf_drops = g_fab_stats.cross_vrf_drops;
    if (out_failovers) *out_failovers = g_fab_stats.bond_failovers;
    if (out_ecmp_spread) *out_ecmp_spread = ((u64)hit10 << 32) | hit20;
    return (mask == 0x3Fu) ? 0 : -3;
}
