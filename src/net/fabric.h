/* ============================================================================
 * YamKernel — L2/L3 Carrier Fabric: VRF, LACP Bonding, RSTP, QinQ, PBR, ECMP
 * ============================================================================ */
#ifndef _NET_FABRIC_H
#define _NET_FABRIC_H

#include <nexus/types.h>

#define ETH_TYPE_SLOW_PROTO    0x8809u  /* IEEE 802.3ad LACP / Slow Protocols */
#define LACP_SUBTYPE           0x01u

#define NET_MAX_VRFS           32u
#define NET_MAX_BONDS          8u
#define NET_BOND_MAX_SLAVES    4u
#define NET_MAX_PBR_RULES      64u
#define NET_MAX_ECMP_GROUPS    32u
#define NET_ECMP_MAX_PATHS     8u
#define NET_MAX_RSTP_PORTS     32u

/* Bond modes */
#define NET_BOND_MODE_ACTIVE_BACKUP  0u
#define NET_BOND_MODE_LACP_8023AD    1u

/* LACP actor/partner state bits (IEEE 802.1AX) */
#define LACP_ST_ACTIVE         (1u << 0)
#define LACP_ST_SHORT_TIMEOUT  (1u << 1)
#define LACP_ST_AGGREGATION    (1u << 2)
#define LACP_ST_SYNC           (1u << 3)
#define LACP_ST_COLLECTING     (1u << 4)
#define LACP_ST_DISTRIBUTING   (1u << 5)

/* RSTP port states (IEEE 802.1w) */
#define RSTP_STATE_DISCARDING  0u
#define RSTP_STATE_LEARNING    1u
#define RSTP_STATE_FORWARDING  2u

/* Real IEEE 802.3ad LACPDU wire format (110 bytes payload after 14B Ethernet) */
typedef struct __attribute__((packed)) {
    u8  subtype;         /* 0x01 */
    u8  version;         /* 0x01 */
    u8  actor_tlv;       /* 0x01 */
    u8  actor_len;       /* 0x14 (20) */
    u16 actor_sys_prio;
    u8  actor_sys_mac[6];
    u16 actor_key;
    u16 actor_port_prio;
    u16 actor_port;
    u8  actor_state;
    u8  actor_rsv[3];
    u8  partner_tlv;     /* 0x02 */
    u8  partner_len;     /* 0x14 (20) */
    u16 partner_sys_prio;
    u8  partner_sys_mac[6];
    u16 partner_key;
    u16 partner_port_prio;
    u16 partner_port;
    u8  partner_state;
    u8  partner_rsv[3];
    u8  collector_tlv;   /* 0x03 */
    u8  collector_len;   /* 0x10 (16) */
    u16 collector_max_delay;
    u8  collector_rsv[12];
    u8  terminator_tlv;  /* 0x00 */
    u8  terminator_len;  /* 0x00 */
    u8  reserved[50];
} lacpdu_t;

/* Real IEEE 802.1w RSTP BPDU wire format */
typedef struct __attribute__((packed)) {
    u16 protocol_id;     /* 0x0000 */
    u8  version;         /* 0x02 (RSTP) */
    u8  bpdu_type;       /* 0x02 (RST) */
    u8  flags;
    u8  root_id[8];      /* prio(2) + mac(6) */
    u32 root_path_cost;
    u8  bridge_id[8];    /* prio(2) + mac(6) */
    u16 port_id;
    u16 msg_age;
    u16 max_age;
    u16 hello_time;
    u16 fwd_delay;
    u8  version1_len;    /* 0x00 */
} rstp_bpdu_t;

typedef struct {
    u64 cross_vrf_drops;
    u64 lacp_tx;
    u64 lacp_rx;
    u64 bond_failovers;
    u64 rstp_bpdu_tx;
    u64 rstp_bpdu_rx;
    u64 qinq_tx;
    u64 qinq_rx;
    u64 pbr_hits;
    u64 ecmp_hits;
    u32 vrf_count;
    u32 bond_count;
    u32 pbr_count;
    u32 ecmp_count;
} net_fabric_stats_t;

struct net_if;

void net_fabric_init(void);

/* VRF isolation */
int  net_vrf_create(const char *name);
int  net_vrf_find(const char *name);
int  net_if_set_vrf(u32 if_id, u32 vrf_id);
u32  net_if_get_vrf(u32 if_id);
void net_fabric_record_vrf_drop(void);

/* LACP / Active-Backup Bonding */
int  net_bond_create(const char *name, u32 mode, u32 vrf_id, u32 ip, u8 prefix);
int  net_bond_add_slave(u32 bond_if_id, u32 slave_if_id);
int  net_bond_set_slave_link(u32 bond_if_id, u32 slave_if_id, bool up);
void net_bond_handle_lacpdu(struct net_if *nif, const void *payload, usize len);
u32  net_bond_active_slaves(u32 bond_if_id);

/* RSTP (IEEE 802.1w) bridge port state & BPDU */
void net_rstp_init_bridge(u32 br_id, const u8 mac[6], u16 prio);
void net_rstp_add_port(u32 br_id, u32 port_if_id, u32 path_cost);
void net_rstp_handle_bpdu(u32 br_id, u32 port_if_id, const rstp_bpdu_t *bpdu);
u8   net_rstp_port_state(u32 br_id, u32 port_if_id);
int  net_rstp_build_bpdu(u32 br_id, u32 port_if_id, rstp_bpdu_t *out);

/* 802.1ad QinQ double-tagged VLAN */
int  net_vlan_create_qinq(u32 parent_if_id, u16 s_vid, u16 c_vid, const char *name_override);
struct net_if *net_qinq_find(u32 parent_if_id, u16 s_vid, u16 c_vid);
void net_fabric_record_qinq_tx(void);
void net_fabric_record_qinq_rx(void);

/* Policy-Based Routing (PBR) */
int  net_pbr_add(u32 vrf_id, u32 src, u32 src_mask, u32 dst, u32 dst_mask,
                 u8 proto, u16 dst_port, u8 dscp, u32 target_vrf, u32 nexthop, u32 out_if_id);
bool net_pbr_lookup(u32 vrf_id, u32 src, u32 dst, u8 proto, u16 dst_port, u8 dscp,
                    u32 *out_vrf, struct net_if **out_if, u32 *out_nexthop);

/* L3/L4 ECMP Multipath */
int  net_ecmp_add(u32 vrf_id, u32 dst, u8 prefix_len, u32 nexthop, u32 if_id);
bool net_ecmp_lookup(u32 vrf_id, u32 dst, u32 hash, struct net_if **out_if, u32 *out_nexthop);

/* Telemetry & comprehensive self-test */
void net_fabric_get_stats(net_fabric_stats_t *out);
int  net_fabric_selftest(u64 *out_mask, u64 *out_lacp, u64 *out_vrf_drops,
                         u64 *out_failovers, u64 *out_ecmp_spread);

#endif /* _NET_FABRIC_H */
