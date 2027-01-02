/* ============================================================================
 * YamKernel — Network Stack Header (Full)
 * ============================================================================ */
#ifndef _NET_NET_H
#define _NET_NET_H

#include <nexus/types.h>
#include "net_socket.h"

/* ---- MAC / Ethernet ---- */
#define ETH_HLEN        14
#define ETH_ALEN         6
#define ETH_TYPE_IP   0x0800
#define ETH_TYPE_ARP  0x0806
#define ETH_TYPE_IPV6 0x86DD
#define ETH_TYPE_VLAN 0x8100   /* IEEE 802.1Q Customer VLAN tag */
#define ETH_TYPE_QINQ 0x88A8   /* IEEE 802.1ad Service VLAN tag */
#define ETH_TYPE_LACP 0x8809   /* IEEE 802.3ad Slow Protocols / LACP */
#define VLAN_HLEN     4u
#define VLAN_VID_MAX  4094u
#define VLAN_VID_NONE 0xFFFFu  /* "not a VLAN interface" / wildcard in rules */

/* ---- IP Protocol Numbers ---- */
#define IP_PROTO_ICMP    1
#define IP_PROTO_TCP     6
#define IP_PROTO_UDP    17

/* ---- Network Interface ---- */

/* Driver-agnostic hardware counters. Both drivers can fill every field, so the
 * console reports numbers without knowing which card produced them. Errors are
 * drops the driver itself accounted for (ring full, oversize, no descriptor). */
typedef struct {
    u64 rx_packets;
    u64 rx_bytes;
    u64 rx_errors;
    u64 tx_packets;
    u64 tx_errors;
} net_hw_stats_t;

typedef struct {
    u8  mac_addr[6];
    u32 ip_addr;     /* Host byte order: 192.168.1.1 */
    u32 netmask;
    u32 gateway;
    u32 dns_server;
    bool is_up;
    bool dhcp_done;
    /* Filled in by whichever driver bound. The stack never names a NIC: it
     * calls through these, so e1000, virtio-net, ena, gvnic are interchangeable. */
    const char *name;                       /* "e1000", "virtio-net", "ena", "gvnic" */
    void (*send)(const void *buf, usize len);
    void (*poll)(void);
    bool (*link_up)(void);
    /* Optional introspection. A driver that has nothing to report leaves these
     * NULL and every caller must check first — a missing hook is not an error,
     * it just means "this card has no such register". */
    void (*stats)(net_hw_stats_t *out);
    u32  (*status_word)(void);              /* raw register, driver-defined */
} net_interface_t;

/* Global default interface (synchronized with primary NIC net_if_t) */
extern net_interface_t g_net_iface;

/* ---- Multi-Interface, NetNS, Bridge, Veth, LPM Routing, NAPI & RSS ---- */
#define NET_MAX_IFACES   16
#define NET_MAX_ROUTES   64
#define NET_MAX_NETNS    16
#define NET_MAX_FDB      64
#define NET_NAPI_BUDGET  64

typedef enum {
    NET_IF_LOOPBACK = 0,
    NET_IF_NIC      = 1,
    NET_IF_BRIDGE   = 2,
    NET_IF_VETH     = 3,
    NET_IF_VLAN     = 4,
    NET_IF_WIREGUARD = 5,
    NET_IF_BOND     = 6,
} net_if_kind_t;

struct net_if;

typedef struct net_if {
    u32  id;
    char name[16];
    u8   kind;
    bool active;
    bool is_up;
    bool dhcp_done;
    u32  ns_id;
    u32  vrf_id;
    u8   mac_addr[6];
    u32  ip_addr;
    u32  netmask;
    u32  gateway;
    u32  dns_server;
    u16  mtu;
    u16  rx_queues;
    u16  tx_queues;
    u32  bridge_id;     /* 0 if not enslaved, else bridge net_if_t.id */
    u32  peer_if_id;    /* 0 if not veth, else peer net_if_t.id */
    u32  parent_if_id;  /* VLAN parent net_if_t.id (0 if none) */
    u16  vlan_id;       /* VLAN VID (1..4094) or VLAN_VID_NONE */
    u16  s_vlan_id;     /* 802.1ad outer S-VLAN VID (0 if single-tag) */
    u16  vlan_pcp;      /* 802.1p priority (0..7) */
    u64  rx_packets;
    u64  rx_bytes;
    u64  rx_errors;
    u64  tx_packets;
    u64  tx_bytes;
    u64  tx_errors;
    u64  rx_drops;
    void *priv;
    void (*send_fn)(struct net_if *nif, u16 qid, const void *buf, usize len);
    void (*poll_fn)(struct net_if *nif);
    bool (*link_up_fn)(struct net_if *nif);
    void (*stats_fn)(struct net_if *nif, net_hw_stats_t *out);
} net_if_t;

typedef struct {
    bool valid;
    u32  ns_id;
    u32  vrf_id;
    u32  dst;
    u8   prefix_len;
    u32  mask;
    u32  gateway;
    u32  if_id;
    u32  metric;
} net_route_t;

typedef struct net_napi {
    bool          active;
    volatile bool scheduled;
    u16           queue_id;
    u16           budget;
    u8            msi_vector;
    u32           cpu_id;
    const char   *name;
    void         *dev;
    int         (*poll_fn)(struct net_napi *n, int budget);
    void        (*arm_fn)(struct net_napi *n, bool enable);
    u64           irq_count;
    u64           poll_count;
    u64           rx_packets;
    u64           budget_exhausted;
} net_napi_t;

/* ---- Ethernet Frame ---- */
typedef struct __attribute__((packed)) {
    u8  dst_mac[6];
    u8  src_mac[6];
    u16 ethertype;  /* big-endian */
    u8  payload[];
} eth_frame_t;

/* ---- IPv4 Header ---- */
typedef struct __attribute__((packed)) {
    u8  ihl_ver;    /* version(4) | IHL(4) */
    u8  dscp_ecn;
    u16 total_len;
    u16 id;
    u16 flags_frag;
    u8  ttl;
    u8  protocol;
    u16 checksum;
    u32 src_ip;
    u32 dst_ip;
} ip_hdr_t;

/* ---- ICMP Header ---- */
typedef struct __attribute__((packed)) {
    u8  type;
    u8  code;
    u16 checksum;
    u16 id;
    u16 seq;
} icmp_hdr_t;

/* ---- UDP Header ---- */
typedef struct __attribute__((packed)) {
    u16 src_port;
    u16 dst_port;
    u16 length;
    u16 checksum;
} udp_hdr_t;

/* ---- TCP Header ---- */
typedef struct __attribute__((packed)) {
    u16 src_port;
    u16 dst_port;
    u32 seq;
    u32 ack;
    u8  data_offset; /* high 4 bits = offset in 32-bit words */
    u8  flags;
    u16 window;
    u16 checksum;
    u16 urgent;
} tcp_hdr_t;

/* TCP flags */
#define TCP_FIN 0x01
#define TCP_SYN 0x02
#define TCP_RST 0x04
#define TCP_PSH 0x08
#define TCP_ACK 0x10
#define TCP_URG 0x20

/* ---- ARP Packet ---- */
typedef struct __attribute__((packed)) {
    u16 htype;   /* 1 = Ethernet */
    u16 ptype;   /* 0x0800 = IPv4 */
    u8  hlen;    /* 6 */
    u8  plen;    /* 4 */
    u16 oper;    /* 1=request, 2=reply */
    u8  sha[6];  /* sender hardware addr */
    u32 spa;     /* sender protocol addr */
    u8  tha[6];  /* target hardware addr */
    u32 tpa;     /* target protocol addr */
} arp_pkt_t;

/* ---- Checksum ---- */
u16 net_checksum(const void *data, usize len);
u16 tcp_checksum(u32 src_ip, u32 dst_ip, const tcp_hdr_t *hdr, usize len);
u16 udp_checksum(u32 src_ip, u32 dst_ip, const udp_hdr_t *hdr, usize len);

/* ---- Init functions ---- */
void net_init(void);
void net_poll(void);
void net_coop_yield(u32 spin_iter);
void net_arp_init(void);
void net_ip_init(void);
void net_tcp_init(void);
void net_udp_init(void);
void net_icmp_init(void);
void net_dhcp_init(void);
void net_dns_init(void);
void net_http_init(void);
void net_tls_init(void);
void net_tls_psa_late_init(void);

/* ---- Packet receive dispatch (called by driver on RX) ---- */
void net_receive(const void *buf, usize len);
void net_receive_if(net_if_t *nif, const void *buf, usize len);

/* ---- Multi-Interface / NetNS / LPM Routing / Bridge / Veth ---- */
void net_sync_primary_iface(void);
int  net_if_register(const net_if_t *tmpl);
net_if_t *net_if_primary(void);
net_if_t *net_if_loopback(void);
net_if_t *net_if_by_id(u32 id);
net_if_t *net_if_by_name(const char *name);
net_if_t *net_if_by_ip(u32 ns_id, u32 ip);
int  net_if_snapshot(net_if_t *out, int max);
int  net_if_set_addr(u32 if_id, u32 ip, u8 prefix, u32 gw);
int  net_if_set_ns(u32 if_id, u32 ns_id);
int  net_if_set_mtu(u32 if_id, u16 mtu);

int  net_ns_create(const char *name);
int  net_ns_find(const char *name);
u32  net_current_ns(void);
const char *net_ns_name(u32 ns_id);

int  net_route_add(u32 ns_id, u32 dst, u8 prefix_len, u32 gateway, u32 if_id, u32 metric);
int  net_route_add_vrf(u32 ns_id, u32 vrf_id, u32 dst, u8 prefix_len, u32 gateway, u32 if_id, u32 metric);
int  net_route_del(u32 ns_id, u32 dst, u8 prefix_len);
bool net_route_lookup(u32 ns_id, u32 dst_ip, net_if_t **out_if, u32 *out_nexthop);
bool net_route_lookup_vrf(u32 ns_id, u32 vrf_id, u32 dst_ip, net_if_t **out_if, u32 *out_nexthop);
int  net_route_snapshot(u32 ns_id, net_route_t *out, int max);

int  net_bridge_create(const char *name, u32 ns_id, u32 ip, u8 prefix);
int  net_bridge_add_port(u32 br_id, u32 port_if_id);
int  net_veth_create_pair(const char *name_a, u32 ns_a, u32 ip_a, u8 pfx_a,
                          const char *name_b, u32 ns_b, u32 ip_b, u8 pfx_b);
void net_if_tx(net_if_t *nif, u16 qid, const void *buf, usize len);

/* ---- WireGuard-compatible tunnel interfaces (wg0) ---- */
void wireguard_init(void);
void wireguard_poll(void);

/* ---- IEEE 802.1Q VLAN virtual interfaces ---- */
int  net_vlan_create(u32 parent_if_id, u16 vid, const char *name_override);
int  net_vlan_delete(u32 if_id);
int  net_vlan_snapshot(net_if_t *out, int max);
void net_vlan_get_stats(u64 *tagged_tx, u64 *stripped_rx, u64 *unknown_drops);
int  net_vlan_selftest(u64 *out_tx, u64 *out_rx, u64 *out_drop);

/* ---- NAPI & Toeplitz RSS ---- */
u32  net_rss_hash_ipv4(u32 src_ip, u32 dst_ip, u16 src_port, u16 dst_port, u8 proto);
u16  net_rss_select_queue(const void *eth_frame, usize len, u16 num_queues);
void net_napi_init(net_napi_t *n, const char *name, u16 queue_id, u16 budget,
                   int (*poll_fn)(net_napi_t *, int budget),
                   void (*arm_fn)(net_napi_t *, bool enable), void *dev);
void net_napi_register(net_napi_t *n);
void net_napi_schedule(net_napi_t *n);
int  net_napi_poll_all(void);
int  net_napi_stats(net_napi_t *out, int max);

/* ---- NIC Hardware Compatibility List probe ---- */
typedef struct {
    char name[16];
    char devices[48];
    u16  vendor;
    u32  speed_mbps;
    u16  max_queues;
    u16  bound;
    u16  link_up;
    u16  rx_queues;
    u16  tx_queues;
    u16  support;      /* 0 = datapath, 1 = identify baseline */
    u8   mac[6];
} net_hcl_info_t;
int  net_hcl_count(void);
int  net_hcl_get(u32 idx, net_hcl_info_t *out);
const char *net_bound_driver(void);

/* ---- ARP API ---- */
bool arp_lookup(u32 ip, u8 mac_out[6]);
void arp_send_request(u32 target_ip);
void arp_send_request_if(net_if_t *nif, u32 target_ip);
void arp_handle(const void *buf, usize len);
void arp_handle_if(net_if_t *nif, const void *buf, usize len);

/* ---- IP API ---- */
#define NET_FILTER_DIR_IN  0
#define NET_FILTER_DIR_OUT 1
#define NET_FILTER_DIR_FWD 2
#define NET_FILTER_ACCEPT  0
#define NET_FILTER_DROP    1
typedef int (*net_filter_hook_t)(net_if_t *nif, int dir, ip_hdr_t *ip, usize ip_len);
typedef int (*net_filter_hook6_t)(net_if_t *nif, int dir, void *ip6_hdr, usize ip_len);
void net_set_filter_hook(net_filter_hook_t fn);
void net_set_filter_hook6(net_filter_hook6_t fn);
net_filter_hook_t net_get_filter_hook(void);
net_filter_hook6_t net_get_filter_hook6(void);

void ip_send(u32 dst_ip, u8 proto, const void *payload, usize payload_len);
void ip_send_ex(u32 ns_id, u32 src_ip, u32 dst_ip, u8 proto, const void *payload, usize payload_len);
void ip_receive(const ip_hdr_t *hdr, usize total_len);
void ip_receive_if(net_if_t *nif, const ip_hdr_t *hdr, usize total_len);
bool net_is_local_ip(u32 ns_id, u32 ip);

/* ---- ICMP API ---- */
void icmp_handle(const ip_hdr_t *ip, const icmp_hdr_t *icmp, usize len);
void icmp_handle_if(net_if_t *nif, const ip_hdr_t *ip, const icmp_hdr_t *icmp, usize len);
int  icmp_ping(u32 dst_ip, u16 seq, u32 timeout_ms);

/* ---- UDP API ---- */
typedef void (*udp_callback_t)(u32 src_ip, u16 src_port, const void *data, usize len);
int  udp_socket(void);
int  udp_bind(int fd, u16 port);
int  udp_sendto(int fd, const void *data, usize len, u32 dst_ip, u16 dst_port);
int  udp_recvfrom(int fd, void *buf, usize max_len, u32 *src_ip_out, u16 *src_port_out, bool nonblock);
int  udp_available(int fd);
int  udp_close(int fd);
void udp_set_nonblock(int fd, bool nonblock);
bool udp_is_nonblock(int fd);
void udp_register_callback(u16 port, udp_callback_t cb);
void udp_unregister_callback(u16 port, udp_callback_t cb);
u16  udp_local_port(int fd);
int  udp_set_bufsize(int fd, bool is_tx, u32 bytes);
int  udp_set_pacing_bps(int fd, u64 bps);
int  udp_recv_batch(int fd, void *bufs_flat, usize slot_stride, usize max_slots,
                    u32 *src_ips, u16 *src_ports, usize *lens_out);
void udp_get_stats(int fd, u64 *rx_pkts, u64 *rx_drops, u64 *tx_pkts, u64 *tx_paced);
void udp_receive(const ip_hdr_t *ip, const udp_hdr_t *udp, const void *data, usize len);

/* IPv6 (AF_INET6) UDP sockets */
int  udp_socket_v6(void);
int  udp_set_v6(int fd);
int  udp_bind_v6(int fd, const u8 addr[16], u16 port);
int  udp_sendto_v6(int fd, const void *data, usize len, const u8 dst[16], u16 dst_port);
int  udp_recvfrom_v6(int fd, void *buf, usize max_len, u8 src_out[16],
                     u16 *src_port_out, bool nonblock);
bool udp_is_v6(int fd);

/* ---- TCP API ---- */
int  tcp_socket(void);
int  tcp_socket_nonblock(void);
void tcp_set_nonblock(int fd, bool nonblock);
bool tcp_is_nonblock(int fd);
void tcp_set_reuseport(int fd, bool enable);
void tcp_set_reuseaddr(int fd, bool enable);
void tcp_set_nodelay(int fd, bool enable);
int  tcp_set_bufsize(int fd, bool is_send, u32 bytes);
void tcp_set_rcv_timeout(int fd, u64 timeout_ms);
int  tcp_get_peer(int fd, u32 *ip_out, u16 *port_out);
int  tcp_get_local(int fd, u32 *ip_out, u16 *port_out);
int  tcp_bind(int fd, u32 local_ip, u16 port);
int  tcp_connect(int fd, u32 dst_ip, u16 dst_port);
int  tcp_listen(int fd, u16 port);
int  tcp_accept(int fd);
int  tcp_send(int fd, const void *data, usize len);
int  tcp_recv(int fd, void *buf, usize max_len);
int  tcp_recv_peek(int fd, void *buf, usize max_len);
i64  tcp_splice_one_way(int src_fd, int dst_fd, usize max_bytes, u32 flags);
void net_splice_get_stats(u64 *calls, u64 *bytes, u64 *fin_prop, u64 *eagain);
int  tcp_available(int fd);
int  tcp_poll_events(int fd);
int  tcp_shutdown(int fd, int how);
/* True once the peer has closed its half of the connection (or the socket is
 * gone). Lets a caller distinguish "nothing to read yet" from "EOF". */
bool tcp_peer_closed(int fd);
int  tcp_close(int fd);
void tcp_timer_tick(void);
void tcp_receive(const ip_hdr_t *ip, const tcp_hdr_t *tcp, const void *data, usize data_len);

/* IPv6 (AF_INET6) TCP sockets */
int  tcp_socket_v6(void);
int  tcp_set_v6(int fd);
bool tcp_is_v6(int fd);
int  tcp_bind_v6(int fd, const u8 addr[16], u16 port);
int  tcp_connect_v6(int fd, const u8 dst[16], u16 dst_port);
int  tcp_get_peer_v6(int fd, u8 ip_out[16], u16 *port_out);
int  tcp_get_local_v6(int fd, u8 ip_out[16], u16 *port_out);
int  tcp_listen_v6(int fd, u16 port);
/* Returns the IPv6 address the stack would use to reach dst on the route's iface. */
void ipv6_pick_src(u32 ns_id, const u8 dst[16], u8 src_out[16], u32 *out_if_id);

/* TCP telemetry & tuning */
typedef struct {
    u64 active_sockets;
    u64 max_sockets;
    u64 established_sockets;
    u64 listen_sockets;
    u64 syncookies_sent;
    u64 syncookies_verified;
    u64 syn_drops;
    u64 sack_retransmits;
    u64 cubic_adjusts;
    u64 reuseport_dispatches;
    u64 rst_sent;
    u64 bbr_adjusts;
    u64 cc_switches;
} tcp_stats_t;
void tcp_get_stats(tcp_stats_t *out);
void tcp_set_syncookies_force(bool force);
bool tcp_get_syncookies_force(void);
void tcp_register_notify_hook(void (*fn)(int tcp_fd, u32 events));

/* pluggable TCP congestion control + integer BBRv2 pacing */
typedef struct {
    u8   cc_id;         /* TCP_CC_CUBIC / TCP_CC_BBR2 */
    u8   cc_mode;       /* BBR mode: 0 startup, 1 drain, 2 probe_bw, 3 probe_rtt */
    u8   cc_state;      /* socket state */
    u8   reserved;
    u32  cwnd;
    u32  ssthresh;
    u32  pacing_rate;   /* bytes/sec (0 = unpaced) */
    u32  btl_bw;        /* estimated bottleneck bandwidth, bytes/sec */
    u32  min_rtt_ms;
    u32  srtt_ms;
    u32  pacing_gain;   /* x1000 */
    u32  cwnd_gain;     /* x1000 */
    u64  cc_adjusts;
} tcp_cc_info_t;

int  tcp_set_congestion(int fd, const char *name);
int  tcp_get_congestion(int fd, char *name, usize cap);
int  tcp_set_default_congestion(const char *name);
const char *tcp_default_congestion_name(void);
int  tcp_default_congestion_id(void);
int  tcp_get_cc_info(int fd, tcp_cc_info_t *out);
int  tcp_cc_selftest(u64 *out_cwnd, u64 *out_pacing, u64 *out_btl_bw, u64 *out_mode);

/* ---- DHCP API ---- */
void dhcp_start(void);
void dhcp_receive(u32 src_ip, u16 src_port, const void *data, usize len);

/* ---- DNS API ---- */
int dns_resolve(const char *hostname, u32 *ip_out);

/* ---- HTTP API ---- */
int http_get(const char *host, const char *path, char *out, usize out_cap, usize *out_len);

/* HTTPS (TLS) fetch — mbed TLS client over kernel TCP; embedded Web PKI roots + VERIFY_REQUIRED */
int https_get(const char *host, const char *path, char *out, usize out_cap, usize *out_len);

/* ---- TLS ----
 * No separate TLS "service" surface: the client is https_get() above and the
 * server is tls_server.h. PSA bring-up is the only init hook. */

/* ---- Socket introspection (netstat) ----
 * Snapshots the live TCP socket table and the UDP listener set. Both fill at
 * most `max` entries and return how many were written. */
typedef struct {
    u8   proto;        /* IP_PROTO_TCP / IP_PROTO_UDP */
    u8   state;        /* sock_state_t for TCP, 0 for UDP */
    u32  local_ip;
    u16  local_port;
    u32  remote_ip;
    u16  remote_port;
    bool listening;
    usize rx_queued;   /* bytes waiting in the receive buffer */
} net_sock_info_t;

int net_tcp_snapshot(net_sock_info_t *out, int max);
int net_udp_snapshot(net_sock_info_t *out, int max);
const char *net_sock_state_name(u8 state);
/* Interface helpers shared by the console commands. */
u8   net_prefix_from_mask(u32 mask);
u32  net_mask_from_prefix(u8 prefix);
const char *net_proto_name(u8 proto);

/* corpus fuzz entry points (bounds-checked parsers, no state leak). */
int tcp_fuzz_options(const u8 *pkt, usize len);
int dns_fuzz_packet(const void *data, usize len);
int dhcp_fuzz_packet(const void *data, usize len);

#endif
