/* ============================================================================
 * YamKernel — Dual-Stack IPv6, ICMPv6/NDP/SLAAC/DHCPv6 (Phase 9 t1)
 * ============================================================================ */
#ifndef _NET_IPV6_H
#define _NET_IPV6_H

#include "net.h"

#define IPV6_HLEN            40u
#define IPV6_ADDR_LEN        16u
#define IPV6_NEXT_HOPOPT     0u
#define IPV6_NEXT_TCP        6u
#define IPV6_NEXT_UDP        17u
#define IPV6_NEXT_ICMPV6     58u
#define IPV6_NEXT_NONE       59u

#define IPV6_MAX_IF_ADDRS    4
#define IPV6_MAX_NEIGHBORS   64
#define IPV6_MAX_ROUTES      32

/* ICMPv6 message types */
#define ICMPV6_ECHO_REQUEST   128u
#define ICMPV6_ECHO_REPLY     129u
#define ICMPV6_RS             133u
#define ICMPV6_RA             134u
#define ICMPV6_NS             135u
#define ICMPV6_NA             136u
#define ICMPV6_REDIRECT       137u

typedef struct __attribute__((packed)) {
    u32 vtf;          /* version(4) | traffic class(8) | flow label(20) */
    u16 payload_len;
    u8  next_header;
    u8  hop_limit;
    u8  src[16];
    u8  dst[16];
} ipv6_hdr_t;

typedef struct __attribute__((packed)) {
    u8  type;
    u8  code;
    u16 checksum;
    u8  body[4];
} icmpv6_hdr_t;

typedef struct __attribute__((packed)) {
    u16 src_port;
    u16 dst_port;
    u16 length;
    u16 checksum;
} udp6_hdr_t;

/* ---- Address helpers (ipv6.c) ---- */
bool ipv6_addr_parse(const char *s, u8 out[16]);
void ipv6_addr_format(const u8 a[16], char *buf, usize cap);
bool ipv6_addr_equal(const u8 a[16], const u8 b[16]);
bool ipv6_addr_is_unspecified(const u8 a[16]);
bool ipv6_addr_is_loopback(const u8 a[16]);
bool ipv6_addr_is_multicast(const u8 a[16]);
bool ipv6_addr_is_link_local(const u8 a[16]);
void ipv6_addr_prefix_mask(const u8 a[16], u8 prefix_len, u8 out[16]);
bool ipv6_addr_prefix_match(const u8 a[16], const u8 b[16], u8 prefix_len);
void ipv6_addr_make_eui64(const u8 mac[6], const u8 prefix[16], u8 prefix_len, u8 out[16]);
void ipv6_addr_solicited_node(const u8 target[16], u8 out[16]);
void ipv6_addr_multicast_mac(const u8 addr[16], u8 mac[6]);
u16  ipv6_checksum(const u8 src[16], const u8 dst[16], u8 next,
                   const void *data, usize len);

/* ---- Interface addresses / routes ---- */
int  ipv6_if_add_addr(u32 if_id, const u8 addr[16], u8 prefix_len, bool slaac);
int  ipv6_if_get_addr(u32 if_id, u8 addr[16], u8 *prefix_len);
int  ipv6_if_del_addr(u32 if_id, const u8 addr[16]);
bool ipv6_is_local_addr(u32 ns_id, const u8 addr[16]);
int  ipv6_route_add_default(u32 ns_id, const u8 gw[16], u32 if_id);
int  ipv6_route_snapshot(u8 out_addrs[][16], u8 *out_prefix, u32 *out_if, int max);

/* ---- Transport / stack ---- */
void net_ipv6_init(void);
void ipv6_send(u32 ns_id, const u8 src[16], const u8 dst[16], u8 next,
               const void *payload, usize len);
void ipv6_receive_if(net_if_t *nif, const void *buf, usize len);
int  ipv6_ping(const u8 dst[16], u16 seq, u32 timeout_ms);
int  ipv6_ndp_resolve(net_if_t *nif, const u8 dst[16], u8 mac_out[6]);
int  ipv6_ndp_count(void);
void ipv6_ndp_flush(void);
int  ipv6_dhcpv6_start(u32 if_id);
void ipv6_dhcpv6_input(const u8 src[16], u16 src_port, const void *data, usize len);
int  ipv6_dhcpv6_state(void);
int  ipv6_selftest(u64 *out_mask, u64 *out_slaac_ok, u64 *out_dhcp_ok, u64 *out_dns_ok);

/* ---- UDPv6 / TCPv6 receive entry points (called from ipv6.c) ---- */
void udp_receive_v6(const u8 src[16], u16 src_port, const u8 dst[16], u16 dst_port,
                    const void *data, usize len);
void tcp_receive_v6(const u8 src[16], const u8 dst[16], const tcp_hdr_t *tcp,
                    const void *data, usize data_len);

#endif /* _NET_IPV6_H */
