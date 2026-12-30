/* ============================================================================
 * YamKernel — IPv4 Implementation (Phase 7)
 * Multi-interface LPM routing, zero-copy loopback, bridge/veth forwarding,
 * Toeplitz TX queue selection, and YamFilter hook integration.
 * ============================================================================ */
#include "net.h"
#include "fabric.h"
#include "yamfilter/yamfilter.h"
#include "../lib/kprintf.h"
#include "../lib/string.h"
#include "../mem/heap.h"

#pragma GCC diagnostic ignored "-Waddress-of-packed-member"

net_interface_t g_net_iface = {0};
static u16 g_ip_id = 0;
static net_filter_hook_t g_filter_hook = NULL;
static net_filter_hook6_t g_filter_hook6 = NULL;

void net_set_filter_hook(net_filter_hook_t fn) {
    g_filter_hook = fn;
}

void net_set_filter_hook6(net_filter_hook6_t fn) {
    g_filter_hook6 = fn;
}

net_filter_hook_t net_get_filter_hook(void) { return g_filter_hook; }
net_filter_hook6_t net_get_filter_hook6(void) { return g_filter_hook6; }

u16 net_checksum(const void *data, usize len) {
    const u16 *p = (const u16 *)(const void *)data;
    u32 sum = 0;
    while (len > 1) { sum += *p++; len -= 2; }
    if (len) sum += *(u8 *)p;
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return (u16)~sum;
}

static void checksum_add_be_bytes(u32 *sum, const u8 *data, usize len) {
    while (len > 1) {
        *sum += ((u16)data[0] << 8) | data[1];
        data += 2;
        len -= 2;
    }
    if (len) *sum += ((u16)data[0] << 8);
}

static u16 transport_checksum(u32 src_ip, u32 dst_ip, u8 proto, const void *data, usize len) {
    u32 sum = 0;
    u8 pseudo[12];
    pseudo[0] = (u8)(src_ip >> 24);
    pseudo[1] = (u8)(src_ip >> 16);
    pseudo[2] = (u8)(src_ip >> 8);
    pseudo[3] = (u8)src_ip;
    pseudo[4] = (u8)(dst_ip >> 24);
    pseudo[5] = (u8)(dst_ip >> 16);
    pseudo[6] = (u8)(dst_ip >> 8);
    pseudo[7] = (u8)dst_ip;
    pseudo[8] = 0;
    pseudo[9] = proto;
    pseudo[10] = (u8)(len >> 8);
    pseudo[11] = (u8)len;
    checksum_add_be_bytes(&sum, pseudo, sizeof(pseudo));
    checksum_add_be_bytes(&sum, (const u8 *)data, len);
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return htons((u16)~sum);
}

u16 tcp_checksum(u32 src_ip, u32 dst_ip, const tcp_hdr_t *hdr, usize len) {
    return transport_checksum(src_ip, dst_ip, IP_PROTO_TCP, hdr, len);
}

u16 udp_checksum(u32 src_ip, u32 dst_ip, const udp_hdr_t *hdr, usize len) {
    return transport_checksum(src_ip, dst_ip, IP_PROTO_UDP, hdr, len);
}

void net_ip_init(void) {
    g_ip_id = 1;
    kprintf_color(0xFF888888, "[IP] IPv4 protocol layer ready\n");
}

static void ip_deliver_local(net_if_t *nif, const ip_hdr_t *hdr, usize ip_total) {
    usize hdr_len = (usize)(hdr->ihl_ver & 0x0Fu) * 4u;
    if (ip_total < hdr_len) return;
    const u8 *payload = (const u8 *)hdr + hdr_len;
    usize payload_len = ip_total - hdr_len;

    switch (hdr->protocol) {
        case IP_PROTO_ICMP:
            icmp_handle_if(nif, hdr, (const icmp_hdr_t *)payload, payload_len);
            break;
        case IP_PROTO_TCP: {
            if (payload_len < sizeof(tcp_hdr_t)) break;
            const tcp_hdr_t *tcp = (const tcp_hdr_t *)payload;
            usize tcp_hdr_len = (usize)(tcp->data_offset >> 4) * 4u;
            if (tcp_hdr_len < sizeof(tcp_hdr_t) || tcp_hdr_len > payload_len) break;
            tcp_receive(hdr, tcp, payload + tcp_hdr_len, payload_len - tcp_hdr_len);
            break;
        }
        case IP_PROTO_UDP:
            if (payload_len < sizeof(udp_hdr_t)) break;
            udp_receive(hdr, (const udp_hdr_t *)payload,
                        payload + sizeof(udp_hdr_t),
                        payload_len - sizeof(udp_hdr_t));
            break;
    }
}

static void ip_forward_packet(net_if_t *in_if, ip_hdr_t *ip, usize ip_total) {
    if (ip->ttl <= 1) return;
    u32 dst_ip = ntohl(ip->dst_ip);
    u32 src_ip = ntohl(ip->src_ip);
    u32 vrf_id = in_if ? in_if->vrf_id : 0u;
    usize ihl = (usize)(ip->ihl_ver & 0x0Fu) * 4u;
    u16 src_port = 0, dst_port = 0;
    if ((ip->protocol == IP_PROTO_TCP || ip->protocol == IP_PROTO_UDP) && ip_total >= ihl + 4u) {
        const u16 *ports = (const u16 *)((const u8 *)ip + ihl);
        src_port = ntohs(ports[0]);
        dst_port = ntohs(ports[1]);
    }
    net_if_t *out_if = NULL;
    u32 next_hop = dst_ip;
    u32 target_vrf = vrf_id;
    u32 hash = net_rss_hash_ipv4(src_ip, dst_ip, src_port, dst_port, ip->protocol);
    if (!net_pbr_lookup(vrf_id, src_ip, dst_ip, ip->protocol, dst_port,
                        (u8)(ip->dscp_ecn >> 2), &target_vrf, &out_if, &next_hop)) {
        if (!net_ecmp_lookup(vrf_id, dst_ip, hash, &out_if, &next_hop)) {
            if (!net_route_lookup_vrf(0u, vrf_id, dst_ip, &out_if, &next_hop) || !out_if) {
                if (vrf_id != 0u) net_fabric_record_vrf_drop();
                return;
            }
        }
    }
    if (!out_if) return;
    if (target_vrf == vrf_id && out_if->vrf_id != vrf_id) {
        net_fabric_record_vrf_drop();
        return;
    }
    if (in_if && out_if->id == in_if->id) return;

    if (g_filter_hook) {
        if (g_filter_hook(out_if, NET_FILTER_DIR_FWD, ip, ip_total) == NET_FILTER_DROP) {
            return;
        }
    }

    ip->ttl--;
    ip->checksum = 0;
    ip->checksum = net_checksum(ip, (usize)(ip->ihl_ver & 0x0Fu) * 4u);

    usize total = sizeof(eth_frame_t) + ip_total;
    u8 *buf = (u8 *)kmalloc(total);
    if (!buf) return;
    eth_frame_t *eth = (eth_frame_t *)buf;
    u8 dst_mac[6];
    if (!arp_lookup(next_hop, dst_mac)) {
        arp_send_request_if(out_if, next_hop);
        for (int i = 0; i < 20000; i++) {
            if ((i % 500) == 0) net_poll();
            if (arp_lookup(next_hop, dst_mac)) break;
        }
        if (!arp_lookup(next_hop, dst_mac)) memset(dst_mac, 0xFF, 6);
    }
    memcpy(eth->dst_mac, dst_mac, 6);
    memcpy(eth->src_mac, out_if->mac_addr, 6);
    eth->ethertype = htons(ETH_TYPE_IP);
    memcpy(buf + ETH_HLEN, ip, ip_total);
    u16 qid = net_rss_select_queue(buf, total, out_if->tx_queues);
    net_if_tx(out_if, qid, buf, total);
    kfree(buf);
}

void ip_send_ex(u32 ns_id, u32 src_ip, u32 dst_ip, u8 proto, const void *payload, usize payload_len) {
    net_sync_primary_iface();

    /* Zero-copy loopback / local delivery short-circuit */
    if ((dst_ip & 0xFF000000u) == 0x7F000000u ||
        (dst_ip != 0xFFFFFFFFu && net_is_local_ip(ns_id, dst_ip))) {
        net_if_t *lo = net_if_by_ip(ns_id, dst_ip);
        if (!lo) lo = net_if_loopback();
        usize ip_total = sizeof(ip_hdr_t) + payload_len;
        u8 *pkt = (u8 *)kmalloc(ip_total);
        if (!pkt) return;
        ip_hdr_t *ip = (ip_hdr_t *)pkt;
        ip->ihl_ver    = 0x45;
        ip->dscp_ecn   = 0;
        ip->total_len  = htons((u16)ip_total);
        ip->id         = htons(g_ip_id++);
        ip->flags_frag = htons(0x4000);
        ip->ttl        = 64;
        ip->protocol   = proto;
        ip->checksum   = 0;
        u32 eff_src = src_ip ? src_ip : ((dst_ip & 0xFF000000u) == 0x7F000000u ? dst_ip : (lo ? lo->ip_addr : 0x7F000001u));
        ip->src_ip     = htonl(eff_src);
        ip->dst_ip     = htonl(dst_ip);
        ip->checksum   = net_checksum(ip, sizeof(ip_hdr_t));
        if (payload && payload_len) memcpy(pkt + sizeof(ip_hdr_t), payload, payload_len);
        if (lo) {
            lo->tx_packets++;
            lo->tx_bytes += ip_total;
            lo->rx_packets++;
            lo->rx_bytes += ip_total;
        }
        ip_receive_if(lo, ip, ip_total);
        kfree(pkt);
        return;
    }

    net_if_t *out_if = NULL;
    u32 next_hop = dst_ip;
    if (dst_ip == 0xFFFFFFFFu) {
        out_if = net_if_primary();
        next_hop = 0xFFFFFFFFu;
    } else if (!net_route_lookup(ns_id, dst_ip, &out_if, &next_hop)) {
        out_if = net_if_primary();
    }

    if (!out_if || !out_if->is_up) {
        if (!g_net_iface.is_up || !g_net_iface.send) return;
    }

    usize total = sizeof(eth_frame_t) + sizeof(ip_hdr_t) + payload_len;
    u8 *buf = (u8 *)kmalloc(total);
    if (!buf) return;
    memset(buf, 0, total);

    eth_frame_t *eth = (eth_frame_t *)buf;
    ip_hdr_t    *ip  = (ip_hdr_t *)(buf + ETH_HLEN);
    u8          *pld = (u8 *)(buf + ETH_HLEN + sizeof(ip_hdr_t));

    u32 eff_src = src_ip ? src_ip : (out_if ? out_if->ip_addr : g_net_iface.ip_addr);

    /* IPv4 header */
    ip->ihl_ver    = 0x45;   /* version=4, IHL=5 */
    ip->dscp_ecn   = 0;
    ip->total_len  = htons((u16)(sizeof(ip_hdr_t) + payload_len));
    ip->id         = htons(g_ip_id++);
    ip->flags_frag = htons(0x4000); /* Don't fragment */
    ip->ttl        = 64;
    ip->protocol   = proto;
    ip->checksum   = 0;
    ip->src_ip     = htonl(eff_src);
    ip->dst_ip     = htonl(dst_ip);
    ip->checksum   = net_checksum(ip, sizeof(ip_hdr_t));
    if (payload && payload_len) memcpy(pld, payload, payload_len);

    if (g_filter_hook && out_if) {
        if (g_filter_hook(out_if, NET_FILTER_DIR_OUT, ip, sizeof(ip_hdr_t) + payload_len) == NET_FILTER_DROP) {
            kfree(buf);
            return;
        }
    }

    u8 dst_mac[6];
    if (out_if && out_if->kind == NET_IF_WIREGUARD) {
        /* Tunnel interfaces encapsulate raw IP; no ARP resolution. */
        memset(dst_mac, 0, 6);
    } else if (dst_ip == 0xFFFFFFFFu || next_hop == 0xFFFFFFFFu) {
        memset(dst_mac, 0xFF, 6);
    } else if ((dst_ip & 0xF0000000u) == 0xE0000000u) {
        dst_mac[0] = 0x01; dst_mac[1] = 0x00; dst_mac[2] = 0x5E;
        dst_mac[3] = (u8)((dst_ip >> 16) & 0x7F);
        dst_mac[4] = (u8)((dst_ip >> 8) & 0xFF);
        dst_mac[5] = (u8)(dst_ip & 0xFF);
    } else if (!arp_lookup(next_hop, dst_mac)) {
        if (out_if) arp_send_request_if(out_if, next_hop);
        else arp_send_request(next_hop);
        for (int i = 0; i < 100000; i++) {
            if ((i % 1000) == 0) net_poll();
            if (arp_lookup(next_hop, dst_mac)) break;
            net_coop_yield((u32)i);
        }
        if (!arp_lookup(next_hop, dst_mac)) {
            memset(dst_mac, 0xFF, 6);
        }
    }

    memcpy(eth->dst_mac, dst_mac, 6);
    memcpy(eth->src_mac, out_if ? out_if->mac_addr : g_net_iface.mac_addr, 6);
    eth->ethertype = htons(ETH_TYPE_IP);

    if (out_if) {
        u16 qid = net_rss_select_queue(buf, total, out_if->tx_queues);
        net_if_tx(out_if, qid, buf, total);
    } else if (g_net_iface.send) {
        g_net_iface.send(buf, total);
    }
    kfree(buf);
}

void ip_send(u32 dst_ip, u8 proto, const void *payload, usize payload_len) {
    ip_send_ex(net_current_ns(), 0, dst_ip, proto, payload, payload_len);
}

void ip_receive_if(net_if_t *nif, const ip_hdr_t *hdr, usize total_len) {
    if (!hdr || total_len < sizeof(ip_hdr_t)) return;
    if ((hdr->ihl_ver >> 4) != 4) return;
    usize hdr_len = (usize)(hdr->ihl_ver & 0x0Fu) * 4u;
    if (hdr_len < sizeof(ip_hdr_t) || hdr_len > total_len) return;

    usize ip_total = ntohs(hdr->total_len);
    if (ip_total < hdr_len || ip_total > total_len) return;

    /* Early RX-ring DDoS scrub before conntrack/TCP allocation */
    if (yamfilter_rx_scrub(nif, 4, hdr, ip_total) == NET_FILTER_DROP) {
        if (nif) nif->rx_drops++;
        return;
    }

    if (g_filter_hook) {
        /* Copy only if mutable NAT/filter needs to rewrite header/L4 in-place */
        u8 stack_buf[1600];
        ip_hdr_t *mut_ip = NULL;
        u8 *heap_buf = NULL;
        if (ip_total <= sizeof(stack_buf)) {
            memcpy(stack_buf, hdr, ip_total);
            mut_ip = (ip_hdr_t *)stack_buf;
        } else {
            heap_buf = (u8 *)kmalloc(ip_total);
            if (!heap_buf) return;
            memcpy(heap_buf, hdr, ip_total);
            mut_ip = (ip_hdr_t *)heap_buf;
        }
        if (g_filter_hook(nif, NET_FILTER_DIR_IN, mut_ip, ip_total) == NET_FILTER_DROP) {
            if (nif) nif->rx_drops++;
            if (heap_buf) kfree(heap_buf);
            return;
        }

        u32 dst_ip = ntohl(mut_ip->dst_ip);
        u32 ns_id = nif ? nif->ns_id : 0u;
        bool is_bcast = (dst_ip == 0xFFFFFFFFu || dst_ip == 0u ||
                         (nif && nif->netmask && (dst_ip == (nif->ip_addr | ~nif->netmask))));
        bool is_local = is_bcast || net_is_local_ip(ns_id, dst_ip) ||
                        (nif && nif->ip_addr == 0u); /* DHCP pre-lease */

        if (is_local) {
            ip_deliver_local(nif, mut_ip, ip_total);
        } else if (nif && nif->kind != NET_IF_LOOPBACK) {
            ip_forward_packet(nif, mut_ip, ip_total);
        }
        if (heap_buf) kfree(heap_buf);
        return;
    }

    u32 dst_ip = ntohl(hdr->dst_ip);
    u32 ns_id = nif ? nif->ns_id : 0u;
    bool is_bcast = (dst_ip == 0xFFFFFFFFu || dst_ip == 0u ||
                     (nif && nif->netmask && (dst_ip == (nif->ip_addr | ~nif->netmask))));
    bool is_local = is_bcast || net_is_local_ip(ns_id, dst_ip) ||
                    (nif && nif->ip_addr == 0u);
    if (is_local) {
        ip_deliver_local(nif, hdr, ip_total);
    }
}

void ip_receive(const ip_hdr_t *hdr, usize total_len) {
    ip_receive_if(net_if_primary(), hdr, total_len);
}
