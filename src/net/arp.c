/* ============================================================================
 * YamKernel — ARP (Address Resolution Protocol) (Phase 7)
 * Multi-interface ARP cache, request/reply, packet dispatch.
 * ============================================================================ */
#include "net.h"
#include "../lib/kprintf.h"
#include "../lib/string.h"
#include "../mem/heap.h"

#define ARP_CACHE_SIZE 64

typedef struct {
    u32  ip;
    u8   mac[6];
    bool valid;
    u32  age_ms;
} arp_entry_t;

static arp_entry_t g_arp_cache[ARP_CACHE_SIZE];

void net_arp_init(void) {
    memset(g_arp_cache, 0, sizeof(g_arp_cache));
    kprintf_color(0xFF888888, "[ARP] Cache initialized (%d entries)\n", ARP_CACHE_SIZE);
}

static arp_entry_t *arp_cache_find(u32 ip) {
    for (int i = 0; i < ARP_CACHE_SIZE; i++) {
        if (g_arp_cache[i].valid && g_arp_cache[i].ip == ip)
            return &g_arp_cache[i];
    }
    return NULL;
}

static void arp_cache_add(u32 ip, const u8 mac[6]) {
    int oldest = 0;
    for (int i = 0; i < ARP_CACHE_SIZE; i++) {
        if (!g_arp_cache[i].valid || g_arp_cache[i].ip == ip) {
            oldest = i; break;
        }
        if (g_arp_cache[i].age_ms > g_arp_cache[oldest].age_ms) oldest = i;
    }
    g_arp_cache[oldest].ip    = ip;
    g_arp_cache[oldest].valid = true;
    g_arp_cache[oldest].age_ms = 0;
    memcpy(g_arp_cache[oldest].mac, mac, 6);
}

bool arp_lookup(u32 ip, u8 mac_out[6]) {
    arp_entry_t *e = arp_cache_find(ip);
    if (e) { memcpy(mac_out, e->mac, 6); return true; }
    return false;
}

void arp_send_request_if(net_if_t *nif, u32 target_ip) {
    if (!nif) nif = net_if_primary();
    const u8 *src_mac = nif ? nif->mac_addr : g_net_iface.mac_addr;
    u32 src_ip = nif ? nif->ip_addr : g_net_iface.ip_addr;
    if (nif && !nif->is_up) return;
    if (!nif && (!g_net_iface.is_up || !g_net_iface.send)) return;

    u8 buf[sizeof(eth_frame_t) + sizeof(arp_pkt_t)];
    eth_frame_t *eth = (eth_frame_t *)buf;
    arp_pkt_t   *arp = (arp_pkt_t *)(buf + ETH_HLEN);

    memset(eth->dst_mac, 0xFF, 6);
    memcpy(eth->src_mac, src_mac, 6);
    eth->ethertype = htons(ETH_TYPE_ARP);

    arp->htype = htons(1);
    arp->ptype = htons(ETH_TYPE_IP);
    arp->hlen  = 6;
    arp->plen  = 4;
    arp->oper  = htons(1);
    memcpy(arp->sha, src_mac, 6);
    arp->spa = htonl(src_ip);
    memset(arp->tha, 0, 6);
    arp->tpa = htonl(target_ip);

    if (nif) net_if_tx(nif, 0, buf, sizeof(buf));
    else g_net_iface.send(buf, sizeof(buf));
}

void arp_send_request(u32 target_ip) {
    arp_send_request_if(net_if_primary(), target_ip);
}

void arp_handle_if(net_if_t *nif, const void *buf, usize len) {
    if (len < sizeof(arp_pkt_t)) return;
    const arp_pkt_t *arp = (const arp_pkt_t *)buf;
    if (ntohs(arp->htype) != 1 || ntohs(arp->ptype) != ETH_TYPE_IP) return;

    u32 sender_ip = ntohl(arp->spa);
    arp_cache_add(sender_ip, arp->sha);

    u16 oper = ntohs(arp->oper);
    if (oper == 1) {
        u32 target_ip = ntohl(arp->tpa);
        u32 ns_id = nif ? nif->ns_id : 0u;
        net_if_t *owner = nif && nif->ip_addr == target_ip ? nif : net_if_by_ip(ns_id, target_ip);
        if (!owner && target_ip == g_net_iface.ip_addr) owner = net_if_primary();
        if (owner || target_ip == g_net_iface.ip_addr) {
            const u8 *mac = owner ? owner->mac_addr : g_net_iface.mac_addr;
            u8 reply_buf[sizeof(eth_frame_t) + sizeof(arp_pkt_t)];
            eth_frame_t *eth_r = (eth_frame_t *)reply_buf;
            arp_pkt_t   *arp_r = (arp_pkt_t *)(reply_buf + ETH_HLEN);

            memcpy(eth_r->dst_mac, arp->sha, 6);
            memcpy(eth_r->src_mac, mac, 6);
            eth_r->ethertype = htons(ETH_TYPE_ARP);

            arp_r->htype = htons(1);
            arp_r->ptype = htons(ETH_TYPE_IP);
            arp_r->hlen  = 6;
            arp_r->plen  = 4;
            arp_r->oper  = htons(2);
            memcpy(arp_r->sha, mac, 6);
            arp_r->spa = htonl(target_ip);
            memcpy(arp_r->tha, arp->sha, 6);
            arp_r->tpa = arp->spa;

            if (nif) net_if_tx(nif, 0, reply_buf, sizeof(reply_buf));
            else if (g_net_iface.send) g_net_iface.send(reply_buf, sizeof(reply_buf));
        }
    }
}

void arp_handle(const void *buf, usize len) {
    arp_handle_if(net_if_primary(), buf, len);
}
