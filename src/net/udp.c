/* ============================================================================
 * YamKernel — UDP Socket Implementation
 * ============================================================================ */
#include "net.h"
#include "ipv6.h"
#include "../drivers/timer/pit.h"
#include "../lib/kprintf.h"
#include "../lib/string.h"
#include "../mem/heap.h"

#define UDP_MAX_SOCKETS      64
#define UDP_MAX_CALLBACKS    16
#define UDP_RECV_BUF         2048
#define UDP_RX_DEFAULT_SLOTS 16u
#define UDP_RX_MIN_SLOTS     8u
#define UDP_RX_MAX_SLOTS     128u
#define UDP_DEFAULT_SNDBUF   65536u
#define UDP_MAX_SNDBUF       (262144u * 4u)

typedef struct {
    u8     data[UDP_RECV_BUF];
    u32    src_ip;
    u8     src_v6[16];
    u16    src_port;
    usize  len;
} udp_rx_slot_t;

typedef struct {
    bool           active;
    bool           nonblocking;
    bool           is_v6;
    u16            local_port;
    u8             local_v6[16];
    udp_rx_slot_t *rx;
    u32            rx_cap;
    u32            rx_head;
    u32            rx_tail;
    u32            rx_count;
    u32            tx_buf_bytes;
    u64            tx_pace_bps;
    u64            tx_last_ms;
    u64            tx_tokens;
    u64            rx_packets;
    u64            rx_drops;
    u64            tx_packets;
    u64            tx_paced;
} udp_sock_t;

typedef struct {
    u16             port;
    udp_callback_t  cb;
} udp_cb_entry_t;

static udp_sock_t     g_udp_socks[UDP_MAX_SOCKETS];
static udp_cb_entry_t g_udp_cbs[UDP_MAX_CALLBACKS];
static int g_udp_cb_count = 0;
static u16 g_ephemeral_port = 49152;

void net_udp_init(void) {
    memset(g_udp_socks, 0, sizeof(g_udp_socks));
    kprintf_color(0xFF888888, "[UDP] Socket layer ready (%d sockets)\n", UDP_MAX_SOCKETS);
}

void udp_register_callback(u16 port, udp_callback_t cb) {
    if (g_udp_cb_count >= UDP_MAX_CALLBACKS) return;
    g_udp_cbs[g_udp_cb_count].port = port;
    g_udp_cbs[g_udp_cb_count].cb   = cb;
    g_udp_cb_count++;
}

void udp_unregister_callback(u16 port, udp_callback_t cb) {
    for (int i = 0; i < g_udp_cb_count; i++) {
        if (g_udp_cbs[i].port == port && g_udp_cbs[i].cb == cb) {
            for (int j = i + 1; j < g_udp_cb_count; j++) {
                g_udp_cbs[j - 1] = g_udp_cbs[j];
            }
            g_udp_cb_count--;
            i--;
        }
    }
}

u16 udp_local_port(int fd) {
    if (fd < 0 || fd >= UDP_MAX_SOCKETS || !g_udp_socks[fd].active) return 0;
    return g_udp_socks[fd].local_port;
}

static bool udp_alloc_rx_ring(udp_sock_t *s, u32 slots) {
    if (slots < UDP_RX_MIN_SLOTS) slots = UDP_RX_MIN_SLOTS;
    if (slots > UDP_RX_MAX_SLOTS) slots = UDP_RX_MAX_SLOTS;
    udp_rx_slot_t *nring = (udp_rx_slot_t *)kmalloc((usize)slots * sizeof(udp_rx_slot_t));
    if (!nring) return false;
    memset(nring, 0, (usize)slots * sizeof(udp_rx_slot_t));
    if (s->rx && s->rx_count > 0 && s->rx_cap > 0) {
        u32 keep = s->rx_count < slots ? s->rx_count : slots;
        for (u32 i = 0; i < keep; i++) {
            u32 src_idx = (s->rx_tail + i) % s->rx_cap;
            nring[i] = s->rx[src_idx];
        }
        s->rx_tail = 0;
        s->rx_head = keep % slots;
        s->rx_count = keep;
    } else {
        s->rx_tail = 0;
        s->rx_head = 0;
        s->rx_count = 0;
    }
    if (s->rx) kfree(s->rx);
    s->rx = nring;
    s->rx_cap = slots;
    return true;
}

int udp_socket(void) {
    for (int i = 0; i < UDP_MAX_SOCKETS; i++) {
        if (!g_udp_socks[i].active) {
            memset(&g_udp_socks[i], 0, sizeof(udp_sock_t));
            if (!udp_alloc_rx_ring(&g_udp_socks[i], UDP_RX_DEFAULT_SLOTS)) {
                return -1;
            }
            g_udp_socks[i].active = true;
            g_udp_socks[i].tx_buf_bytes = UDP_DEFAULT_SNDBUF;
            g_udp_socks[i].local_port = g_ephemeral_port++;
            if (g_ephemeral_port == 0) g_ephemeral_port = 49152;
            return i;
        }
    }
    return -1;
}

int udp_set_bufsize(int fd, bool is_tx, u32 bytes) {
    if (fd < 0 || fd >= UDP_MAX_SOCKETS || !g_udp_socks[fd].active) return -1;
    udp_sock_t *s = &g_udp_socks[fd];
    if (is_tx) {
        if (bytes < 4096u) bytes = 4096u;
        if (bytes > UDP_MAX_SNDBUF) bytes = UDP_MAX_SNDBUF;
        s->tx_buf_bytes = bytes;
        return 0;
    }
    u32 slots = bytes / UDP_RECV_BUF;
    if (slots < UDP_RX_MIN_SLOTS) slots = UDP_RX_MIN_SLOTS;
    if (slots > UDP_RX_MAX_SLOTS) slots = UDP_RX_MAX_SLOTS;
    return udp_alloc_rx_ring(s, slots) ? 0 : -12;
}

int udp_set_pacing_bps(int fd, u64 bps) {
    if (fd < 0 || fd >= UDP_MAX_SOCKETS || !g_udp_socks[fd].active) return -1;
    udp_sock_t *s = &g_udp_socks[fd];
    s->tx_pace_bps = bps;
    s->tx_last_ms = pit_uptime_ms();
    s->tx_tokens = (bps > 0) ? (bps / 10ULL + UDP_RECV_BUF) : 0;
    return 0;
}

void udp_get_stats(int fd, u64 *rx_pkts, u64 *rx_drops, u64 *tx_pkts, u64 *tx_paced) {
    if (fd < 0 || fd >= UDP_MAX_SOCKETS || !g_udp_socks[fd].active) {
        if (rx_pkts)  *rx_pkts = 0;
        if (rx_drops) *rx_drops = 0;
        if (tx_pkts)  *tx_pkts = 0;
        if (tx_paced) *tx_paced = 0;
        return;
    }
    udp_sock_t *s = &g_udp_socks[fd];
    if (rx_pkts)  *rx_pkts  = s->rx_packets;
    if (rx_drops) *rx_drops = s->rx_drops;
    if (tx_pkts)  *tx_pkts  = s->tx_packets;
    if (tx_paced) *tx_paced = s->tx_paced;
}

int udp_recv_batch(int fd, void *bufs_flat, usize slot_stride, usize max_slots,
                   u32 *src_ips, u16 *src_ports, usize *lens_out) {
    if (fd < 0 || fd >= UDP_MAX_SOCKETS || !g_udp_socks[fd].active ||
        !bufs_flat || slot_stride == 0 || max_slots == 0) return -1;
    udp_sock_t *s = &g_udp_socks[fd];
    if (!s->rx || s->rx_count == 0) return -EAGAIN;
    usize got = 0;
    u8 *dst_base = (u8 *)bufs_flat;
    while (got < max_slots && s->rx_count > 0) {
        udp_rx_slot_t *sl = &s->rx[s->rx_tail];
        usize copy = sl->len < slot_stride ? sl->len : slot_stride;
        memcpy(dst_base + got * slot_stride, sl->data, copy);
        if (src_ips)   src_ips[got] = sl->src_ip;
        if (src_ports) src_ports[got] = sl->src_port;
        if (lens_out)  lens_out[got] = copy;
        sl->len = 0;
        s->rx_tail = (s->rx_tail + 1u) % s->rx_cap;
        s->rx_count--;
        got++;
    }
    return (int)got;
}

int udp_bind(int fd, u16 port) {
    if (fd < 0 || fd >= UDP_MAX_SOCKETS || !g_udp_socks[fd].active) return -1;
    g_udp_socks[fd].local_port = port;
    return 0;
}

void udp_set_nonblock(int fd, bool nonblock) {
    if (fd >= 0 && fd < UDP_MAX_SOCKETS) g_udp_socks[fd].nonblocking = nonblock;
}

bool udp_is_nonblock(int fd) {
    if (fd < 0 || fd >= UDP_MAX_SOCKETS) return false;
    return g_udp_socks[fd].nonblocking;
}

int udp_available(int fd) {
    if (fd < 0 || fd >= UDP_MAX_SOCKETS || !g_udp_socks[fd].active) return 0;
    udp_sock_t *s = &g_udp_socks[fd];
    return (s->rx && s->rx_count > 0) ? (int)s->rx[s->rx_tail].len : 0;
}

int udp_close(int fd) {
    if (fd < 0 || fd >= UDP_MAX_SOCKETS || !g_udp_socks[fd].active) return -1;
    if (g_udp_socks[fd].rx) {
        kfree(g_udp_socks[fd].rx);
        g_udp_socks[fd].rx = NULL;
    }
    g_udp_socks[fd].active = false;
    g_udp_socks[fd].rx_cap = 0;
    g_udp_socks[fd].rx_count = 0;
    g_udp_socks[fd].rx_head = 0;
    g_udp_socks[fd].rx_tail = 0;
    return 0;
}

/* ---- IPv6 (AF_INET6) UDP ---- */

int udp_socket_v6(void) {
    int fd = udp_socket();
    if (fd >= 0) g_udp_socks[fd].is_v6 = true;
    return fd;
}

int udp_set_v6(int fd) {
    if (fd < 0 || fd >= UDP_MAX_SOCKETS || !g_udp_socks[fd].active) return -1;
    g_udp_socks[fd].is_v6 = true;
    return 0;
}

bool udp_is_v6(int fd) {
    if (fd < 0 || fd >= UDP_MAX_SOCKETS || !g_udp_socks[fd].active) return false;
    return g_udp_socks[fd].is_v6;
}

int udp_bind_v6(int fd, const u8 addr[16], u16 port) {
    if (fd < 0 || fd >= UDP_MAX_SOCKETS || !g_udp_socks[fd].active) return -1;
    udp_sock_t *s = &g_udp_socks[fd];
    s->is_v6 = true;
    s->local_port = port;
    if (addr) memcpy(s->local_v6, addr, 16);
    else memset(s->local_v6, 0, 16);
    return 0;
}

int udp_sendto_v6(int fd, const void *data, usize len, const u8 dst[16], u16 dst_port) {
    if (fd < 0 || fd >= UDP_MAX_SOCKETS || !g_udp_socks[fd].active) return -1;
    udp_sock_t *s = &g_udp_socks[fd];
    usize total = sizeof(udp6_hdr_t) + len;
    u8 *buf = (u8 *)kmalloc(total);
    if (!buf) return -1;

    u8 src[16];
    if (!ipv6_addr_is_unspecified(s->local_v6)) {
        memcpy(src, s->local_v6, 16);
    } else {
        ipv6_pick_src(net_current_ns(), dst, src, NULL);
    }
    udp6_hdr_t *h = (udp6_hdr_t *)buf;
    h->src_port = htons(s->local_port);
    h->dst_port = htons(dst_port);
    h->length   = htons((u16)total);
    h->checksum = 0;
    if (data && len) memcpy(buf + sizeof(udp6_hdr_t), data, len);
    h->checksum = ipv6_checksum(src, dst, IPV6_NEXT_UDP, buf, total);
    if (h->checksum == 0) h->checksum = 0xFFFF;

    ipv6_send(net_current_ns(), src, dst, IPV6_NEXT_UDP, buf, total);
    kfree(buf);
    return (int)len;
}

int udp_recvfrom_v6(int fd, void *buf, usize max_len, u8 src_out[16],
                    u16 *src_port_out, bool nonblock) {
    if (fd < 0 || fd >= UDP_MAX_SOCKETS || !g_udp_socks[fd].active || !buf) return -1;
    udp_sock_t *s = &g_udp_socks[fd];
    bool nb = nonblock || s->nonblocking;
    if (s->rx_count == 0) {
        if (nb) return -EAGAIN;
        for (int i = 0; i < 500000 && s->rx_count == 0; i++) {
            if ((i % 500) == 0) net_poll();
            net_coop_yield((u32)i);
        }
        if (s->rx_count == 0) return -EAGAIN;
    }
    if (!s->rx || s->rx_cap == 0) return -EAGAIN;
    udp_rx_slot_t *sl = &s->rx[s->rx_tail];
    usize copy = sl->len < max_len ? sl->len : max_len;
    memcpy(buf, sl->data, copy);
    if (src_out) memcpy(src_out, sl->src_v6, 16);
    if (src_port_out) *src_port_out = sl->src_port;
    sl->len = 0;
    s->rx_tail = (s->rx_tail + 1u) % s->rx_cap;
    s->rx_count--;
    return (int)copy;
}

void udp_receive_v6(const u8 src[16], u16 src_port, const u8 dst[16], u16 dst_port,
                    const void *data, usize len) {
    for (int i = 0; i < g_udp_cb_count; i++) {
        if (g_udp_cbs[i].port == dst_port) {
            g_udp_cbs[i].cb(0, src_port, data, len);
            return;
        }
    }
    for (int i = 0; i < UDP_MAX_SOCKETS; i++) {
        udp_sock_t *s = &g_udp_socks[i];
        if (!s->active || !s->is_v6 || s->local_port != dst_port) continue;
        if (!ipv6_addr_is_unspecified(s->local_v6) &&
            !ipv6_addr_equal(s->local_v6, dst)) continue;
        if (!s->rx || s->rx_cap == 0 || s->rx_count >= s->rx_cap) {
            s->rx_drops++;
            return;
        }
        udp_rx_slot_t *sl = &s->rx[s->rx_head];
        usize copy = len < UDP_RECV_BUF ? len : UDP_RECV_BUF;
        memcpy(sl->data, data, copy);
        sl->len      = copy;
        sl->src_ip   = 0;
        memcpy(sl->src_v6, src, 16);
        sl->src_port = src_port;
        s->rx_head = (s->rx_head + 1u) % s->rx_cap;
        s->rx_count++;
        s->rx_packets++;
        return;
    }
}

int udp_sendto(int fd, const void *data, usize len, u32 dst_ip, u16 dst_port) {
    if (fd < 0 || fd >= UDP_MAX_SOCKETS || !g_udp_socks[fd].active) return -1;
    udp_sock_t *s = &g_udp_socks[fd];
    if (s->tx_pace_bps > 0) {
        u64 now_ms = pit_uptime_ms();
        if (now_ms > s->tx_last_ms) {
            u64 dt = now_ms - s->tx_last_ms;
            u64 add = (s->tx_pace_bps * dt) / 1000ULL;
            u64 cap = s->tx_pace_bps / 4ULL + (u64)UDP_RECV_BUF * 2ULL;
            s->tx_tokens += add;
            if (s->tx_tokens > cap) s->tx_tokens = cap;
            s->tx_last_ms = now_ms;
        }
        if (s->tx_tokens < (u64)len) {
            s->tx_paced++;
        } else {
            s->tx_tokens -= (u64)len;
        }
    }

    usize total = sizeof(udp_hdr_t) + len;
    u8 *buf = (u8 *)kmalloc(total);
    if (!buf) return -1;

    u32 src_ip = ((dst_ip & 0xFF000000u) == 0x7F000000u) ? 0x7F000001u : g_net_iface.ip_addr;
    udp_hdr_t *h = (udp_hdr_t *)buf;
    h->src_port = htons(s->local_port);
    h->dst_port = htons(dst_port);
    h->length   = htons((u16)total);
    h->checksum = 0;
    if (data && len) memcpy(buf + sizeof(udp_hdr_t), data, len);
    h->checksum = udp_checksum(src_ip, dst_ip, h, total);

    ip_send_ex(net_current_ns(), src_ip, dst_ip, IP_PROTO_UDP, buf, total);
    s->tx_packets++;
    kfree(buf);
    return (int)len;
}

int udp_recvfrom(int fd, void *buf, usize max_len, u32 *src_ip_out, u16 *src_port_out, bool nonblock) {
    if (fd < 0 || fd >= UDP_MAX_SOCKETS || !g_udp_socks[fd].active || !buf) return -1;
    udp_sock_t *s = &g_udp_socks[fd];
    bool nb = nonblock || s->nonblocking;
    if (s->rx_count == 0) {
        if (nb) return -EAGAIN;
        for (int i = 0; i < 500000 && s->rx_count == 0; i++) {
            if ((i % 500) == 0) net_poll();
            net_coop_yield((u32)i);
        }
        if (s->rx_count == 0) return -EAGAIN;
    }
    if (!s->rx || s->rx_cap == 0) return -EAGAIN;
    udp_rx_slot_t *sl = &s->rx[s->rx_tail];
    usize copy = sl->len < max_len ? sl->len : max_len;
    memcpy(buf, sl->data, copy);
    if (src_ip_out) *src_ip_out = sl->src_ip;
    if (src_port_out) *src_port_out = sl->src_port;
    sl->len = 0;
    s->rx_tail = (s->rx_tail + 1u) % s->rx_cap;
    s->rx_count--;
    return (int)copy;
}

void udp_receive(const ip_hdr_t *ip, const udp_hdr_t *udp, const void *data, usize len) {
    u16 dst_port = ntohs(udp->dst_port);
    u32 src_ip   = ntohl(ip->src_ip);
    u16 src_port = ntohs(udp->src_port);

    for (int i = 0; i < g_udp_cb_count; i++) {
        if (g_udp_cbs[i].port == dst_port) {
            g_udp_cbs[i].cb(src_ip, src_port, data, len);
            return;
        }
    }

    for (int i = 0; i < UDP_MAX_SOCKETS; i++) {
        udp_sock_t *s = &g_udp_socks[i];
        if (s->active && !s->is_v6 && s->local_port == dst_port) {
            if (!s->rx || s->rx_cap == 0 || s->rx_count >= s->rx_cap) {
                s->rx_drops++;
                return;
            }
            udp_rx_slot_t *sl = &s->rx[s->rx_head];
            usize copy = len < UDP_RECV_BUF ? len : UDP_RECV_BUF;
            memcpy(sl->data, data, copy);
            sl->len      = copy;
            sl->src_ip   = src_ip;
            sl->src_port = src_port;
            s->rx_head = (s->rx_head + 1u) % s->rx_cap;
            s->rx_count++;
            s->rx_packets++;
            return;
        }
    }
}

int net_udp_snapshot(net_sock_info_t *out, int max) {
    if (!out || max <= 0) return 0;
    int n = 0;

    for (int i = 0; i < g_udp_cb_count && n < max; i++) {
        out[n].proto       = IP_PROTO_UDP;
        out[n].state       = 0;
        out[n].local_ip    = g_net_iface.ip_addr;
        out[n].local_port  = g_udp_cbs[i].port;
        out[n].remote_ip   = 0;
        out[n].remote_port = 0;
        out[n].listening   = true;
        out[n].rx_queued   = 0;
        n++;
    }

    for (int i = 0; i < UDP_MAX_SOCKETS && n < max; i++) {
        if (!g_udp_socks[i].active) continue;
        bool dup = false;
        for (int k = 0; k < n; k++) {
            if (out[k].proto == IP_PROTO_UDP &&
                out[k].local_port == g_udp_socks[i].local_port) { dup = true; break; }
        }
        if (dup) continue;
        out[n].proto       = IP_PROTO_UDP;
        out[n].state       = 0;
        out[n].local_ip    = g_net_iface.ip_addr;
        out[n].local_port  = g_udp_socks[i].local_port;
        out[n].remote_ip   = (g_udp_socks[i].rx_count > 0) ? g_udp_socks[i].rx[g_udp_socks[i].rx_tail].src_ip : 0;
        out[n].remote_port = (g_udp_socks[i].rx_count > 0) ? g_udp_socks[i].rx[g_udp_socks[i].rx_tail].src_port : 0;
        out[n].listening   = true;
        out[n].rx_queued   = (g_udp_socks[i].rx_count > 0) ? g_udp_socks[i].rx[g_udp_socks[i].rx_tail].len : 0;
        n++;
    }
    return n;
}
