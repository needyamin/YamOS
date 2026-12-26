/* ============================================================================
 * YamKernel — UDP Socket Implementation (Phase 7)
 * ============================================================================ */
#include "net.h"
#include "ipv6.h"
#include "../lib/kprintf.h"
#include "../lib/string.h"
#include "../mem/heap.h"

#define UDP_MAX_SOCKETS   64
#define UDP_MAX_CALLBACKS 16
#define UDP_RECV_BUF      4096

typedef struct {
    bool   active;
    bool   nonblocking;
    bool   is_v6;
    u16    local_port;
    u8     local_v6[16];
    u8     recv_buf[UDP_RECV_BUF];
    u32    recv_src_ip;
    u8     recv_src_v6[16];
    u16    recv_src_port;
    usize  recv_len;
    bool   has_data;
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

int udp_socket(void) {
    for (int i = 0; i < UDP_MAX_SOCKETS; i++) {
        if (!g_udp_socks[i].active) {
            memset(&g_udp_socks[i], 0, sizeof(udp_sock_t));
            g_udp_socks[i].active = true;
            g_udp_socks[i].local_port = g_ephemeral_port++;
            if (g_ephemeral_port == 0) g_ephemeral_port = 49152;
            return i;
        }
    }
    return -1;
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
    return g_udp_socks[fd].has_data ? (int)g_udp_socks[fd].recv_len : 0;
}

int udp_close(int fd) {
    if (fd < 0 || fd >= UDP_MAX_SOCKETS || !g_udp_socks[fd].active) return -1;
    g_udp_socks[fd].active = false;
    g_udp_socks[fd].has_data = false;
    return 0;
}

/* ---- Phase 9 t1: IPv6 (AF_INET6) UDP ---- */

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
    if (!s->has_data) {
        if (nb) return -EAGAIN;
        for (int i = 0; i < 500000 && !s->has_data; i++) {
            if ((i % 500) == 0) net_poll();
            net_coop_yield((u32)i);
        }
        if (!s->has_data) return -EAGAIN;
    }
    usize copy = s->recv_len < max_len ? s->recv_len : max_len;
    memcpy(buf, s->recv_buf, copy);
    if (src_out) memcpy(src_out, s->recv_src_v6, 16);
    if (src_port_out) *src_port_out = s->recv_src_port;
    s->has_data = false;
    s->recv_len = 0;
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
        usize copy = len < UDP_RECV_BUF ? len : UDP_RECV_BUF;
        memcpy(s->recv_buf, data, copy);
        s->recv_len      = copy;
        s->recv_src_ip   = 0;
        memcpy(s->recv_src_v6, src, 16);
        s->recv_src_port = src_port;
        s->has_data      = true;
        return;
    }
}

int udp_sendto(int fd, const void *data, usize len, u32 dst_ip, u16 dst_port) {
    if (fd < 0 || fd >= UDP_MAX_SOCKETS || !g_udp_socks[fd].active) return -1;

    usize total = sizeof(udp_hdr_t) + len;
    u8 *buf = (u8 *)kmalloc(total);
    if (!buf) return -1;

    u32 src_ip = ((dst_ip & 0xFF000000u) == 0x7F000000u) ? 0x7F000001u : g_net_iface.ip_addr;
    udp_hdr_t *h = (udp_hdr_t *)buf;
    h->src_port = htons(g_udp_socks[fd].local_port);
    h->dst_port = htons(dst_port);
    h->length   = htons((u16)total);
    h->checksum = 0;
    if (data && len) memcpy(buf + sizeof(udp_hdr_t), data, len);
    h->checksum = udp_checksum(src_ip, dst_ip, h, total);

    ip_send_ex(net_current_ns(), src_ip, dst_ip, IP_PROTO_UDP, buf, total);
    kfree(buf);
    return (int)len;
}

int udp_recvfrom(int fd, void *buf, usize max_len, u32 *src_ip_out, u16 *src_port_out, bool nonblock) {
    if (fd < 0 || fd >= UDP_MAX_SOCKETS || !g_udp_socks[fd].active || !buf) return -1;
    udp_sock_t *s = &g_udp_socks[fd];
    bool nb = nonblock || s->nonblocking;
    if (!s->has_data) {
        if (nb) return -EAGAIN;
        for (int i = 0; i < 500000 && !s->has_data; i++) {
            if ((i % 500) == 0) net_poll();
            net_coop_yield((u32)i);
        }
        if (!s->has_data) return -EAGAIN;
    }
    usize copy = s->recv_len < max_len ? s->recv_len : max_len;
    memcpy(buf, s->recv_buf, copy);
    if (src_ip_out) *src_ip_out = s->recv_src_ip;
    if (src_port_out) *src_port_out = s->recv_src_port;
    s->has_data = false;
    s->recv_len = 0;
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
        if (g_udp_socks[i].active && !g_udp_socks[i].is_v6 &&
            g_udp_socks[i].local_port == dst_port) {
            usize copy = len < UDP_RECV_BUF ? len : UDP_RECV_BUF;
            memcpy(g_udp_socks[i].recv_buf, data, copy);
            g_udp_socks[i].recv_len      = copy;
            g_udp_socks[i].recv_src_ip   = src_ip;
            g_udp_socks[i].recv_src_port = src_port;
            g_udp_socks[i].has_data      = true;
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
        out[n].remote_ip   = g_udp_socks[i].has_data ? g_udp_socks[i].recv_src_ip : 0;
        out[n].remote_port = g_udp_socks[i].has_data ? g_udp_socks[i].recv_src_port : 0;
        out[n].listening   = true;
        out[n].rx_queued   = g_udp_socks[i].has_data ? g_udp_socks[i].recv_len : 0;
        n++;
    }
    return n;
}
