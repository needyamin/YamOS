/* ============================================================================
 * YamKernel — DNS Resolver
 * A-record lookup via UDP port 53.
 * ============================================================================ */
#include "net.h"
#include "../lib/kprintf.h"
#include "../lib/string.h"
#include "../mem/heap.h"

extern void devfs_rng_bytes(u8 *out, usize len);

static u16 dns_rand_u16(void) {
    u16 v = 0;
    devfs_rng_bytes((u8 *)&v, sizeof(v));
    return v;
}

static u16 dns_rand_sport(void) {
    return (u16)(16384u + (dns_rand_u16() % (60999u - 16384u + 1u)));
}

#define DNS_PORT 53
#define DNS_BUF  512

typedef struct __attribute__((packed)) {
    u16 id;
    u16 flags;
    u16 qdcount;
    u16 ancount;
    u16 nscount;
    u16 arcount;
} dns_hdr_t;

static volatile u32  g_dns_result = 0;
static volatile bool g_dns_done   = false;
static volatile u16  g_dns_query_id = 0x1234;
static u8            g_dns_result6[16];
static volatile bool g_dns_result6_valid = false;

static void dns_callback(u32 src_ip, u16 src_port, const void *data, usize len) {
    (void)src_ip; (void)src_port;
    if (!data || len < sizeof(dns_hdr_t)) return;
    const dns_hdr_t *hdr = (const dns_hdr_t *)data;
    if (ntohs(hdr->id) != g_dns_query_id) return;
    if (!(ntohs(hdr->flags) & 0x8000)) return; /* Not a response */
    if (ntohs(hdr->ancount) == 0) { g_dns_done = true; return; }

    /* Skip question section */
    const u8 *p = (const u8 *)data + sizeof(dns_hdr_t);
    const u8 *end = (const u8 *)data + len;

    /* Skip QNAME (labels), bounds-checked against the packet end. */
    int qjumps = 0;
    while (p < end && *p != 0) {
        if (++qjumps > 128) { g_dns_done = true; return; }
        if ((*p & 0xC0) == 0xC0) {
            if (p + 2 > end) { g_dns_done = true; return; }
            p += 2;
            goto done_name;
        }
        usize llen = (usize)(*p);
        if (llen > 63 || llen + 1 > (usize)(end - p)) { g_dns_done = true; return; }
        p += llen + 1;
    }
    if (p < end) p++; /* null terminator */
done_name:
    if (p + 4 > end) { g_dns_done = true; return; }
    p += 4; /* skip QTYPE and QCLASS */

    /* Parse first answer */
    int an_guard = 0;
    while (p < end && ++an_guard <= 64) {
        /* Skip NAME (pointer or label) */
        if (p >= end) break;
        if ((*p & 0xC0) == 0xC0) {
            if (p + 2 > end) break;
            p += 2;
        } else {
            int ajumps = 0;
            while (p < end && *p) {
                if (++ajumps > 128) { p = end; break; }
                usize llen = (usize)(*p);
                if (llen > 63 || llen + 1 > (usize)(end - p)) { p = end; break; }
                p += llen + 1;
            }
            if (p < end) p++;
        }

        if (p + 10 > end) break;
        u16 rtype  = ((u16)p[0] << 8) | p[1];
        u16 rdlen  = ((u16)p[8] << 8) | p[9];
        p += 10;
        if ((usize)rdlen > (usize)(end - p)) break;

        if (rtype == 1 && rdlen == 4) { /* A record */
            g_dns_result = ((u32)p[0]<<24)|((u32)p[1]<<16)|((u32)p[2]<<8)|p[3];
            g_dns_done = true;
            return;
        }
        if (rtype == 28 && rdlen == 16) { /* AAAA record */
            memcpy(g_dns_result6, p, 16);
            g_dns_result6_valid = true;
            g_dns_done = true;
            return;
        }
        p += rdlen;
    }
    g_dns_done = true;
}

/* Phase 5 fuzz harness entry point: run the DNS response parser over an
 * untrusted packet without leaking resolver state between corpus entries. */
int dns_fuzz_packet(const void *data, usize len) {
    if (!data || len < sizeof(dns_hdr_t)) return -1;
    const dns_hdr_t *hdr = (const dns_hdr_t *)data;
    u16 saved_id = g_dns_query_id;
    u32 saved_result = g_dns_result;
    bool saved_done = g_dns_done;
    bool saved_v6 = g_dns_result6_valid;
    g_dns_query_id = ntohs(hdr->id);
    g_dns_result = 0;
    g_dns_result6_valid = false;
    g_dns_done = false;
    dns_callback(0, 0, data, len);
    g_dns_query_id = saved_id;
    g_dns_result = saved_result;
    g_dns_done = saved_done;
    g_dns_result6_valid = saved_v6;
    return 0;
}

void net_dns_init(void) {
    udp_register_callback(DNS_PORT + 1000, dns_callback); /* listen on ephemeral */
    kprintf_color(0xFF888888, "[DNS] Resolver ready\n");
}

int dns_resolve(const char *hostname, u32 *ip_out) {
    if (!hostname || !ip_out) return -1;
    if (!g_net_iface.is_up || !g_net_iface.dns_server) return -1;

    u8 buf[DNS_BUF];
    memset(buf, 0, sizeof(buf));

    dns_hdr_t *h = (dns_hdr_t *)buf;
    g_dns_query_id = dns_rand_u16();
    if (g_dns_query_id == 0) g_dns_query_id = 0x5A3Cu;
    h->id      = htons(g_dns_query_id);
    h->flags   = htons(0x0100); /* Standard query, recursion desired */
    h->qdcount = htons(1);

    /* Encode hostname as DNS labels (strict RFC 1035 bounds checks) */
    u8 *p = buf + sizeof(dns_hdr_t);
    u8 *buf_end = buf + DNS_BUF;
    const char *name = hostname;
    while (*name) {
        const char *dot = name;
        while (*dot && *dot != '.') dot++;
        usize llen = (usize)(dot - name);
        if (llen == 0 || llen > 63) return -1;
        /* Need 1 (len) + llen + 1 (null) + 4 (QTYPE/QCLASS) bytes remaining */
        if ((usize)(buf_end - p) < llen + 6u) return -1;
        *p++ = (u8)llen;
        memcpy(p, name, llen);
        p += llen;
        if (*dot == '.') dot++;
        name = dot;
    }
    if ((usize)(buf_end - p) < 5u) return -1;
    *p++ = 0; /* Null terminator */
    *p++ = 0; *p++ = 1; /* QTYPE = A */
    *p++ = 0; *p++ = 1; /* QCLASS = IN */
    usize query_len = (usize)(p - buf);

    g_dns_result = 0;
    g_dns_result6_valid = false;
    g_dns_done   = false;

    u16 sport = dns_rand_sport();
    int sock = udp_socket();
    udp_register_callback(sport, dns_callback);
    udp_bind(sock, sport);
    udp_sendto(sock, buf, query_len, g_net_iface.dns_server, DNS_PORT);

    /* Wait for response (up to 3s) */
    for (int i = 0; i < 3000000 && !g_dns_done; i++) {
        if ((i % 1000) == 0) net_poll();
        net_coop_yield((u32)i);
    }
    udp_unregister_callback(sport, dns_callback);

    if (!g_dns_done || !g_dns_result) return -1;
    *ip_out = g_dns_result;

    kprintf_color(0xFF00FF88, "[DNS] %s → %u.%u.%u.%u\n", hostname,
                  (g_dns_result>>24)&0xFF, (g_dns_result>>16)&0xFF,
                  (g_dns_result>>8)&0xFF,   g_dns_result&0xFF);
    return 0;
}

int dns_resolve_aaaa(const char *hostname, u8 out[16]) {
    if (!hostname || !out) return -1;
    if (!g_net_iface.is_up || !g_net_iface.dns_server) return -1;

    u8 buf[DNS_BUF];
    memset(buf, 0, sizeof(buf));

    dns_hdr_t *h = (dns_hdr_t *)buf;
    g_dns_query_id = dns_rand_u16();
    if (g_dns_query_id == 0) g_dns_query_id = 0x7B4Du;
    h->id      = htons(g_dns_query_id);
    h->flags   = htons(0x0100);
    h->qdcount = htons(1);

    u8 *p = buf + sizeof(dns_hdr_t);
    const char *name = hostname;
    while (*name) {
        const char *dot = name;
        while (*dot && *dot != '.') dot++;
        usize llen = (usize)(dot - name);
        if (llen == 0 || llen > 63) return -1;
        *p++ = (u8)llen;
        memcpy(p, name, llen);
        p += llen;
        if (*dot == '.') dot++;
        name = dot;
    }
    *p++ = 0;
    *p++ = 0; *p++ = 28; /* QTYPE = AAAA */
    *p++ = 0; *p++ = 1;  /* QCLASS = IN */
    usize query_len = (usize)(p - buf);

    g_dns_result6_valid = false;
    g_dns_done = false;

    u16 sport = dns_rand_sport();
    int sock = udp_socket();
    udp_register_callback(sport, dns_callback);
    udp_bind(sock, sport);
    udp_sendto(sock, buf, query_len, g_net_iface.dns_server, DNS_PORT);

    for (int i = 0; i < 3000000 && !g_dns_done; i++) {
        if ((i % 1000) == 0) net_poll();
        net_coop_yield((u32)i);
    }
    udp_unregister_callback(sport, dns_callback);
    if (!g_dns_done || !g_dns_result6_valid) return -1;
    memcpy(out, g_dns_result6, 16);
    return 0;
}

/* Self-test: feed a synthetic AAAA response through the resolver parser. */
int dns_aaaa_selftest(void) {
    u8 pkt[64];
    memset(pkt, 0, sizeof(pkt));
    usize n = 0;
    pkt[n++] = 0x12; pkt[n++] = 0x34;          /* id */
    pkt[n++] = 0x81; pkt[n++] = 0x80;          /* response, no error */
    pkt[n++] = 0x00; pkt[n++] = 0x01;          /* qdcount = 1 */
    pkt[n++] = 0x00; pkt[n++] = 0x01;          /* ancount = 1 */
    pkt[n++] = 0x00; pkt[n++] = 0x00;
    pkt[n++] = 0x00; pkt[n++] = 0x00;
    /* QNAME: ipv6.test */
    pkt[n++] = 4; pkt[n++] = 'i'; pkt[n++] = 'p'; pkt[n++] = 'v'; pkt[n++] = '6';
    pkt[n++] = 4; pkt[n++] = 't'; pkt[n++] = 'e'; pkt[n++] = 's'; pkt[n++] = 't';
    pkt[n++] = 0;
    pkt[n++] = 0x00; pkt[n++] = 0x1C;          /* QTYPE AAAA */
    pkt[n++] = 0x00; pkt[n++] = 0x01;          /* QCLASS IN */
    /* Answer: name pointer to 0x0C, type AAAA, class IN, ttl 60, rdlen 16 */
    pkt[n++] = 0xC0; pkt[n++] = 0x0C;
    pkt[n++] = 0x00; pkt[n++] = 0x1C;
    pkt[n++] = 0x00; pkt[n++] = 0x01;
    pkt[n++] = 0x00; pkt[n++] = 0x00; pkt[n++] = 0x00; pkt[n++] = 0x3C;
    pkt[n++] = 0x00; pkt[n++] = 0x10;
    /* 2001:db8::1 */
    static const u8 addr[16] = {0x20,0x01,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,1};
    memcpy(pkt + n, addr, 16);
    n += 16;

    u16 saved_id = g_dns_query_id;
    bool saved_done = g_dns_done;
    bool saved_v6 = g_dns_result6_valid;
    u8 saved6[16];
    memcpy(saved6, g_dns_result6, 16);

    g_dns_query_id = 0x1234;
    g_dns_done = false;
    g_dns_result6_valid = false;
    dns_callback(0, 0, pkt, n);
    int ok = (g_dns_done && g_dns_result6_valid &&
              memcmp(g_dns_result6, addr, 16) == 0) ? 0 : -1;

    g_dns_query_id = saved_id;
    g_dns_done = saved_done;
    g_dns_result6_valid = saved_v6;
    memcpy(g_dns_result6, saved6, 16);
    return ok;
}
