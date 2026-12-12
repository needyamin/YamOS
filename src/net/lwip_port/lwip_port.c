/* ============================================================================
 * YamOS — lwIP port glue
 *
 * The whole adapter is: one netif, one output callback, one input path and a
 * timer pump. Everything below this line (e1000, net_poll) is unchanged; every-
 * thing above it (consumers) is what the migration has to rewrite.
 * ============================================================================ */
#include <nexus/types.h>
#include <lib/string.h>
#include <lib/kprintf.h>

/* YamOS headers first: net_socket.h defines htons/ntohs, and lwIP's def.h
 * would otherwise macro-rewrite those definitions if it were included first. */
#include "../net.h"
#include "../../drivers/net/e1000.h"
#include "../../drivers/timer/pit.h"
#include "../../sched/sched.h"

#include "lwip/opt.h"
#include "lwip/init.h"
#include "lwip/def.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/etharp.h"
#include "lwip/ip4_addr.h"
#include "lwip/ip_addr.h"
#include "lwip/prot/icmp.h"
#include "lwip/raw.h"
#include "lwip/timeouts.h"
#include "lwip/stats.h"
#include "lwip/inet_chksum.h"
#include "netif/ethernet.h"

#include "lwip_port.h"

/* Largest frame we can linearise for the e1000 TX ring. */
#define LWIP_PORT_MAX_FRAME 1600

struct netif g_lwip_netif;
bool g_lwip_active = false;
static bool g_lwip_netif_ready = false;

/* ---- Time and randomness ---------------------------------------------- */

/* lwIP's timeout engine is driven by sys_now(); the kernel tick is the only
 * monotonic clock that survives the IO-APIC delivery bug. */
u32_t sys_now(void) {
    return (u32_t)pit_uptime_ms();
}

/* QEMU's qemu64 CPU has no RDRAND, so mix the TSC instead of guessing. */
unsigned int lwip_port_rand_raw(void) {
    static u64 state = 0x2545F4914F6CDD1DULL;
    u64 tsc = 0;
    __asm__ volatile ("rdtsc" : "=A"(tsc));
    state ^= tsc;
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    return (unsigned int)(state >> 32);
}

/* ---- Netif callbacks --------------------------------------------------- */

static err_t lwip_netif_output(struct netif *netif, struct pbuf *p) {
    u8 frame[LWIP_PORT_MAX_FRAME];

    (void)netif;
    if (!p || p->tot_len > sizeof(frame)) return ERR_BUF;
    if (!g_net_iface.send) return ERR_IF;

    if (pbuf_copy_partial(p, frame, p->tot_len, 0) != p->tot_len) return ERR_BUF;
    g_net_iface.send(frame, p->tot_len);
    return ERR_OK;
}

static err_t lwip_netif_init_cb(struct netif *netif) {
    netif->name[0] = 'e';
    netif->name[1] = 'n';
    netif->mtu = 1500;
    netif->hwaddr_len = 6;
    memcpy(netif->hwaddr, g_net_iface.mac_addr, 6);
    netif->output = etharp_output;
    netif->linkoutput = lwip_netif_output;
    netif->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP | NETIF_FLAG_LINK_UP;
    return ERR_OK;
}

/* ---- Address sync ------------------------------------------------------ */

void lwip_port_sync_addr(void) {
    ip4_addr_t ip, nm, gw;

    if (!g_lwip_netif_ready) return;

    /* g_net_iface keeps addresses in host byte order; lwIP wants network. */
    ip.addr = lwip_htonl(g_net_iface.ip_addr);
    nm.addr = lwip_htonl(g_net_iface.netmask);
    gw.addr = lwip_htonl(g_net_iface.gateway);

    netif_set_addr(&g_lwip_netif, &ip, &nm, &gw);
    netif_set_link_up(&g_lwip_netif);
    netif_set_up(&g_lwip_netif);
}

/* ---- Input path -------------------------------------------------------- */

void lwip_port_input(const void *data, usize len) {
    struct pbuf *p;

    if (!g_lwip_active) return;
    if (len == 0 || len > LWIP_PORT_MAX_FRAME) return;

    p = pbuf_alloc(PBUF_RAW, (u16_t)len, PBUF_POOL);
    if (!p) return;

    if (pbuf_take(p, data, (u16_t)len) != ERR_OK) {
        pbuf_free(p);
        return;
    }

    /* ethernet_input() strips the link header and owns the pbuf afterwards;
     * it frees it on error, so a non-ERR_OK result needs no cleanup here. */
    if (g_lwip_netif.input(p, &g_lwip_netif) != ERR_OK) {
        pbuf_free(p);
    }
}

/* ---- Timer pump -------------------------------------------------------- */

void lwip_port_poll(void) {
    if (!g_lwip_active) return;
    sys_check_timeouts();
}

/* ---- Bring-up ---------------------------------------------------------- */

bool lwip_port_init(void) {
    ip4_addr_t ip, nm, gw;

    if (g_lwip_netif_ready) return true;

    lwip_init();

    IP4_ADDR(&ip, 0, 0, 0, 0);
    IP4_ADDR(&nm, 0, 0, 0, 0);
    IP4_ADDR(&gw, 0, 0, 0, 0);

    if (!netif_add(&g_lwip_netif, &ip, &nm, &gw, NULL,
                   lwip_netif_init_cb, ethernet_input)) {
        kprintf("[LWIP] netif_add failed\n");
        return false;
    }

    netif_set_default(&g_lwip_netif);
    netif_set_up(&g_lwip_netif);
    netif_set_link_up(&g_lwip_netif);

    g_lwip_netif_ready = true;
    lwip_port_sync_addr();

    /* Deliberately does NOT take the input path: the native stack still serves
     * dhcpd, httpd, telnetd and ypkg. Consumers are moved over one at a time
     * and only the ones already ported claim the frames they need. */
    kprintf("[LWIP] %s netif en0 ready, mss=%u wnd=%u sndbuf=%u (native stack owns input)\n",
            LWIP_VERSION_STRING, (u32)TCP_MSS, (u32)TCP_WND, (u32)TCP_SND_BUF);
    return true;
}

/* ---- ICMP echo (raw API proof of the seam) ----------------------------- */

static volatile bool ping_done;
static volatile int  ping_result;
static u16_t         ping_id;
static u16_t         ping_seq;

static u8_t lwip_ping_recv(void *arg, struct raw_pcb *pcb, struct pbuf *p,
                           const ip_addr_t *addr) {
    u8_t buf[64];
    u16_t n;
    struct icmp_echo_hdr *h;

    (void)arg; (void)pcb; (void)addr;

    if (p->tot_len < sizeof(struct icmp_echo_hdr)) return 0;
    n = (p->tot_len < sizeof(buf)) ? (u16_t)p->tot_len : (u16_t)sizeof(buf);
    if (pbuf_copy_partial(p, buf, n, 0) != n) return 0;

    h = (struct icmp_echo_hdr *)buf;
    if (h->type == ICMP_ER && h->id == ping_id) {
        ping_result = 0;
        ping_done = true;
    }
    /* Not consumed: lwIP frees the pbuf. */
    return 0;
}

static int lwip_ping_once(u32 ip_host_order, u32 timeout_ms) {
    struct raw_pcb *pcb;
    struct pbuf *p;
    struct icmp_echo_hdr *h;
    ip_addr_t target;
    u32 start;
    int rc = -1;

    if (!g_lwip_netif_ready) return -2;

    lwip_port_sync_addr();

    pcb = raw_new(IP_PROTO_ICMP);
    if (!pcb) return -2;
    raw_recv(pcb, lwip_ping_recv, NULL);

    ping_id = (u16_t)(lwip_port_rand_raw() & 0xFFFFu);
    ping_seq = 0;
    ping_result = -1;
    ping_done = false;

    /* LWIP_IPV6 is 0, so ip_addr_t is ip4_addr_t and IP_ADDR4 works directly. */
    IP_ADDR4(&target,
             (u8)((ip_host_order >> 24) & 0xFF), (u8)((ip_host_order >> 16) & 0xFF),
             (u8)((ip_host_order >> 8) & 0xFF),  (u8)(ip_host_order & 0xFF));
    p = pbuf_alloc(PBUF_IP, sizeof(struct icmp_echo_hdr), PBUF_RAM);
    if (!p) { raw_remove(pcb); return -2; }

    h = (struct icmp_echo_hdr *)p->payload;
    ICMPH_TYPE_SET(h, ICMP_ECHO);
    ICMPH_CODE_SET(h, 0);
    h->chksum = 0;
    h->id = lwip_htons(ping_id);
    h->seqno = lwip_htons(++ping_seq);
    h->chksum = inet_chksum(h, sizeof(struct icmp_echo_hdr));

    if (raw_sendto(pcb, p, &target) == ERR_OK) {
        u32 before = lwip_stats.mib2.icmpinechoreps;

        start = (u32)pit_uptime_ms();
        /* Observe the reply through lwIP's own counter, not through the raw
         * callback: ip4.c hands ICMP to icmp_input(), which consumes echo
         * replies without calling raw_input(), so a raw PCB never fires. */
        while (((u32)pit_uptime_ms() - start) < timeout_ms) {
            if (lwip_stats.mib2.icmpinechoreps != before) { rc = 0; break; }
            net_poll();
            sched_yield();
        }
    }

    pbuf_free(p);
    raw_remove(pcb);
    return rc;
}

int lwip_port_ping(u32 ip_host_order, u32 timeout_ms) {
    bool prev;
    int rc;

    if (!g_lwip_netif_ready) return -2;

    /* Claim the input path only for the duration of the exchange, then hand it
     * straight back. The native stack has to keep serving dhcpd, httpd, telnetd
     * and ypkg until each of them is ported. */
    prev = g_lwip_active;
    g_lwip_active = true;
    rc = lwip_ping_once(ip_host_order, timeout_ms);
    g_lwip_active = prev;
    return rc;
}
