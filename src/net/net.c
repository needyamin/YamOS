/* ============================================================================
 * YamKernel — Networking Stack Framework
 * ============================================================================ */
#include "net.h"
#include "../lib/kprintf.h"
#include "../nexus/graph.h"
#include "../sched/sched.h"
#include "lwip_port/lwip_port.h"

static net_interface_t loopback_if;

void e1000_init(void);
void e1000_poll(void);

void net_init(void) {
    kprintf_color(0xFF00DDFF, "[NET] Initializing Network Protocol Stack...\n");
    
    net_arp_init();
    net_ip_init();
    net_tcp_init();
    net_udp_init();
    net_icmp_init();
    net_dhcp_init();
    net_dns_init();
    net_http_init();
    net_tls_init();

    /* Initialize Hardware Drivers */
    e1000_init();

    /* Setup loopback interface mock */
    loopback_if.ip_addr = 0x7F000001; /* 127.0.0.1 */
    loopback_if.is_up = true;

    /* Register net in YamGraph */
    yam_node_id_t net_node = yamgraph_node_create(YAM_NODE_NAMESPACE, "net", NULL);
    yamgraph_edge_link(0, net_node, YAM_EDGE_OWNS, YAM_PERM_ALL);
}

void net_poll(void) {
    e1000_poll();
    /* lwIP's retransmit / TIME_WAIT / delayed-ACK timers advance only when
     * this is called; every existing busy-wait loop already calls net_poll(),
     * so the pump rides along with the polling model that was already here. */
    lwip_port_poll();
}

void net_coop_yield(u32 spin_iter) {
    if ((spin_iter & 0x3FFu) == 0) {
        sched_yield();
    }
    __asm__ volatile("pause");
}
