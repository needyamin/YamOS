/* ============================================================================
 * YamKernel — Networking Stack Framework
 * ============================================================================ */
#include "net.h"
#include "../lib/kprintf.h"
#include "../nexus/graph.h"
#include "../sched/sched.h"

static net_interface_t loopback_if;

/* NIC probe order. virtio-net first: it is the device the target hardware list
 * names, and a machine that offers it rarely offers e1000 as well. Each driver
 * fills g_net_iface and returns true when it bound. */
bool virtio_net_init(void);
bool e1000_init(void);

typedef struct {
    const char *name;
    bool (*init)(void);
} nic_driver_t;

static const nic_driver_t g_nics[] = {
    { "virtio-net", virtio_net_init },
    { "e1000",      e1000_init      },
};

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

    /* Bind a NIC. The stack itself never calls a driver by name again — every
     * later packet goes through g_net_iface.send / .poll. */
    bool bound = false;
    for (u32 i = 0; i < (u32)(sizeof(g_nics) / sizeof(g_nics[0])); i++) {
        if (g_nics[i].init()) {
            kprintf_color(0xFF00FF88, "[NET] nic bound: %s\n", g_nics[i].name);
            bound = true;
            break;
        }
    }
    if (!bound)
        kprintf_color(0xFFFF3333, "[NET] no NIC bound; the stack is up but has no wire\n");

    /* Setup loopback interface mock */
    loopback_if.ip_addr = 0x7F000001; /* 127.0.0.1 */
    loopback_if.is_up = true;

    /* Register net in YamGraph */
    yam_node_id_t net_node = yamgraph_node_create(YAM_NODE_NAMESPACE, "net", NULL);
    yamgraph_edge_link(0, net_node, YAM_EDGE_OWNS, YAM_PERM_ALL);
}

void net_poll(void) {
    if (g_net_iface.poll) g_net_iface.poll();
}

void net_coop_yield(u32 spin_iter) {
    if ((spin_iter & 0x3FFu) == 0) {
        sched_yield();
    }
    __asm__ volatile("pause");
}
