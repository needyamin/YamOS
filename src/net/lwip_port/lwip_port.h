/* ============================================================================
 * YamOS — lwIP port interface
 * ============================================================================ */
#ifndef _NET_LWIP_PORT_H
#define _NET_LWIP_PORT_H

#include <nexus/types.h>

/* True once lwip_port_init() has registered the netif. The native stack keeps
 * running until the port replaces its consumers, so inbound frames are only
 * handed to lwIP while this is set. */
extern bool g_lwip_active;

/* Register the e1000 netif and bring lwIP up. Safe to call once, at boot. */
bool lwip_port_init(void);

/* Copy the address dhcpd leased into g_net_iface over to the lwIP netif. */
void lwip_port_sync_addr(void);

/* Hand one received ethernet frame to lwIP (called from net_receive). */
void lwip_port_input(const void *data, usize len);

/* Service lwIP timers (retransmit, TIME_WAIT, ...). Called from net_poll. */
void lwip_port_poll(void);

/* ICMP echo through the lwIP raw API. Returns 0 on reply, -1 on timeout,
 * -2 if the stack is not up. Host byte order in, like the shell's ping. */
int lwip_port_ping(u32 ip_host_order, u32 timeout_ms);

#endif /* _NET_LWIP_PORT_H */
