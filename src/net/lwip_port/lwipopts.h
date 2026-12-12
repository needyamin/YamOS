/* ============================================================================
 * YamOS — lwIP configuration (NO_SYS=1, raw API)
 *
 * The kernel has no POSIX layer and only one CPU is scheduled, so lwIP runs in
 * its no-OS mode: no netconn, no socket API, no thread sync. Every consumer
 * drives lwIP through raw callbacks and the stack is serviced from net_poll(),
 * which is the same polling model the hand-written stack used.
 * ============================================================================ */
#ifndef LWIPOPTS_H
#define LWIPOPTS_H

#include <lib/kprintf.h>

/* ---- Core ---- */
#define NO_SYS                      1
#define SYS_LIGHTWEIGHT_PROT        0
#define LWIP_TIMERS                 1
#define LWIP_SINGLE_NETIF           1

/* ---- Memory: lwIP's own pool, backed by static .bss ---- */
#define MEM_LIBC_MALLOC             0
#define MEMP_MEM_MALLOC             0
#define MEM_ALIGNMENT               8
#define MEM_SIZE                    (192 * 1024)

#define MEMP_NUM_PBUF               32
#define MEMP_NUM_RAW_PCB            8
#define MEMP_NUM_UDP_PCB            8
#define MEMP_NUM_TCP_PCB            16
#define MEMP_NUM_TCP_PCB_LISTEN     8
#define MEMP_NUM_TCP_SEG            64
#define MEMP_NUM_ARP_QUEUE          16
#define MEMP_NUM_SYS_TIMEOUT        12

#define PBUF_POOL_SIZE              32
#define PBUF_POOL_BUFSIZE           1600
#define PBUF_LINK_HLEN              14

/* ---- Protocols: what the migration is for ---- */
#define LWIP_IPV4                   1
#define LWIP_IPV6                   0
#define LWIP_ARP                    1
#define LWIP_ETHERNET               1
#define LWIP_ICMP                   1
#define LWIP_RAW                    1
#define LWIP_UDP                    1
#define LWIP_TCP                    1
#define LWIP_IGMP                   0
#define LWIP_AUTOIP                 0

/* Address acquisition stays with YamOS's own dhcpd for now, so the netif
 * address is copied in from g_net_iface instead of leased by lwIP. */
#define LWIP_DHCP                   0
#define LWIP_DNS                    0

/* ---- Netif ---- */
#define LWIP_NETIF_STATUS_CALLBACK  1
#define LWIP_NETIF_LINK_CALLBACK    1
#define LWIP_NETIF_LOOPBACK         0
#define LWIP_NETIF_HOSTNAME         0

/* ---- TCP: the reason this port exists ----
 * Congestion control, RTT estimation and fast retransmit are always on in
 * lwIP; these just size the window and buffers. */
#define TCP_MSS                     1460
#define TCP_WND                     (8 * TCP_MSS)
#define TCP_SND_BUF                 (8 * TCP_MSS)
#define TCP_SND_QUEUELEN            ((4 * (TCP_SND_BUF) + (TCP_MSS - 1)) / (TCP_MSS))
#define TCP_QUEUE_OOSEQ             1
#define TCP_LISTEN_BACKLOG          1
#define LWIP_WND_SCALE              0
#define TCP_TMR_INTERVAL            100
#define LWIP_TCP_KEEPALIVE          0

/* ---- APIs we do not use ---- */
#define LWIP_NETCONN                0
#define LWIP_SOCKET                 0
#define LWIP_COMPAT_SOCKETS         0
#define LWIP_PPP_API                0
#define LWIP_SNMP                   0

/* ---- Diagnostics: route to kprintf, never to stdio ---- */
/* lwIP counts inbound echo replies in lwip_stats.mib2.icmpinechoreps, which is
 * the only way to observe one: ip4.c sends ICMP to icmp_input(), which consumes
 * echo replies without ever calling raw_input(). The lwping command uses this
 * counter as its success signal instead of a raw PCB callback. */
#define LWIP_STATS                  1
#define MIB2_STATS                  1
#define LWIP_STATS_DISPLAY          0
#define LWIP_DEBUG                  0
#define LWIP_NOASSERT               0

#define LWIP_PLATFORM_DIAG(x)   do { kprintf x; } while (0)
#define LWIP_PLATFORM_ASSERT(x) do { \
        kprintf("[LWIP] ASSERT: %s (%s:%d)\n", x, __FILE__, __LINE__); \
    } while (0)

/* ---- RNG: no RDRAND guarantee on QEMU's qemu64, so the port mixes TSC ---- */
unsigned int lwip_port_rand_raw(void);
#define LWIP_RAND() ((u32_t)lwip_port_rand_raw())

/* YamOS's own net_socket.h already provides htons/ntohs/htonl/ntohl (as static
 * inline functions and macros). If lwIP also defines those names as macros, the
 * two collide and lwIP's `#define htons(x) lwip_htons(x)` rewrites YamOS's
 * `static inline u16 htons(...)` into a duplicate lwip_htons definition.
 * lwIP calls lwip_htons() internally regardless, so it loses nothing here. */
#define LWIP_DONT_PROVIDE_BYTEORDER_FUNCTIONS 1

#endif /* LWIPOPTS_H */
