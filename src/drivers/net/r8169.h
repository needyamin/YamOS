/* ============================================================================
 * YamKernel — Realtek RTL8168/8169/8111/8125/8126 (r8169/r8125) GbE/2.5GbE NIC
 * ============================================================================ */
#ifndef YAM_DRIVERS_NET_R8169_H
#define YAM_DRIVERS_NET_R8169_H

#include <nexus/types.h>

bool r8169_init(void);
bool r8169_is_ready(void);
bool r8169_link_up(void);
u16  r8169_queue_pairs(void);
u32  r8169_link_speed_mbps(void);

#endif /* YAM_DRIVERS_NET_R8169_H */
