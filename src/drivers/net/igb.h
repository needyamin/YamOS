/* ============================================================================
 * YamKernel — Intel igb (82575/82576/82580/I350/I210) Gigabit Server NIC
 * ============================================================================ */
#ifndef YAM_DRIVERS_NET_IGB_H
#define YAM_DRIVERS_NET_IGB_H

#include <nexus/types.h>

bool igb_init(void);
bool igb_is_ready(void);
bool igb_link_up(void);
u16  igb_queue_pairs(void);
u16  igb_active_queues(void);
u32  igb_link_speed_mbps(void);
bool igb_link_full_duplex(void);
u64  igb_msix_irqs(void);
void igb_poll(void);

#endif /* YAM_DRIVERS_NET_IGB_H */
