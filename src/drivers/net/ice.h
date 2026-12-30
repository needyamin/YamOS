/* ============================================================================
 * YamKernel — Intel E810 (ice) 25/100GbE Server NIC
 * ============================================================================ */
#ifndef YAM_DRIVERS_NET_ICE_H
#define YAM_DRIVERS_NET_ICE_H

#include <nexus/types.h>

bool ice_init(void);
bool ice_is_ready(void);
bool ice_link_up(void);
bool ice_probe_seen(void);
u16  ice_probe_device(void);
u16  ice_queue_pairs(void);
u16  ice_active_queues(void);
int  ice_sriov_configure(u16 num_vfs);
void ice_selftest(void);

#endif /* YAM_DRIVERS_NET_ICE_H */
