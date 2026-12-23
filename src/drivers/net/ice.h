/* ============================================================================
 * YamKernel — Intel E810 (ice) 25/100GbE Server NIC — identify baseline
 * ============================================================================ */
#ifndef YAM_DRIVERS_NET_ICE_H
#define YAM_DRIVERS_NET_ICE_H

#include <nexus/types.h>

bool ice_init(void);
bool ice_is_ready(void);
bool ice_probe_seen(void);
u16  ice_probe_device(void);
u16  ice_queue_pairs(void);

#endif /* YAM_DRIVERS_NET_ICE_H */
