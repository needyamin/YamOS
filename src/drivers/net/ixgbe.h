/* ============================================================================
 * YamKernel — Intel ixgbe (82598/82599/X540/X550/X552) 10GbE Server NIC
 * ============================================================================ */
#ifndef YAM_DRIVERS_NET_IXGBE_H
#define YAM_DRIVERS_NET_IXGBE_H

#include <nexus/types.h>

bool ixgbe_init(void);
bool ixgbe_is_ready(void);
bool ixgbe_link_up(void);
u16  ixgbe_queue_pairs(void);

#endif /* YAM_DRIVERS_NET_IXGBE_H */
