/* ============================================================================
 * YamKernel — Broadcom NetXtreme-E (bnxt) 10/25/100GbE Server NIC
 * ============================================================================ */
#ifndef YAM_DRIVERS_NET_BNXT_H
#define YAM_DRIVERS_NET_BNXT_H

#include <nexus/types.h>

bool bnxt_init(void);
bool bnxt_is_ready(void);
bool bnxt_link_up(void);
u16  bnxt_queue_pairs(void);
u16  bnxt_active_queues(void);

#endif /* YAM_DRIVERS_NET_BNXT_H */
