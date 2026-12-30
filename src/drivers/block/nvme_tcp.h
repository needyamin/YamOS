/* ============================================================================
 * YamKernel — NVMe-oF/TCP Multipath Initiator (RFC 8915/NVMe-TCP 1.0)
 * ============================================================================ */
#ifndef YAM_DRIVERS_BLOCK_NVME_TCP_H
#define YAM_DRIVERS_BLOCK_NVME_TCP_H

#include <nexus/types.h>

void nvme_tcp_init(void);
void nvme_tcp_self_test(void);
u32  nvme_tcp_session_count(void);
bool nvme_tcp_get_session(u32 idx, char *nqn_out, usize cap, u32 *active_path, u32 *failovers);

#endif /* YAM_DRIVERS_BLOCK_NVME_TCP_H */
