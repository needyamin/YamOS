/* ============================================================================
 * YamKernel — Google Cloud gVNIC Driver (1ae0:0042)
 * ============================================================================ */
#ifndef YAM_DRIVERS_NET_GVNIC_H
#define YAM_DRIVERS_NET_GVNIC_H

#include <nexus/types.h>

#define GVNIC_PCI_VENDOR     0x1AE0u
#define GVNIC_PCI_DEVICE     0x0042u

bool gvnic_init(void);
bool gvnic_is_ready(void);
int  gvnic_selftest(u16 num_queues, u16 mtu, u32 *out_msix_vecs, u32 *out_rx_pkts, u32 *out_tx_pkts);

#endif /* YAM_DRIVERS_NET_GVNIC_H */
