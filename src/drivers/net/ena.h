/* ============================================================================
 * YamKernel — AWS Elastic Network Adapter (ENA) Driver (1d0f:ec20)
 * ============================================================================ */
#ifndef YAM_DRIVERS_NET_ENA_H
#define YAM_DRIVERS_NET_ENA_H

#include <nexus/types.h>

#define ENA_PCI_VENDOR        0x1D0Fu
#define ENA_PCI_DEVICE_PF     0xEC20u
#define ENA_PCI_DEVICE_LLQ    0xEC21u

bool ena_init(void);
bool ena_is_ready(void);
int  ena_selftest(u16 num_queues, u16 mtu, u32 *out_msix_vecs, u32 *out_rx_pkts, u32 *out_tx_pkts);

#endif /* YAM_DRIVERS_NET_ENA_H */
