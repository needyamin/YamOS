/* ============================================================================
 * YamKernel — virtio-net (legacy/transitional PCI transport)
 * ============================================================================ */
#ifndef YAM_DRIVERS_NET_VIRTIO_NET_H
#define YAM_DRIVERS_NET_VIRTIO_NET_H

#include <nexus/types.h>

/* Probes 1af4:1000, sets up both virtqueues and fills g_net_iface.
 * Returns true when it bound, so net_init() can fall back to e1000. */
bool virtio_net_init(void);
bool virtio_net_is_ready(void);
u16  virtio_net_queue_pairs(void);
u64  virtio_net_msix_irqs(void);

#endif
