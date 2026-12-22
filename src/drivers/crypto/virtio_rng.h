/* ============================================================================
 * YamKernel — VirtIO Entropy Source (virtio-rng, Legacy + Modern VirtIO 1.2)
 * ============================================================================ */
#ifndef YAM_DRIVERS_VIRTIO_RNG_H
#define YAM_DRIVERS_VIRTIO_RNG_H

#include <nexus/types.h>

#define VIRTIO_TYPE_RNG        4u
#define VIRTIO_LEGACY_ID_RNG   0x1005u
#define VIRTIO_MODERN_ID_RNG   (0x1040u + VIRTIO_TYPE_RNG)

typedef struct {
    bool present;
    bool modern;
    bool msix_enabled;
    bool health_ok;
    u64  bytes_drawn;
    u64  requests_ok;
    u64  health_failures;
} virtio_rng_stats_t;

void  virtio_rng_init(void);
bool  virtio_rng_present(void);
bool  virtio_rng_health_ok(void);
usize virtio_rng_read(void *out, usize len);
void  virtio_rng_get_stats(virtio_rng_stats_t *out);

#endif /* YAM_DRIVERS_VIRTIO_RNG_H */
