#ifndef YAM_DRIVERS_BLOCK_NVME_H
#define YAM_DRIVERS_BLOCK_NVME_H

#include <nexus/types.h>

void nvme_init_all(void);
u32  nvme_controller_count(void);
u32  nvme_queue_count(u32 ctrl_idx);
u64  nvme_irq_count(u32 ctrl_idx);

#endif /* YAM_DRIVERS_BLOCK_NVME_H */
