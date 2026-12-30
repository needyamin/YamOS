#ifndef YAM_DRIVERS_BLOCK_NVME_H
#define YAM_DRIVERS_BLOCK_NVME_H

#include <nexus/types.h>

typedef struct {
    u8  valid;
    u8  critical_warning;
    i16 temp_c;
    u8  avail_spare;
    u8  spare_thresh;
    u8  percent_used;
    u64 data_units_read;
    u64 data_units_written;
    u64 power_on_hours;
    u64 unsafe_shutdowns;
    u64 media_errors;
} nvme_smart_t;

void nvme_init_all(void);
void nvme_hotplug_poll(void);
u32  nvme_controller_count(void);
u32  nvme_queue_count(u32 ctrl_idx);
u64  nvme_irq_count(u32 ctrl_idx);
u32  nvme_namespace_count(u32 ctrl_idx);
bool nvme_ctrl_online(u32 ctrl_idx);
bool nvme_ctrl_has_vwc(u32 ctrl_idx);
bool nvme_get_smart(u32 ctrl_idx, nvme_smart_t *out);

#endif /* YAM_DRIVERS_BLOCK_NVME_H */
