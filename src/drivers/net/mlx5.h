/* ============================================================================
 * YamKernel — NVIDIA/Mellanox ConnectX-5/6/7 (mlx5) 25/100/200GbE NIC
 * ============================================================================ */
#ifndef YAM_DRIVERS_NET_MLX5_H
#define YAM_DRIVERS_NET_MLX5_H

#include <nexus/types.h>

bool mlx5_init(void);
bool mlx5_is_ready(void);
bool mlx5_link_up(void);
u16  mlx5_queue_pairs(void);
u16  mlx5_active_queues(void);

#endif /* YAM_DRIVERS_NET_MLX5_H */
