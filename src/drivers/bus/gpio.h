/* ============================================================================
 * YamKernel — Low-Speed Bus Framework (GPIO)
 * Phase 8 t5: controller registration, pin direction/value, devfs/ioctl.
 * ============================================================================ */
#ifndef _DRIVERS_BUS_GPIO_H
#define _DRIVERS_BUS_GPIO_H

#include <nexus/types.h>

#define GPIO_MAX_CONTROLLERS 8
#define GPIO_MAX_PINS        64u

typedef struct gpio_controller {
    char name[32];
    u32  base_addr;
    u32  irq;
    u32  pins;
    u32  caps;
    bool present;
    void *priv;
    int (*get)(struct gpio_controller *c, u32 pin, u32 *value);
    int (*set)(struct gpio_controller *c, u32 pin, u32 value);
    int (*direction)(struct gpio_controller *c, u32 pin, bool output);
} gpio_controller_t;

void gpio_init(void);
int  gpio_register_controller(const gpio_controller_t *ctrl);
gpio_controller_t *gpio_get_controller(u32 index);
u32  gpio_controller_count(void);
int  gpio_get(u32 index, u32 pin, u32 *value);
int  gpio_set(u32 index, u32 pin, u32 value);
int  gpio_direction(u32 index, u32 pin, bool output);
void gpio_self_test(void);

#endif /* _DRIVERS_BUS_GPIO_H */
