/* ============================================================================
 * YamKernel — Low-Speed Bus Framework (I2C / SMBus)
 * Phase 8 t5: controller registration, transfer API, devfs/ioctl surface.
 * ============================================================================ */
#ifndef _DRIVERS_BUS_I2C_H
#define _DRIVERS_BUS_I2C_H

#include <nexus/types.h>

#define I2C_MAX_CONTROLLERS 8

typedef struct i2c_controller {
    char name[32];
    u32  base_addr;
    u32  irq;
    u32  caps;
    bool present;
    void *priv;
    /* Transfer len bytes to/from a 7-bit address. Returns 0 on success. */
    int (*transfer)(struct i2c_controller *c, u8 addr, u8 *buf, u32 len, bool read);
} i2c_controller_t;

void i2c_init(void);
int  i2c_register_controller(const i2c_controller_t *ctrl);
i2c_controller_t *i2c_get_controller(u32 index);
u32  i2c_controller_count(void);
int  i2c_transfer(u32 index, u8 addr, u8 *buf, u32 len, bool read);
int  i2c_smbus_read_byte(u32 index, u8 addr, u8 *out);
int  i2c_smbus_write_byte(u32 index, u8 addr, u8 value);
void i2c_self_test(void);

#endif /* _DRIVERS_BUS_I2C_H */
