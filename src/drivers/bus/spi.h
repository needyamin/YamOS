/* ============================================================================
 * YamKernel — Low-Speed Bus Framework (SPI)
 * Phase 8 t5: controller registration, full-duplex transfer, devfs/ioctl.
 * ============================================================================ */
#ifndef _DRIVERS_BUS_SPI_H
#define _DRIVERS_BUS_SPI_H

#include <nexus/types.h>

#define SPI_MAX_CONTROLLERS 8

typedef struct spi_controller {
    char name[32];
    u32  base_addr;
    u32  irq;
    u32  caps;
    bool present;
    void *priv;
    /* Full-duplex transfer: tx and rx may alias. Returns 0 on success. */
    int (*transfer)(struct spi_controller *c, u32 cs, const u8 *tx, u8 *rx,
                    u32 len, u32 mode, u32 speed_hz);
} spi_controller_t;

void spi_init(void);
int  spi_register_controller(const spi_controller_t *ctrl);
spi_controller_t *spi_get_controller(u32 index);
u32  spi_controller_count(void);
int  spi_transfer(u32 index, u32 cs, const u8 *tx, u8 *rx, u32 len, u32 mode, u32 speed_hz);
void spi_self_test(void);

#endif /* _DRIVERS_BUS_SPI_H */
