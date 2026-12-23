/* ============================================================================
 * YamKernel — SPI controller framework (Phase 8 t5)
 * ============================================================================
 * Controller-agnostic full-duplex transfers with chip-select, mode and clock
 * parameters. A simulated SPI NOR/loopback device backs controller 0 so the
 * framework, ioctl path and tests work on machines without a physical SPI
 * master. Real controllers register via spi_register_controller().
 */
#include <nexus/panic.h>
#include "spi.h"
#include "../../lib/kprintf.h"
#include "../../lib/string.h"
#include "../../lib/spinlock.h"

#define SPI_SIM_BYTES 256u

static spi_controller_t g_spi[SPI_MAX_CONTROLLERS];
static u32 g_spi_count = 0;
static spinlock_t g_spi_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_VBLK, "spi");
static u8 g_spi_sim_mem[SPI_SIM_BYTES];
static u64 g_spi_xfers = 0;
static u64 g_spi_bytes = 0;

static int spi_sim_transfer(spi_controller_t *c, u32 cs, const u8 *tx, u8 *rx,
                            u32 len, u32 mode, u32 speed_hz) {
    (void)c; (void)mode; (void)speed_hz;
    if (cs != 0 || (!tx && !rx) || len == 0) return -1;
    for (u32 i = 0; i < len; i++) {
        u8 out = tx ? tx[i] : 0xFFu;
        u8 in = g_spi_sim_mem[(i + (u32)g_spi_xfers) % SPI_SIM_BYTES];
        if (rx) rx[i] = in;
        /* Write-through loopback: transmitted bytes land in the simulated SRAM. */
        g_spi_sim_mem[(i + (u32)g_spi_xfers) % SPI_SIM_BYTES] = out;
    }
    __atomic_fetch_add(&g_spi_xfers, 1, __ATOMIC_RELAXED);
    __atomic_fetch_add(&g_spi_bytes, len, __ATOMIC_RELAXED);
    return 0;
}

int spi_register_controller(const spi_controller_t *ctrl) {
    if (!ctrl || !ctrl->transfer || !ctrl->name[0]) return -1;
    u64 f = spin_lock_irqsave(&g_spi_lock);
    if (g_spi_count >= SPI_MAX_CONTROLLERS) {
        spin_unlock_irqrestore(&g_spi_lock, f);
        return -1;
    }
    g_spi[g_spi_count] = *ctrl;
    g_spi[g_spi_count].present = true;
    spin_unlock_irqrestore(&g_spi_lock, f);
    return (int)(g_spi_count++);
}

spi_controller_t *spi_get_controller(u32 index) {
    if (index >= g_spi_count) return NULL;
    return &g_spi[index];
}

u32 spi_controller_count(void) { return g_spi_count; }

int spi_transfer(u32 index, u32 cs, const u8 *tx, u8 *rx, u32 len, u32 mode, u32 speed_hz) {
    if (index >= g_spi_count || !g_spi[index].present || !g_spi[index].transfer) return -1;
    if ((!tx && !rx) || len == 0 || len > 4096) return -1;
    return g_spi[index].transfer(&g_spi[index], cs, tx, rx, len, mode, speed_hz);
}

void spi_init(void) {
    memset(g_spi, 0, sizeof(g_spi));
    g_spi_count = 0;
    for (u32 i = 0; i < SPI_SIM_BYTES; i++) g_spi_sim_mem[i] = (u8)(0xFFu - i);
    spi_controller_t sim;
    memset(&sim, 0, sizeof(sim));
    strncpy(sim.name, "spi-sim0", sizeof(sim.name) - 1);
    sim.caps = 0x3u; /* mode 0..3, 8-bit frames */
    sim.transfer = spi_sim_transfer;
    (void)spi_register_controller(&sim);
    kprintf_color(0xFF00FF88, "[SPI] framework ready: controllers=%u (sim loopback SRAM)\n",
                  g_spi_count);
}

void spi_self_test(void) {
    u8 tx[4] = { 0x11, 0x22, 0x33, 0x44 };
    u8 rx[4] = { 0, 0, 0, 0 };
    if (spi_transfer(0, 0, tx, rx, sizeof(tx), 0, 1000000) != 0) {
        kpanic("[SPI] self-test: transfer failed");
    }
    if (spi_transfer(0, 1, tx, rx, sizeof(tx), 0, 1000000) == 0) {
        kpanic("[SPI] self-test: invalid CS accepted");
    }
    kprintf_color(0xFF00FF88,
                  "[SPI] framework self-test: PASS (ctrl=%u xfers=%lu bytes=%lu)\n",
                  g_spi_count, (unsigned long)g_spi_xfers, (unsigned long)g_spi_bytes);
}
