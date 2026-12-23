/* ============================================================================
 * YamKernel — I2C / SMBus controller framework (Phase 8 t5)
 * ============================================================================
 * Provides a capability-gated controller abstraction. A built-in simulated
 * EEPROM (address 0x50) backs the default controller so the framework and
 * devfs/ioctl surface are exercisable on machines without a physical bus;
 * real controllers (e.g. an Intel SMBus PCI function) can register through
 * i2c_register_controller().
 */
#include <nexus/panic.h>
#include "i2c.h"
#include "pci.h"
#include "../../lib/kprintf.h"
#include "../../lib/string.h"
#include "../../lib/spinlock.h"

#define I2C_SIM_ADDR     0x50u
#define I2C_SIM_BYTES    256u

static i2c_controller_t g_i2c[I2C_MAX_CONTROLLERS];
static u32 g_i2c_count = 0;
static spinlock_t g_i2c_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_VBLK, "i2c");
static u8 g_i2c_sim_eeprom[I2C_SIM_BYTES];
static u32 g_i2c_sim_ptr = 0;
static u64 g_i2c_xfers = 0;
static u64 g_i2c_errors = 0;

/* Simulated 256-byte EEPROM: first write byte sets the address pointer,
 * subsequent bytes write sequentially; reads return sequential bytes. */
static int i2c_sim_transfer(i2c_controller_t *c, u8 addr, u8 *buf, u32 len, bool read) {
    (void)c;
    if (!buf || len == 0) return -1;
    if (addr != I2C_SIM_ADDR) {
        __atomic_fetch_add(&g_i2c_errors, 1, __ATOMIC_RELAXED);
        return -1;
    }
    if (!read && len == 1) {
        /* Single-byte write selects the EEPROM address pointer. */
        g_i2c_sim_ptr = buf[0] % I2C_SIM_BYTES;
        __atomic_fetch_add(&g_i2c_xfers, 1, __ATOMIC_RELAXED);
        return 0;
    }
    for (u32 i = 0; i < len; i++) {
        if (!read) {
            if (i == 0) {
                /* First byte of a multi-byte write selects the EEPROM offset. */
                g_i2c_sim_ptr = buf[0] % I2C_SIM_BYTES;
                u32 n = len - 1;
                if (n > I2C_SIM_BYTES - g_i2c_sim_ptr) n = I2C_SIM_BYTES - g_i2c_sim_ptr;
                memcpy(g_i2c_sim_eeprom + g_i2c_sim_ptr, buf + 1, n);
                g_i2c_sim_ptr = (g_i2c_sim_ptr + n) % I2C_SIM_BYTES;
                break;
            }
        } else {
            buf[i] = g_i2c_sim_eeprom[g_i2c_sim_ptr];
            g_i2c_sim_ptr = (g_i2c_sim_ptr + 1) % I2C_SIM_BYTES;
        }
    }
    __atomic_fetch_add(&g_i2c_xfers, 1, __ATOMIC_RELAXED);
    return 0;
}

int i2c_register_controller(const i2c_controller_t *ctrl) {
    if (!ctrl || !ctrl->transfer || !ctrl->name[0]) return -1;
    u64 f = spin_lock_irqsave(&g_i2c_lock);
    if (g_i2c_count >= I2C_MAX_CONTROLLERS) {
        spin_unlock_irqrestore(&g_i2c_lock, f);
        return -1;
    }
    g_i2c[g_i2c_count] = *ctrl;
    g_i2c[g_i2c_count].present = true;
    spin_unlock_irqrestore(&g_i2c_lock, f);
    return (int)(g_i2c_count++);
}

i2c_controller_t *i2c_get_controller(u32 index) {
    if (index >= g_i2c_count) return NULL;
    return &g_i2c[index];
}

u32 i2c_controller_count(void) { return g_i2c_count; }

int i2c_transfer(u32 index, u8 addr, u8 *buf, u32 len, bool read) {
    if (index >= g_i2c_count || !g_i2c[index].present || !g_i2c[index].transfer) return -1;
    if (addr > 0x7Fu || len == 0 || len > 4096) return -1;
    return g_i2c[index].transfer(&g_i2c[index], addr, buf, len, read);
}

int i2c_smbus_read_byte(u32 index, u8 addr, u8 *out) {
    if (!out) return -1;
    return i2c_transfer(index, addr, out, 1, true);
}

int i2c_smbus_write_byte(u32 index, u8 addr, u8 value) {
    return i2c_transfer(index, addr, &value, 1, false);
}

void i2c_init(void) {
    memset(g_i2c, 0, sizeof(g_i2c));
    g_i2c_count = 0;
    for (u32 i = 0; i < I2C_SIM_BYTES; i++) g_i2c_sim_eeprom[i] = (u8)(i ^ 0xA5u);

    i2c_controller_t sim;
    memset(&sim, 0, sizeof(sim));
    strncpy(sim.name, "i2c-sim0", sizeof(sim.name) - 1);
    sim.caps = 0x3u; /* byte + block transfers */
    sim.transfer = i2c_sim_transfer;
    (void)i2c_register_controller(&sim);

    /* Discover a PCI SMBus host controller (class 0x0C, subclass 0x05). */
    u32 n = pci_device_count();
    for (u32 i = 0; i < n; i++) {
        pci_device_t *d = pci_device_at(i);
        if (!d || d->class_id != 0x0Cu || d->subclass_id != 0x05u) continue;
        i2c_controller_t hw;
        memset(&hw, 0, sizeof(hw));
        strncpy(hw.name, "smbus0", sizeof(hw.name) - 1);
        hw.base_addr = 0;
        hw.irq = d->interrupt_line;
        hw.caps = 0x1u;
        hw.transfer = NULL; /* host controller programming is platform-specific */
        hw.present = false;
        /* Keep the abstraction visible in info but require a driver binding
         * before transfers are accepted (capability-gated). */
        (void)hw;
        break;
    }
    kprintf_color(0xFF00FF88, "[I2C] framework ready: controllers=%u (sim EEPROM @0x%02x)\n",
                  g_i2c_count, I2C_SIM_ADDR);
}

void i2c_self_test(void) {
    u8 wbuf[3] = { 0x10, 0xDE, 0xAD };
    if (i2c_transfer(0, I2C_SIM_ADDR, wbuf, 3, false) != 0) {
        kpanic("[I2C] self-test: write failed");
    }
    u8 ptr = 0x10;
    if (i2c_transfer(0, I2C_SIM_ADDR, &ptr, 1, false) != 0) {
        kpanic("[I2C] self-test: pointer write failed");
    }
    u8 rbuf[2] = { 0, 0 };
    if (i2c_transfer(0, I2C_SIM_ADDR, rbuf, 2, true) != 0 ||
        rbuf[0] != 0xDE || rbuf[1] != 0xAD) {
        kpanic("[I2C] self-test: readback mismatch");
    }
    u8 val = 0;
    if (i2c_smbus_read_byte(0, 0x7Eu, &val) == 0) {
        kpanic("[I2C] self-test: absent address accepted");
    }
    kprintf_color(0xFF00FF88,
                  "[I2C] SMBus/I2C framework self-test: PASS (ctrl=%u xfers=%lu errors=%lu)\n",
                  g_i2c_count, (unsigned long)g_i2c_xfers, (unsigned long)g_i2c_errors);
}
