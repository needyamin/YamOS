/* ============================================================================
 * YamKernel — GPIO controller framework (Phase 8 t5)
 * ============================================================================
 * Direction/value model with a 64-pin simulated bank on controller 0 so the
 * framework and devfs/ioctl surface can be verified without board-specific
 * GPIO hardware. Real drivers register via gpio_register_controller().
 */
#include <nexus/panic.h>
#include "gpio.h"
#include "../../lib/kprintf.h"
#include "../../lib/string.h"
#include "../../lib/spinlock.h"

static gpio_controller_t g_gpio[GPIO_MAX_CONTROLLERS];
static u32 g_gpio_count = 0;
static spinlock_t g_gpio_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_VBLK, "gpio");
static u64 g_gpio_sim_value = 0;
static u64 g_gpio_sim_dir = 0;
static u64 g_gpio_ops = 0;

static int gpio_sim_get(gpio_controller_t *c, u32 pin, u32 *value) {
    (void)c;
    if (pin >= GPIO_MAX_PINS || !value) return -1;
    *value = (u32)((g_gpio_sim_value >> pin) & 1ULL);
    __atomic_fetch_add(&g_gpio_ops, 1, __ATOMIC_RELAXED);
    return 0;
}

static int gpio_sim_set(gpio_controller_t *c, u32 pin, u32 value) {
    (void)c;
    if (pin >= GPIO_MAX_PINS) return -1;
    if (!((g_gpio_sim_dir >> pin) & 1ULL)) return -1; /* pin must be output */
    if (value) g_gpio_sim_value |= (1ULL << pin);
    else       g_gpio_sim_value &= ~(1ULL << pin);
    __atomic_fetch_add(&g_gpio_ops, 1, __ATOMIC_RELAXED);
    return 0;
}

static int gpio_sim_direction(gpio_controller_t *c, u32 pin, bool output) {
    (void)c;
    if (pin >= GPIO_MAX_PINS) return -1;
    if (output) g_gpio_sim_dir |= (1ULL << pin);
    else        g_gpio_sim_dir &= ~(1ULL << pin);
    __atomic_fetch_add(&g_gpio_ops, 1, __ATOMIC_RELAXED);
    return 0;
}

int gpio_register_controller(const gpio_controller_t *ctrl) {
    if (!ctrl || !ctrl->get || !ctrl->set || !ctrl->name[0]) return -1;
    u64 f = spin_lock_irqsave(&g_gpio_lock);
    if (g_gpio_count >= GPIO_MAX_CONTROLLERS) {
        spin_unlock_irqrestore(&g_gpio_lock, f);
        return -1;
    }
    g_gpio[g_gpio_count] = *ctrl;
    g_gpio[g_gpio_count].present = true;
    spin_unlock_irqrestore(&g_gpio_lock, f);
    return (int)(g_gpio_count++);
}

gpio_controller_t *gpio_get_controller(u32 index) {
    if (index >= g_gpio_count) return NULL;
    return &g_gpio[index];
}

u32 gpio_controller_count(void) { return g_gpio_count; }

int gpio_get(u32 index, u32 pin, u32 *value) {
    if (index >= g_gpio_count || !g_gpio[index].present || !g_gpio[index].get) return -1;
    return g_gpio[index].get(&g_gpio[index], pin, value);
}

int gpio_set(u32 index, u32 pin, u32 value) {
    if (index >= g_gpio_count || !g_gpio[index].present || !g_gpio[index].set) return -1;
    return g_gpio[index].set(&g_gpio[index], pin, value);
}

int gpio_direction(u32 index, u32 pin, bool output) {
    if (index >= g_gpio_count || !g_gpio[index].present || !g_gpio[index].direction) return -1;
    return g_gpio[index].direction(&g_gpio[index], pin, output);
}

void gpio_init(void) {
    memset(g_gpio, 0, sizeof(g_gpio));
    g_gpio_count = 0;
    g_gpio_sim_value = 0;
    g_gpio_sim_dir = 0;
    gpio_controller_t sim;
    memset(&sim, 0, sizeof(sim));
    strncpy(sim.name, "gpio-sim0", sizeof(sim.name) - 1);
    sim.pins = GPIO_MAX_PINS;
    sim.caps = 0x3u; /* input + output */
    sim.get = gpio_sim_get;
    sim.set = gpio_sim_set;
    sim.direction = gpio_sim_direction;
    (void)gpio_register_controller(&sim);
    kprintf_color(0xFF00FF88, "[GPIO] framework ready: controllers=%u pins=%u\n",
                  g_gpio_count, GPIO_MAX_PINS);
}

void gpio_self_test(void) {
    /* Self-test must be re-runnable (boot path + ioctl SELFTEST): force the
     * probed pin back to input so a previous run's output configuration does
     * not leak into the "set on input pin" check. */
    if (gpio_direction(0, 3, false) != 0) kpanic("[GPIO] self-test: direction failed");
    if (gpio_set(0, 3, 1) == 0) kpanic("[GPIO] self-test: set on input pin accepted");
    if (gpio_direction(0, 3, true) != 0 || gpio_set(0, 3, 1) != 0) {
        kpanic("[GPIO] self-test: direction/set failed");
    }
    u32 v = 0;
    if (gpio_get(0, 3, &v) != 0 || v != 1) kpanic("[GPIO] self-test: get mismatch");
    if (gpio_direction(0, 4, false) != 0 || gpio_set(0, 4, 1) == 0) {
        kpanic("[GPIO] self-test: input pin write not rejected");
    }
    if (gpio_get(0, GPIO_MAX_PINS, &v) == 0) kpanic("[GPIO] self-test: OOB pin accepted");
    kprintf_color(0xFF00FF88,
                  "[GPIO] framework self-test: PASS (ctrl=%u ops=%lu)\n",
                  g_gpio_count, (unsigned long)g_gpio_ops);
}
