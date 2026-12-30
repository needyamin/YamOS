/* ============================================================================
 * YamKernel — Serial Port Driver (COM1)
 * ============================================================================ */

#include "serial.h"
#include "../../lib/spinlock.h"

#define SERIAL_COM2 0x2F8u
static bool g_com1_present = false;
static bool g_com2_present = false;
static spinlock_t g_serial_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_CONSOLE_SUB, "serial");

void serial_panic_unlock(void) {
    __atomic_clear(&g_serial_lock.locked, __ATOMIC_RELEASE);
}

static bool uart_probe_port(u16 base) {
    outb(base + 7, 0xA5);
    if (inb(base + 7) != 0xA5) return false;
    outb(base + 7, 0x5A);
    if (inb(base + 7) != 0x5A) return false;
    if (inb(base + 5) == 0xFF) return false;
    return true;
}

static void uart_init_port(u16 base) {
    outb(base + 1, 0x00);    /* Disable interrupts */
    outb(base + 3, 0x80);    /* Enable DLAB (set baud rate divisor) */
    outb(base + 0, 0x01);    /* Divisor lo: 115200 baud */
    outb(base + 1, 0x00);    /* Divisor hi */
    outb(base + 3, 0x03);    /* 8 bits, no parity, one stop bit */
    outb(base + 2, 0xC7);    /* Enable FIFO, clear, 14-byte threshold */
    outb(base + 4, 0x0B);    /* IRQs enabled, RTS/DSR set */
}

void serial_init(void) {
    g_com1_present = uart_probe_port(SERIAL_COM1);
    if (g_com1_present) {
        uart_init_port(SERIAL_COM1);
        outb(SERIAL_COM1 + 4, 0x0F);    /* Set in normal operation mode */
    }
    g_com2_present = uart_probe_port(SERIAL_COM2);
    if (g_com2_present) {
        uart_init_port(SERIAL_COM2);
    }
}

static int serial_transmit_ready(void) {
    return inb(SERIAL_COM1 + 5) & 0x20;
}

static void serial_putchar_unlocked(char c) {
    if (g_com1_present) {
        for (u32 i = 0; i < 100000u && !serial_transmit_ready(); i++) {
            __asm__ volatile("pause");
        }
        outb(SERIAL_COM1, (u8)c);
    }
    if (g_com2_present) {
        for (u32 i = 0; i < 10000u && !(inb(SERIAL_COM2 + 5) & 0x20); i++) {
            __asm__ volatile("pause");
        }
        outb(SERIAL_COM2, (u8)c);
    }
}

void serial_putchar(char c) {
    u64 f = spin_lock_irqsave(&g_serial_lock);
    serial_putchar_unlocked(c);
    spin_unlock_irqrestore(&g_serial_lock, f);
}

void serial_write(const char *str) {
    u64 f = spin_lock_irqsave(&g_serial_lock);
    while (*str) {
        if (*str == '\n')
            serial_putchar_unlocked('\r');
        serial_putchar_unlocked(*str++);
    }
    spin_unlock_irqrestore(&g_serial_lock, f);
}

void serial_write_raw_n(const char *buf, usize len) {
    if (!buf || len == 0) return;
    u64 f = spin_lock_irqsave(&g_serial_lock);
    for (usize i = 0; i < len; i++) {
        serial_putchar_unlocked(buf[i]);
    }
    spin_unlock_irqrestore(&g_serial_lock, f);
}

/* ---- Serial console input (RX) ----
 * Polling-based receive for the server console: QEMU -serial stdio (or a
 * real COM1 host) delivers typed characters to the UART FIFO; the shell
 * polls the Line Status Register instead of using IRQs. */

int serial_read_char(void) {
    if (!g_com1_present)
        return -1;
    /* Bit 0 of LSR: data ready in receive buffer; ignore floating 0xFF. */
    u8 lsr = inb(SERIAL_COM1 + 5);
    if (lsr == 0xFF || !(lsr & 0x01))
        return -1;
    return (int)inb(SERIAL_COM1);
}
