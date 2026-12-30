/* ============================================================================
 * YamKernel — Serial Port Driver (COM1)
 * ============================================================================ */

#include "serial.h"
#include "../../lib/spinlock.h"

#define SERIAL_COM2 0x2F8u
static bool g_com2_present = false;
static spinlock_t g_serial_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_CONSOLE_SUB, "serial");

void serial_panic_unlock(void) {
    __atomic_clear(&g_serial_lock.locked, __ATOMIC_RELEASE);
}

static bool com2_probe(void) {
    outb(SERIAL_COM2 + 7, 0xA5);
    if (inb(SERIAL_COM2 + 7) != 0xA5) return false;
    outb(SERIAL_COM2 + 1, 0x00);
    outb(SERIAL_COM2 + 3, 0x80);
    outb(SERIAL_COM2 + 0, 0x01); /* 115200 baud */
    outb(SERIAL_COM2 + 1, 0x00);
    outb(SERIAL_COM2 + 3, 0x03); /* 8N1 */
    outb(SERIAL_COM2 + 2, 0xC7);
    outb(SERIAL_COM2 + 4, 0x0B);
    return true;
}

void serial_init(void) {
    outb(SERIAL_COM1 + 1, 0x00);    /* Disable interrupts */
    outb(SERIAL_COM1 + 3, 0x80);    /* Enable DLAB (set baud rate divisor) */
    outb(SERIAL_COM1 + 0, 0x01);    /* Divisor lo: 115200 baud */
    outb(SERIAL_COM1 + 1, 0x00);    /* Divisor hi */
    outb(SERIAL_COM1 + 3, 0x03);    /* 8 bits, no parity, one stop bit */
    outb(SERIAL_COM1 + 2, 0xC7);    /* Enable FIFO, clear, 14-byte threshold */
    outb(SERIAL_COM1 + 4, 0x0B);    /* IRQs enabled, RTS/DSR set */
    outb(SERIAL_COM1 + 4, 0x0F);    /* Set in normal operation mode */
    g_com2_present = com2_probe();
}

static int serial_transmit_ready(void) {
    return inb(SERIAL_COM1 + 5) & 0x20;
}

static void serial_putchar_unlocked(char c) {
    while (!serial_transmit_ready());
    outb(SERIAL_COM1, (u8)c);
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
    /* Bit 0 of LSR: data ready in receive buffer */
    if (!(inb(SERIAL_COM1 + 5) & 0x01))
        return -1;
    return (int)inb(SERIAL_COM1);
}
