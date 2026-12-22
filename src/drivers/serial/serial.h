/* ============================================================================
 * YamKernel — Serial Port Driver (COM1)
 * Used for early debug output to QEMU console
 * ============================================================================ */

#ifndef _DRIVERS_SERIAL_H
#define _DRIVERS_SERIAL_H

#include <nexus/types.h>

#define SERIAL_COM1 0x3F8

void serial_init(void);
void serial_putchar(char c);
void serial_write(const char *str);
void serial_write_raw_n(const char *buf, usize len);
void serial_panic_unlock(void);

/* Non-blocking RX for the server console: returns -1 if no data pending. */
int serial_read_char(void);

#endif /* _DRIVERS_SERIAL_H */
