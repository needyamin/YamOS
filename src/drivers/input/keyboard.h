/* ============================================================================
 * YamKernel — PS/2 Keyboard Driver
 * ============================================================================ */

#ifndef _DRIVERS_KEYBOARD_H
#define _DRIVERS_KEYBOARD_H

#include <nexus/types.h>

/* Initialize the PS/2 keyboard driver (registers IRQ 1) */
void keyboard_init(void);

/* Check if a character is available in the keyboard buffer */
bool keyboard_has_key(void);

/* Block until a character is available and return it */
char keyboard_get_char(void);

/* Inject a character from a non-PS/2 keyboard (USB HID) into the buffer */
void keyboard_inject_char(char c);

/* True once IRQ 1 handler is registered and owns port 0x60 */
bool keyboard_irq_active(void);

#endif /* _DRIVERS_KEYBOARD_H */
