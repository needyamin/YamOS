/* ============================================================================
 * YamKernel — PS/2 Keyboard Driver Implementation
 * ============================================================================ */

#include "keyboard.h"
#include "evdev.h"
#include "../video/splash.h"
#include "../../cpu/idt.h"
#include "../../cpu/apic.h"
#include "../../lib/kprintf.h"

/* PS/2 Ports */
#define PS2_DATA_PORT 0x60
#define PS2_CMD_PORT  0x64

/* Ring buffer size (must be power of 2) */
#define KBD_BUF_SIZE 256

/* Scancode map (Set 1) — unshifted */
static const char scancode_ascii[128] = {
    0,  27, '1','2','3','4','5','6','7','8','9','0','-','=','\b', /* 0x00 - 0x0E */
    '\t','q','w','e','r','t','y','u','i','o','p','[',']','\n',    /* 0x0F - 0x1C */
    0,  'a','s','d','f','g','h','j','k','l',';','\'','`',  0,     /* 0x1D - 0x2A */
    '\\','z','x','c','v','b','n','m',',','.','/', 0, '*', 0, ' ', /* 0x2B - 0x39 */
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,               /* F1-F10 etc */
    '-', 0, 0, 0, '+', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0            /* Keypad */
};

/* Scancode map (Set 1) — shifted */
static const char scancode_ascii_shift[128] = {
    0,  27, '!','@','#','$','%','^','&','*','(',')','_','+','\b',
    '\t','Q','W','E','R','T','Y','U','I','O','P','{','}','\n',
    0,  'A','S','D','F','G','H','J','K','L',':','"','~',  0,
    '|','Z','X','C','V','B','N','M','<','>','?', 0, '*', 0, ' '
};

/* State */
static volatile bool shift_pressed = false;
static volatile bool caps_pressed  = false;
static volatile bool expecting_extended = false;
static volatile bool g_kbd_irq_active = false;

bool keyboard_irq_active(void) {
    return __atomic_load_n(&g_kbd_irq_active, __ATOMIC_ACQUIRE);
}

/* Ring Buffer */
static volatile char kbd_buffer[KBD_BUF_SIZE];
static volatile u32 kbd_head = 0;
static volatile u32 kbd_tail = 0;

static void kbd_push(char c) {
    u32 next = (kbd_tail + 1) % KBD_BUF_SIZE;
    if (next != kbd_head) { /* Don't overwrite if full */
        kbd_buffer[kbd_tail] = c;
        kbd_tail = next;
    }
}

static void keyboard_process_scancode(u8 scancode) {
    if (scancode == 0xE0) {
        expecting_extended = true;
        return;
    }

    /* Check released keys (bit 7 set = key released) */
    if (scancode & 0x80) {
        u8 released = scancode & 0x7F;
        evdev_push_event(EV_KEY, released, KEY_RELEASED);
        if (expecting_extended) {
            expecting_extended = false;
            return;
        }
        if (released == 0x2A || released == 0x36) { /* L-Shift or R-Shift */
            shift_pressed = false;
        }
        return;
    }

    /* Handle extended keys (Arrows) */
    if (expecting_extended) {
        expecting_extended = false;
        switch (scancode) {
            case 0x48: kbd_push('\x11'); break; /* Up Arrow -> DC1 */
            case 0x50: kbd_push('\x12'); break; /* Down Arrow -> DC2 */
            case 0x4B: kbd_push('\x13'); break; /* Left Arrow -> DC3 */
            case 0x4D: kbd_push('\x14'); break; /* Right Arrow -> DC4 */
        }
        return;
    }

    /* Handle modifier keys */
    if (scancode == 0x2A || scancode == 0x36) {
        evdev_push_event(EV_KEY, scancode, KEY_PRESSED);
        shift_pressed = true;
        return;
    }
    if (scancode == 0x3A) { /* Caps lock toggle */
        caps_pressed = !caps_pressed;
        return;
    }

    if (splash_active() && (scancode == 0x01 || scancode == 0x1C)) {
        splash_request_dismiss();
        return;
    }

    /* Push evdev key-press event */
    evdev_push_event(EV_KEY, scancode, KEY_PRESSED);
    evdev_push_event(EV_SYN, 0, 0);  /* Sync event */

    /* Translate to ASCII */
    if (scancode < 128) {
        char c;
        bool use_shift = shift_pressed;
        
        /* Caps lock applies shift to letters only */
        char base = scancode_ascii[scancode];
        if (caps_pressed && base >= 'a' && base <= 'z') {
            use_shift = !use_shift;
        }

        if (use_shift) {
            c = scancode_ascii_shift[scancode];
        } else {
            c = base;
        }

        if (c) kbd_push(c);
    }
}

/* Drain any unread PS/2 AUX (mouse) bytes on IRQ12 so moving the mouse in
 * Proxmox noVNC can never fill the 8042 buffer and starve keyboard IRQ1. */
static void ps2_aux_drain_isr(interrupt_frame_t *frame) {
    (void)frame;
    for (int i = 0; i < 8; i++) {
        u8 st = inb(PS2_CMD_PORT);
        if (st == 0xFF || !(st & 0x01)) break;
        u8 sc = inb(PS2_DATA_PORT);
        if (!(st & 0x20)) {
            keyboard_process_scancode(sc);
        }
    }
}

/* Interrupt handler (IRQ 1 mapped to vector 33) */
static void keyboard_isr(interrupt_frame_t *frame) {
    (void)frame;
    for (int i = 0; i < 8; i++) {
        u8 st = inb(PS2_CMD_PORT);
        if (st == 0xFF || !(st & 0x01)) break;
        u8 scancode = inb(PS2_DATA_PORT);
        if (st & 0x20) continue; /* Discard AUX mouse byte */
        keyboard_process_scancode(scancode);
    }
}

/* Wait for PS/2 controller input buffer to be clear */
static void ps2_wait_write(void) {
    int timeout = 10000;
    while ((inb(PS2_CMD_PORT) & 0x02) && --timeout > 0) {
        io_wait();
    }
}

/* Wait for PS/2 controller output buffer to be full */
static void ps2_wait_read(void) {
    int timeout = 10000;
    while (!(inb(PS2_CMD_PORT) & 0x01) && --timeout > 0) {
        io_wait();
    }
}

void keyboard_init(void) {
    /* Flush the PS/2 output buffer — discard any stale data (bounded for
     * platforms with no 8042 controller where port 0x64 reads 0xFF). */
    for (int i = 0; i < 64; i++) {
        u8 st = inb(PS2_CMD_PORT);
        if (st == 0xFF || !(st & 0x01)) break;
        (void)inb(PS2_DATA_PORT);
    }

    /* Disable both PS/2 device ports during setup */
    ps2_wait_write();
    outb(PS2_CMD_PORT, 0xAD);  /* Disable port 1 */
    ps2_wait_write();
    outb(PS2_CMD_PORT, 0xA7);  /* Disable port 2 */

    /* Flush again */
    for (int i = 0; i < 64; i++) {
        u8 st = inb(PS2_CMD_PORT);
        if (st == 0xFF || !(st & 0x01)) break;
        (void)inb(PS2_DATA_PORT);
    }

    /* Read the PS/2 Controller Configuration Byte */
    ps2_wait_write();
    outb(PS2_CMD_PORT, 0x20);
    ps2_wait_read();
    u8 config = inb(PS2_DATA_PORT);

    /* Enable IRQ1 (bit 0), DISABLE IRQ12 (bit 1) + port 2 clock so unread
     * PS/2 mouse packets in Proxmox noVNC cannot clog the 8042 buffer; keep
     * Set 2->Set 1 translation enabled. */
    config |= 0x01u;         /* Enable IRQ1 for keyboard */
    config &= ~0x02u;        /* Disable IRQ12 (no PS/2 mouse driver) */
    config &= ~(1u << 4);    /* Enable clock for port 1 */
    config |= (1u << 5);     /* Disable clock for port 2 */
    config |= (1u << 6);     /* ENABLE translation (Set 2->Set 1) */

    ps2_wait_write();
    outb(PS2_CMD_PORT, 0x60);  /* Write config command */
    ps2_wait_write();
    outb(PS2_DATA_PORT, config);

    /* Re-enable port 1 (keyboard) only; keep port 2 (mouse) disabled. */
    ps2_wait_write();
    outb(PS2_CMD_PORT, 0xAE);

    /* Enable Scanning (0xF4) for KVM/OVMF PS/2 keyboards and drain ACK. */
    ps2_wait_write();
    outb(PS2_DATA_PORT, 0xF4);
    for (int i = 0; i < 16; i++) {
        u8 st = inb(PS2_CMD_PORT);
        if (st == 0xFF) break;
        if (st & 0x01) {
            u8 b = inb(PS2_DATA_PORT);
            if (b == 0xFA || b == 0xFE) break;
        }
        io_wait();
    }

    /* Register ISR for IRQ 1 (vector 33) and AUX drain ISR for IRQ 12 (vector 44) */
    idt_register_handler(33, keyboard_isr);
    idt_register_handler(44, ps2_aux_drain_isr);
    __atomic_store_n(&g_kbd_irq_active, true, __ATOMIC_RELEASE);

    /* Report what is actually true, which is now checkable: main() routed
     * ISA IRQ1 before this ran, so read the IO-APIC entry back instead of
     * guessing. An earlier version sent the 8042 echo command and hedged with
     * "input unverified" because routing was silently broken and there was no
     * way to tell. Now there is: if the entry is armed, the path exists.
     *
     * Whether a keystroke actually arrives is proven out of band by
     * scripts/probes/boot/keyboard_irq_probe.py, which types through QEMU's monitor. */
    if (ioapic_isa_irq_routed(1))
        kprintf_color(0xFF00FF88, "[KBD] PS/2 keyboard ready: IRQ1 -> GSI %u, vector 33\n",
                      ioapic_gsi_for_isa(1));
    else
        kprintf_color(0xFFFF3333, "[KBD] PS/2 keyboard has no armed IO-APIC entry for IRQ1\n");
}

bool keyboard_has_key(void) {
    if (kbd_head == kbd_tail) {
        /* Bounded non-blocking fallback poll in case a hypervisor misses an
         * edge-triggered IRQ1 while AUX bytes are present or during high load. */
        u64 rflags;
        __asm__ volatile ("pushfq; pop %0; cli" : "=r"(rflags) :: "memory");
        for (int i = 0; i < 4; i++) {
            u8 st = inb(PS2_CMD_PORT);
            if (st == 0xFF || !(st & 0x01)) break;
            u8 sc = inb(PS2_DATA_PORT);
            if (st & 0x20) continue;
            keyboard_process_scancode(sc);
            if (kbd_head != kbd_tail) break;
        }
        if (rflags & (1ULL << 9)) __asm__ volatile ("sti" ::: "memory");
    }
    return kbd_head != kbd_tail;
}

void keyboard_inject_char(char c) {
    if (!c) return;
    if (splash_active() && (c == 27 || c == '\n' || c == '\r')) {
        splash_request_dismiss();
        return;
    }
    kbd_push(c);
}

char keyboard_get_char(void) {
    /* Block until key is pressed.
     * sti;hlt is critical: if interrupts were disabled (cli) before
     * calling this, plain hlt would deadlock forever. sti enables
     * interrupts, then hlt waits for the next one atomically. */
    while (kbd_head == kbd_tail) {
        __asm__ volatile ("sti; hlt");
    }

    /* Fetch key from ring buffer safely */
    cli();
    char c = kbd_buffer[kbd_head];
    kbd_head = (kbd_head + 1) % KBD_BUF_SIZE;
    sti();

    return c;
}
