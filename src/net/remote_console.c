/* ============================================================================
 * YamOS — remote console transport (Phase 7, stage A)
 * See remote_console.h for the design note.
 * ============================================================================ */
#include "remote_console.h"
#include "net.h"
#include "../lib/kprintf.h"
#include "../lib/spinlock.h"
#include "../lib/string.h"

#define RC_TX_RING 4096   /* kernel -> client */
#define RC_RX_RING 1024   /* client -> kernel */

static char tx_ring[RC_TX_RING];
static u32  tx_head, tx_tail;
static spinlock_t tx_lock = SPINLOCK_INIT;

static char rx_ring[RC_RX_RING];
static u32  rx_head, rx_tail;
static spinlock_t rx_lock = SPINLOCK_INIT;

/* -1 when no client is attached. Written by the telnetd task only. */
static volatile int g_rc_fd = -1;

void rc_init(void) {
    tx_head = tx_tail = 0;
    rx_head = rx_tail = 0;
    g_rc_fd = -1;
}

bool rc_active(void) {
    return g_rc_fd >= 0;
}

static void rc_reset_rings(void) {
    u64 f = spin_lock_irqsave(&tx_lock);
    tx_head = tx_tail = 0;
    spin_unlock_irqrestore(&tx_lock, f);
    f = spin_lock_irqsave(&rx_lock);
    rx_head = rx_tail = 0;
    spin_unlock_irqrestore(&rx_lock, f);
}

void rc_attach(int fd) {
    rc_reset_rings();
    g_rc_fd = fd;

    /* The prompt the shell is currently blocked on was printed before this
     * connection existed, so it only reached the framebuffer and COM1. Pushing
     * a newline makes the shell finish that read and print a fresh prompt,
     * which now mirrors to the client. An empty command is harmless. */
    char nl = '\n';
    u64 f = spin_lock_irqsave(&rx_lock);
    rx_ring[rx_head] = nl;
    rx_head = (rx_head + 1) % RC_RX_RING;
    spin_unlock_irqrestore(&rx_lock, f);
}

void rc_detach(void) {
    g_rc_fd = -1;
    rc_reset_rings();
}

void rc_sink_write(const char *s) {
    if (g_rc_fd < 0 || !s)
        return;

    u64 f = spin_lock_irqsave(&tx_lock);
    for (; *s; s++) {
        u32 next = (tx_head + 1) % RC_TX_RING;
        if (next == tx_tail)
            break;                  /* full: drop, never block the kernel */
        tx_ring[tx_head] = *s;
        tx_head = next;
    }
    spin_unlock_irqrestore(&tx_lock, f);
}

int rc_input_pop(void) {
    if (g_rc_fd < 0)
        return -1;

    u64 f = spin_lock_irqsave(&rx_lock);
    if (rx_head == rx_tail) {
        spin_unlock_irqrestore(&rx_lock, f);
        return -1;
    }
    int c = (unsigned char)rx_ring[rx_tail];
    rx_tail = (rx_tail + 1) % RC_RX_RING;
    spin_unlock_irqrestore(&rx_lock, f);
    return c;
}

static void rc_rx_push(int c) {
    u64 f = spin_lock_irqsave(&rx_lock);
    u32 next = (rx_head + 1) % RC_RX_RING;
    if (next != rx_tail) {
        rx_ring[rx_head] = (char)c;
        rx_head = next;
    }
    spin_unlock_irqrestore(&rx_lock, f);
}

bool rc_peer_gone(void) {
    if (g_rc_fd < 0)
        return true;
    return tcp_peer_closed(g_rc_fd);
}

void rc_pump(void) {
    int fd = g_rc_fd;
    if (fd < 0)
        return;

    /* Client -> kernel. Telnet clients open with IAC negotiations
     * (0xFF WILL/DO/WONT/DONT x); drop those instead of feeding 0xFF bytes to
     * the line editor. We never negotiate back — plain text only, as stage A
     * says — but a stray IAC must not corrupt the command line. */
    static bool in_iac = false;
    static int  iac_left = 0;

    char buf[256];
    int avail = tcp_available(fd);
    while (avail > 0) {
        int n = yn_tcp_recv(fd, buf, (usize)(avail > (int)sizeof(buf) ? (int)sizeof(buf) : avail));
        if (n <= 0)
            break;
        for (int i = 0; i < n; i++) {
            unsigned char c = (unsigned char)buf[i];
            if (in_iac) {
                if (c == 255) {            /* escaped 0xFF: a literal byte */
                    in_iac = false;
                    rc_rx_push(255);
                } else if (c >= 251 && c <= 254) {
                    iac_left = 1;          /* WILL/WONT/DO/DONT + option */
                    in_iac = false;
                } else {
                    in_iac = false;        /* two-byte command (NOP, GA, ...) */
                }
                continue;
            }
            if (c == 255) {                /* IAC */
                in_iac = true;
                continue;
            }
            if (iac_left > 0) {            /* option byte of a negotiation */
                iac_left--;
                continue;
            }
            rc_rx_push(c);
        }
        avail = tcp_available(fd);
    }

    /* Kernel -> client. Peek first, consume only what the send accepted: the
     * drain used to advance tx_tail before calling tcp_send, so any byte the
     * send could not take (socket not yet ESTABLISHED, peer already half-closed)
     * was silently discarded — which is how the first prompt of a session went
     * missing while later lines arrived. */
    char out[512];
    usize n_out = 0;
    u64 f = spin_lock_irqsave(&tx_lock);
    u32 tail = tx_tail;
    while (tail != tx_head && n_out < sizeof(out)) {
        out[n_out++] = tx_ring[tail];
        tail = (tail + 1) % RC_TX_RING;
    }
    spin_unlock_irqrestore(&tx_lock, f);

    if (n_out > 0) {
        int sent = tcp_send(fd, out, n_out);
        if (sent > 0) {
            f = spin_lock_irqsave(&tx_lock);
            tx_tail = (tx_tail + (u32)sent) % RC_TX_RING;
            spin_unlock_irqrestore(&tx_lock, f);
        }
    }
}
