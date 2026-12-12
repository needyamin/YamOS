/* ============================================================================
 * YamOS — remote console transport (Phase 7, stage A)
 *
 * One console session, two transports. kprintf already mirrors output to COM1;
 * this mirrors it to a TCP connection too, and console_get_char() reads from
 * that connection when one is attached. There is deliberately no PTY layer and
 * no per-connection identity: a remote client shares the single console session
 * (and its login), which is exactly why the plan calls stage A lab-only.
 *
 * The rings are the important part. kprintf runs from IRQ context and from
 * paths that hold the heap lock, so it must never call into the network stack.
 * It appends bytes to a ring with interrupts off instead, and the telnetd task
 * drains that ring to the socket on its own time. Overflow drops bytes — a
 * remote client that cannot keep up must not be able to stall the kernel.
 * ============================================================================ */
#pragma once

#include <nexus/types.h>

/* What the console rings are drained into. Stage A only ever had a raw socket;
 * stage C puts a TLS session behind the same four calls, so the ring logic,
 * the IAC stripping and the idle accounting stay in one place. A transport is
 * supplied by the listener and must live as long as the session. */
typedef struct {
    int  (*available)(void *ctx);            /* > 0 when a read would return bytes */
    int  (*recv)(void *ctx, char *buf, usize cap);  /* bytes, or <= 0 */
    int  (*send)(void *ctx, const char *buf, usize len); /* bytes accepted, or <= 0 */
    bool (*peer_closed)(void *ctx);
} rc_transport_t;

void rc_init(void);

/* Is a client attached right now? */
bool rc_active(void);

/* Attach/detach the active connection. detach() drops queued bytes so the next
 * client starts from a clean state. */
void rc_attach(int fd);
void rc_attach_ex(const rc_transport_t *tr, void *ctx);
void rc_detach(void);

/* kprintf sink: queue text for the active session (no-op when none). */
void rc_sink_write(const char *s);

/* Console input: next byte typed on the remote side, or -1 if none. */
int rc_input_pop(void);

/* Move bytes in both directions; call from the listener task. */
void rc_pump(void);

/* True once the peer has closed (or the socket died). */
bool rc_peer_gone(void);
