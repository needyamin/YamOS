/* ============================================================================
 * YamOS — TLS server over the native TCP stack (Phase 7, stage C)
 *
 * The client side of mbed TLS already ran inside the kernel (see https.c), so
 * there is no reason to reach for lwIP's altcp_tls: this wraps an accepted
 * native socket in an mbedtls_ssl_context the same way https.c wraps an
 * outgoing one. The only thing that changes is IS_SERVER, an own certificate
 * instead of a trust anchor, and no peer verification (a console client has no
 * certificate to present).
 *
 * The BIO callbacks are the part that matters. The native stack is poll driven
 * (no NIC interrupts), so a BIO that blocks deadlocks the handshake; these
 * return WANT_READ and let the caller pump net_poll(), exactly like https.c.
 * ============================================================================ */
#pragma once

#include <nexus/types.h>

typedef struct tls_conn tls_conn_t;

/* Builds the one shared server context: entropy, DRBG, config, and the parsed
 * certificate/key pair. Idempotent. False means no TLS listener is possible. */
bool tls_server_init(void);
bool tls_server_ready(void);

/* Why init() failed, or "" when it succeeded. Suitable for the boot log. */
const char *tls_server_error(void);

/* Where the live credential came from: "/etc/yamos/server.crt" or "embedded". */
const char *tls_server_cred_source(void);

/* Complete a handshake on an accepted socket. NULL on failure. The caller keeps
 * ownership of fd in both cases. */
tls_conn_t *tls_server_accept(int fd);
void        tls_server_close(tls_conn_t *c);

/* Transport surface, matching the tcp_* calls it stands in for:
 * available() > 0 when a read would return bytes, read() returns bytes or <= 0,
 * write() returns the bytes the record layer accepted or <= 0, and
 * peer_closed() reports a clean EOF. */
int  tls_conn_available(tls_conn_t *c);
int  tls_conn_read(tls_conn_t *c, void *buf, usize cap);
int  tls_conn_write(tls_conn_t *c, const void *buf, usize len);
bool tls_conn_peer_closed(tls_conn_t *c);

/* Negotiated parameters, for the boot log and /status. Never NULL once the
 * handshake returned, but both are safe to call on a failed connection. */
const char *tls_conn_version(tls_conn_t *c);
const char *tls_conn_ciphersuite(tls_conn_t *c);
