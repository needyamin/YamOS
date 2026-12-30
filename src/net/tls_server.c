/* ============================================================================
 * YamOS — Ring-0 TLS server retired (Phase 3 / Zero Untrusted Ring-0 TLS)
 *
 * All untrusted TLS 1.2/1.3 server handshakes run exclusively inside the
 * sandboxed, non-root, seccomp-sealed Ring-3 worker (`/bin/tls-worker`).
 * These compatibility stubs preserve linker symbols while guaranteeing zero
 * Ring-0 TLS handshake parsing is reachable from any network socket.
 * ============================================================================ */
#include "tls_server.h"

static const char *const g_err = "Ring-0 TLS server retired; use Ring-3 /bin/tls-worker";

bool tls_server_init(void) { return false; }
bool tls_server_ready(void) { return false; }
const char *tls_server_error(void) { return g_err; }
const char *tls_server_cred_source(void) { return "ring3:/bin/tls-worker"; }
tls_conn_t *tls_server_accept(int fd) { (void)fd; return NULL; }
void tls_server_close(tls_conn_t *c) { (void)c; }
int tls_conn_available(tls_conn_t *c) { (void)c; return 0; }
int tls_conn_read(tls_conn_t *c, void *buf, usize cap) { (void)c; (void)buf; (void)cap; return -1; }
int tls_conn_write(tls_conn_t *c, const void *buf, usize len) { (void)c; (void)buf; (void)len; return -1; }
bool tls_conn_peer_closed(tls_conn_t *c) { (void)c; return true; }
const char *tls_conn_version(tls_conn_t *c) { (void)c; return "none"; }
const char *tls_conn_ciphersuite(tls_conn_t *c) { (void)c; return "none"; }
