/* ============================================================================
 * YamKernel - mbedTLS PSA bring-up
 *
 * This file used to be a "TLS service" scaffold: a fake trust-anchor table, a
 * hand-rolled ClientHello builder and a bounded probe that only checked that
 * some peer answered with a ServerHello. All of that is gone. The real client
 * lives in src/net/https.c (mbed TLS over kernel TCP, VERIFY_REQUIRED) and the
 * real server lives in src/net/tls_server.c (port 2323).
 *
 * What remains is the one piece the rest of the tree actually needs: a single,
 * correctly-timed psa_crypto_init(). https.c, ypkg and tls_server.c all fail
 * with PSA_ERROR_BAD_STATE without it, and it cannot run during net_init().
 * ============================================================================ */
#include "net.h"
#include "../lib/kprintf.h"

#include "psa/crypto.h"

void net_tls_init(void) {
    /*
     * psa_crypto_init() pulls in mbedTLS paths that use SSE stack spills (movaps).
     * During early boot, net_init() runs on the BSP kernel stack, which can be
     * only 8-byte aligned → #GP before we ever print the TLS banner.
     * Finish PSA bring-up from PID 1 (sched_alloc kernel stacks are 16-byte aligned).
     */
    kprintf("[TLS] mbedTLS PSA deferred to PID 1 (boot-stack alignment)\n");
}

void net_tls_psa_late_init(void) {
    psa_status_t ps = psa_crypto_init();
    if (ps != PSA_SUCCESS) {
        kprintf("[TLS] psa_crypto_init failed: %d\n", (int)ps);
        return;
    }
    kprintf("[TLS] PSA crypto ready (https_get + console TLS)\n");
}
