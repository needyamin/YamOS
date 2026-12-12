/* ============================================================================
 * YamOS — telnetd: the remote console (Phase 7, stage A + C)
 *
 * Stage C puts TLS in front of the console. The listener is TLS-only once a
 * certificate exists: a client that speaks plaintext gets its handshake
 * rejected and its socket closed, because a silent plaintext fallback would
 * leave exactly the hole this stage was meant to close. When no certificate can
 * be loaded at all the listener still runs, but says so loudly on every boot.
 * ============================================================================ */
#include "telnetd.h"

#include "../../../net/net.h"
#include "../../../net/remote_console.h"
#include "../../../net/tls_server.h"
#include "../../../drivers/timer/pit.h"
#include "../../../lib/kprintf.h"
#include "../../../lib/klog.h"
#include "../../../sched/sched.h"

#define TELNETD_PORT 2323

/* How long one client may hold the console before we take it back. The console
 * session is shared with the local keyboard, so a client that connects and
 * walks away would otherwise keep the prompt pointed at a dead socket. */
#define TELNETD_IDLE_LIMIT_MS 600000ULL

/* ---- TLS transport for the console rings -------------------------------- */

static int tr_avail(void *ctx) {
    return tls_conn_available((tls_conn_t *)ctx);
}

static int tr_recv(void *ctx, char *buf, usize cap) {
    return tls_conn_read((tls_conn_t *)ctx, buf, cap);
}

static int tr_send(void *ctx, const char *buf, usize len) {
    return tls_conn_write((tls_conn_t *)ctx, buf, len);
}

static bool tr_closed(void *ctx) {
    return tls_conn_peer_closed((tls_conn_t *)ctx);
}

static const rc_transport_t g_tls_transport = {
    tr_avail, tr_recv, tr_send, tr_closed
};

void telnetd_run(void *arg) {
    (void)arg;

    rc_init();

    bool tls = tls_server_init();
    if (tls)
        klog_event("[  OK  ]", "telnetd: TLS ready (credentials: %s)",
                   tls_server_cred_source());
    else
        klog_event("[ WARN ]", "telnetd: no TLS certificate (%s) - port %d stays PLAINTEXT",
                   tls_server_error(), TELNETD_PORT);

    int ls = tcp_socket_nonblock();
    if (ls < 0) {
        klog_event("[ FAIL ]", "telnetd: no socket available");
        return;
    }
    if (tcp_listen(ls, TELNETD_PORT) != 0) {
        klog_event("[ FAIL ]", "telnetd: cannot listen on port %d", TELNETD_PORT);
        tcp_close(ls);
        return;
    }

    if (!g_net_iface.is_up || !g_net_iface.dhcp_done)
        klog_event("[ INFO ]", "telnetd: listening on %d (no address yet)",
                   TELNETD_PORT);
    else if (tls)
        klog_event("[  OK  ]", "telnetd: listening on %d (remote console, TLS)",
                   TELNETD_PORT);
    else
        klog_event("[  OK  ]", "telnetd: listening on %d (remote console, plaintext)",
                   TELNETD_PORT);

    for (;;) {
        int client = tcp_accept(ls);
        if (client < 0) {
            /* -EAGAIN: nobody waiting. Keep the interface serviced. */
            net_poll();
            sched_yield();
            continue;
        }

        tls_conn_t *conn = NULL;
        if (tls) {
            conn = tls_server_accept(client);
            if (!conn) {
                /* Ready to serve TLS but this client would not handshake. Do not
                 * quietly hand it a console. */
                klog_event("[ INFO ]", "telnetd: TLS handshake rejected (fd=%d)", client);
                tcp_close(client);
                continue;
            }
            rc_attach_ex(&g_tls_transport, conn);
            klog_event("[  OK  ]", "telnetd: client attached (fd=%d) %s %s, console is remote",
                       client, tls_conn_version(conn), tls_conn_ciphersuite(conn));
        } else {
            rc_attach(client);
            klog_event("[ INFO ]", "telnetd: PLAINTEXT client attached (fd=%d), console is remote",
                       client);
        }

        u64 last_rx = pit_uptime_ms();
        int  last_avail = 0;
        while (!rc_peer_gone()) {
            net_poll();
            rc_pump();

            int avail = conn ? tls_conn_available(conn) : tcp_available(client);
            if (avail != last_avail) {
                last_avail = avail;
                last_rx = pit_uptime_ms();
            }
            if (pit_uptime_ms() - last_rx > TELNETD_IDLE_LIMIT_MS)
                break;

            sched_yield();
        }

        rc_detach();
        if (conn) tls_server_close(conn);
        tcp_close(client);
        klog_event("[ INFO ]", "telnetd: client detached, console is local again");
    }
}
