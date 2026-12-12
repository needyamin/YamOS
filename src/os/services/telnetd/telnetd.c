/* ============================================================================
 * YamOS — telnetd: the stage A remote console (Phase 7)
 * ============================================================================ */
#include "telnetd.h"

#include "../../../net/net.h"
#include "../../../net/remote_console.h"
#include "../../../drivers/timer/pit.h"
#include "../../../lib/kprintf.h"
#include "../../../lib/klog.h"
#include "../../../sched/sched.h"

#define TELNETD_PORT 2323

/* How long one client may hold the console before we take it back. The console
 * session is shared with the local keyboard, so a client that connects and
 * walks away would otherwise keep the prompt pointed at a dead socket. */
#define TELNETD_IDLE_LIMIT_MS 600000ULL

void telnetd_run(void *arg) {
    (void)arg;

    rc_init();

    int ls = tcp_socket_nonblock();
    if (ls < 0) {
        klog_event("[ FAIL ]", "telnetd: no socket available");
        return;
    }
    if (tcp_listen(ls, TELNETD_PORT) != 0) {
        klog_event("[ FAIL ]", "telnetd: cannot listen on port %d", TELNETD_PORT);
        yn_tcp_close(ls);
        return;
    }

    if (!g_net_iface.is_up || !g_net_iface.dhcp_done)
        klog_event("[ INFO ]", "telnetd: listening on %d (no address yet)",
                   TELNETD_PORT);
    else
        klog_event("[  OK  ]", "telnetd: listening on %d (remote console, stage A)",
                   TELNETD_PORT);

    for (;;) {
        int client = yn_tcp_accept(ls);
        if (client < 0) {
            /* -EAGAIN: nobody waiting. Keep the interface serviced. */
            net_poll();
            sched_yield();
            continue;
        }

        rc_attach(client);
        klog_event("[ INFO ]", "telnetd: client attached (fd=%d), console is remote",
                   client);

        u64 last_rx = pit_uptime_ms();
        int  last_avail = 0;
        while (!rc_peer_gone()) {
            net_poll();
            rc_pump();

            int avail = tcp_available(client);
            if (avail != last_avail) {
                last_avail = avail;
                last_rx = pit_uptime_ms();
            }
            if (pit_uptime_ms() - last_rx > TELNETD_IDLE_LIMIT_MS)
                break;

            sched_yield();
        }

        rc_detach();
        yn_tcp_close(client);
        klog_event("[ INFO ]", "telnetd: client detached, console is local again");
    }
}
