/* ============================================================================
 * YamOS — telnetd: remote console backend (Phase 7)
 *
 * Ring-0 TLS termination has been moved out to the unprivileged Ring-3 worker
 * (/bin/tls-worker, uid=1000, gid=1000), which terminates TLS 1.2/1.3 on port
 * 2323 using O(1) epoll and proxies decrypted console streams over loopback
 * (127.0.0.1:2324) to this loopback-only plaintext backend.
 * ============================================================================ */
#include "telnetd.h"

#include "../../../fs/elf.h"
#include "../../../net/net.h"
#include "../../../net/remote_console.h"
#include "../../../drivers/timer/pit.h"
#include "../../../lib/kprintf.h"
#include "../../../lib/klog.h"
#include "../../../sched/sched.h"
#include "../../../sched/wait.h"

#define TELNETD_TLS_PORT     2323
#define TELNETD_BACKEND_PORT 2324

/* How long one client may hold the console before we take it back. */
#define TELNETD_IDLE_LIMIT_MS 600000ULL

static i64 spawn_ring3_tls_worker(void) {
    const char *argv[] = { "/bin/tls-worker", NULL };
    const char *envp[] = { "PATH=/bin:/usr/bin", "HOME=/", NULL };
    i64 pid = elf_spawn_resolved_argv_envp("/bin/tls-worker", 1, argv, envp);
    if (pid > 0) {
        task_t *t = sched_find_task_by_pid((u64)pid);
        if (t) {
            t->uid = 1000;
            t->gid = 1000;
        }
    }
    return pid;
}

void telnetd_run(void *arg) {
    (void)arg;

    rc_init();

    int ls = tcp_socket_nonblock();
    if (ls < 0) {
        klog_event("[ FAIL ]", "telnetd: no socket available");
        return;
    }
    if (tcp_bind(ls, 0x7F000001u /* 127.0.0.1 */, TELNETD_BACKEND_PORT) != 0 ||
        tcp_listen(ls, TELNETD_BACKEND_PORT) != 0) {
        klog_event("[ FAIL ]", "telnetd: cannot bind loopback backend on 127.0.0.1:%d",
                   TELNETD_BACKEND_PORT);
        tcp_close(ls);
        return;
    }

    i64 worker_pid = spawn_ring3_tls_worker();
    if (worker_pid > 0) {
        klog_event("[  OK  ]",
                   "telnetd: listening on %d (remote console, Ring-3 TLS worker pid=%ld uid=1000 -> 127.0.0.1:%d)",
                   TELNETD_TLS_PORT, worker_pid, TELNETD_BACKEND_PORT);
    } else {
        klog_event("[ WARN ]",
                   "telnetd: /bin/tls-worker unavailable (rc=%ld) - external TLS port %d offline, loopback backend %d ready",
                   worker_pid, TELNETD_TLS_PORT, TELNETD_BACKEND_PORT);
    }

    for (;;) {
        int client = tcp_accept(ls);
        if (client < 0) {
            net_poll();
            task_sleep_ms(10);
            continue;
        }

        u32 peer_ip = 0;
        u16 peer_port = 0;
        if (tcp_get_peer(client, &peer_ip, &peer_port) != 0 ||
            (peer_ip & 0xFF000000u) != 0x7F000000u) {
            klog_event("[ WARN ]", "telnetd: rejected non-loopback backend connection (ip=0x%x)", peer_ip);
            tcp_close(client);
            continue;
        }

        rc_attach(client);
        klog_event("[  OK  ]", "telnetd: Ring-3 TLS worker attached via loopback (fd=%d, peer_port=%u)",
                   client, peer_port);

        u64 last_rx = pit_uptime_ms();
        int last_avail = 0;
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

            task_sleep_ms(1);
        }

        rc_detach();
        tcp_close(client);
        klog_event("[ INFO ]", "telnetd: client detached, console is local again");
    }
}
