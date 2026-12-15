/* ============================================================================
 * YamOS — httpd: the stage B status server (Phase 7)
 *
 * GET /status is built from the same kernel state the console commands read, so
 * the page cannot drift from `mem`, `ip addr` or `service list`. One request per
 * connection, then close — there is no keep-alive and no request body support,
 * and the response says so rather than pretending to be a web server.
 * ============================================================================ */
#include "httpd.h"

#include "../../../net/net.h"
#include "../../../drivers/timer/pit.h"
#include "../../../lib/kprintf.h"
#include "../../../lib/klog.h"
#include "../../../lib/string.h"
#include "../../../mem/pmm.h"
#include "../../../sched/sched.h"
#include "../../../sched/wait.h"
#include "../../bin/service_manager.h"

#define HTTPD_PORT        80
#define HTTPD_REQ_MAX     1024
#define HTTPD_BODY_MAX    4096

/* Host byte order, matching net_interface_t. */
static void ip_str(u32 ip, char *out, usize cap) {
    ksnprintf(out, cap, "%u.%u.%u.%u",
              (unsigned)((ip >> 24) & 0xFF), (unsigned)((ip >> 16) & 0xFF),
              (unsigned)((ip >> 8) & 0xFF), (unsigned)(ip & 0xFF));
}

static usize build_status(char *body, usize cap) {
    char ip[24], mask[24], gw[24], dns[24];
    ip_str(g_net_iface.ip_addr, ip, sizeof(ip));
    ip_str(g_net_iface.netmask, mask, sizeof(mask));
    ip_str(g_net_iface.gateway, gw, sizeof(gw));
    ip_str(g_net_iface.dns_server, dns, sizeof(dns));

    u64 total_b = pmm_total_memory();
    u64 free_b  = pmm_free_memory();
    u64 used_b  = total_b > free_b ? total_b - free_b : 0;
    u64 up_ms   = pit_uptime_ms();

    int n = ksnprintf(body, cap,
        "YamOS status\n"
        "============\n"
        "uptime_seconds: %lu.%03lu\n"
        "uptime_ms:      %lu\n"
        "\n"
        "memory_total_mb: %lu\n"
        "memory_used_mb:  %lu\n"
        "memory_free_mb:  %lu\n"
        "\n"
        "net_up:     %s\n"
        "net_ip:     %s\n"
        "net_mask:   %s\n"
        "net_gateway:%s\n"
        "net_dns:    %s\n"
        "net_dhcp:   %s\n"
        "\n"
        "services:\n",
        (unsigned long)(up_ms / 1000), (unsigned long)(up_ms % 1000),
        (unsigned long)up_ms,
        (unsigned long)(total_b / (1024 * 1024)),
        (unsigned long)(used_b / (1024 * 1024)),
        (unsigned long)(free_b / (1024 * 1024)),
        g_net_iface.is_up ? "yes" : "no",
        ip, mask, gw, dns,
        g_net_iface.dhcp_done ? "lease" : "static/none");

    if (n < 0 || (usize)n >= cap)
        return (usize)(n < 0 ? 0 : n);

    usize used = (usize)n;
    int count = yam_service_count();
    for (int i = 0; i < count && used + 64 < cap; i++) {
        yam_service_info_t si;
        if (!yam_service_get(i, &si))
            continue;
        int w = ksnprintf(body + used, cap - used, "  %-12s %s\n",
                          si.name, si.running ? "running" : "stopped");
        if (w < 0 || (usize)w >= cap - used)
            break;
        used += (usize)w;
    }
    return used;
}

static void http_reply(int fd, const char *status, const char *ctype,
                       const char *body, usize body_len) {
    char head[256];
    int n = ksnprintf(head, sizeof(head),
                      "HTTP/1.0 %s\r\n"
                      "Content-Type: %s\r\n"
                      "Content-Length: %lu\r\n"
                      "Connection: close\r\n"
                      "Server: YamOS-httpd\r\n"
                      "\r\n",
                      status, ctype, (unsigned long)body_len);
    if (n > 0)
        tcp_send(fd, head, (usize)n);
    if (body_len > 0)
        tcp_send(fd, body, body_len);
}

/* Wait for one request line (+ headers) or the peer to go away. */
static bool read_request(int fd, char *buf, usize cap, usize *out_len) {
    usize len = 0;
    u64 deadline = pit_uptime_ms() + 5000;

    while (len + 1 < cap) {
        int avail = tcp_available(fd);
        if (avail > 0) {
            int n = tcp_recv(fd, buf + len, cap - len - 1);
            if (n <= 0)
                break;
            len += (usize)n;
            buf[len] = 0;
            /* End of headers is enough: there is no body handling. */
            if (strstr(buf, "\r\n\r\n") || strstr(buf, "\n\n"))
                break;
            continue;
        }
        if (tcp_peer_closed(fd))
            break;
        if (pit_uptime_ms() > deadline)
            break;
        net_poll();
        sched_yield();
    }

    buf[len] = 0;
    *out_len = len;
    return len > 0;
}

void httpd_run(void *arg) {
    (void)arg;

    int ls = tcp_socket_nonblock();
    if (ls < 0) {
        klog_event("[ FAIL ]", "httpd: no socket available");
        return;
    }
    if (tcp_listen(ls, HTTPD_PORT) != 0) {
        klog_event("[ FAIL ]", "httpd: cannot listen on port %d", HTTPD_PORT);
        tcp_close(ls);
        return;
    }
    klog_event("[  OK  ]", "httpd: serving /status on port %d", HTTPD_PORT);

    static char req[HTTPD_REQ_MAX];
    static char body[HTTPD_BODY_MAX];

    for (;;) {
        int client = tcp_accept(ls);
        if (client < 0) {
            net_poll();
            task_sleep_ms(5);
            continue;
        }

        usize req_len = 0;
        if (!read_request(client, req, sizeof(req), &req_len)) {
            tcp_close(client);
            continue;
        }

        /* Request line only: "GET /status HTTP/1.0" */
        char *method = req;
        char *path = req;
        while (*path && *path != ' ') path++;
        if (*path == ' ') {
            *path++ = 0;
            char *end = path;
            while (*end && *end != ' ' && *end != '\r' && *end != '\n') end++;
            *end = 0;
        } else {
            path = req;
        }

        if (strcmp(method, "GET") != 0 && strcmp(method, "HEAD") != 0) {
            static const char msg[] = "method not allowed\n";
            http_reply(client, "405 Method Not Allowed", "text/plain", msg,
                       sizeof(msg) - 1);
        } else if (strcmp(path, "/status") == 0) {
            usize blen = build_status(body, sizeof(body));
            http_reply(client, "200 OK", "text/plain; charset=utf-8", body, blen);
        } else if (strcmp(path, "/") == 0) {
            static const char msg[] =
                "YamOS\n\nGET /status for machine state.\n";
            http_reply(client, "200 OK", "text/plain; charset=utf-8", msg,
                       sizeof(msg) - 1);
        } else {
            static const char msg[] = "not found\n";
            http_reply(client, "404 Not Found", "text/plain", msg, sizeof(msg) - 1);
        }

        /* Give the last segments a chance to leave before the socket dies. */
        for (int i = 0; i < 200 && !tcp_peer_closed(client); i++) {
            net_poll();
            sched_yield();
        }
        tcp_close(client);
    }
}
