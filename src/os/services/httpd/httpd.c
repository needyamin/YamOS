/* ============================================================================
 * YamOS — httpd: status server + embedded Web Admin Dashboard router (TCP :80)
 *
 * GET / and GET /status remain byte-for-byte compatible with admin_dashboard_probe.py
 * and make verify-log. GET /admin serves the self-contained admin SPA, and
 * /api/admin/... dispatches to admin_api_handle().
 * ============================================================================ */
#include "httpd.h"
#include "admin_api.h"

#include "../../../net/net.h"
#include "../../../drivers/timer/pit.h"
#include "../../../lib/kprintf.h"
#include "../../../lib/klog.h"
#include "../../../lib/string.h"
#include "../../../mem/pmm.h"
#include "../../../sched/sched.h"
#include "../../../sched/wait.h"
#include "../../bin/service_manager.h"

#define HTTPD_PORT         80
#define HTTPD_HDR_MAX      4096
#define HTTPD_REQ_BUF_MAX  (HTTPD_HDR_MAX + HTTPD_BODY_IN_MAX + 64)
#define HTTPD_STATUS_MAX   4096
#define HTTPD_SEND_CHUNK   4096

extern const unsigned char admin_ui_html[];
extern const unsigned int  admin_ui_html_len;
extern const unsigned char yamos_favicon_ico[];
extern const unsigned int  yamos_favicon_ico_len;
extern const unsigned char yamos_logo_png[];
extern const unsigned int  yamos_logo_png_len;
extern const unsigned char yamos_app_icon_png[];
extern const unsigned int  yamos_app_icon_png_len;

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

static bool httpd_send_all(int fd, const void *data, usize len) {
    const u8 *p = (const u8 *)data;
    usize off = 0;
    while (off < len) {
        usize chunk = len - off;
        if (chunk > HTTPD_SEND_CHUNK) chunk = HTTPD_SEND_CHUNK;
        int rc = tcp_send(fd, p + off, chunk);
        if (rc <= 0) {
            return false;
        }
        off += (usize)rc;
        if (off < len) {
            for (int j = 0; j < 20; j++) {
                net_poll();
                sched_yield();
            }
        }
    }
    return true;
}

void httpd_reply_raw(int fd, const char *status, const char *ctype,
                     const char *extra_headers, const void *body, usize body_len) {
    static char head[768];
    int n = ksnprintf(head, sizeof(head),
                      "HTTP/1.0 %s\r\n"
                      "Content-Type: %s\r\n"
                      "Content-Length: %lu\r\n"
                      "Connection: close\r\n"
                      "Server: YamOS-httpd\r\n"
                      "%s"
                      "\r\n",
                      status, ctype, (unsigned long)body_len,
                      extra_headers ? extra_headers : "");
    if (n > 0) {
        if (!httpd_send_all(fd, head, (usize)n)) return;
    }
    if (body && body_len > 0) {
        (void)httpd_send_all(fd, body, body_len);
    }
}

void httpd_reply_json(int fd, const char *status, const char *extra_headers,
                      const char *json, usize len) {
    static char hdr[640];
    ksnprintf(hdr, sizeof(hdr),
              "Cache-Control: no-store\r\n"
              "X-Content-Type-Options: nosniff\r\n"
              "Referrer-Policy: no-referrer\r\n"
              "%s",
              extra_headers ? extra_headers : "");
    httpd_reply_raw(fd, status, "application/json; charset=utf-8", hdr, json, len);
}

static char ascii_lower(char c) {
    if (c >= 'A' && c <= 'Z') return (char)(c + ('a' - 'A'));
    return c;
}

static bool hdr_name_eq(const char *line, const char *name, const char **val_out) {
    usize i = 0;
    while (name[i]) {
        if (ascii_lower(line[i]) != ascii_lower(name[i])) return false;
        i++;
    }
    if (line[i] != ':') return false;
    i++;
    while (line[i] == ' ' || line[i] == '\t') i++;
    if (val_out) *val_out = line + i;
    return true;
}

static usize parse_u64_ascii(const char *s) {
    usize v = 0;
    while (*s >= '0' && *s <= '9') {
        usize nv = v * 10u + (usize)(*s - '0');
        if (nv < v) return (usize)-1;
        v = nv;
        s++;
    }
    return v;
}

static void extract_cookie_sid(const char *val, char *out, usize cap) {
    if (!val || cap == 0) return;
    const char *key = "yam_admin_sid=";
    usize klen = strlen(key);
    const char *p = val;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == ';') p++;
        if (strncmp(p, key, klen) == 0) {
            p += klen;
            usize i = 0;
            while (p[i] && p[i] != ';' && p[i] != ' ' && p[i] != '\r' && p[i] != '\n' && i + 1 < cap) {
                out[i] = p[i];
                i++;
            }
            out[i] = 0;
            return;
        }
        while (*p && *p != ';') p++;
    }
}

/* Read HTTP request line, headers, and optional Content-Length body.
 * Returns: 1 ok, 0 empty/closed, -1 payload too large. */
static int read_and_parse_request(int fd, char *buf, usize cap, httpd_req_t *out) {
    memset(out, 0, sizeof(*out));
    (void)tcp_get_peer(fd, &out->client_ip, &out->client_port);
    usize len = 0;
    usize hdr_end = 0;
    usize content_len = 0;
    u64 start_ms = pit_uptime_ms();
    u64 hdr_deadline = start_ms + 2500ULL;
    u64 total_deadline = start_ms + 4000ULL;

    while (len + 1 < cap) {
        int avail = tcp_available(fd);
        if (avail > 0) {
            int n = tcp_recv(fd, buf + len, cap - len - 1);
            if (n <= 0) break;
            len += (usize)n;
            buf[len] = 0;

            if (hdr_end == 0) {
                char *sep = strstr(buf, "\r\n\r\n");
                usize sep_len = 4;
                if (!sep) {
                    sep = strstr(buf, "\n\n");
                    sep_len = 2;
                }
                if (sep) {
                    hdr_end = (usize)(sep - buf) + sep_len;
                    /* Scan headers for Content-Length */
                    char *line = strchr(buf, '\n');
                    while (line && (usize)(line - buf) < hdr_end) {
                        line++;
                        if (*line == '\r' || *line == '\n' || *line == 0) break;
                        const char *val = NULL;
                        if (hdr_name_eq(line, "Content-Length", &val)) {
                            content_len = parse_u64_ascii(val);
                            if (content_len > HTTPD_BODY_IN_MAX) {
                                return -1;
                            }
                        }
                        line = strchr(line, '\n');
                    }
                }
            }
            if (hdr_end > 0) {
                usize got_body = len >= hdr_end ? (len - hdr_end) : 0;
                if (got_body >= content_len) break;
            }
            continue;
        }
        if (tcp_peer_closed(fd)) break;
        u64 now_ms = pit_uptime_ms();
        if (hdr_end == 0 && now_ms > hdr_deadline) break;
        if (now_ms > total_deadline) break;
        net_poll();
        sched_yield();
    }

    if (len == 0) return 0;
    buf[len] = 0;

    /* Parse request line: METHOD TARGET HTTP/1.x */
    char *p = buf;
    usize mi = 0;
    while (*p && *p != ' ' && *p != '\r' && *p != '\n' && mi + 1 < sizeof(out->method)) {
        out->method[mi++] = *p++;
    }
    out->method[mi] = 0;
    while (*p == ' ') p++;

    char *target_start = p;
    while (*p && *p != ' ' && *p != '\r' && *p != '\n') p++;
    usize tlen = (usize)(p - target_start);

    /* Split path and query string */
    usize qpos = tlen;
    for (usize i = 0; i < tlen; i++) {
        if (target_start[i] == '?') {
            qpos = i;
            break;
        }
    }
    usize plen = qpos;
    if (plen >= sizeof(out->path)) plen = sizeof(out->path) - 1;
    memcpy(out->path, target_start, plen);
    out->path[plen] = 0;

    if (qpos < tlen) {
        usize ql = tlen - (qpos + 1);
        if (ql >= sizeof(out->query)) ql = sizeof(out->query) - 1;
        memcpy(out->query, target_start + qpos + 1, ql);
        out->query[ql] = 0;
    }

    /* Parse headers for Cookie and X-Yam-CSRF */
    usize scan_end = hdr_end > 0 ? hdr_end : len;
    char *line = strchr(buf, '\n');
    while (line && (usize)(line - buf) < scan_end) {
        line++;
        if (*line == '\r' || *line == '\n' || *line == 0) break;
        char *eol = line;
        while (*eol && *eol != '\r' && *eol != '\n') eol++;
        char saved = *eol;
        *eol = 0;

        const char *val = NULL;
        if (hdr_name_eq(line, "Cookie", &val)) {
            extract_cookie_sid(val, out->cookie_sid, sizeof(out->cookie_sid));
        } else if (hdr_name_eq(line, "Host", &val)) {
            usize hi = 0;
            while (val[hi] && val[hi] != ' ' && val[hi] != '\t' && hi + 1 < sizeof(out->host)) {
                out->host[hi] = val[hi];
                hi++;
            }
            out->host[hi] = 0;
        } else if (hdr_name_eq(line, "Origin", &val)) {
            usize oi = 0;
            while (val[oi] && val[oi] != ' ' && val[oi] != '\t' && oi + 1 < sizeof(out->origin)) {
                out->origin[oi] = val[oi];
                oi++;
            }
            out->origin[oi] = 0;
        } else if (hdr_name_eq(line, "X-Yam-CSRF", &val)) {
            usize ci = 0;
            while (val[ci] && val[ci] != ' ' && val[ci] != '\t' && ci + 1 < sizeof(out->csrf_token)) {
                out->csrf_token[ci] = val[ci];
                ci++;
            }
            out->csrf_token[ci] = 0;
        } else if (hdr_name_eq(line, "X-Yam-Elevation", &val)) {
            usize ei = 0;
            while (val[ei] && val[ei] != ' ' && val[ei] != '\t' && ei + 1 < sizeof(out->elev_token)) {
                out->elev_token[ei] = val[ei];
                ei++;
            }
            out->elev_token[ei] = 0;
        }

        *eol = saved;
        line = (*eol == '\r' && eol[1] == '\n') ? (eol + 1) : eol;
        if (*line != '\n') break;
    }

    if (hdr_end > 0 && len >= hdr_end) {
        out->body = buf + hdr_end;
        out->body_len = len - hdr_end;
        if (content_len > 0 && out->body_len > content_len) {
            out->body_len = content_len;
        }
    } else {
        out->body = "";
        out->body_len = 0;
    }
    return 1;
}

static bool is_admin_spa_route(const char *path) {
    if (!path) return false;
    if (strcmp(path, "/admin") == 0 || strcmp(path, "/admin/") == 0) return true;
    static const char *const k_routes[] = {
        "/admin/overview",
        "/admin/onboarding",
        "/admin/tunnel",
        "/admin/updates",
        "/admin/remote-access",
        "/admin/docker",
        "/admin/services",
        "/admin/features",
        "/admin/processes",
        "/admin/network",
        "/admin/storage",
        "/admin/apps",
        "/admin/databases",
        "/admin/db-studio",
        "/admin/phpmyadmin",
        "/admin/users",
        "/admin/packages",
        "/admin/logs",
        "/admin/console",
        NULL
    };
    for (int i = 0; k_routes[i]; i++) {
        if (strcmp(path, k_routes[i]) == 0) return true;
    }
    return false;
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
    klog_event("[  OK  ]", "httpd: admin dashboard ready at /admin on port %d", HTTPD_PORT);

    static char req_buf[HTTPD_REQ_BUF_MAX];
    static char status_body[HTTPD_STATUS_MAX];
    static httpd_req_t req;

    for (;;) {
        int client = tcp_accept(ls);
        if (client < 0) {
            net_poll();
            task_sleep_ms(5);
            continue;
        }

        int rc = read_and_parse_request(client, req_buf, sizeof(req_buf), &req);
        if (rc == 0) {
            tcp_close(client);
            continue;
        }
        if (rc < 0) {
            static const char msg[] = "{\"error\":\"payload too large\"}\n";
            httpd_reply_json(client, "413 Payload Too Large", "", msg, sizeof(msg) - 1);
        } else if (strncmp(req.path, "/api/admin/", 11) == 0) {
            admin_api_handle(client, &req);
        } else if (strcmp(req.method, "GET") != 0 && strcmp(req.method, "HEAD") != 0) {
            static const char msg[] = "method not allowed\n";
            httpd_reply_raw(client, "405 Method Not Allowed", "text/plain", "",
                            msg, sizeof(msg) - 1);
        } else if (strcmp(req.path, "/favicon.ico") == 0) {
            httpd_reply_raw(client, "200 OK", "image/x-icon",
                            "Cache-Control: public, max-age=86400\r\nX-Content-Type-Options: nosniff\r\n",
                            strcmp(req.method, "HEAD") == 0 ? NULL : yamos_favicon_ico,
                            (usize)yamos_favicon_ico_len);
        } else if (strcmp(req.path, "/assets/yamos-logo.png") == 0) {
            httpd_reply_raw(client, "200 OK", "image/png",
                            "Cache-Control: public, max-age=86400\r\nX-Content-Type-Options: nosniff\r\n",
                            strcmp(req.method, "HEAD") == 0 ? NULL : yamos_logo_png,
                            (usize)yamos_logo_png_len);
        } else if (strcmp(req.path, "/assets/yamos-app-icon.png") == 0) {
            httpd_reply_raw(client, "200 OK", "image/png",
                            "Cache-Control: public, max-age=86400\r\nX-Content-Type-Options: nosniff\r\n",
                            strcmp(req.method, "HEAD") == 0 ? NULL : yamos_app_icon_png,
                            (usize)yamos_app_icon_png_len);
        } else if (is_admin_spa_route(req.path)) {
            const char *deny_reason = NULL;
            if (!admin_access_allowed(&req, &deny_reason)) {
                static const char denied[] = "403 Forbidden: admin access restricted\n";
                (void)deny_reason;
                httpd_reply_raw(client, "403 Forbidden", "text/plain",
                                "Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n",
                                denied, sizeof(denied) - 1);
            } else {
                static const char sec_hdr[] =
                    "Cache-Control: no-store\r\n"
                    "X-Frame-Options: DENY\r\n"
                    "X-Content-Type-Options: nosniff\r\n"
                    "Referrer-Policy: no-referrer\r\n"
                    "Content-Security-Policy: default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'\r\n";
                if (strcmp(req.method, "HEAD") == 0) {
                    httpd_reply_raw(client, "200 OK", "text/html; charset=utf-8", sec_hdr,
                                    NULL, (usize)admin_ui_html_len);
                } else {
                    httpd_reply_raw(client, "200 OK", "text/html; charset=utf-8", sec_hdr,
                                    admin_ui_html, (usize)admin_ui_html_len);
                }
            }
        } else if (strcmp(req.path, "/status") == 0) {
            usize blen = build_status(status_body, sizeof(status_body));
            httpd_reply_raw(client, "200 OK", "text/plain; charset=utf-8", "",
                            strcmp(req.method, "HEAD") == 0 ? NULL : status_body, blen);
        } else if (strcmp(req.path, "/") == 0) {
            static const char msg[] =
                "YamOS\n\nGET /status for machine state.\n";
            httpd_reply_raw(client, "200 OK", "text/plain; charset=utf-8", "",
                            strcmp(req.method, "HEAD") == 0 ? NULL : msg, sizeof(msg) - 1);
        } else {
            static const char msg[] = "not found\n";
            httpd_reply_raw(client, "404 Not Found", "text/plain", "",
                            msg, sizeof(msg) - 1);
        }

        /* Let final TCP segments leave before closing the socket. */
        for (int i = 0; i < 25 && !tcp_peer_closed(client); i++) {
            net_poll();
            sched_yield();
        }
        tcp_close(client);
    }
}
