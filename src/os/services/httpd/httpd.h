/* ============================================================================
 * YamOS — httpd: status server and embedded Web Admin Dashboard (TCP :80)
 *
 * Serves:
 *   GET  /             plain-text summary (unchanged for probe compatibility)
 *   GET  /status       plain-text machine status (unchanged)
 *   GET  /admin        embedded single-page Admin Dashboard HTML
 *   *    /api/admin/... authenticated JSON control API (see admin_api.c)
 * ============================================================================ */
#pragma once

#include <nexus/types.h>

#define HTTPD_METHOD_MAX  16
#define HTTPD_PATH_MAX    256
#define HTTPD_QUERY_MAX   256
#define HTTPD_COOKIE_MAX  128
#define HTTPD_CSRF_MAX    64
#define HTTPD_HOST_MAX    128
#define HTTPD_ORIGIN_MAX  160
#define HTTPD_BODY_IN_MAX 16384

typedef struct {
    char  method[HTTPD_METHOD_MAX];
    char  path[HTTPD_PATH_MAX];
    char  query[HTTPD_QUERY_MAX];
    char  host[HTTPD_HOST_MAX];
    char  origin[HTTPD_ORIGIN_MAX];
    char  cookie_sid[HTTPD_COOKIE_MAX];
    char  csrf_token[HTTPD_CSRF_MAX];
    char  elev_token[96];
    u32   client_ip;
    u16   client_port;
    const char *body;
    usize body_len;
} httpd_req_t;

/* Shared response helpers exported for admin_api.c */
void httpd_reply_raw(int fd, const char *status, const char *ctype,
                     const char *extra_headers, const void *body, usize body_len);
void httpd_reply_json(int fd, const char *status, const char *extra_headers,
                      const char *json, usize len);

/* Runs forever as a PID 1 service. Returns only if the socket cannot be set up. */
void httpd_run(void *arg);
