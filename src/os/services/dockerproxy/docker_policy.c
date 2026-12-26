#include "docker_policy.h"
#include <stddef.h>
#include <stdint.h>

enum {
    D_OK = 0,
    D_ERR_ARG = -1,
    D_ERR_METHOD = -2,
    D_ERR_PATH = -3,
    D_ERR_TRAVERSAL = -4,
    D_ERR_DENIED_ROUTE = -5,
    D_ERR_CONTROL_OFF = -6,
    D_ERR_QUERY = -7,
    D_ERR_SOCK = -8,
    D_ERR_UNSAFE_BODY = -9
};

static int d_eq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b && *a == *b) { a++; b++; }
    return *a == 0 && *b == 0;
}

static int d_eq_ci_n(const char *a, const char *b, int n) {
    for (int i = 0; i < n; i++) {
        char ca = a[i], cb = b[i];
        if (!ca || !cb) return 0;
        if (ca >= 'A' && ca <= 'Z') ca = (char)(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = (char)(cb + 32);
        if (ca != cb) return 0;
    }
    return 1;
}

static int d_len(const char *s) {
    int n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}

static int d_starts(const char *s, const char *p) {
    while (*p) { if (*s++ != *p++) return 0; }
    return 1;
}

static int d_contains_nocase(const char *s, const char *needle) {
    for (int i = 0; s[i]; i++) {
        int j = 0;
        while (needle[j]) {
            char a = s[i + j];
            char b = needle[j];
            if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
            if (a == 0 || a != b) break;
            j++;
        }
        if (needle[j] == 0) return 1;
    }
    return 0;
}

static int d_safe_token(const char *s, int n) {
    if (n <= 0 || n > 128) return 0;
    for (int i = 0; i < n; i++) {
        char c = s[i];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
        if (!ok) return 0;
    }
    return 1;
}

static int d_valid_query(const char *q) {
    if (!q || !*q) return 1;
    int qlen = d_len(q);
    if (qlen > 240) return 0;
    int seg_start = 0;
    for (int i = 0; i <= qlen; i++) {
        if (q[i] == '&' || q[i] == 0) {
            int seg_len = i - seg_start;
            int eq = -1;
            for (int j = 0; j < seg_len; j++) if (q[seg_start + j] == '=') eq = j;
            if (eq < 0) return 0;
            int klen = eq;
            int vlen = seg_len - eq - 1;
            if (!d_safe_token(q + seg_start, klen) || vlen < 0 || vlen > 120) return 0;
            for (int j = 0; j < vlen; j++) {
                char c = q[seg_start + eq + 1 + j];
                int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                         (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' ||
                         c == ':' || c == ',' || c == '/' || c == '[' || c == ']' || c == '%';
                if (!ok) return 0;
            }
            seg_start = i + 1;
        }
    }
    return 1;
}

static int d_query_keys_ok(const char *q, const char *allowed_csv) {
    if (!q || !*q) return 1;
    int qlen = d_len(q);
    int seg_start = 0;
    for (int i = 0; i <= qlen; i++) {
        if (q[i] == '&' || q[i] == 0) {
            int seg_len = i - seg_start;
            int eq = -1;
            for (int j = 0; j < seg_len; j++) if (q[seg_start + j] == '=') eq = j;
            if (eq <= 0) return 0;
            char key[32];
            if (eq >= 31) return 0;
            for (int j = 0; j < eq; j++) key[j] = q[seg_start + j];
            key[eq] = 0;
            int found = 0;
            const char *p = allowed_csv;
            while (*p) {
                const char *s = p;
                while (*p && *p != ',') p++;
                int n = (int)(p - s);
                if (n == eq) {
                    int same = 1;
                    for (int j = 0; j < eq; j++) if (s[j] != key[j]) same = 0;
                    if (same) { found = 1; break; }
                }
                if (*p == ',') p++;
            }
            if (!found) return 0;
            seg_start = i + 1;
        }
    }
    return 1;
}

int yam_docker_policy_check(const char *method, const char *path, int allow_control) {
    if (!method || !path) return D_ERR_ARG;
    int plen = d_len(path);
    if (plen < 1 || plen > 512) return D_ERR_PATH;
    if (path[0] != '/') return D_ERR_PATH;
    for (int i = 0; path[i]; i++) {
        char c = path[i];
        if (c <= 32 || c == 127 || c == '\\' || c == '"' || c == '\'' || c == '<' || c == '>') return D_ERR_PATH;
    }
    if (d_contains_nocase(path, "..") || d_contains_nocase(path, "%2e") ||
        d_contains_nocase(path, "%2f") || d_contains_nocase(path, "%5c")) {
        return D_ERR_TRAVERSAL;
    }
    if (path[1] == '/' || d_contains_nocase(path, "//")) return D_ERR_PATH;

    char pbuf[512];
    int pn = 0;
    while (pn < plen && path[pn] != '?') { pbuf[pn] = path[pn]; pn++; }
    pbuf[pn] = 0;
    const char *query = (pn < plen) ? (path + pn + 1) : "";

    const char *p = pbuf;
    if (d_starts(p, "/v") && p[2] >= '0' && p[2] <= '9') {
        int i = 2;
        while (p[i] >= '0' && p[i] <= '9') i++;
        if (i == 2 || p[i] != '.') return D_ERR_DENIED_ROUTE;
        i++;
        int dec_start = i;
        while (p[i] >= '0' && p[i] <= '9') i++;
        if (i == dec_start || (p[i] != '/' && p[i] != 0)) return D_ERR_DENIED_ROUTE;
        p += i;
    }

    if (d_eq(p, "/_ping") || d_eq(p, "/version") || d_eq(p, "/info")) {
        if (!d_eq(method, "GET")) return D_ERR_METHOD;
        return query[0] ? D_ERR_QUERY : D_OK;
    }
    if (d_eq(p, "/images/json")) {
        if (!d_eq(method, "GET")) return D_ERR_METHOD;
        if (!d_valid_query(query) || !d_query_keys_ok(query, "all,filters")) return D_ERR_QUERY;
        return D_OK;
    }
    if (d_eq(p, "/images/create")) {
        if (allow_control == 0) return D_ERR_CONTROL_OFF;
        if (!d_eq(method, "POST")) return D_ERR_METHOD;
        if (!d_valid_query(query) || !d_query_keys_ok(query, "fromImage,tag")) return D_ERR_QUERY;
        return D_OK;
    }
    if (!d_starts(p, "/containers/")) {
        return D_ERR_DENIED_ROUTE;
    }

    const char *rest = p + 12; /* after "/containers/" */
    if (d_eq(rest, "json")) {
        if (!d_eq(method, "GET")) return D_ERR_METHOD;
        if (!d_valid_query(query) || !d_query_keys_ok(query, "all,limit,size,filters")) return D_ERR_QUERY;
        return D_OK;
    }
    if (d_eq(rest, "create")) {
        if (allow_control == 0) return D_ERR_CONTROL_OFF;
        if (!d_eq(method, "POST")) return D_ERR_METHOD;
        if (!d_valid_query(query) || !d_query_keys_ok(query, "name")) return D_ERR_QUERY;
        return D_OK;
    }

    /* rest = "<cid>" or "<cid>/<sub>" */
    int cid_len = 0;
    while (rest[cid_len] && rest[cid_len] != '/') cid_len++;
    if (!d_safe_token(rest, cid_len)) return D_ERR_PATH;
    const char *sub = rest + cid_len;
    if (*sub == 0) {
        if (d_eq(method, "DELETE")) {
            if (allow_control == 0) return D_ERR_CONTROL_OFF;
            if (!d_valid_query(query) || !d_query_keys_ok(query, "force,v")) return D_ERR_QUERY;
            return D_OK;
        }
        return D_ERR_DENIED_ROUTE;
    }
    if (*sub != '/') return D_ERR_DENIED_ROUTE;
    sub++;

    if (d_eq(sub, "json")) {
        if (!d_eq(method, "GET")) return D_ERR_METHOD;
        return query[0] ? D_ERR_QUERY : D_OK;
    }
    if (d_eq(sub, "logs")) {
        if (!d_eq(method, "GET")) return D_ERR_METHOD;
        if (!d_valid_query(query) || !d_query_keys_ok(query, "stdout,stderr,tail,since,until,timestamps"))
            return D_ERR_QUERY;
        return D_OK;
    }
    if (d_eq(sub, "stats")) {
        if (!d_eq(method, "GET")) return D_ERR_METHOD;
        if (!d_valid_query(query) || !d_query_keys_ok(query, "stream")) return D_ERR_QUERY;
        return D_OK;
    }
    if (d_eq(sub, "start") || d_eq(sub, "stop") || d_eq(sub, "restart") ||
        d_eq(sub, "pause") || d_eq(sub, "unpause")) {
        if (allow_control == 0) return D_ERR_CONTROL_OFF;
        if (!d_eq(method, "POST")) return D_ERR_METHOD;
        if (!d_valid_query(query) || !d_query_keys_ok(query, "t")) return D_ERR_QUERY;
        return D_OK;
    }
    return D_ERR_DENIED_ROUTE;
}

const char *yam_docker_policy_reason(int code) {
    switch (code) {
        case D_OK: return "ok";
        case D_ERR_ARG: return "bad_arg";
        case D_ERR_METHOD: return "method_denied";
        case D_ERR_PATH: return "bad_path";
        case D_ERR_TRAVERSAL: return "path_traversal";
        case D_ERR_DENIED_ROUTE: return "endpoint_not_allowlisted";
        case D_ERR_CONTROL_OFF: return "container_control_opt_in_required";
        case D_ERR_QUERY: return "query_not_allowlisted";
        case D_ERR_UNSAFE_BODY: return "unsafe_container_config_blocked";
        default: return "denied";
    }
}

int yam_docker_socket_valid(const char *sock_path) {
    if (!sock_path) return 0;
    int n = d_len(sock_path);
    if (n < 10 || n > 128) return 0;
    if (sock_path[0] != '/') return 0;
    for (int i = 0; sock_path[i]; i++) {
        char c = sock_path[i];
        if (c <= 32 || c == 127) return 0;
    }
    if (d_contains_nocase(sock_path, "..")) return 0;
    int ok_prefix = d_starts(sock_path, "/var/run/") || d_starts(sock_path, "/run/") ||
                    d_starts(sock_path, "/tmp/");
    if (!ok_prefix) return 0;
    if (n < 5 || sock_path[n - 5] != '.' || sock_path[n - 4] != 's' ||
        sock_path[n - 3] != 'o' || sock_path[n - 2] != 'c' || sock_path[n - 1] != 'k') return 0;
    return 1;
}

static int d_parse_ipv4(const char *s, int slen, uint32_t *out) {
    uint32_t parts[4] = {0, 0, 0, 0};
    int idx = 0, cur = 0, digits = 0;
    for (int i = 0; i < slen; i++) {
        char c = s[i];
        if (c >= '0' && c <= '9') {
            cur = cur * 10 + (c - '0');
            if (cur > 255) return 0;
            digits++;
        } else if (c == '.') {
            if (digits == 0 || idx >= 3) return 0;
            parts[idx++] = (uint32_t)cur;
            cur = 0; digits = 0;
        } else {
            return 0;
        }
    }
    if (digits == 0 || idx != 3) return 0;
    parts[3] = (uint32_t)cur;
    *out = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3];
    return 1;
}

static int d_hex64_lower(const char *s) {
    if (!s || d_len(s) != 64) return 0;
    for (int i = 0; i < 64; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return 0;
    }
    return 1;
}

int yam_docker_endpoint_valid(const char *endpoint, const char *pin_sha256) {
    if (!endpoint || !endpoint[0]) return 0;
    int elen = d_len(endpoint);
    if (elen > 200) return 0;
    for (int i = 0; i < elen; i++) {
        char c = endpoint[i];
        if (c <= 32 || c == 127 || c == '@' || c == '\\' || c == '?' || c == '#') return 0;
    }
    /* 1. Unix socket (with or without unix:// prefix) */
    if (d_starts(endpoint, "unix://")) return yam_docker_socket_valid(endpoint + 7);
    if (endpoint[0] == '/') return yam_docker_socket_valid(endpoint);

    /* 2. Pinned HTTPS TLS 1.3 (e.g. https://10.0.2.2:2376) */
    int is_https = d_starts(endpoint, "https://");
    int is_tcp = d_starts(endpoint, "tcp://") || d_starts(endpoint, "http://");
    if (!is_https && !is_tcp) return 0;

    const char *hp = endpoint + (is_https ? 8 : (d_starts(endpoint, "tcp://") ? 6 : 7));
    int hplen = d_len(hp);
    if (hplen < 3) return 0;
    for (int i = 0; i < hplen; i++) {
        if (hp[i] == '/') return 0; /* no trailing path/userinfo allowed */
    }
    int colon = -1;
    for (int i = 0; i < hplen; i++) {
        if (hp[i] == ':') {
            if (colon >= 0) return 0;
            colon = i;
        }
    }
    int host_len = (colon >= 0) ? colon : hplen;
    if (host_len <= 0 || host_len > 120) return 0;
    int port = is_https ? 2376 : 2375;
    if (colon >= 0) {
        if (colon + 1 >= hplen) return 0;
        port = 0;
        for (int i = colon + 1; i < hplen; i++) {
            char c = hp[i];
            if (c < '0' || c > '9') return 0;
            port = port * 10 + (c - '0');
            if (port > 65535) return 0;
        }
        if (port < 1) return 0;
    }

    uint32_t ip = 0;
    int is_ipv4 = d_parse_ipv4(hp, host_len, &ip);
    if (is_ipv4) {
        /* Unconditionally block 0.0.0.0 and link-local/cloud-metadata 169.254.0.0/16 */
        if (ip == 0u || (ip & 0xFFFF0000u) == 0xA9FE0000u) return 0;
    } else if (!d_safe_token(hp, host_len)) {
        return 0;
    }

    if (is_https) {
        /* Pin required for TLS Docker Engine */
        return d_hex64_lower(pin_sha256);
    }

    /* Plaintext TCP/HTTP Docker Engine: allowed ONLY on loopback, RFC1918 LAN,
     * QEMU host gateway (10.0.2.2), or WireGuard tunnel subnet (10.99.100.0/24). */
    if (!is_ipv4) return 0;
    int is_lo = ((ip & 0xFF000000u) == 0x7F000000u);
    int is_10 = ((ip & 0xFF000000u) == 0x0A000000u);
    int is_172 = ((ip & 0xFFF00000u) == 0xAC100000u);
    int is_192 = ((ip & 0xFFFF0000u) == 0xC0A80000u);
    if (!is_lo && !is_10 && !is_172 && !is_192) return 0;
    return 1;
}

static const char *d_skip_ws(const char *p) {
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    return p;
}

/* Hard C security scanner for POST /containers/create JSON payloads.
 * Returns 0 if safe, D_ERR_UNSAFE_BODY (-9) if any forbidden key/mode appears. */
int yam_docker_create_body_safe(const char *json_body) {
    if (!json_body || !json_body[0]) return D_ERR_ARG;
    const char *p = json_body;
    while (*p) {
        if (*p != '"') { p++; continue; }
        const char *kstart = p + 1;
        const char *q = kstart;
        while (*q && *q != '"') {
            if (*q == '\\' && q[1]) q += 2;
            else q++;
        }
        if (*q != '"') return D_ERR_UNSAFE_BODY;
        int klen = (int)(q - kstart);
        const char *after = d_skip_ws(q + 1);
        if (*after == ':') {
            const char *val = d_skip_ws(after + 1);
            /* Always-forbidden host-escape keys */
            if ((klen == 5  && d_eq_ci_n(kstart, "binds", 5)) ||
                (klen == 6  && d_eq_ci_n(kstart, "mounts", 6)) ||
                (klen == 7  && d_eq_ci_n(kstart, "devices", 7)) ||
                (klen == 6  && d_eq_ci_n(kstart, "capadd", 6)) ||
                (klen == 11 && d_eq_ci_n(kstart, "securityopt", 11)) ||
                (klen == 14 && d_eq_ci_n(kstart, "deviceRequests", 14)) ||
                (klen == 16 && d_eq_ci_n(kstart, "volumeDriverHost", 16)) ||
                (klen == 12 && d_eq_ci_n(kstart, "cgroupnsMode", 12))) {
                /* Wait: ignore empty arrays/null for defensive leniency? No — hard block! */
                return D_ERR_UNSAFE_BODY;
            }
            if (klen == 10 && d_eq_ci_n(kstart, "privileged", 10)) {
                if (!d_starts(val, "false")) return D_ERR_UNSAFE_BODY;
            }
            if ((klen == 11 && d_eq_ci_n(kstart, "networkmode", 11)) ||
                (klen == 7  && d_eq_ci_n(kstart, "pidmode", 7)) ||
                (klen == 7  && d_eq_ci_n(kstart, "ipcmode", 7)) ||
                (klen == 7  && d_eq_ci_n(kstart, "utsmode", 7)) ||
                (klen == 10 && d_eq_ci_n(kstart, "usernsmode", 10))) {
                if (*val == '"') {
                    const char *vs = val + 1;
                    if (d_eq_ci_n(vs, "host", 4) || d_eq_ci_n(vs, "container:", 10)) {
                        return D_ERR_UNSAFE_BODY;
                    }
                }
            }
        }
        p = q + 1;
    }
    return D_OK;
}
