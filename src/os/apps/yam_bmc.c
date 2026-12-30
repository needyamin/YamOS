/* ============================================================================
 * YamOS Phase 1 — Out-of-Band BMC & Redfish Client (/bin/yam-bmc)
 *
 * Commands:
 *   yam-bmc ipmi
 *   yam-bmc redfish <host> <port> [--ca <file>] [--path /redfish/v1/Systems/1]
 * ============================================================================ */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include "../../os/lib/libyam/syscall.h"

#include "psa/crypto.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"

#define AF_INET_U      2
#define SOCK_STREAM_U  1
#define IPPROTO_TCP_U  6

typedef struct __attribute__((packed)) {
    u16 sin_family;
    u16 sin_port;
    u32 sin_addr;
    u8  sin_zero[8];
} sockaddr_in_u_t;

static u16 u_htons(u16 x) { return (u16)((x >> 8) | (x << 8)); }

void explicit_bzero(void *s, size_t n) {
    volatile unsigned char *p = (volatile unsigned char *)s;
    while (n--) *p++ = 0;
}

int mbedtls_hardware_poll(void *data, unsigned char *output, size_t len, size_t *olen) {
    (void)data;
    size_t got = 0;
    int rfd = open("/dev/urandom", 0);
    if (rfd >= 0) {
        while (got < len) {
            isize n = read(rfd, output + got, len - got);
            if (n <= 0) break;
            got += (size_t)n;
        }
        close(rfd);
    }
    while (got < len) {
        u32 lo = 0, hi = 0;
        __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
        u64 v = ((u64)hi << 32) | lo;
        for (int b = 0; b < 8 && got < len; b++) output[got++] = (unsigned char)((v >> (b * 8)) & 0xFFu);
    }
    if (olen) *olen = len;
    return 0;
}

int rand(void) {
    unsigned int r = 0;
    size_t d = 0;
    mbedtls_hardware_poll(NULL, (unsigned char *)&r, sizeof(r), &d);
    return (int)(r & 0x7FFFFFFFu);
}

struct tm;
extern struct tm *gmtime_r(const time_t *timep, struct tm *result);
struct tm *mbedtls_platform_gmtime_r(const mbedtls_time_t *tt, struct tm *tm_buf) {
    time_t t = (time_t)(*tt);
    return gmtime_r(&t, tm_buf);
}

int inet_pton(int af, const char *src, void *dst) {
    if (af != AF_INET_U || !src || !dst) return 0;
    u32 parts[4];
    int idx = 0;
    u32 val = 0;
    bool has_digit = false;
    for (const char *p = src; ; p++) {
        if (*p >= '0' && *p <= '9') {
            val = val * 10u + (u32)(*p - '0');
            if (val > 255u) return 0;
            has_digit = true;
        } else if (*p == '.' || *p == '\0') {
            if (!has_digit || idx >= 4) return 0;
            parts[idx++] = val;
            val = 0;
            has_digit = false;
            if (*p == '\0') break;
        } else {
            return 0;
        }
    }
    if (idx != 4) return 0;
    u8 *out = (u8 *)dst;
    for (int i = 0; i < 4; i++) out[i] = (u8)parts[i];
    return 1;
}

static int bio_send(void *ctx, const unsigned char *buf, size_t len) {
    int fd = *(int *)ctx;
    i64 rc = syscall6(SYS_SENDTO, (u64)fd, (u64)(uintptr_t)buf, (u64)len, 0, 0, 0);
    if (rc < 0) return (rc == -11) ? MBEDTLS_ERR_SSL_WANT_WRITE : -0x004E;
    return (int)rc;
}

static int bio_recv(void *ctx, unsigned char *buf, size_t len) {
    int fd = *(int *)ctx;
    i64 rc = syscall6(SYS_RECVFROM, (u64)fd, (u64)(uintptr_t)buf, (u64)len, 0, 0, 0);
    if (rc < 0) return (rc == -11) ? MBEDTLS_ERR_SSL_WANT_READ : -0x004C;
    return (int)rc;
}

static int cmd_ipmi(void) {
    int fd = open("/proc/bmc", 0);
    if (fd < 0) {
        printf("YAM_BMC FAIL reason=proc_bmc_missing\n");
        return 1;
    }
    char buf[512];
    isize n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        printf("YAM_BMC FAIL reason=proc_bmc_empty\n");
        return 1;
    }
    buf[n] = '\0';
    printf("%s", buf);
    return 0;
}

static int cmd_redfish(const char *host, int port, const char *ca_path, const char *path) {
    if (psa_crypto_init() != PSA_SUCCESS) return 1;
    mbedtls_entropy_context ent;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt ca;
    mbedtls_entropy_init(&ent);
    mbedtls_ctr_drbg_init(&drbg);
    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&conf);
    mbedtls_x509_crt_init(&ca);

    if (mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &ent,
                              (const unsigned char *)"yam-bmc", 7) != 0) return 2;
    if (mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT,
                                    MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT) != 0) return 2;
    mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &drbg);
    mbedtls_ssl_conf_min_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_2);

    if (ca_path && ca_path[0]) {
        static unsigned char pem[8192];
        int fd = open(ca_path, 0);
        if (fd < 0) {
            printf("YAM_BMC FAIL reason=ca_open\n");
            return 3;
        }
        isize n = read(fd, pem, sizeof(pem) - 1);
        close(fd);
        if (n <= 0) return 3;
        pem[n] = '\0';
        if (mbedtls_x509_crt_parse(&ca, pem, (size_t)n + 1) != 0) {
            printf("YAM_BMC FAIL reason=ca_parse\n");
            return 3;
        }
        mbedtls_ssl_conf_ca_chain(&conf, &ca, NULL);
        mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    } else {
        printf("YAM_BMC FAIL reason=ca_required\n");
        return 3;
    }

    int fd = (int)syscall3(SYS_SOCKET, AF_INET_U, SOCK_STREAM_U, IPPROTO_TCP_U);
    if (fd < 0) return 4;
    sockaddr_in_u_t addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET_U;
    addr.sin_port = u_htons((u16)port);
    if (inet_pton(AF_INET_U, host, &addr.sin_addr) != 1) {
        close(fd);
        return 4;
    }
    if (syscall3(SYS_CONNECT, (u64)fd, (u64)(uintptr_t)&addr, sizeof(addr)) != 0) {
        close(fd);
        printf("YAM_BMC FAIL reason=connect\n");
        return 5;
    }

    if (mbedtls_ssl_setup(&ssl, &conf) != 0) { close(fd); return 6; }
    mbedtls_ssl_set_hostname(&ssl, host);
    mbedtls_ssl_set_bio(&ssl, &fd, bio_send, bio_recv, NULL);

    int rc = 0;
    while ((rc = mbedtls_ssl_handshake(&ssl)) != 0) {
        if (rc != MBEDTLS_ERR_SSL_WANT_READ && rc != MBEDTLS_ERR_SSL_WANT_WRITE) {
            printf("YAM_BMC FAIL reason=tls_handshake err=-0x%04x\n", (unsigned)(-rc));
            mbedtls_ssl_free(&ssl);
            close(fd);
            return 7;
        }
    }

    char req[256];
    int rlen = snprintf(req, sizeof(req),
                        "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n",
                        path, host);
    (void)mbedtls_ssl_write(&ssl, (const unsigned char *)req, (size_t)rlen);

    char rsp[2048];
    int total = 0;
    while (total + 1 < (int)sizeof(rsp)) {
        int r = mbedtls_ssl_read(&ssl, (unsigned char *)rsp + total, sizeof(rsp) - 1 - (size_t)total);
        if (r > 0) total += r;
        else if (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
        else break;
    }
    rsp[total] = '\0';
    mbedtls_ssl_close_notify(&ssl);
    mbedtls_ssl_free(&ssl);
    close(fd);

    char *body = strstr(rsp, "\r\n\r\n");
    if (body) body += 4;
    else body = rsp;
    if (strstr(rsp, "200 OK") && total > 0) {
        printf("YAM_BMC_REDFISH PASS %s\n", body);
        fflush(stdout);
        return 0;
    }
    printf("YAM_BMC_REDFISH FAIL bytes=%d\n", total);
    fflush(stdout);
    return 8;
}

static int cmd_proc_cat(const char *path, const char *tag) {
    int fd = open(path, 0);
    if (fd < 0) {
        printf("%s FAIL reason=open_missing\n", tag);
        return 1;
    }
    char buf[1024];
    isize n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        printf("%s FAIL reason=empty\n", tag);
        return 1;
    }
    buf[n] = '\0';
    printf("%s", buf);
    fflush(stdout);
    return 0;
}

static int cmd_ras_inject(const char *kind) {
    u64 is_ue = (strcmp(kind, "ue") == 0) ? 1ULL : 0ULL;
    i64 rc = (i64)syscall4(SYS_BUS_CTL, YAM_BUS_CTL_RAS_INJECT, 0, 0, is_ue);
    if (rc != 0) {
        printf("YAM_RAS_INJECT FAIL rc=%ld\n", (long)rc);
        fflush(stdout);
        return 1;
    }
    printf("YAM_RAS_INJECT PASS type=%s\n", is_ue ? "ue" : "ce");
    fflush(stdout);
    return 0;
}

static int cmd_wdt(int argc, char **argv) {
    if (argc < 3 || strcmp(argv[2], "info") == 0) {
        return cmd_proc_cat("/proc/watchdog", "YAM_WDT");
    }
    if (strcmp(argv[2], "arm") == 0 && argc >= 4) {
        u64 sec = (u64)atoi(argv[3]);
        i64 rc = (i64)syscall4(SYS_BUS_CTL, YAM_BUS_CTL_WDT_CTL, 0, 1u, sec);
        printf("YAM_WDT_ARM %s sec=%lu rc=%ld\n", rc == 0 ? "PASS" : "FAIL",
               (unsigned long)sec, (long)rc);
        fflush(stdout);
        return rc == 0 ? 0 : 1;
    }
    if (strcmp(argv[2], "pet") == 0) {
        i64 rc = (i64)syscall4(SYS_BUS_CTL, YAM_BUS_CTL_WDT_CTL, 0, 2u, 0);
        printf("YAM_WDT_PET %s rc=%ld\n", rc == 0 ? "PASS" : "FAIL", (long)rc);
        fflush(stdout);
        return rc == 0 ? 0 : 1;
    }
    if (strcmp(argv[2], "disarm") == 0) {
        i64 rc = (i64)syscall4(SYS_BUS_CTL, YAM_BUS_CTL_WDT_CTL, 0, 3u, 0);
        printf("YAM_WDT_DISARM %s rc=%ld\n", rc == 0 ? "PASS" : "FAIL", (long)rc);
        fflush(stdout);
        return rc == 0 ? 0 : 1;
    }
    printf("usage: yam-bmc wdt info | arm <sec> | pet | disarm\n");
    return 1;
}

static int cmd_hotplug_poll(void) {
    i64 rc = (i64)syscall4(SYS_BUS_CTL, YAM_BUS_CTL_HOTPLUG_POLL, 0, 0, 0);
    printf("YAM_HOTPLUG_POLL %s rc=%ld\n", rc == 0 ? "PASS" : "FAIL", (long)rc);
    fflush(stdout);
    return rc == 0 ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "ipmi") == 0) {
        return cmd_ipmi();
    }
    if (argc >= 3 && strcmp(argv[1], "ras-inject") == 0) {
        return cmd_ras_inject(argv[2]);
    }
    if (argc >= 2 && strcmp(argv[1], "wdt") == 0) {
        return cmd_wdt(argc, argv);
    }
    if (argc >= 2 && strcmp(argv[1], "hotplug-poll") == 0) {
        return cmd_hotplug_poll();
    }
    if (argc >= 4 && strcmp(argv[1], "redfish") == 0) {
        const char *host = argv[2];
        int port = atoi(argv[3]);
        const char *ca = NULL;
        const char *path = "/redfish/v1/Systems/1";
        for (int i = 4; i < argc; i++) {
            if (strcmp(argv[i], "--ca") == 0 && i + 1 < argc) ca = argv[++i];
            else if (strcmp(argv[i], "--path") == 0 && i + 1 < argc) path = argv[++i];
        }
        return cmd_redfish(host, port, ca, path);
    }
    printf("usage: yam-bmc ipmi | ras-inject <ce|ue> | wdt <info|arm <sec>|pet|disarm> | hotplug-poll | redfish <host> <port> --ca <pem> [--path <uri>]\n");
    return 1;
}

void _start(int argc, char **argv, char **envp) {
    (void)envp;
    exit(main(argc, argv));
}
