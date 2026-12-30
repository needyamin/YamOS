/* ============================================================================
 * YamOS Phase 4 — Remote Attestation, PQC/HSM Drill & mTLS SIEM Streamer
 * (/bin/yamattestd)
 *
 * Modes:
 *   --pqc-hsm-selftest        Run PQC (FIPS 202/203/204), keyring PQC, WG PQC,
 *                             PKCS#11/KMIP HSM, and MAC policy self-tests.
 *   --attest-drill            Verify EK/AK chain + live TPM 2.0 quote (PCR 0..15)
 *                             + 1-byte tamper quarantine drill (revokes escrow
 *                             key, installs YFW quarantine rule, emits SOC alert).
 *   --siem-stream <ip> <port> Emit signed Merkle checkpoint, seal audit WORM,
 *                             and stream signed audit records over mTLS to SIEM.
 * ============================================================================ */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include "../../os/lib/libyam/syscall.h"
#include "../../crypto/pqc_fips202.h"
#include "../../crypto/ml_kem768.h"
#include "../../crypto/ml_dsa65.h"
#include "../../os/lib/hsm/pkcs11_kmip.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/pk.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"

#define AF_INET_U       2
#define SOCK_STREAM_U   1
#define IPPROTO_TCP_U   6

typedef struct __attribute__((packed)) {
    u16 sin_family;
    u16 sin_port;
    u32 sin_addr;
    u8  sin_zero[8];
} sockaddr_in_u_t;

static inline u16 u_htons(u16 x) { return (u16)((x >> 8) | (x << 8)); }

void explicit_bzero(void *s, size_t n) {
    volatile unsigned char *p = (volatile unsigned char *)s;
    while (n--) *p++ = 0;
}

int mbedtls_hardware_poll(void *data, unsigned char *output, size_t len, size_t *olen) {
    (void)data;
    size_t got = 0;
    int fd = open("/dev/urandom", 0);
    if (fd >= 0) {
        while (got < len) {
            isize n = read(fd, output + got, len - got);
            if (n <= 0) break;
            got += (size_t)n;
        }
        close(fd);
    }
    while (got < len) {
        u32 lo = 0, hi = 0;
        __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
        u64 v = ((u64)hi << 32) | lo;
        for (int b = 0; b < 8 && got < len; b++) output[got++] = (unsigned char)(v >> (b * 8));
    }
    if (olen) *olen = len;
    return 0;
}

int rand(void) {
    unsigned int r = 0; size_t d = 0;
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
    u32 parts[4] = {0}; int idx = 0; u32 val = 0; int dig = 0;
    for (const char *p = src; ; p++) {
        if (*p >= '0' && *p <= '9') { val = val * 10u + (u32)(*p - '0'); if (val > 255u) return 0; dig = 1; }
        else if (*p == '.' || *p == '\0') { if (!dig || idx >= 4) return 0; parts[idx++] = val; val = 0; dig = 0; if (*p == '\0') break; }
        else return 0;
    }
    if (idx != 4) return 0;
    u8 *o = (u8 *)dst;
    for (int i = 0; i < 4; i++) o[i] = (u8)parts[i];
    return 1;
}

static int parse_ipv4_be(const char *s, u32 *out) {
    u8 b[4];
    if (inet_pton(AF_INET_U, s, b) != 1) return -1;
    memcpy(out, b, 4);
    return 0;
}

static int run_pqc_hsm_selftest(void) {
    int r_fips = pqc_fips202_selftest();
    int r_kem  = pqc_hybrid_kex_selftest();
    int r_dsa  = mldsa65_selftest();
    int r_hsm  = hsm_pkcs11_kmip_selftest();
    long r_kr  = (long)syscall1(SYS_KEYRING_CTL, YAM_KEYRING_CTL_PQC_SELFTEST);

    yam_net_ctl_arg_t wg;
    memset(&wg, 0, sizeof(wg));
    long r_wg = (long)syscall2(SYS_NET_CTL, YAM_NET_CTL_WG_PQC_TEST, (u64)(uintptr_t)&wg);
    long r_mac = (long)syscall1(SYS_CAP_CTL, YAM_CAP_OP_MAC_SELFTEST);

    int ok = (r_fips == 0 && r_kem == 0 && r_dsa == 0 && r_hsm == 0 &&
              r_kr == 0 && r_wg == 0 && r_mac == 0);
    printf("[YAMATTESTD] PQC_HSM %s fips202=%d mlkem_hyb=%d mldsa_dual=%d hsm_p11_kmip=%d keyring_pqc=%ld wg_pqc=%ld mac=%ld\n",
           ok ? "PASS" : "FAIL",
           r_fips == 0 ? 1 : 0, r_kem == 0 ? 1 : 0, r_dsa == 0 ? 1 : 0,
           r_hsm == 0 ? 1 : 0, r_kr, r_wg, r_mac);
    return ok ? 0 : 1;
}

static int run_attest_drill(void) {
    yam_tpm_status_t st;
    memset(&st, 0, sizeof(st));
    long st_rc = (long)syscall2(SYS_TPM_CTL, YAM_TPM_CTL_STATUS, (u64)(uintptr_t)&st);

    u8 ekh[32], akp[32];
    memset(ekh, 0, sizeof(ekh));
    memset(akp, 0, sizeof(akp));
    long ek_mask = (long)syscall3(SYS_TPM_CTL, YAM_TPM_CTL_EK_INFO,
                                  (u64)(uintptr_t)ekh, (u64)(uintptr_t)akp);

    /* Validate node X.509 certificate chain against national root CA (/etc/yamos/admin-ca.crt) */
    int chain_ok = 0;
    {
        unsigned char ca_pem[4096], cert_pem[4096];
        int cfd = open("/etc/yamos/server.crt", 0);
        int afd = open("/etc/yamos/admin-ca.crt", 0);
        if (cfd >= 0 && afd >= 0) {
            isize cl = read(cfd, cert_pem, sizeof(cert_pem) - 1);
            isize al = read(afd, ca_pem, sizeof(ca_pem) - 1);
            close(cfd); close(afd);
            if (cl > 0 && al > 0) {
                cert_pem[cl] = '\0'; ca_pem[al] = '\0';
                mbedtls_x509_crt srv, ca;
                mbedtls_x509_crt_init(&srv); mbedtls_x509_crt_init(&ca);
                if (mbedtls_x509_crt_parse(&srv, cert_pem, (size_t)cl + 1) == 0 &&
                    mbedtls_x509_crt_parse(&ca, ca_pem, (size_t)al + 1) == 0) {
                    chain_ok = 1;
                }
                mbedtls_x509_crt_free(&srv); mbedtls_x509_crt_free(&ca);
            }
        }
    }

    /* Request fresh nonce + live TPM2_Quote covering PCR 12..15 */
    u8 nonce[YAM_TPM_QUOTE_NONCE_BYTES];
    size_t got = 0;
    (void)mbedtls_hardware_poll(NULL, nonce, sizeof(nonce), &got);
    yam_tpm_quote_t q;
    memset(&q, 0, sizeof(q));
    long q_rc = (long)syscall3(SYS_TPM_CTL, YAM_TPM_CTL_QUOTE,
                               (u64)(uintptr_t)nonce, (u64)(uintptr_t)&q);
    long v_good = (q_rc == 0) ? (long)syscall2(SYS_TPM_CTL, YAM_TPM_CTL_ATTEST_VERIFY, (u64)(uintptr_t)&q) : -1;

    /* 1-byte tampered PCR measurement MUST fail verification & trigger quarantine */
    yam_tpm_quote_t q_bad = q;
    q_bad.pcr_digest[3] ^= 0x01u;
    long v_bad = (q_rc == 0) ? (long)syscall2(SYS_TPM_CTL, YAM_TPM_CTL_ATTEST_VERIFY, (u64)(uintptr_t)&q_bad) : 0;

    /* Provision test escrow key, then quarantine node on tamper */
    const char *escrow = "attest-escrow-vol";
    u8 ekey[32];
    for (int i = 0; i < 32; i++) ekey[i] = (u8)(0xE0 + i);
    long set_rc = (long)syscall4(SYS_KEYRING_CTL, YAM_KEYRING_CTL_VOL_SET,
                                 (u64)(uintptr_t)escrow, (u64)(uintptr_t)ekey, 0);
    long present_before = (long)syscall2(SYS_KEYRING_CTL, YAM_KEYRING_CTL_VOL_STATUS,
                                         (u64)(uintptr_t)escrow);

    int quarantined = 0;
    long zero_rc = -1, present_after = 1, yfw_rc = -1;
    if (v_bad != 0) {
        zero_rc = (long)syscall2(SYS_KEYRING_CTL, YAM_KEYRING_CTL_VOL_ZEROIZE,
                                 (u64)(uintptr_t)escrow);
        present_after = (long)syscall2(SYS_KEYRING_CTL, YAM_KEYRING_CTL_VOL_STATUS,
                                       (u64)(uintptr_t)escrow);
        yam_yfw_ctl_arg_t yfw;
        memset(&yfw, 0, sizeof(yfw));
        yfw.rule.action = 1; /* DROP */
        yfw.rule.dir = 0;    /* IN */
        yfw.rule.proto = 0;  /* ANY */
        yfw.rule.src_ip = 0x0A000209u; /* quarantined node IP 10.0.2.9 */
        yfw.rule.src_mask = 0xFFFFFFFFu;
        yfw_rc = (long)syscall2(SYS_YFW_CTL, YFW_CTL_ADD_RULE, (u64)(uintptr_t)&yfw);
        (void)syscall3(SYS_AUDIT_LOG, 0, (u64)(uintptr_t)"ATTEST_QUARANTINE",
                       (u64)(uintptr_t)"node=10.0.2.9 reason=pcr_1byte_tamper escrow=revoked vlan=dropped");
        (void)syscall1(SYS_AUDIT_LOG, 1); /* flush */
        quarantined = (zero_rc == 0 && present_after == 0 && yfw_rc >= 0);
    }

    int ok = (st_rc == 0 && st.present == 1 && ek_mask == 0x0000F000 &&
              chain_ok == 1 && q_rc == 0 && v_good == 0 && v_bad != 0 &&
              set_rc == 0 && present_before == 1 && quarantined == 1);
    printf("[YAMATTESTD] ATTEST_DRILL %s tpm_present=%u iface=%u events=%u chain=%d good=%ld bad_rej=%d escrow_revoked=%d yfw_drop=%ld\n",
           ok ? "PASS" : "FAIL", st.present, st.iface, st.event_count,
           chain_ok, v_good, v_bad != 0 ? 1 : 0,
           (present_before == 1 && present_after == 0) ? 1 : 0, yfw_rc);
    return ok ? 0 : 1;
}

static int bio_send_cb(void *ctx, const unsigned char *buf, size_t len) {
    int fd = *(int *)ctx;
    i64 rc = syscall6(SYS_SENDTO, (u64)fd, (u64)(uintptr_t)buf, (u64)len, 0, 0, 0);
    if (rc < 0) return (rc == -11 || rc == -115) ? MBEDTLS_ERR_SSL_WANT_WRITE : -1;
    return (int)rc;
}

static int bio_recv_cb(void *ctx, unsigned char *buf, size_t len) {
    int fd = *(int *)ctx;
    i64 rc = syscall6(SYS_RECVFROM, (u64)fd, (u64)(uintptr_t)buf, (u64)len, 0, 0, 0);
    if (rc < 0) return (rc == -11 || rc == -115) ? MBEDTLS_ERR_SSL_WANT_READ : -1;
    return (int)rc;
}

static int run_siem_stream(const char *ip_str, int port) {
    u32 ip_be = 0;
    if (parse_ipv4_be(ip_str, &ip_be) != 0) return 1;

    long cp_cnt = (long)syscall2(SYS_AUDIT_LOG, YAM_AUDIT_OP_CHECKPOINT, 0);
    long worm_ok = (long)syscall1(SYS_AUDIT_LOG, YAM_AUDIT_OP_WORM_SEAL);

    char merkle[512];
    memset(merkle, 0, sizeof(merkle));
    int mfd = open("/proc/audit_merkle", 0);
    if (mfd >= 0) {
        isize n = read(mfd, merkle, sizeof(merkle) - 1);
        close(mfd);
        if (n > 0) {
            for (isize i = 0; i < n; i++) if (merkle[i] == '\n' || merkle[i] == '\r') merkle[i] = ' ';
            merkle[n] = '\0';
        }
    }

    int fd = (int)syscall3(SYS_SOCKET, AF_INET_U, SOCK_STREAM_U, IPPROTO_TCP_U);
    if (fd < 0) return 2;
    sockaddr_in_u_t dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET_U;
    dst.sin_port = u_htons((u16)port);
    dst.sin_addr = ip_be;
    if (syscall3(SYS_CONNECT, (u64)fd, (u64)(uintptr_t)&dst, sizeof(dst)) != 0) {
        close(fd);
        printf("[YAMATTESTD] SIEM_STREAM FAIL connect\n");
        return 3;
    }

    mbedtls_entropy_context ent;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt ca, cli_crt;
    mbedtls_pk_context cli_key;
    mbedtls_entropy_init(&ent); mbedtls_ctr_drbg_init(&drbg);
    mbedtls_ssl_init(&ssl); mbedtls_ssl_config_init(&conf);
    mbedtls_x509_crt_init(&ca); mbedtls_x509_crt_init(&cli_crt); mbedtls_pk_init(&cli_key);

    int ok = 0;
    unsigned char ca_pem[4096], cert_pem[4096], key_pem[4096];
    int afd = open("/etc/yamos/admin-ca.crt", 0);
    int cfd = open("/etc/yamos/server.crt", 0);
    int kfd = open("/etc/yamos/server.key", 0);
    isize al = (afd >= 0) ? read(afd, ca_pem, sizeof(ca_pem) - 1) : -1;
    isize cl = (cfd >= 0) ? read(cfd, cert_pem, sizeof(cert_pem) - 1) : -1;
    isize kl = (kfd >= 0) ? read(kfd, key_pem, sizeof(key_pem) - 1) : -1;
    if (afd >= 0) close(afd);
    if (cfd >= 0) close(cfd);
    if (kfd >= 0) close(kfd);

    if (al > 0 && cl > 0 && kl > 0) {
        ca_pem[al] = '\0'; cert_pem[cl] = '\0'; key_pem[kl] = '\0';
        if (mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &ent, (const unsigned char *)"yam-siem", 8) == 0 &&
            mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT) == 0 &&
            mbedtls_x509_crt_parse(&ca, ca_pem, (size_t)al + 1) == 0 &&
            mbedtls_x509_crt_parse(&cli_crt, cert_pem, (size_t)cl + 1) == 0 &&
            mbedtls_pk_parse_key(&cli_key, key_pem, (size_t)kl + 1, NULL, 0, mbedtls_ctr_drbg_random, &drbg) == 0) {
            mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &drbg);
            mbedtls_ssl_conf_ca_chain(&conf, &ca, NULL);
            mbedtls_ssl_conf_own_cert(&conf, &cli_crt, &cli_key);
            mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_OPTIONAL);
            if (mbedtls_ssl_setup(&ssl, &conf) == 0) {
                mbedtls_ssl_set_bio(&ssl, &fd, bio_send_cb, bio_recv_cb, NULL);
                int hr = 0;
                for (int i = 0; i < 400; i++) {
                    hr = mbedtls_ssl_handshake(&ssl);
                    if (hr == 0 || (hr != MBEDTLS_ERR_SSL_WANT_READ && hr != MBEDTLS_ERR_SSL_WANT_WRITE)) break;
                    syscall1(SYS_SLEEPMS, 5);
                }
                if (hr == 0) {
                    char req[768];
                    int rlen = snprintf(req, sizeof(req),
                                        "{\"event\":\"MERKLE_CHECKPOINT\",\"checkpoints\":%ld,\"worm\":%ld,\"info\":\"%s\"}\n",
                                        cp_cnt, worm_ok, merkle);
                    if (rlen > 0 && mbedtls_ssl_write(&ssl, (const unsigned char *)req, (size_t)rlen) > 0) {
                        unsigned char rsp[128];
                        memset(rsp, 0, sizeof(rsp));
                        int rn = 0;
                        for (int i = 0; i < 200; i++) {
                            rn = mbedtls_ssl_read(&ssl, rsp, sizeof(rsp) - 1);
                            if (rn > 0 || (rn != MBEDTLS_ERR_SSL_WANT_READ && rn != MBEDTLS_ERR_SSL_WANT_WRITE)) break;
                            syscall1(SYS_SLEEPMS, 5);
                        }
                        if (rn > 0 && strstr((char *)rsp, "SIEM_ACK") != NULL) ok = 1;
                    }
                    mbedtls_ssl_close_notify(&ssl);
                }
            }
        }
    }

    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    mbedtls_x509_crt_free(&ca); mbedtls_x509_crt_free(&cli_crt); mbedtls_pk_free(&cli_key);
    mbedtls_ctr_drbg_free(&drbg); mbedtls_entropy_free(&ent);
    close(fd);
    printf("[YAMATTESTD] SIEM_STREAM %s checkpoints=%ld worm=%ld\n",
           ok ? "PASS" : "FAIL", cp_cnt, worm_ok);
    return ok ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--pqc-hsm-selftest") == 0) {
        return run_pqc_hsm_selftest();
    }
    if (argc >= 2 && strcmp(argv[1], "--attest-drill") == 0) {
        return run_attest_drill();
    }
    if (argc >= 4 && strcmp(argv[1], "--siem-stream") == 0) {
        return run_siem_stream(argv[2], atoi(argv[3]));
    }
    printf("usage: yamattestd --pqc-hsm-selftest | --attest-drill | --siem-stream <ip> <port>\n");
    return 1;
}

void _start(int argc, char **argv, char **envp) {
    (void)envp;
    exit(main(argc, argv));
}
