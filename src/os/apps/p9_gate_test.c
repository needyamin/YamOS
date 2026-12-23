/* ============================================================================
 * YamOS Phase 9 Gate Userspace Verification Utility (/bin/p9-gate-test)
 *
 * Exercises the Phase 9 kernel/userland surfaces through capability-gated
 * syscalls and linked userland libraries:
 *   t1  IPv6/ICMPv6/NDP/SLAAC/DHCPv6/DNS-AAAA + AF_INET6 UDP/TCP sockets
 *   t2  802.1Q VLAN sub-interfaces + isolation self-test
 *   t3  WireGuard wg0 interface + Noise_IK/transport/anti-replay self-test
 *   t4  Pluggable TCP congestion control + integer BBRv2 pacing
 *   t5  QUIC v1/HTTP/3 transport + capability-sandboxed Wasm worker
 *   t6  /proc/metrics histograms + trace ring, LA57 paging, NUMA PMM
 * ============================================================================ */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include "../../os/lib/libyam/syscall.h"
#include "../../os/lib/netp9/quic_h3.h"
#include "../../os/lib/netp9/wasm_mini.h"

static int g_fail;

static void mark(const char *name, bool ok, const char *detail) {
    printf("P9_%s %s %s\n", name, ok ? "PASS" : "FAIL", detail ? detail : "");
    if (!ok) g_fail++;
}

static i64 net_ctl(u32 op, yam_net_ctl_arg_t *a) {
    return (i64)syscall4(SYS_NET_CTL, (u64)op, (u64)(usize)a, 0, 0);
}

static i64 metrics_ctl(u32 op, yam_metrics_ctl_arg_t *a) {
    return (i64)syscall4(SYS_METRICS_CTL, (u64)op, (u64)(usize)a, 0, 0);
}

/* ---- t1: IPv6 + AF_INET6 sockets ---- */
static void test_ipv6(void) {
    yam_net_ctl_arg_t a;
    memset(&a, 0, sizeof(a));
    i64 rc = net_ctl(YAM_NET_CTL_IPV6_SELFTEST, &a);
    u64 mask = a.out1;

    /* Add a global address to the primary (non-loopback) interface. */
    int ifcnt = (int)net_ctl(YAM_NET_CTL_IF_COUNT, &a);
    u32 target_if = 0;
    for (int i = 0; i < ifcnt; i++) {
        yam_net_ctl_arg_t g;
        memset(&g, 0, sizeof(g));
        g.u1 = (u32)i;
        if (net_ctl(YAM_NET_CTL_IF_GET, &g) == 0) {
            if (strncmp(g.name, "lo", 2) != 0 && g.name[0] != '\0') {
                target_if = (u32)g.out1;
                break;
            }
        }
    }
    bool addr_ok = false;
    char got[48];
    got[0] = '\0';
    if (target_if) {
        memset(&a, 0, sizeof(a));
        strncpy(a.name, "fd00:dead:beef::1", sizeof(a.name) - 1);
        a.u1 = target_if;
        a.u2 = 64;
        i64 rc_add = net_ctl(YAM_NET_CTL_IPV6_ADDR_ADD, &a);
        memset(&a, 0, sizeof(a));
        a.u1 = target_if;
        i64 rc_get = net_ctl(YAM_NET_CTL_IPV6_ADDR_GET, &a);
        if (rc_add == 0 && rc_get == 0) {
            strncpy(got, a.outstr, sizeof(got) - 1);
            got[sizeof(got) - 1] = '\0';
            addr_ok = (strstr(got, "FD00:DEAD:BEEF::1") != NULL);
        }
    }

    memset(&a, 0, sizeof(a));
    strncpy(a.name, "::1", sizeof(a.name) - 1);
    a.u2 = 1;
    a.u3 = 1000;
    i64 ping_rc = net_ctl(YAM_NET_CTL_IPV6_PING, &a);

    memset(&a, 0, sizeof(a));
    i64 ndp_rc = net_ctl(YAM_NET_CTL_IPV6_NDP_COUNT, &a);
    u64 ndp = a.out1;

    bool ok = (rc == 0 && mask == 31ULL && addr_ok && ping_rc == 0 && ndp_rc == 0);
    char d[200];
    snprintf(d, sizeof(d), "selftest_rc=%ld mask=%lu addr=%s ping_rc=%ld ndp=%lu if=%u",
             (long)rc, (unsigned long)mask, addr_ok ? got : "none", (long)ping_rc,
             (unsigned long)ndp, (unsigned)target_if);
    mark("IPV6", ok, d);

    /* AF_INET6 UDP loopback roundtrip */
    int us = socket(AF_INET6, SOCK_DGRAM, 0);
    bool udp_ok = false;
    int udp_rc1 = -999, udp_rc2 = -999;
    char udp_got[32];
    udp_got[0] = '\0';
    if (us >= 0) {
        struct sockaddr_in6 sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin6_family = AF_INET6;
        sa.sin6_port = htons(45871);
        sa.sin6_addr[15] = 1; /* ::1 */
        udp_rc1 = bind(us, (struct sockaddr *)&sa, sizeof(sa));
        const char *msg = "yam-udp6";
        long sn = sendto(us, msg, strlen(msg), 0, (struct sockaddr *)&sa, sizeof(sa));
        struct sockaddr_in6 from;
        socklen_t fl = sizeof(from);
        long rn = recvfrom(us, udp_got, sizeof(udp_got) - 1, 0,
                           (struct sockaddr *)&from, &fl);
        if (rn > 0) udp_got[rn] = '\0';
        udp_rc2 = (int)rn;
        udp_ok = (udp_rc1 == 0 && sn == (long)strlen(msg) && rn == (long)strlen(msg) &&
                  memcmp(udp_got, msg, (size_t)rn) == 0 && from.sin6_family == AF_INET6);
        close(us);
    }
    memset(d, 0, sizeof(d));
    snprintf(d, sizeof(d), "bind_rc=%d recv_rc=%d data=%s", udp_rc1, udp_rc2,
             udp_got[0] ? udp_got : "none");
    mark("IPV6_UDP", udp_ok, d);

    /* AF_INET6 TCP loopback connect/accept/echo */
    int ls = socket(AF_INET6, SOCK_STREAM, 0);
    int cs = socket(AF_INET6, SOCK_STREAM, 0);
    bool tcp_ok = false;
    int t_rc = -999;
    if (ls >= 0 && cs >= 0) {
        struct sockaddr_in6 sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin6_family = AF_INET6;
        sa.sin6_port = htons(45872);
        sa.sin6_addr[15] = 1;
        if (bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
            listen(ls, 4) == 0) {
            int crc = connect(cs, (struct sockaddr *)&sa, sizeof(sa));
            if (crc == 0) {
                struct sockaddr_in6 peer;
                socklen_t pl = sizeof(peer);
                int afd = accept(ls, (struct sockaddr *)&peer, &pl);
                if (afd >= 0) {
                    const char *msg = "yam-tcp6";
                    long sn = send(cs, msg, strlen(msg), 0);
                    char buf[32];
                    long rn = recv(afd, buf, sizeof(buf) - 1, 0);
                    if (rn > 0) buf[rn] = '\0';
                    t_rc = (int)rn;
                    tcp_ok = (sn == (long)strlen(msg) && rn == (long)strlen(msg) &&
                              memcmp(buf, msg, (size_t)rn) == 0);
                    close(afd);
                }
            }
        }
    }
    if (ls >= 0) close(ls);
    if (cs >= 0) close(cs);
    memset(d, 0, sizeof(d));
    snprintf(d, sizeof(d), "echo_rc=%d", t_rc);
    mark("IPV6_TCP", tcp_ok, d);
}

/* ---- t2: 802.1Q VLAN ---- */
static void test_vlan(void) {
    yam_net_ctl_arg_t a;
    memset(&a, 0, sizeof(a));
    i64 rc = net_ctl(YAM_NET_CTL_VLAN_SELFTEST, &a);
    u64 tx = a.out1, rx = a.out2, drops = a.out3;
    memset(&a, 0, sizeof(a));
    i64 lrc = net_ctl(YAM_NET_CTL_VLAN_LIST, &a);
    bool list_ok = (lrc == 0 && a.out3 == 100u && strstr(a.name, ".100") != NULL);
    bool ok = (rc == 0 && tx >= 1 && rx >= 1 && drops >= 1 && list_ok);
    char d[160];
    snprintf(d, sizeof(d), "selftest_rc=%ld tx=%lu rx=%lu drops=%lu list=%s vid=%lu",
             (long)rc, (unsigned long)tx, (unsigned long)rx, (unsigned long)drops,
             list_ok ? a.name : "none", (unsigned long)a.out3);
    mark("VLAN", ok, d);
}

/* ---- t3: WireGuard ---- */
static void test_wg(void) {
    yam_net_ctl_arg_t a;
    memset(&a, 0, sizeof(a));
    i64 rc = net_ctl(YAM_NET_CTL_WG_SELFTEST, &a);
    u64 mask = a.out1;
    u64 x = a.out2, b = a.out3, hs = a.out4, tr = a.out5, rp = a.out6;

    u8 priv[32], pub[32], psk[32];
    for (int i = 0; i < 32; i++) priv[i] = (u8)(0x40 + i);
    memset(pub, 0x99, 32);
    memset(psk, 0, 32);
    memset(&a, 0, sizeof(a));
    memcpy(a.wg_privkey, priv, 32);
    a.u1 = 51820;
    a.u2 = 0x0A636401u; /* 10.99.100.1 */
    a.u3 = 24;
    a.u4 = 0;
    i64 cfg_rc = net_ctl(YAM_NET_CTL_WG_CONFIG, &a);
    u64 wg_if = a.out1;

    memset(&a, 0, sizeof(a));
    memcpy(a.wg_peer, pub, 32);
    memcpy(a.wg_psk, psk, 32);
    a.wg_allowed_ip = 0x0A636400u; /* 10.99.100.0 */
    a.wg_allowed_mask = 0xFFFFFF00u;
    a.wg_endpoint_ip = 0x0A000202u; /* 10.0.2.2 */
    a.wg_endpoint_port = 51820;
    a.u1 = 25;
    i64 peer_rc = net_ctl(YAM_NET_CTL_WG_ADD_PEER, &a);

    memset(&a, 0, sizeof(a));
    i64 st_rc = net_ctl(YAM_NET_CTL_WG_STATS, &a);
    u64 en = a.out1, peers = a.out2, hs_cnt = a.out8;
    bool ok = (rc == 0 && mask == 0x7FULL && cfg_rc > 0 && peer_rc == 0 &&
               st_rc == 0 && en == 1 && peers >= 1 && hs_cnt >= 0);
    char d[220];
    snprintf(d, sizeof(d),
             "selftest_rc=%ld mask=%lu x25519=%lu blake2s=%lu hs=%lu tr=%lu replay=%lu "
             "wg_if=%lu cfg_rc=%ld peer_rc=%ld enabled=%lu peers=%lu",
             (long)rc, (unsigned long)mask, (unsigned long)x, (unsigned long)b,
             (unsigned long)hs, (unsigned long)tr, (unsigned long)rp,
             (unsigned long)wg_if, (long)cfg_rc, (long)peer_rc,
             (unsigned long)en, (unsigned long)peers);
    mark("WG", ok, d);
}

/* ---- t4: TCP congestion control ---- */
static void test_tcp_cc(void) {
    yam_net_ctl_arg_t a;
    memset(&a, 0, sizeof(a));
    a.u1 = 2; /* selftest */
    i64 rc = net_ctl(YAM_NET_CTL_TCP_CC, &a);
    u64 cwnd = a.out1, pacing = a.out2, bw = a.out3, mode = a.out4;

    memset(&a, 0, sizeof(a));
    a.u1 = 0; /* get default */
    i64 grc = net_ctl(YAM_NET_CTL_TCP_CC, &a);
    char def0[24];
    strncpy(def0, a.name, sizeof(def0) - 1);
    def0[sizeof(def0) - 1] = '\0';

    memset(&a, 0, sizeof(a));
    a.u1 = 1;
    strncpy(a.name, "bbr2", sizeof(a.name) - 1);
    i64 src = net_ctl(YAM_NET_CTL_TCP_CC, &a);
    u64 set_id = a.out1;

    /* Per-socket TCP_CONGESTION + TCP_CC_INFO on a fresh TCP socket. */
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    bool sock_ok = false;
    u64 cc_id = 0, sock_cwnd = 0;
    if (fd >= 0) {
        int so = setsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, "bbr2", 5);
        tcp_cc_info_t ci;
        unsigned int cil = sizeof(ci);
        int go = getsockopt(fd, IPPROTO_TCP, TCP_CC_INFO, &ci, &cil);
        if (so == 0 && go == 0) {
            cc_id = ci.cc_id;
            sock_cwnd = ci.cwnd;
            sock_ok = (ci.cc_id == 1);
        }
        close(fd);
    }

    /* Restore cubic as the default for later tests. */
    memset(&a, 0, sizeof(a));
    a.u1 = 1;
    strncpy(a.name, "cubic", sizeof(a.name) - 1);
    i64 rrc = net_ctl(YAM_NET_CTL_TCP_CC, &a);

    bool ok = (rc == 0 && grc == 0 && src == 0 && set_id == 1 && sock_ok && rrc == 0);
    char d[220];
    snprintf(d, sizeof(d),
             "selftest_rc=%ld cwnd=%lu pacing=%lu btl_bw=%lu mode=%lu default=%s "
             "set_rc=%ld cc_id=%lu sock_cwnd=%lu restore_rc=%ld",
             (long)rc, (unsigned long)cwnd, (unsigned long)pacing, (unsigned long)bw,
             (unsigned long)mode, def0, (long)src, (unsigned long)cc_id,
             (unsigned long)sock_cwnd, (long)rrc);
    mark("TCP_CC", ok, d);
}

/* ---- t5: QUIC/HTTP/3 + Wasm workers ---- */
static void test_t5(void) {
    uint64_t qmask = 0;
    int qrc = quic_h3_selftest(&qmask);
    uint64_t wmask = 0;
    uint32_t wfuel = 0;
    int wrc = wasm_selftest(&wmask, &wfuel);

    /* Dispatch through the route-capability sandbox using the Wasm worker. */
    wasm_worker_t w;
    memset(&w, 0, sizeof(w));
    w.fuel = 5000; w.mem_pages = 1; w.caps = 0x1;
    int32_t out = 0;
    static const uint8_t wasm_mod[] = {
        0x00,0x61,0x73,0x6d, 0x01,0x00,0x00,0x00,
        0x01,0x06,0x01,0x60,0x01,0x7f,0x01,0x7f,
        0x03,0x02,0x01,0x00,
        0x07,0x0a,0x01,0x06,0x68,0x61,0x6e,0x64,0x6c,0x65,0x00,0x00,
        0x0a,0x0c,0x01,0x0a,0x00,0x20,0x00,0x41,0x02,0x6c,0x41,0x01,0x6a,0x0b
    };
    int wrc2 = wasm_run_worker(wasm_mod, sizeof(wasm_mod), 20, &w, &out);

    bool ok = (qrc == 0 && qmask == 0x7FULL && wrc == 0 && wmask == 0x1FULL &&
               wrc2 == 0 && out == 41);
    char d[200];
    snprintf(d, sizeof(d),
             "quic_rc=%d quic_mask=%lu wasm_rc=%d wasm_mask=%lu fuel_used=%u "
             "worker_rc=%d worker_out=%d",
             qrc, (unsigned long)qmask, wrc, (unsigned long)wmask,
             (unsigned)wfuel, wrc2, (int)out);
    mark("T5_QUIC_H3_WASM", ok, d);
}

/* ---- t6: metrics, trace ring, LA57, NUMA ---- */
static void test_t6(void) {
    yam_metrics_ctl_arg_t m;
    memset(&m, 0, sizeof(m));
    i64 rc = metrics_ctl(YAM_METRICS_CTL_SELFTEST, &m);
    u64 mask = m.out1, sc = m.out2, vc = m.out3, ic = m.out4, tr = m.out5;

    memset(&m, 0, sizeof(m));
    i64 lrc = metrics_ctl(YAM_METRICS_CTL_LA57, &m);
    u64 lcap = m.out1, lact = m.out2, linfo = m.out3;

    memset(&m, 0, sizeof(m));
    i64 nrc = metrics_ctl(YAM_METRICS_CTL_NUMA, &m);
    u64 nnodes = m.out1, nmem = m.out2, npages = m.out3, nok = m.out4;

    /* Inject trace entries and read /proc/metrics. */
    memset(&m, 0, sizeof(m));
    m.kind = 7; m.arg = 0x1234; m.value = 0x5678;
    (void)metrics_ctl(YAM_METRICS_CTL_TRACE, &m);

    char pbuf[4096];
    int fd = open("/proc/metrics", O_RDONLY);
    int pn = -1;
    if (fd >= 0) {
        pn = (int)read(fd, pbuf, sizeof(pbuf) - 1);
        close(fd);
        if (pn < 0) pn = 0;
        pbuf[pn] = '\0';
    }
    bool proc_ok = (fd >= 0 && pn > 0 &&
                    strstr(pbuf, "syscall count=") != NULL &&
                    strstr(pbuf, "vm_fault count=") != NULL &&
                    strstr(pbuf, "irq count=") != NULL &&
                    strstr(pbuf, "trace capacity=256") != NULL &&
                    strstr(pbuf, "syscall_buckets") != NULL &&
                    strstr(pbuf, "la57 capable=") != NULL &&
                    strstr(pbuf, "numa nodes=") != NULL &&
                    strstr(pbuf, "sched_balance checks=") != NULL);

    unsigned long p_nodes = 0, p_srat = 0, p_slit = 0;
    const char *np = strstr(pbuf, "numa nodes=");
    if (np) {
        np += 11;
        while (*np >= '0' && *np <= '9') p_nodes = p_nodes * 10 + (unsigned long)(*np++ - '0');
        const char *sp = strstr(np, "srat=");
        if (sp) { sp += 5; while (*sp >= '0' && *sp <= '9') p_srat = p_srat * 10 + (unsigned long)(*sp++ - '0'); }
        sp = strstr(np, "slit=");
        if (sp) { sp += 5; while (*sp >= '0' && *sp <= '9') p_slit = p_slit * 10 + (unsigned long)(*sp++ - '0'); }
    }
    bool ok = (rc == 0 && mask == 0x7FULL && lrc == 0 && (linfo & 0xCULL) == 0xCULL &&
               nrc == 0 && nnodes >= 1 && npages >= 1 && nok >= 1 && proc_ok);
    char d[320];
    snprintf(d, sizeof(d),
             "selftest_rc=%ld mask=%lu sys=%lu vm=%lu irq=%lu trace=%lu "
             "la57_rc=%ld cap=%lu act=%lu info=%lu numa_rc=%ld nodes=%lu mem_mb=%lu "
             "pages=%lu ok=%lu proc_nodes=%lu srat=%lu slit=%lu proc_bytes=%d",
             (long)rc, (unsigned long)mask, (unsigned long)sc, (unsigned long)vc,
             (unsigned long)ic, (unsigned long)tr, (long)lrc, (unsigned long)lcap,
             (unsigned long)lact, (unsigned long)linfo, (long)nrc,
             (unsigned long)nnodes, (unsigned long)nmem, (unsigned long)npages,
             (unsigned long)nok, p_nodes, p_srat, p_slit, pn);
    mark("T6_METRICS", ok, d);
}

int main(int argc, char **argv) {
    (void)argc; (void)argv;
    printf("P9_GATE_START\n");
    test_ipv6();
    test_vlan();
    test_wg();
    test_tcp_cc();
    test_t5();
    test_t6();
    int total = 7;
    printf("P9_GATE %s %d/%d\n", g_fail == 0 ? "PASS" : "FAIL", total - g_fail, total);
    return g_fail ? 1 : 0;
}

void _start(int argc, char **argv, char **envp) {
    (void)envp;
    exit(main(argc, argv));
}
