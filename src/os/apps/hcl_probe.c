/* ============================================================================
 * YamOS Phase 10 t4 — /bin/hcl-probe: live Hardware Compatibility List probe
 *
 * Queries the kernel NIC HCL catalog (YAM_NET_CTL_HCL_COUNT / HCL_GET) and
 * prints one machine-readable line per catalogued driver plus a PASS/FAIL
 * verdict.  scripts/probes/boot/nic_hcl_probe.py boots this under QEMU with a physical server
 * NIC model (`-device igb`) to prove the server NIC family binds and reports
 * through the common NAPI/RSS seam, and re-boots with `-device e1000` as a
 * regression check.
 *
 * Output contract:
 *   HCL count=<N>
 *   HCL idx=<i> name=<n> vendor=<hex> speed=<mbps> queues=<n> support=<0|1>
 *       bound=<0|1> link=<0|1> mac=<xx:xx:xx:xx:xx:xx>
 *   HCL_BOUND name=<driver>
 *   HCL_PROBE PASS count=<N> bound=<driver>
 *   HCL_PROBE FAIL reason=<...>
 * ============================================================================ */
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "../../os/lib/libyam/syscall.h"

static i64 net_ctl(u32 op, yam_net_ctl_arg_t *a) {
    return (i64)syscall4(SYS_NET_CTL, (u64)op, (u64)(usize)a, 0, 0);
}

static int has_str(const char *csv, const char *needle) {
    usize nl = strlen(needle);
    const char *p = csv;
    while (*p) {
        const char *e = p;
        while (*e && *e != ',') e++;
        if ((usize)(e - p) == nl && memcmp(p, needle, nl) == 0) return 1;
        if (!*e) break;
        p = e + 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;

    yam_net_ctl_arg_t a;
    memset(&a, 0, sizeof(a));
    if (net_ctl(YAM_NET_CTL_HCL_COUNT, &a) != 0) {
        printf("HCL_PROBE FAIL reason=hcl_count_syscall\n");
        return 1;
    }
    int count = (int)a.out1;
    printf("HCL count=%d\n", count);

    int igb_idx = -1, ixgbe_idx = -1, ice_idx = -1, mlx5_idx = -1, bnxt_idx = -1, r8169_idx = -1, bound_idx = -1;
    int catalog_ok = 1;
    int identify_only = 0;
    char bound_name[24];
    bound_name[0] = '\0';

    for (int i = 0; i < count; i++) {
        memset(&a, 0, sizeof(a));
        a.u1 = (u32)i;
        if (net_ctl(YAM_NET_CTL_HCL_GET, &a) != 0) {
            printf("HCL idx=%d error=enoent\n", i);
            catalog_ok = 0;
            continue;
        }
        int bound = (int)a.out4;
        int link = (int)a.out5;
        int support = (int)a.out8;
        printf("HCL idx=%d name=%s vendor=%04x speed=%lu queues=%lu support=%d "
               "bound=%d link=%d rxq=%lu txq=%lu mac=%02x:%02x:%02x:%02x:%02x:%02x "
               "devices=%s\n",
               i, a.name, (unsigned)a.out1, (unsigned long)a.out2,
               (unsigned long)a.out3, support, bound, link,
               (unsigned long)a.out6, (unsigned long)a.out7,
               a.addr[0], a.addr[1], a.addr[2], a.addr[3], a.addr[4], a.addr[5],
               a.outstr);
        if (strcmp(a.name, "igb") == 0) igb_idx = i;
        if (strcmp(a.name, "ixgbe") == 0) ixgbe_idx = i;
        if (strcmp(a.name, "ice") == 0) ice_idx = i;
        if (strcmp(a.name, "mlx5") == 0) mlx5_idx = i;
        if (strcmp(a.name, "bnxt") == 0) bnxt_idx = i;
        if (strcmp(a.name, "r8169") == 0) r8169_idx = i;
        if (support != 0) identify_only++;
        if (bound) {
            bound_idx = i;
            strncpy(bound_name, a.name, sizeof(bound_name) - 1);
            bound_name[sizeof(bound_name) - 1] = '\0';
        }
    }

    if (bound_name[0])
        printf("HCL_BOUND name=%s\n", bound_name);

    /* Catalog completeness: zero identify-only NICs; full server NIC family advertised. */
    int server_ok = (identify_only == 0);
    if (count < 11 || igb_idx < 0 || ixgbe_idx < 0 || ice_idx < 0 ||
        mlx5_idx < 0 || bnxt_idx < 0 || r8169_idx < 0) server_ok = 0;
    if (igb_idx >= 0) {
        memset(&a, 0, sizeof(a));
        a.u1 = (u32)igb_idx;
        net_ctl(YAM_NET_CTL_HCL_GET, &a);
        if (a.out2 != 1000 || a.out8 != 0 || !has_str(a.outstr, "10c9")) server_ok = 0;
    }
    if (ixgbe_idx >= 0) {
        memset(&a, 0, sizeof(a));
        a.u1 = (u32)ixgbe_idx;
        net_ctl(YAM_NET_CTL_HCL_GET, &a);
        if (a.out2 != 10000 || a.out8 != 0 || !has_str(a.outstr, "10fb")) server_ok = 0;
    }
    if (ice_idx >= 0) {
        memset(&a, 0, sizeof(a));
        a.u1 = (u32)ice_idx;
        net_ctl(YAM_NET_CTL_HCL_GET, &a);
        if (a.out2 != 100000 || a.out8 != 0 || !has_str(a.outstr, "1592")) server_ok = 0;
    }
    if (mlx5_idx >= 0) {
        memset(&a, 0, sizeof(a));
        a.u1 = (u32)mlx5_idx;
        net_ctl(YAM_NET_CTL_HCL_GET, &a);
        if (a.out2 != 200000 || a.out8 != 0 || !has_str(a.outstr, "1017")) server_ok = 0;
    }
    if (bnxt_idx >= 0) {
        memset(&a, 0, sizeof(a));
        a.u1 = (u32)bnxt_idx;
        net_ctl(YAM_NET_CTL_HCL_GET, &a);
        if (a.out2 != 100000 || a.out8 != 0 || !has_str(a.outstr, "16d7")) server_ok = 0;
    }
    if (r8169_idx >= 0) {
        memset(&a, 0, sizeof(a));
        a.u1 = (u32)r8169_idx;
        net_ctl(YAM_NET_CTL_HCL_GET, &a);
        if (a.out2 != 2500 || a.out8 != 0 || !has_str(a.outstr, "8168")) server_ok = 0;
    }

    if (!catalog_ok || !server_ok) {
        printf("HCL_PROBE FAIL reason=catalog_ok=%d server_ok=%d count=%d\n",
               catalog_ok, server_ok, count);
        return 1;
    }
    if (bound_idx < 0) {
        printf("HCL_PROBE FAIL reason=no_bound_nic count=%d\n", count);
        return 1;
    }
    printf("HCL_PROBE PASS count=%d bound=%s server_family=1\n", count, bound_name);
    return 0;
}

void _start(int argc, char **argv, char **envp) {
    (void)envp;
    exit(main(argc, argv));
}
