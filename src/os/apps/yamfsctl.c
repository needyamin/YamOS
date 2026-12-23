/* ============================================================================
 * YamOS — /bin/yamfsctl: YamFS CoW Snapshot, Clone, Rollback & Pool Utility
 * Usage:
 *   yamfsctl snapshot <vol> <name>
 *   yamfsctl rollback <vol> <name>
 *   yamfsctl clone <vol> <src> <dst>
 *   yamfsctl info <vol>
 *   yamfsctl scrub <vol>
 *   yamfsctl pool-format <mp> <mirror|raidz> <dev> <dev> [dev...]
 *   yamfsctl pool-mount  <mp> <auto|mirror|raidz> <dev> <dev> [dev...]
 *   yamfsctl pool-info   [vol]
 *   yamfsctl pool-scrub  [vol]
 *   yamfsctl pool-rebuild <vol> <slot> <newdev>
 * ============================================================================ */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "../../os/lib/libyam/syscall.h"

static void usage(void) {
    printf("usage: yamfsctl <snapshot|rollback|clone|info|scrub> <vol> [arg1] [arg2]\n"
           "       yamfsctl <pool-format|pool-mount> <mp> <mirror|raidz|auto> <dev> <dev> [...]\n"
           "       yamfsctl <pool-info|pool-scrub> [vol]\n"
           "       yamfsctl pool-rebuild <vol> <slot> <newdev>\n");
}

static u32 parse_mode(const char *s) {
    if (strcmp(s, "mirror") == 0) return YAMFS_POOL_MODE_MIRROR;
    if (strcmp(s, "raidz") == 0 || strcmp(s, "raid-z") == 0) return YAMFS_POOL_MODE_RAIDZ;
    return 0; /* auto / infer */
}

int main(int argc, char **argv) {
    if (argc < 2) { usage(); return 2; }
    yamfs_ctl_arg_t ctl;
    memset(&ctl, 0, sizeof(ctl));

    if (strcmp(argv[1], "pool-info") == 0 || strcmp(argv[1], "pool-scrub") == 0) {
        bool scrub = (strcmp(argv[1], "pool-scrub") == 0);
        if (argc >= 3) strncpy(ctl.volume, argv[2], sizeof(ctl.volume) - 1);
        u32 op = scrub ? YAMFS_CTL_POOL_SCRUB : YAMFS_CTL_POOL_INFO;
        i64 rc = syscall4(SYS_YAMFS_CTL, op, (u64)&ctl, 0, 0);
        if (rc != 0) {
            printf("yamfsctl %s: rc=%ld\n", argv[1], (long)rc);
            return 1;
        }
        if (scrub) {
            printf("yamfs pool-scrub checked=%lu repaired=%lu errors=%lu\n",
                   (unsigned long)ctl.uarg1, (unsigned long)ctl.uarg2,
                   (unsigned long)ctl.pool_errors);
        } else {
            printf("yamfs pool mode=%u members=%u online=%u degraded=%lu repairs=%lu errors=%lu\n",
                   (unsigned)ctl.pool_mode, (unsigned)ctl.pool_members,
                   (unsigned)ctl.pool_online,
                   (unsigned long)ctl.pool_degraded_reads,
                   (unsigned long)ctl.pool_repairs,
                   (unsigned long)ctl.pool_errors);
            for (u32 i = 0; i < ctl.pool_members && i < YAMFS_CTL_POOL_MAX_DEVS; i++)
                printf("  member[%u]=%s\n", (unsigned)i, ctl.pool_dev[i]);
        }
        return 0;
    }

    if (strcmp(argv[1], "pool-format") == 0 || strcmp(argv[1], "pool-mount") == 0) {
        bool fmt = (strcmp(argv[1], "pool-format") == 0);
        if (argc < 6) { usage(); return 2; }
        strncpy(ctl.name, argv[2], sizeof(ctl.name) - 1); /* mount point */
        ctl.pool_mode = parse_mode(argv[3]);
        if (fmt && ctl.pool_mode == 0) {
            printf("yamfsctl: pool-format requires mirror or raidz\n");
            return 2;
        }
        u32 ndevs = (u32)(argc - 4);
        if (ndevs > YAMFS_CTL_POOL_MAX_DEVS) ndevs = YAMFS_CTL_POOL_MAX_DEVS;
        ctl.pool_members = ndevs;
        for (u32 i = 0; i < ndevs; i++)
            strncpy(ctl.pool_dev[i], argv[4 + i], sizeof(ctl.pool_dev[i]) - 1);
        u32 op = fmt ? YAMFS_CTL_POOL_FORMAT : YAMFS_CTL_POOL_MOUNT;
        i64 rc = syscall4(SYS_YAMFS_CTL, op, (u64)&ctl, 0, 0);
        printf("yamfsctl %s %s mode=%s members=%u -> rc=%ld\n",
               argv[1], ctl.name, argv[3], (unsigned)ndevs, (long)rc);
        return rc == 0 ? 0 : 1;
    }

    if (strcmp(argv[1], "pool-offline") == 0) {
        if (argc < 4) { usage(); return 2; }
        strncpy(ctl.volume, argv[2], sizeof(ctl.volume) - 1);
        ctl.uarg1 = (u64)strtoul(argv[3], NULL, 10);
        i64 rc = syscall4(SYS_YAMFS_CTL, YAMFS_CTL_POOL_OFFLINE, (u64)&ctl, 0, 0);
        printf("yamfsctl pool-offline slot=%lu -> rc=%ld\n",
               (unsigned long)ctl.uarg1, (long)rc);
        return rc == 0 ? 0 : 1;
    }

    if (strcmp(argv[1], "pool-rebuild") == 0) {
        if (argc < 5) { usage(); return 2; }
        strncpy(ctl.volume, argv[2], sizeof(ctl.volume) - 1);
        ctl.uarg1 = (u64)strtoul(argv[3], NULL, 10);
        strncpy(ctl.pool_dev[0], argv[4], sizeof(ctl.pool_dev[0]) - 1);
        i64 rc = syscall4(SYS_YAMFS_CTL, YAMFS_CTL_POOL_REBUILD, (u64)&ctl, 0, 0);
        printf("yamfsctl pool-rebuild slot=%lu dev=%s -> rc=%ld\n",
               (unsigned long)ctl.uarg1, ctl.pool_dev[0], (long)rc);
        return rc == 0 ? 0 : 1;
    }

    if (argc < 3) { usage(); return 2; }
    strncpy(ctl.volume, argv[2], sizeof(ctl.volume) - 1);

    if (strcmp(argv[1], "info") == 0) {
        if (syscall4(SYS_YAMFS_CTL, YAMFS_CTL_INFO, (u64)&ctl, 0, 0) != 0) {
            printf("yamfsctl: info failed on %s\n", ctl.volume);
            return 1;
        }
        printf("yamfs vol=%s gen=%lu total=%lu free=%lu snaps=%u crc_err=%lu\n",
               ctl.volume, (unsigned long)ctl.gen, (unsigned long)ctl.total_blocks,
               (unsigned long)ctl.free_blocks, (unsigned)ctl.snap_count,
               (unsigned long)ctl.crc_errors);
        return 0;
    }
    if (strcmp(argv[1], "scrub") == 0) {
        i64 rc = syscall4(SYS_YAMFS_CTL, YAMFS_CTL_SCRUB, (u64)&ctl, 0, 0);
        printf("yamfsctl scrub %s checked=%lu errors=%lu -> rc=%ld\n",
               ctl.volume, (unsigned long)ctl.uarg1, (unsigned long)ctl.uarg2,
               (long)rc);
        return rc == 0 ? 0 : 1;
    }
    if (strcmp(argv[1], "snapshot") == 0 && argc >= 4) {
        strncpy(ctl.name, argv[3], sizeof(ctl.name) - 1);
        i64 rc = syscall4(SYS_YAMFS_CTL, YAMFS_CTL_SNAP_CREATE, (u64)&ctl, 0, 0);
        printf("yamfsctl snapshot %s -> rc=%ld\n", ctl.name, (long)rc);
        return rc == 0 ? 0 : 1;
    }
    if (strcmp(argv[1], "rollback") == 0 && argc >= 4) {
        strncpy(ctl.name, argv[3], sizeof(ctl.name) - 1);
        i64 rc = syscall4(SYS_YAMFS_CTL, YAMFS_CTL_SNAP_ROLLBACK, (u64)&ctl, 0, 0);
        printf("yamfsctl rollback %s -> rc=%ld\n", ctl.name, (long)rc);
        return rc == 0 ? 0 : 1;
    }
    if (strcmp(argv[1], "clone") == 0 && argc >= 5) {
        strncpy(ctl.name, argv[3], sizeof(ctl.name) - 1);
        strncpy(ctl.name2, argv[4], sizeof(ctl.name2) - 1);
        i64 rc = syscall4(SYS_YAMFS_CTL, YAMFS_CTL_SNAP_CLONE, (u64)&ctl, 0, 0);
        printf("yamfsctl clone %s -> %s rc=%ld\n", ctl.name, ctl.name2, (long)rc);
        return rc == 0 ? 0 : 1;
    }
    usage();
    return 2;
}

void _start(int argc, char **argv, char **envp) {
    (void)envp;
    exit(main(argc, argv));
}
