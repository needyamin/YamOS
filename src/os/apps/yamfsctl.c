/* ============================================================================
 * YamOS — /bin/yamfsctl: YamFS CoW Snapshot, Clone & Rollback Utility
 * Usage:
 *   yamfsctl snapshot <vol> <name>
 *   yamfsctl rollback <vol> <name>
 *   yamfsctl clone <vol> <src> <dst>
 *   yamfsctl info <vol>
 * ============================================================================ */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "../../os/lib/libyam/syscall.h"

static void usage(void) {
    printf("usage: yamfsctl <snapshot|rollback|clone|info> <vol> [arg1] [arg2]\n");
}

int main(int argc, char **argv) {
    if (argc < 3) { usage(); return 2; }
    yamfs_ctl_arg_t ctl;
    memset(&ctl, 0, sizeof(ctl));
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
