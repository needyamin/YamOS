#include "stdio.h"
#include "unistd.h"
#include "../libyam/syscall.h"

int main(int argc, char **argv, char **envp);

void _start(int argc, char **argv, char **envp) {
    int rc = main(argc, argv, envp);
    syscall1(SYS_EXIT, (u64)rc);
    for (;;) {
        syscall0(SYS_YIELD);
    }
}

/*
 * Exercises SYS_RENAME on the persistent FAT32 volume, which is the branch of
 * sys_rename() that used to read the whole file into the kernel heap and write
 * it back. Nothing in-tree called SYS_RENAME before this probe, which is why
 * the heap copy survived as long as it did.
 *
 * What is actually being asserted:
 *   - the rename succeeds at all,
 *   - the old name stops resolving and the new one starts,
 *   - the bytes are identical afterwards (a heap copy could truncate or
 *     corrupt; an in-place directory-entry move cannot),
 *   - a missing source is rejected,
 *   - a pre-existing destination is rejected, preserving the old contract.
 */
#define SRC   "/home/rename-probe.src"
#define DST   "/home/rename-probe.dst"
#define TAKEN "/home/rename-probe.taken"

static const char PAYLOAD[] =
    "yam-rename-probe:0123456789abcdefghijklmnopqrstuvwxyz-END";

static int write_file(const char *path, const char *data, unsigned len) {
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC);
    if (fd < 0) return -1;
    ssize_t n = write(fd, data, len);
    close(fd);
    return n == (ssize_t)len ? 0 : -1;
}

int main(int argc, char **argv, char **envp) {
    const unsigned len = (unsigned)(sizeof(PAYLOAD) - 1);
    char buf[128];
    ssize_t n;
    int fd;
    int rc = 0;

    (void)argc;
    (void)argv;
    (void)envp;

    /* Leftovers from an interrupted earlier run would trip the
     * "destination already exists" check below, so clear them first. */
    unlink(SRC);
    unlink(DST);
    unlink(TAKEN);

    if (write_file(SRC, PAYLOAD, len) != 0) {
        printf("[RENAME_TEST] FAIL cannot create %s\n", SRC);
        return 1;
    }
    printf("[RENAME_TEST] wrote %u bytes to %s\n", len, SRC);

    if (rename(SRC, DST) != 0) {
        printf("[RENAME_TEST] FAIL rename(%s -> %s) rejected\n", SRC, DST);
        rc = 1;
        goto cleanup;
    }
    printf("[RENAME_TEST] renamed %s -> %s\n", SRC, DST);

    fd = open(SRC, O_RDONLY);
    if (fd >= 0) {
        close(fd);
        printf("[RENAME_TEST] FAIL old name still resolves after rename\n");
        rc = 1;
        goto cleanup;
    }

    fd = open(DST, O_RDONLY);
    if (fd < 0) {
        printf("[RENAME_TEST] FAIL new name does not resolve after rename\n");
        rc = 1;
        goto cleanup;
    }
    n = read(fd, buf, sizeof(buf));
    close(fd);
    if (n != (ssize_t)len) {
        printf("[RENAME_TEST] FAIL content length %ld != %u\n", (long)n, len);
        rc = 1;
        goto cleanup;
    }
    for (unsigned i = 0; i < len; i++) {
        if (buf[i] != PAYLOAD[i]) {
            printf("[RENAME_TEST] FAIL content differs at byte %u\n", i);
            rc = 1;
            goto cleanup;
        }
    }
    printf("[RENAME_TEST] content intact across rename (%u bytes)\n", len);

    if (rename("/home/rename-probe.missing", DST) == 0) {
        printf("[RENAME_TEST] FAIL renaming a missing source succeeded\n");
        rc = 1;
        goto cleanup;
    }
    printf("[RENAME_TEST] missing source rejected\n");

    if (write_file(TAKEN, "occupied", 8) != 0) {
        printf("[RENAME_TEST] FAIL cannot create %s\n", TAKEN);
        rc = 1;
        goto cleanup;
    }
    if (rename(DST, TAKEN) == 0) {
        printf("[RENAME_TEST] FAIL rename onto an existing file succeeded\n");
        rc = 1;
        goto cleanup;
    }
    printf("[RENAME_TEST] existing destination rejected\n");

cleanup:
    unlink(SRC);
    unlink(DST);
    unlink(TAKEN);
    if (rc == 0) printf("[RENAME_TEST] PASS\n");
    return rc;
}
