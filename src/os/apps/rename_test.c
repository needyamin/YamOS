#include "stdio.h"
#include "string.h"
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
 * Exercises SYS_RENAME and SYS_RENAMEAT on the persistent FAT32 volume:
 *   1. Small same-directory rename, missing source, pre-existing target.
 *   2. Cross-directory rename of a 64 KiB file (> 4096 B heap bucket cap),
 *      verifying zero orphan entries in source dir and byte-exact integrity.
 *   3. --persist-write / --persist-verify across a QEMU power cycle.
 */
#define SRC   "/home/rename-probe.src"
#define DST   "/home/rename-probe.dst"
#define TAKEN "/home/rename-probe.taken"

#define BIG_DIR_A "/home/rtest_a"
#define BIG_DIR_B "/home/rtest_b"
#define BIG_A     "/home/rtest_a/big64k.bin"
#define BIG_B     "/home/rtest_b/big64k.bin"
#define BIG_C     "/home/rtest_a/big64k_at.bin"

#define PERSIST_DIR_SRC "/home/rp_src"
#define PERSIST_DIR_DST "/home/rp_dst"
#define PERSIST_SRC     "/home/rp_src/persist64k.bin"
#define PERSIST_DST     "/home/rp_dst/persist64k.bin"

#define BIG_SIZE  (64u * 1024u)
#define CHUNK_SZ  4096u
#define AT_FDCWD  (-100)

typedef struct {
    char name[192];
    u64 size;
    u32 is_dir;
} test_dirent_t;

static const char PAYLOAD[] =
    "yam-rename-probe:0123456789abcdefghijklmnopqrstuvwxyz-END";

static u8 pattern_byte(unsigned idx) {
    return (u8)((idx * 37u + (idx >> 8) * 13u + 0x5Au) & 0xFFu);
}

static int write_small(const char *path, const char *data, unsigned len) {
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC);
    if (fd < 0) return -1;
    ssize_t n = write(fd, data, len);
    close(fd);
    return n == (ssize_t)len ? 0 : -1;
}

static int write_pattern_file(const char *path, unsigned total_bytes) {
    static u8 chunk[CHUNK_SZ];
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC);
    if (fd < 0) return -1;
    unsigned off = 0;
    while (off < total_bytes) {
        unsigned want = total_bytes - off;
        if (want > CHUNK_SZ) want = CHUNK_SZ;
        for (unsigned i = 0; i < want; i++) {
            chunk[i] = pattern_byte(off + i);
        }
        ssize_t n = write(fd, chunk, want);
        if (n != (ssize_t)want) {
            close(fd);
            return -1;
        }
        off += want;
    }
    close(fd);
    return 0;
}

static int verify_pattern_file(const char *path, unsigned total_bytes) {
    static u8 chunk[CHUNK_SZ];
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    unsigned off = 0;
    while (off < total_bytes) {
        ssize_t n = read(fd, chunk, CHUNK_SZ);
        if (n <= 0) {
            close(fd);
            return -1;
        }
        for (unsigned i = 0; i < (unsigned)n; i++) {
            if (off + i >= total_bytes || chunk[i] != pattern_byte(off + i)) {
                close(fd);
                return -1;
            }
        }
        off += (unsigned)n;
    }
    /* Ensure no trailing bytes past total_bytes */
    if (read(fd, chunk, 16) != 0) {
        close(fd);
        return -1;
    }
    close(fd);
    return off == total_bytes ? 0 : -1;
}

static int dir_entry_count(const char *dir) {
    test_dirent_t ent;
    int count = 0;
    for (u32 i = 0; i < 64; i++) {
        if ((long)syscall3(SYS_READDIR, (u64)dir, (u64)i, (u64)&ent) < 0) break;
        if (strcmp(ent.name, ".") == 0 || strcmp(ent.name, "..") == 0) continue;
        count++;
    }
    return count;
}

static int run_persist_write(void) {
    unlink(PERSIST_SRC);
    unlink(PERSIST_DST);
    mkdir(PERSIST_DIR_SRC, 0755);
    mkdir(PERSIST_DIR_DST, 0755);

    if (write_pattern_file(PERSIST_SRC, BIG_SIZE) != 0) {
        printf("[RENAME_TEST] FAIL persist write %s\n", PERSIST_SRC);
        return 1;
    }
    if (rename(PERSIST_SRC, PERSIST_DST) != 0) {
        printf("[RENAME_TEST] FAIL persist rename %s -> %s\n", PERSIST_SRC, PERSIST_DST);
        return 1;
    }
    int old_fd = open(PERSIST_SRC, O_RDONLY);
    if (old_fd >= 0) {
        close(old_fd);
        printf("[RENAME_TEST] FAIL persist old path still openable\n");
        return 1;
    }
    if (dir_entry_count(PERSIST_DIR_SRC) != 0) {
        printf("[RENAME_TEST] FAIL persist source dir not empty\n");
        return 1;
    }
    if (verify_pattern_file(PERSIST_DST, BIG_SIZE) != 0) {
        printf("[RENAME_TEST] FAIL persist verify before shutdown\n");
        return 1;
    }
    printf("[RENAME_TEST] PERSIST_WRITE PASS\n");
    return 0;
}

static int run_persist_verify(void) {
    int old_fd = open(PERSIST_SRC, O_RDONLY);
    if (old_fd >= 0) {
        close(old_fd);
        printf("[RENAME_TEST] FAIL orphan old path present after reboot\n");
        return 1;
    }
    if (dir_entry_count(PERSIST_DIR_SRC) != 0) {
        printf("[RENAME_TEST] FAIL source dir has orphan entries after reboot\n");
        return 1;
    }
    if (verify_pattern_file(PERSIST_DST, BIG_SIZE) != 0) {
        printf("[RENAME_TEST] FAIL persisted 64K file corrupt/missing after reboot\n");
        return 1;
    }
    unlink(PERSIST_DST);
    printf("[RENAME_TEST] PERSIST_VERIFY PASS\n");
    return 0;
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    if (argc >= 2 && strcmp(argv[1], "--persist-write") == 0) {
        return run_persist_write();
    }
    if (argc >= 2 && strcmp(argv[1], "--persist-verify") == 0) {
        return run_persist_verify();
    }

    const unsigned len = (unsigned)(sizeof(PAYLOAD) - 1);
    char buf[128];
    ssize_t n;
    int fd;
    int rc = 0;

    unlink(SRC);
    unlink(DST);
    unlink(TAKEN);
    unlink(BIG_A);
    unlink(BIG_B);
    unlink(BIG_C);

    if (write_small(SRC, PAYLOAD, len) != 0) {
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

    if (write_small(TAKEN, "occupied", 8) != 0) {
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

    /* Cross-directory 64 KiB (> heap bucket size) rename + renameat */
    mkdir(BIG_DIR_A, 0755);
    mkdir(BIG_DIR_B, 0755);
    if (write_pattern_file(BIG_A, BIG_SIZE) != 0) {
        printf("[RENAME_TEST] FAIL write 64K %s\n", BIG_A);
        rc = 1;
        goto cleanup;
    }
    if (rename(BIG_A, BIG_B) != 0) {
        printf("[RENAME_TEST] FAIL cross-dir rename %s -> %s\n", BIG_A, BIG_B);
        rc = 1;
        goto cleanup;
    }
    if (dir_entry_count(BIG_DIR_A) != 0) {
        printf("[RENAME_TEST] FAIL orphan entry left in %s\n", BIG_DIR_A);
        rc = 1;
        goto cleanup;
    }
    if (verify_pattern_file(BIG_B, BIG_SIZE) != 0) {
        printf("[RENAME_TEST] FAIL 64K content verify after cross-dir rename\n");
        rc = 1;
        goto cleanup;
    }
    if (renameat(AT_FDCWD, BIG_B, AT_FDCWD, BIG_C) != 0) {
        printf("[RENAME_TEST] FAIL renameat %s -> %s\n", BIG_B, BIG_C);
        rc = 1;
        goto cleanup;
    }
    if (verify_pattern_file(BIG_C, BIG_SIZE) != 0) {
        printf("[RENAME_TEST] FAIL 64K content verify after renameat\n");
        rc = 1;
        goto cleanup;
    }
    printf("[RENAME_TEST] 64K cross-dir rename + renameat intact\n");

cleanup:
    unlink(SRC);
    unlink(DST);
    unlink(TAKEN);
    unlink(BIG_A);
    unlink(BIG_B);
    unlink(BIG_C);
    if (rc == 0) printf("[RENAME_TEST] PASS\n");
    return rc;
}
