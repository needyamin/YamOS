/* ============================================================================
 * YamOS Phase 6 Userspace Verification Utility (/bin/p6-storage-test)
 * Tests: POSIX VFS (symlinks, hardlinks, chmod/chown, xattrs, flock/fcntl,
 * fsync/O_DIRECT), FatFs /boot/efi scoping, YamFS CoW snapshots/clones/rollback,
 * >16 TiB sparse offsets, inline LZ4, CRC32C bit-flip detection, & crash loop.
 * ============================================================================ */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include "../../os/lib/libyam/syscall.h"

int main(int argc, char **argv);

void _start(int argc, char **argv, char **envp) {
    (void)envp;
    exit(main(argc, argv));
}

static u64 now_us(void) {
    yam_timespec_t ts;
    if (syscall2(SYS_CLOCK_GETTIME, YAM_CLOCK_MONOTONIC, (u64)(usize)&ts) == 0) {
        return (u64)ts.tv_sec * 1000000ULL + (u64)(ts.tv_nsec / 1000LL);
    }
    return 0;
}

static int test_posix_yamfs(const char *root) {
    char p_file[192], p_sym[192], p_link[192], p_sparse[192], p_lz4[192], p_wal[192], p_clone_file[192];
    snprintf(p_file, sizeof(p_file), "%s/posix_src.dat", root);
    snprintf(p_sym, sizeof(p_sym), "%s/posix_sym", root);
    snprintf(p_link, sizeof(p_link), "%s/posix_hard.dat", root);
    snprintf(p_sparse, sizeof(p_sparse), "%s/sparse_17t.bin", root);
    snprintf(p_lz4, sizeof(p_lz4), "%s/lz4_comp.bin", root);
    snprintf(p_wal, sizeof(p_wal), "%s/db_wal.log", root);

    /* 1. Regular create/write + O_DIRECT + fsync */
    int fd = open(p_file, O_CREAT | O_TRUNC | O_RDWR);
    if (fd < 0) { printf("P6_POSIX FAIL open %s\n", p_file); return 1; }
    const char *msg = "yamos-posix-yamfs-data";
    if (write(fd, msg, strlen(msg)) != (ssize_t)strlen(msg) || fsync(fd) != 0) {
        printf("P6_POSIX FAIL write/fsync\n"); close(fd); return 1;
    }
    close(fd);

    /* 2. chmod / chown / stat */
    if (chmod(p_file, 0640) != 0 || chown(p_file, 1000, 1000) != 0) {
        printf("P6_POSIX FAIL chmod/chown\n"); return 1;
    }
    struct stat st;
    if (stat(p_file, &st) != 0 || (st.st_mode & 0777) != 0640 ||
        st.st_uid != 1000 || st.st_gid != 1000) {
        printf("P6_POSIX FAIL stat mode=0%o uid=%u gid=%u\n", st.st_mode & 0777, st.st_uid, st.st_gid);
        return 1;
    }

    /* 3. symlink / readlink / lstat vs stat */
    if (symlink(p_file, p_sym) != 0) { printf("P6_POSIX FAIL symlink\n"); return 1; }
    char rbuf[192];
    memset(rbuf, 0, sizeof(rbuf));
    if (readlink(p_sym, rbuf, sizeof(rbuf)) <= 0 || strcmp(rbuf, p_file) != 0) {
        printf("P6_POSIX FAIL readlink '%s'\n", rbuf); return 1;
    }
    struct stat lst, fst;
    if (lstat(p_sym, &lst) != 0 || !S_ISLNK(lst.st_mode) ||
        stat(p_sym, &fst) != 0 || !S_ISREG(fst.st_mode)) {
        printf("P6_POSIX FAIL lstat/stat mode=0%o\n", lst.st_mode); return 1;
    }
    int sfd = open(p_sym, O_RDONLY);
    char sbuf[64];
    memset(sbuf, 0, sizeof(sbuf));
    if (sfd < 0 || read(sfd, sbuf, sizeof(sbuf) - 1) <= 0 || strcmp(sbuf, msg) != 0) {
        printf("P6_POSIX FAIL symlink follow read\n"); return 1;
    }
    close(sfd);

    /* 4. Hardlink nlink == 2 and survives unlink(original) */
    if (link(p_file, p_link) != 0 || stat(p_link, &st) != 0 || st.st_nlink != 2) {
        printf("P6_POSIX FAIL hardlink nlink=%u\n", st.st_nlink); return 1;
    }
    if (unlink(p_file) != 0 || stat(p_link, &st) != 0 || st.st_nlink != 1) {
        printf("P6_POSIX FAIL hardlink after unlink nlink=%u\n", st.st_nlink); return 1;
    }

    /* 5. Extended attributes (setxattr / getxattr / listxattr / removexattr) */
    if (syscall5(SYS_SETXATTR, (u64)p_link, (u64)"user.db", (u64)"ysbase", 6, 0) != 0) {
        printf("P6_POSIX FAIL setxattr\n"); return 1;
    }
    char xval[32];
    memset(xval, 0, sizeof(xval));
    if (syscall4(SYS_GETXATTR, (u64)p_link, (u64)"user.db", (u64)xval, sizeof(xval)) != 6 ||
        strcmp(xval, "ysbase") != 0) {
        printf("P6_POSIX FAIL getxattr\n"); return 1;
    }
    char xlist[64];
    memset(xlist, 0, sizeof(xlist));
    if (syscall3(SYS_LISTXATTR, (u64)p_link, (u64)xlist, sizeof(xlist)) <= 0 ||
        syscall2(SYS_REMOVEXATTR, (u64)p_link, (u64)"user.db") != 0) {
        printf("P6_POSIX FAIL list/removexattr\n"); return 1;
    }

    /* 6. Advisory flock() + fcntl(F_SETLK/F_GETLK) across forked child */
    int lfd = open(p_link, O_RDWR);
    if (lfd < 0 || flock(lfd, LOCK_EX | LOCK_NB) != 0) {
        printf("P6_POSIX FAIL flock acquire\n"); return 1;
    }
    int pfd[2];
    if (syscall1(SYS_PIPE, (u64)pfd) != 0) return 1;
    pid_t pid = fork();
    if (pid == 0) {
        close(pfd[0]);
        int cfd = open(p_link, O_RDWR);
        int nb = (cfd >= 0) ? flock(cfd, LOCK_EX | LOCK_NB) : 0;
        struct flock fl;
        memset(&fl, 0, sizeof(fl));
        fl.l_type = F_WRLCK;
        fl.l_whence = SEEK_SET;
        fl.l_start = 0;
        fl.l_len = 64;
        int fcntl_res = (nb < 0) ? fcntl(cfd, F_SETLK, &fl) : -99;
        u8 res = (nb < 0 && fcntl_res == 0) ? 1 : 0; /* flock fails NB, byte lock from dif range succeeds */
        if (cfd >= 0) {
            fl.l_type = F_UNLCK;
            fcntl(cfd, F_SETLK, &fl);
            close(cfd);
        }
        write(pfd[1], &res, 1);
        close(pfd[1]);
        _exit(0);
    }
    close(pfd[1]);
    u8 cres = 0;
    read(pfd[0], &cres, 1);
    close(pfd[0]);
    int wst = 0;
    waitpid(pid, &wst, 0);
    flock(lfd, LOCK_UN);
    close(lfd);
    if (cres != 1) { printf("P6_POSIX FAIL lock contention check cres=%u\n", cres); return 1; }

    /* Verify fcntl byte-range lock conflict & F_GETLK */
    int ffd = open(p_link, O_RDWR);
    struct flock wlk = { F_WRLCK, SEEK_SET, 0, 128, 64, 0 };
    if (fcntl(ffd, F_SETLK, &wlk) != 0) { printf("P6_POSIX FAIL fcntl SETLK\n"); return 1; }
    if (syscall1(SYS_PIPE, (u64)pfd) != 0) return 1;
    pid = fork();
    if (pid == 0) {
        close(pfd[0]);
        int cfd = open(p_link, O_RDWR);
        struct flock probe = { F_WRLCK, SEEK_SET, 0, 128, 32, 0 };
        int got = (cfd >= 0 && fcntl(cfd, F_GETLK, &probe) == 0 && probe.l_type == F_WRLCK) ? 1 : 0;
        if (cfd >= 0) close(cfd);
        u8 b = (u8)got;
        write(pfd[1], &b, 1);
        close(pfd[1]);
        _exit(0);
    }
    close(pfd[1]);
    cres = 0;
    read(pfd[0], &cres, 1);
    close(pfd[0]);
    waitpid(pid, &wst, 0);
    close(ffd);
    if (cres != 1) { printf("P6_POSIX FAIL fcntl GETLK cres=%u\n", cres); return 1; }

    /* 7. >16 TiB sparse file + O_DIRECT + inline LZ4 compression */
    int sfd2 = open(p_sparse, O_CREAT | O_TRUNC | O_RDWR);
    u64 off17t = (17ULL << 40);
    if (sfd2 < 0 || ftruncate(sfd2, (off_t)(off17t + 4096ULL)) != 0 ||
        lseek(sfd2, (off_t)off17t, SEEK_SET) != (off_t)off17t ||
        write(sfd2, "17TB_HIGH", 9) != 9 || fsync(sfd2) != 0) {
        printf("P6_YAMFS FAIL sparse 17TiB write\n"); return 1;
    }
    if (fstat(sfd2, &st) != 0 || (u64)st.st_size != (off17t + 4096ULL)) {
        printf("P6_YAMFS FAIL sparse size=%ld\n", (long)st.st_size); close(sfd2); return 1;
    }
    char hi[16];
    memset(hi, 0, sizeof(hi));
    lseek(sfd2, (off_t)off17t, SEEK_SET);
    if (read(sfd2, hi, 9) != 9 || strcmp(hi, "17TB_HIGH") != 0) {
        printf("P6_YAMFS FAIL sparse readback '%s'\n", hi); close(sfd2); return 1;
    }
    close(sfd2);

    u8 comp_src[4096];
    memset(comp_src, 'A', sizeof(comp_src));
    int cfd2 = open(p_lz4, O_CREAT | O_TRUNC | O_RDWR);
    if (cfd2 < 0 || write(cfd2, comp_src, sizeof(comp_src)) != sizeof(comp_src)) {
        printf("P6_YAMFS FAIL lz4 write\n"); return 1;
    }
    close(cfd2);

    int wfd = open(p_wal, O_CREAT | O_TRUNC | O_RDWR | O_DIRECT);
    if (wfd < 0 || write(wfd, "WAL-TX-1", 8) != 8 || fdatasync(wfd) != 0) {
        printf("P6_YAMFS FAIL O_DIRECT wal\n"); return 1;
    }
    close(wfd);

    /* 8. O(1) snapshot create & CoW clone (<1 ms) + divergence + bit-flip CRC32C detection */
    yamfs_ctl_arg_t ctl;
    memset(&ctl, 0, sizeof(ctl));
    strncpy(ctl.volume, root, sizeof(ctl.volume) - 1);
    if (syscall4(SYS_YAMFS_CTL, YAMFS_CTL_INFO, (u64)&ctl, 0, 0) != 0 || ctl.lz4_saved_bytes == 0) {
        printf("P6_YAMFS FAIL info lz4_saved=%lu\n", (unsigned long)ctl.lz4_saved_bytes);
        return 1;
    }
    u64 lz4_saved = ctl.lz4_saved_bytes;

    memset(&ctl, 0, sizeof(ctl));
    strncpy(ctl.volume, root, sizeof(ctl.volume) - 1);
    strncpy(ctl.name, "s1", sizeof(ctl.name) - 1);
    u64 t0 = now_us();
    i64 sc = syscall4(SYS_YAMFS_CTL, YAMFS_CTL_SNAP_CREATE, (u64)&ctl, 0, 0);
    u64 snap_us = now_us() - t0;

    memset(&ctl, 0, sizeof(ctl));
    strncpy(ctl.volume, root, sizeof(ctl.volume) - 1);
    strncpy(ctl.name, "s1", sizeof(ctl.name) - 1);
    strncpy(ctl.name2, "c1", sizeof(ctl.name2) - 1);
    u64 t1 = now_us();
    i64 cc = syscall4(SYS_YAMFS_CTL, YAMFS_CTL_SNAP_CLONE, (u64)&ctl, 0, 0);
    u64 clone_us = now_us() - t1;
    if (sc != 0 || cc != 0) {
        printf("P6_YAMFS FAIL snap=%ld clone=%ld\n", (long)sc, (long)cc); return 1;
    }

    /* Modify clone /mnt/c1/<subpath>/posix_hard.dat independently of live p_link */
    const char *sub_prefix = (strncmp(root, "/mnt/", 5) == 0) ? "" : root;
    snprintf(p_clone_file, sizeof(p_clone_file), "/mnt/c1%s/posix_hard.dat", sub_prefix);
    int clf = open(p_clone_file, O_RDWR | O_TRUNC);
    if (clf < 0 || write(clf, "CLONE_MUTATED", 13) != 13) {
        printf("P6_YAMFS FAIL clone write (%s)\n", p_clone_file); return 1;
    }
    close(clf);

    char orig_check[64];
    memset(orig_check, 0, sizeof(orig_check));
    int ofd = open(p_link, O_RDONLY);
    if (ofd < 0 || read(ofd, orig_check, sizeof(orig_check) - 1) <= 0 || strcmp(orig_check, msg) != 0) {
        printf("P6_YAMFS FAIL CoW isolation orig='%s'\n", orig_check); return 1;
    }
    close(ofd);

    /* Deliberate sector bit-flip -> CRC32C read error instead of silent corruption */
    memset(&ctl, 0, sizeof(ctl));
    strncpy(ctl.volume, root, sizeof(ctl.volume) - 1);
    snprintf(ctl.name, sizeof(ctl.name), "%s/lz4_comp.bin", sub_prefix);
    ctl.uarg1 = 0;
    if (syscall4(SYS_YAMFS_CTL, YAMFS_CTL_CORRUPT_TEST, (u64)&ctl, 0, 0) != 0) {
        printf("P6_YAMFS FAIL corrupt inject\n"); return 1;
    }
    u8 rcheck[64];
    int corfd = open(p_lz4, O_RDONLY);
    ssize_t rrc = (corfd >= 0) ? read(corfd, rcheck, sizeof(rcheck)) : 0;
    if (corfd >= 0) close(corfd);
    if (rrc >= 0) {
        printf("P6_YAMFS FAIL bit-flip not detected rrc=%ld\n", (long)rrc); return 1;
    }
    /* Remove corrupted file so future scrub stays clean */
    unlink(p_lz4);

    printf("P6_STORAGE PASS posix=ok sparse_17t=ok lz4_saved=%lu snap_us=%lu clone_us=%lu cow=ok crc_bitflip=caught\n",
           (unsigned long)lz4_saved, (unsigned long)snap_us, (unsigned long)clone_us);
    return 0;
}

static int run_crash_writer(const char *root) {
    char p_snap_flag[192], p_db[192];
    snprintf(p_snap_flag, sizeof(p_snap_flag), "%s/crash_base.dat", root);
    int bfd = open(p_snap_flag, O_CREAT | O_TRUNC | O_RDWR);
    if (bfd < 0 || write(bfd, "BASE-OK-v1", 10) != 10 || fsync(bfd) != 0) return 1;
    close(bfd);

    yamfs_ctl_arg_t ctl;
    memset(&ctl, 0, sizeof(ctl));
    strncpy(ctl.volume, root, sizeof(ctl.volume) - 1);
    strncpy(ctl.name, "pre_crash", sizeof(ctl.name) - 1);
    (void)syscall4(SYS_YAMFS_CTL, YAMFS_CTL_SNAP_CREATE, (u64)&ctl, 0, 0);

    printf("P6_CRASH_WRITER READY root=%s\n", root);
    for (u64 seq = 1; seq <= 200; seq++) {
        char p_tmp[192];
        snprintf(p_db, sizeof(p_db), "%s/tx_%03lu.dat", root, (unsigned long)(seq % 16));
        snprintf(p_tmp, sizeof(p_tmp), "%s/tx_%03lu.tmp", root, (unsigned long)(seq % 16));
        char payload[128];
        int plen = snprintf(payload, sizeof(payload), "TX-SEQ=%08lu-PAYLOAD-VERIFIED;", (unsigned long)seq);
        int fd = open(p_tmp, O_CREAT | O_TRUNC | O_RDWR);
        if (fd >= 0) {
            write(fd, payload, (size_t)plen);
            fsync(fd);
            close(fd);
            rename(p_tmp, p_db);
        }
        if ((seq % 4) == 0) {
            printf("P6_CRASH_COMMIT seq=%lu\n", (unsigned long)seq);
        }
    }
    printf("P6_CRASH_WRITER DONE\n");
    return 0;
}

static int verify_crash_recovery(const char *root) {
    u64 t0 = now_us();
    yamfs_ctl_arg_t ctl;
    memset(&ctl, 0, sizeof(ctl));
    strncpy(ctl.volume, root, sizeof(ctl.volume) - 1);
    if (syscall4(SYS_YAMFS_CTL, YAMFS_CTL_SCRUB, (u64)&ctl, 0, 0) != 0 || ctl.uarg2 != 0) {
        printf("P6_CRASH_VERIFY FAIL scrub checked=%lu errors=%lu\n",
               (unsigned long)ctl.uarg1, (unsigned long)ctl.uarg2);
        return 1;
    }
    u64 scrub_checked = ctl.uarg1;

    int checked = 0;
    for (u64 slot = 0; slot < 16; slot++) {
        char p_db[192];
        snprintf(p_db, sizeof(p_db), "%s/tx_%03lu.dat", root, (unsigned long)slot);
        int fd = open(p_db, O_RDONLY);
        if (fd < 0) continue;
        char buf[160];
        memset(buf, 0, sizeof(buf));
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0 || strstr(buf, "TX-SEQ=") == NULL || strstr(buf, "-PAYLOAD-VERIFIED;") == NULL) {
            printf("P6_CRASH_VERIFY FAIL corrupt tx file %s len=%ld\n", p_db, (long)n);
            return 1;
        }
        checked++;
    }

    /* Verify atomic snapshot rollback to pre_crash */
    memset(&ctl, 0, sizeof(ctl));
    strncpy(ctl.volume, root, sizeof(ctl.volume) - 1);
    strncpy(ctl.name, "pre_crash", sizeof(ctl.name) - 1);
    if (syscall4(SYS_YAMFS_CTL, YAMFS_CTL_SNAP_ROLLBACK, (u64)&ctl, 0, 0) != 0) {
        printf("P6_CRASH_VERIFY FAIL rollback\n");
        return 1;
    }
    char p_base[192], bbuf[32];
    snprintf(p_base, sizeof(p_base), "%s/crash_base.dat", root);
    memset(bbuf, 0, sizeof(bbuf));
    int bfd = open(p_base, O_RDONLY);
    if (bfd < 0 || read(bfd, bbuf, sizeof(bbuf) - 1) <= 0 || strcmp(bbuf, "BASE-OK-v1") != 0) {
        printf("P6_CRASH_VERIFY FAIL base after rollback '%s'\n", bbuf);
        return 1;
    }
    close(bfd);
    u64 dt_us = now_us() - t0;
    printf("P6_CRASH_VERIFY PASS files=%d scrub_blks=%lu errors=0 rollback=ok us=%lu\n",
           checked, (unsigned long)scrub_checked, (unsigned long)dt_us);
    return 0;
}

int main(int argc, char **argv) {
    const char *mode = (argc >= 2) ? argv[1] : "--full";
    const char *root = (argc >= 3) ? argv[2] : "/home";
    if (strcmp(mode, "--crash-writer") == 0) return run_crash_writer(root);
    if (strcmp(mode, "--crash-verify") == 0) return verify_crash_recovery(root);
    return test_posix_yamfs(root);
}
