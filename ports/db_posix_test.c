/* ============================================================================
 * YamOS Phase 10 — Focused musl-Grade POSIX Database Compatibility Suite
 * Target: /bin/db-posix-test (dynamic -fPIE -pie against libc.so & ld-yamos.so)
 *
 * Exercises POSIX primitives required by PostgreSQL 16, MySQL 8.4, and SQLite3:
 *   1. dladdr() / dladdr1() dynamic symbol & shared-object lookup
 *   2. locale_t / newlocale() / uselocale() / setlocale("C.UTF-8") / nl_langinfo()
 *   3. uname() + gethostname() UTS inspection (namespace-aware inside YamPods)
 *   4. SysV SHM shmget()/shmat()/shmdt()/shmctl()
 *   5. Positional & vectored I/O: pread/pwrite/readv/writev/preadv/pwritev/truncate
 *   6. mmap(MAP_SHARED) + msync(MS_SYNC) across fork() + file durability
 *   7. SQLite 3.46.1 transactional table create/insert/select sanity check
 * ============================================================================ */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <dlfcn.h>
#include <locale.h>
#include <langinfo.h>
#include <sys/uio.h>
#include <sys/mman.h>
#include <sys/utsname.h>
#include "sqlite3.h"

extern int shmget(int key, size_t size, int shmflg);
extern void *shmat(int shmid, const void *shmaddr, int shmflg);
extern int shmdt(const void *shmaddr);
extern int shmctl(int shmid, int cmd, void *buf);

int p10_exported_probe_fn(int x) {
    return x * 3 + 7;
}

int main(int argc, char **argv) {
    const char *work_dir = "/tmp";
    for (int i = 1; i + 1 < argc; i++) {
        if (strcmp(argv[i], "--dir") == 0) {
            work_dir = argv[i + 1];
        }
    }
    mkdir(work_dir, 0777);

    int fail = 0;

    /* 1. dladdr() across PIE binary + libc.so */
    Dl_info dli_self;
    memset(&dli_self, 0, sizeof(dli_self));
    int rc_self = dladdr((const void *)&p10_exported_probe_fn, &dli_self);
    Dl_info dli_libc;
    memset(&dli_libc, 0, sizeof(dli_libc));
    int rc_libc = dladdr((const void *)&printf, &dli_libc);
    if (rc_self == 1 && dli_self.dli_fbase != NULL &&
        rc_libc == 1 && dli_libc.dli_fbase != NULL && dli_libc.dli_sname != NULL) {
        printf("P10_POSIX PASS dladdr self=%s libc=%s!%s\n",
               dli_self.dli_fname ? dli_self.dli_fname : "",
               dli_libc.dli_fname ? dli_libc.dli_fname : "",
               dli_libc.dli_sname);
    } else {
        printf("P10_POSIX FAIL dladdr rc_self=%d rc_libc=%d sname=%s\n",
               rc_self, rc_libc, dli_libc.dli_sname ? dli_libc.dli_sname : "(null)");
        fail++;
    }

    /* 2. Locale API */
    char *sl = setlocale(LC_ALL, "C.UTF-8");
    locale_t loc = newlocale(LC_ALL_MASK, "C.UTF-8", NULL);
    locale_t prev = loc ? uselocale(loc) : NULL;
    char *cs = nl_langinfo(CODESET);
    char *cs_l = loc ? nl_langinfo_l(CODESET, loc) : NULL;
    if (sl && strcmp(sl, "C.UTF-8") == 0 && loc && cs && strcmp(cs, "UTF-8") == 0 &&
        cs_l && strcmp(cs_l, "UTF-8") == 0) {
        printf("P10_POSIX PASS locale=%s codeset=%s\n", sl, cs);
    } else {
        printf("P10_POSIX FAIL locale\n");
        fail++;
    }
    if (prev) uselocale(prev);
    if (loc) freelocale(loc);

    /* 3. uname + gethostname */
    struct utsname uts;
    char hbuf[65];
    memset(&uts, 0, sizeof(uts));
    memset(hbuf, 0, sizeof(hbuf));
    if (uname(&uts) == 0 && gethostname(hbuf, sizeof(hbuf)) == 0 &&
        strcmp(uts.sysname, "YamOS") == 0 && hbuf[0] != '\0') {
        printf("P10_POSIX PASS uts sys=%s host=%s pid=%d\n",
               uts.sysname, hbuf, (int)getpid());
    } else {
        printf("P10_POSIX FAIL uname/gethostname\n");
        fail++;
    }

    /* 4. SysV SHM */
    int shmid = shmget(0x50313053 + (int)getpid(), 4096, 01000 | 0600);
    if (shmid < 0) {
        printf("P10_POSIX FAIL shmget\n");
        fail++;
    } else {
        volatile unsigned int *shm_ptr = (volatile unsigned int *)shmat(shmid, NULL, 0);
        if (shm_ptr == (void *)-1 || !shm_ptr) {
            printf("P10_POSIX FAIL shmat\n");
            fail++;
        } else {
            shm_ptr[0] = 0xCAFE1010U;
            shm_ptr[1] = (unsigned int)getpid();
            shmdt((const void *)shm_ptr);
            shmctl(shmid, 0, NULL);
            printf("P10_POSIX PASS shm id=%d\n", shmid);
        }
    }

    /* 5. pread / pwrite / writev / readv / preadv / pwritev / truncate */
    char iov_path[160];
    snprintf(iov_path, sizeof(iov_path), "%s/p10_iov.bin", work_dir);
    unlink(iov_path);
    int fd = open(iov_path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        printf("P10_POSIX FAIL open %s\n", iov_path);
        fail++;
    } else {
        const char *hdr = "PG16";
        const char *body = "-WAL-FRAME-001";
        struct iovec wv[2] = {
            { (void *)hdr, 4 },
            { (void *)body, 14 }
        };
        ssize_t wn = writev(fd, wv, 2);
        char b2[8] = "MY84-IO";
        struct iovec pwv[2] = {
            { b2, 4 },
            { b2 + 4, 3 }
        };
        ssize_t pwn = pwritev(fd, pwv, 2, 64);

        char r1[5] = {0}, r2[15] = {0};
        struct iovec rv[2] = { { r1, 4 }, { r2, 14 } };
        ssize_t prn = preadv(fd, rv, 2, 0);

        char rb[8] = {0};
        ssize_t rn = pread(fd, rb, 7, 64);
        close(fd);
        int trc = truncate(iov_path, 71);
        if (wn == 18 && pwn == 7 && prn == 18 && rn == 7 && trc == 0 &&
            memcmp(r1, "PG16", 4) == 0 && memcmp(r2, "-WAL-FRAME-001", 14) == 0 &&
            memcmp(rb, "MY84-IO", 7) == 0) {
            printf("P10_POSIX PASS rwv_preadv wn=%ld pwn=%ld\n", (long)wn, (long)pwn);
        } else {
            printf("P10_POSIX FAIL rwv wn=%ld pwn=%ld prn=%ld rn=%ld trc=%d\n",
                   (long)wn, (long)pwn, (long)prn, (long)rn, trc);
            fail++;
        }
    }

    /* 6. mmap(MAP_SHARED) + msync(MS_SYNC) across fork() */
    char mmap_path[160];
    snprintf(mmap_path, sizeof(mmap_path), "%s/p10_shm.mmap", work_dir);
    unlink(mmap_path);
    int mfd = open(mmap_path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (mfd < 0) {
        printf("P10_POSIX FAIL open %s\n", mmap_path);
        fail++;
    } else {
        unsigned char zeros[4096];
        memset(zeros, 0, sizeof(zeros));
        write(mfd, zeros, sizeof(zeros));
        unsigned char *mp = (unsigned char *)mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
        if (mp == MAP_FAILED || !mp) {
            printf("P10_POSIX FAIL mmap MAP_SHARED\n");
            fail++;
        } else {
            memcpy(mp, "YAMSHARED_PARENT", 16);
            int msrc = msync(mp, 4096, MS_SYNC);
            pid_t cpid = fork();
            if (cpid == 0) {
                if (memcmp(mp, "YAMSHARED_PARENT", 16) == 0) {
                    memcpy(mp + 16, "_CHILD_ACK", 10);
                    msync(mp, 4096, MS_SYNC);
                    _exit(0);
                }
                _exit(2);
            } else if (cpid > 0) {
                int cst = 0;
                waitpid(cpid, &cst, 0);
                char check[32];
                memset(check, 0, sizeof(check));
                pread(mfd, check, 26, 0);
                munmap(mp, 4096);
                close(mfd);
                if (WEXITSTATUS(cst) == 0 &&
                    memcmp(check, "YAMSHARED_PARENT_CHILD_ACK", 26) == 0) {
                    printf("P10_POSIX PASS mmap_msync_fork msrc=%d\n", msrc);
                } else {
                    check[26] = '\0';
                    printf("P10_POSIX FAIL mmap_msync_fork cst=%d check=%s\n",
                           WEXITSTATUS(cst), check);
                    fail++;
                }
            } else {
                printf("P10_POSIX FAIL fork\n");
                close(mfd);
                fail++;
            }
        }
    }

    /* 7. SQLite 3.46.1 transactional durability check */
    char db_path[160];
    snprintf(db_path, sizeof(db_path), "%s/p10_sqlite.db", work_dir);
    unlink(db_path);
    sqlite3 *db = NULL;
    int s_ok = 0;
    if (sqlite3_open(db_path, &db) == SQLITE_OK && db) {
        if (sqlite3_exec(db, "CREATE TABLE kv(k TEXT PRIMARY KEY, v INT);"
                             "INSERT INTO kv VALUES('pg16', 5432), ('mysql84', 3306);",
                         NULL, NULL, NULL) == SQLITE_OK) {
            sqlite3_stmt *stmt = NULL;
            if (sqlite3_prepare_v2(db, "SELECT SUM(v) FROM kv;", -1, &stmt, NULL) == SQLITE_OK && stmt) {
                if (sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_int(stmt, 0) == 8738) {
                    s_ok = 1;
                }
                sqlite3_finalize(stmt);
            }
        }
        sqlite3_close(db);
    }
    if (s_ok) {
        printf("P10_POSIX PASS sqlite3 sum=8738\n");
    } else {
        printf("P10_POSIX FAIL sqlite3\n");
        fail++;
    }

    printf("P10_POSIX SUMMARY fail=%d\n", fail);
    return fail ? 1 : 0;
}
