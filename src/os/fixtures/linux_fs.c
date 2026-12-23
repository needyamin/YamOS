/* ============================================================================
 * YamOS Phase 6 t5 — curated static Linux x86_64 ELF filesystem fixture.
 * Exercises Linux openat/write/close/read/unlink/exit via the translation
 * table, plus .note.ABI-tag personality detection.
 * ============================================================================ */
__asm__(
    ".section .note.ABI-tag,\"a\",@note\n"
    ".align 4\n"
    ".long 4\n"
    ".long 16\n"
    ".long 1\n"
    ".asciz \"GNU\"\n"
    ".long 0\n"
    ".long 3\n"
    ".long 2\n"
    ".long 0\n"
    ".previous\n");

static long lx_sys(long nr, long a1, long a2, long a3) {
    long ret;
    register long r10 __asm__("r10") = 0;
    (void)r10;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a1), "S"(a2), "d"(a3)
                     : "rcx", "r11", "memory");
    return ret;
}

static long lx_write(long fd, const void *buf, long len) {
    return lx_sys(1, fd, (long)buf, len);
}
static long lx_openat(long dirfd, const char *path, long flags, long mode) {
    long ret;
    register long r10 __asm__("r10") = mode;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(257L), "D"(dirfd), "S"(path), "d"(flags), "r"(r10)
                     : "rcx", "r11", "memory");
    return ret;
}
static long lx_read(long fd, void *buf, long len) {
    return lx_sys(0, fd, (long)buf, len);
}
static long lx_close(long fd) { return lx_sys(3, fd, 0, 0); }
static long lx_unlinkat(long dirfd, const char *path, long flags) {
    return lx_sys(263, dirfd, (long)path, flags);
}

__attribute__((noreturn)) static void lx_exit(long code) {
    __asm__ volatile("syscall" : : "a"(60L), "D"(code) : "rcx", "r11", "memory");
    for (;;) { }
}

void _start(void) {
    static const char path[] = "/tmp/p6_linux_fs.txt";
    static const char payload[] = "LINUX_FS_DATA\n";
    static const char pass[] = "LINUX_FS PASS\n";
    static const char fail[] = "LINUX_FS FAIL\n";
    /* AT_FDCWD = -100, O_WRONLY|O_CREAT|O_TRUNC = 01101 octal = 577 */
    long fd = lx_openat(-100, path, 0x241, 0644);
    if (fd < 0) { lx_write(1, fail, (long)(sizeof(fail) - 1)); lx_exit(5); }
    if (lx_write(fd, payload, (long)(sizeof(payload) - 1)) != (long)(sizeof(payload) - 1)) {
        lx_close(fd);
        lx_write(1, fail, (long)(sizeof(fail) - 1));
        lx_exit(6);
    }
    lx_close(fd);
    fd = lx_openat(-100, path, 0, 0);
    if (fd < 0) { lx_write(1, fail, (long)(sizeof(fail) - 1)); lx_exit(7); }
    char buf[64];
    long n = lx_read(fd, buf, (long)(sizeof(buf) - 1));
    lx_close(fd);
    if (n != (long)(sizeof(payload) - 1)) {
        lx_write(1, fail, (long)(sizeof(fail) - 1));
        lx_exit(8);
    }
    for (long i = 0; i < n; i++) {
        if (buf[i] != payload[i]) {
            lx_write(1, fail, (long)(sizeof(fail) - 1));
            lx_exit(9);
        }
    }
    lx_unlinkat(-100, path, 0);
    lx_write(1, pass, (long)(sizeof(pass) - 1));
    lx_exit(0);
}
