/* ============================================================================
 * YamOS Phase 6 t5 — curated static Linux x86_64 ELF fixture.
 * Freestanding: speaks raw Linux x86_64 syscalls (no libc). Carries a
 * .note.ABI-tag (GNU ABI tag, os=Linux) so YamOS detects it via
 * elf_detect_linux_abi() and routes syscalls through linux_abi_dispatch().
 * Build:
 *   clang --target=x86_64-unknown-linux-gnu -nostdlib -static -no-pie \
 *         -fno-pie -fno-stack-protector -mno-red-zone -mno-sse \
 *         -Wl,-e,_start -Wl,--build-id=none -o linux-smoke.elf linux_smoke.c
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

static long lx_write(long fd, const void *buf, long len) {
    long ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(1L), "D"(fd), "S"(buf), "d"(len)
                     : "rcx", "r11", "memory");
    return ret;
}

static long lx_getpid(void) {
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(39L) : "rcx", "r11", "memory");
    return ret;
}

static long lx_getppid(void) {
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(110L) : "rcx", "r11", "memory");
    return ret;
}

static long lx_uname(void *buf) {
    long ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(63L), "D"(buf)
                     : "rcx", "r11", "memory");
    return ret;
}

__attribute__((noreturn)) static void lx_exit(long code) {
    __asm__ volatile("syscall" : : "a"(60L), "D"(code) : "rcx", "r11", "memory");
    for (;;) { }
}

void _start(void) {
    static const char msg[] = "LINUX_SMOKE PASS\n";
    struct { char sysname[65]; char nodename[65]; char release[65];
             char version[65]; char machine[65]; char domain[65]; } uts;
    long pid = lx_getpid();
    long ppid = lx_getppid();
    long ur = lx_uname(&uts);
    if (pid <= 0 || ppid < 0 || ur != 0) {
        static const char bad[] = "LINUX_SMOKE FAIL\n";
        lx_write(1, bad, (long)(sizeof(bad) - 1));
        lx_exit(3);
    }
    /* sysname must start with "Linux" (YamOS synthesises it for Linux ABI) */
    if (!(uts.sysname[0] == 'L' && uts.sysname[1] == 'i' &&
          uts.sysname[2] == 'n' && uts.sysname[3] == 'u' &&
          uts.sysname[4] == 'x')) {
        static const char bad2[] = "LINUX_SMOKE FAIL uname\n";
        lx_write(1, bad2, (long)(sizeof(bad2) - 1));
        lx_exit(4);
    }
    lx_write(1, msg, (long)(sizeof(msg) - 1));
    lx_exit(0);
}
