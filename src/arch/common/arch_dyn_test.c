/* ============================================================================
 * YamOS Multi-Arch Ring-3 Dynamic ELF Verification Fixture (/bin/dyn-test)
 * Built with -fPIE -Wl,--dynamic-linker=/lib/ld-yamos.so and linked against
 * libyamtest.so and libc.so on both AArch64 (EL0) and RISC-V 64 (U-mode).
 * ============================================================================ */
#include <stdint.h>
#include <stddef.h>

#define SYS_EXIT          0
#define SYS_WRITE         1
#define SYS_GETPID        3
#define SYS_MMAP          10
#define SYS_MUNMAP        11
#define SYS_MPROTECT      17
#define SYS_CLOCK_GETTIME 47
#define SYS_EXIT_GROUP    95
#define SYS_SECCOMP       114

#define PROT_READ         0x1
#define PROT_WRITE        0x2
#define PROT_EXEC         0x4
#define MAP_PRIVATE       0x02
#define MAP_ANONYMOUS     0x20

#if defined(__aarch64__)
#define ARCH_STR "aarch64"
static inline int64_t sc6(uint64_t nr, uint64_t a0, uint64_t a1, uint64_t a2,
                          uint64_t a3, uint64_t a4, uint64_t a5) {
    register uint64_t x8 __asm__("x8") = nr;
    register uint64_t x0 __asm__("x0") = a0;
    register uint64_t x1 __asm__("x1") = a1;
    register uint64_t x2 __asm__("x2") = a2;
    register uint64_t x3 __asm__("x3") = a3;
    register uint64_t x4 __asm__("x4") = a4;
    register uint64_t x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory");
    return (int64_t)x0;
}
#elif defined(__riscv)
#define ARCH_STR "riscv64"
static inline int64_t sc6(uint64_t nr, uint64_t a0, uint64_t a1, uint64_t a2,
                          uint64_t a3, uint64_t a4, uint64_t a5) {
    register uint64_t ra7 __asm__("a7") = nr;
    register uint64_t ra0 __asm__("a0") = a0;
    register uint64_t ra1 __asm__("a1") = a1;
    register uint64_t ra2 __asm__("a2") = a2;
    register uint64_t ra3 __asm__("a3") = a3;
    register uint64_t ra4 __asm__("a4") = a4;
    register uint64_t ra5 __asm__("a5") = a5;
    __asm__ volatile("ecall"
                     : "+r"(ra0)
                     : "r"(ra7), "r"(ra1), "r"(ra2), "r"(ra3), "r"(ra4), "r"(ra5)
                     : "memory");
    return (int64_t)ra0;
}
#else
#error "arch_dyn_test.c is for aarch64/riscv64"
#endif

static inline int64_t sc1(uint64_t nr, uint64_t a0) { return sc6(nr, a0, 0, 0, 0, 0, 0); }
static inline int64_t sc2(uint64_t nr, uint64_t a0, uint64_t a1) { return sc6(nr, a0, a1, 0, 0, 0, 0); }
static inline int64_t sc3(uint64_t nr, uint64_t a0, uint64_t a1, uint64_t a2) { return sc6(nr, a0, a1, a2, 0, 0, 0); }

extern int yam_lib_init_flag(void);
extern int yam_lib_add_tls(int delta);
extern int yam_lib_compute(int a, int b);

__thread int g_app_tls = 100;
static int g_app_ctor_ran = 0;

__attribute__((constructor))
static void app_ctor(void) {
    g_app_ctor_ran = 1;
}

static size_t my_strlen(const char *s) {
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

static void puts_fd(const char *s) {
    (void)sc3(SYS_WRITE, 1, (uint64_t)(uintptr_t)s, my_strlen(s));
}

static void put_u64(uint64_t v) {
    char b[24];
    int i = 0;
    if (v == 0) { puts_fd("0"); return; }
    while (v && i < 23) { b[i++] = (char)('0' + (v % 10)); v /= 10; }
    char o[24];
    int j = 0;
    while (i > 0) o[j++] = b[--i];
    o[j] = 0;
    puts_fd(o);
}

void exit(int code) {
    (void)sc1(SYS_EXIT_GROUP, (uint64_t)(int64_t)code);
    for (;;) { }
}

int main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;
    int init_flag = yam_lib_init_flag();
    int comp = yam_lib_compute(10, 5); /* 30 + 5 + 7 = 42 */
    int ltls = yam_lib_add_tls(1);     /* 41 + 1 = 42 */
    g_app_tls += 23;                   /* 100 + 23 = 123 */
    int64_t pid = sc1(SYS_GETPID, 0);

    uint64_t ts[2] = { 0, 0 };
    int64_t clk_rc = sc2(SYS_CLOCK_GETTIME, 1 /* MONOTONIC */, (uint64_t)(uintptr_t)ts);

    /* W^X check: RW+EXEC mmap must be refused or downgraded safely */
    int64_t wx_rc = sc6(SYS_MMAP, 0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                        MAP_PRIVATE | MAP_ANONYMOUS, (uint64_t)-1, 0);
    int64_t anon = sc6(SYS_MMAP, 0, 4096, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, (uint64_t)-1, 0);
    int mmap_ok = 0;
    if (anon > 0) {
        volatile uint64_t *p = (volatile uint64_t *)(uintptr_t)anon;
        *p = 0x59414D4F53ULL;
        if (*p == 0x59414D4F53ULL) mmap_ok = 1;
        (void)sc2(SYS_MUNMAP, (uint64_t)anon, 4096);
    }

    /* Install seccomp filter blocking SYS_MPROTECT (17), verify -EPERM (-1) */
    int64_t sec_install = sc2(SYS_SECCOMP, 1 /* DENY_NR */, SYS_MPROTECT);
    int64_t sec_blocked = sc3(SYS_MPROTECT, 0, 4096, PROT_READ);

    int ok = (g_app_ctor_ran == 1) && (init_flag == 7) && (comp == 42) &&
             (ltls == 42) && (g_app_tls == 123) && (pid > 0) &&
             (clk_rc == 0) && (wx_rc < 0) && mmap_ok &&
             (sec_install == 0) && (sec_blocked == -1);

    puts_fd(ok ? "ARCH_DYN_TEST PASS arch=" : "ARCH_DYN_TEST FAIL arch=");
    puts_fd(ARCH_STR);
    puts_fd(" pid="); put_u64((uint64_t)pid);
    puts_fd(" lib="); put_u64((uint64_t)comp);
    puts_fd(" tls="); put_u64((uint64_t)g_app_tls);
    puts_fd(" ltls="); put_u64((uint64_t)ltls);
    puts_fd(" wx="); puts_fd(wx_rc < 0 ? "blocked" : "OPEN");
    puts_fd(" seccomp="); puts_fd(sec_blocked == -1 ? "ok" : "FAIL");
    puts_fd("\n");
    return ok ? 0 : 1;
}
