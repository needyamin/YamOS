#include "stdio.h"
#include "stdlib.h"
#include "string.h"
#include "../libyam/syscall.h"
#include <stdint.h>

#define PROT_READ   1
#define PROT_WRITE  2
#define PROT_EXEC   4
#define MAP_PRIVATE 0x02
#define MAP_ANON    0x20

int main(void);

void _start(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;
    exit(main());
}

static int64_t raw_mmap(size_t len, int prot) {
    return (int64_t)syscall6(SYS_MMAP, 0, (u64)len, (u64)(u32)prot,
                             MAP_PRIVATE | MAP_ANON, (u64)(int64_t)-1, 0);
}

static int64_t raw_mprotect(void *addr, size_t len, int prot) {
    return (int64_t)syscall3(SYS_MPROTECT, (u64)(uintptr_t)addr,
                             (u64)len, (u64)(u32)prot);
}

static int64_t raw_munmap(void *addr, size_t len) {
    return (int64_t)syscall2(SYS_MUNMAP, (u64)(uintptr_t)addr, (u64)len);
}

int main(void) {
    /* 1. Hard W^X: mmap(RWX) must always be denied */
    int64_t rwx_map = raw_mmap(4096, PROT_READ | PROT_WRITE | PROT_EXEC);
    if (rwx_map != -1) {
        printf("FAIL: mmap(RWX) succeeded unexpectedly (%ld)\n", (long)rwx_map);
        return 1;
    }

    /* Allocate RW page */
    int64_t page_addr = raw_mmap(4096, PROT_READ | PROT_WRITE);
    if (page_addr == -1 || page_addr == 0) {
        printf("FAIL: mmap(RW) failed\n");
        return 2;
    }
    uint8_t *code = (uint8_t *)(uintptr_t)page_addr;

    /* 2. Hard W^X: mprotect(RW -> RWX) must be denied */
    if (raw_mprotect(code, 4096, PROT_READ | PROT_WRITE | PROT_EXEC) >= 0) {
        printf("FAIL: mprotect(RW->RWX) succeeded without failing W^X\n");
        return 3;
    }

    /* 3. Unprivileged mprotect(RW -> RX) must fail before YAM_PERM_EXEC grant */
    if (syscall1(SYS_JIT_CAP, YAM_JIT_CAP_QUERY) != 0) {
        printf("FAIL: initial jit cap query != 0\n");
        return 4;
    }
    if (raw_mprotect(code, 4096, PROT_READ | PROT_EXEC) >= 0) {
        printf("FAIL: mprotect(RW->RX) succeeded without YAM_PERM_EXEC capability\n");
        return 5;
    }

    /* 4. Grant YAM_PERM_EXEC via YamGraph capability gate */
    if ((int64_t)syscall1(SYS_JIT_CAP, YAM_JIT_CAP_GRANT) != 1) {
        printf("FAIL: SYS_JIT_CAP(GRANT) failed\n");
        return 6;
    }
    if (syscall1(SYS_JIT_CAP, YAM_JIT_CAP_QUERY) != 1) {
        printf("FAIL: SYS_JIT_CAP(QUERY) != 1 after grant\n");
        return 7;
    }

    /* 5. Hard W^X still forbids RWX even when JIT cap granted */
    if (raw_mprotect(code, 4096, PROT_READ | PROT_WRITE | PROT_EXEC) >= 0) {
        printf("FAIL: mprotect(RWX) succeeded after GRANT\n");
        return 8;
    }

    /* 6. Write x86_64 `mov eax, 42; ret`, flip RW -> RX, and execute */
    code[0] = 0xb8; code[1] = 0x2a; code[2] = 0x00; code[3] = 0x00; code[4] = 0x00;
    code[5] = 0xc3;
    if (raw_mprotect(code, 4096, PROT_READ | PROT_EXEC) != 0) {
        printf("FAIL: mprotect(RW->RX) failed after GRANT\n");
        return 9;
    }
    typedef int (*jit_stub_fn)(void);
    int res = ((jit_stub_fn)(uintptr_t)code)();
    if (res != 42) {
        printf("FAIL: jit stub returned %d != 42\n", res);
        return 10;
    }
    raw_munmap(code, 4096);

    /* 7. Revoke capability -> RW->RX fails again */
    if (syscall1(SYS_JIT_CAP, YAM_JIT_CAP_REVOKE) != 0) {
        printf("FAIL: SYS_JIT_CAP(REVOKE) failed\n");
        return 11;
    }
    int64_t page2 = raw_mmap(4096, PROT_READ | PROT_WRITE);
    if (page2 == -1) return 12;
    if (raw_mprotect((void *)(uintptr_t)page2, 4096, PROT_READ | PROT_EXEC) >= 0) {
        printf("FAIL: mprotect(RW->RX) succeeded after REVOKE\n");
        return 13;
    }

    /* 8. LOCK_DENY irreversibly forbids future GRANT */
    if (syscall1(SYS_JIT_CAP, YAM_JIT_CAP_LOCK_DENY) != 0) {
        printf("FAIL: LOCK_DENY failed\n");
        return 14;
    }
    if ((int64_t)syscall1(SYS_JIT_CAP, YAM_JIT_CAP_GRANT) >= 0) {
        printf("FAIL: GRANT succeeded after LOCK_DENY\n");
        return 15;
    }
    raw_munmap((void *)(uintptr_t)page2, 4096);

    /* 9. SYS_KEYRING_VERIFY positive + 1-bit tampered negative check */
    static const uint8_t msg[] = "YAMOS-P3-KEYRING-SELFTEST";
    static const uint8_t valid_sig[64] = {
        0x91, 0x8d, 0xed, 0xc5, 0x01, 0xb0, 0x61, 0x55,
        0x55, 0x49, 0xbb, 0x0e, 0x9c, 0xcd, 0x77, 0xa1,
        0x15, 0x48, 0xba, 0x96, 0x5c, 0x47, 0xd1, 0x24,
        0x00, 0xdd, 0x7f, 0x57, 0xd5, 0x36, 0xca, 0x5e,
        0x19, 0xbc, 0xb0, 0x5b, 0x8e, 0x27, 0x42, 0x4c,
        0x1a, 0xd6, 0xc9, 0x9e, 0xd9, 0x10, 0x54, 0xf5,
        0x37, 0x45, 0xb8, 0xfc, 0xfa, 0x87, 0x48, 0x93,
        0x62, 0x27, 0x70, 0x45, 0x3a, 0xdb, 0x8f, 0x04
    };
    if ((int64_t)syscall5(SYS_KEYRING_VERIFY, (u64)(uintptr_t)msg, sizeof(msg) - 1,
                          (u64)(uintptr_t)valid_sig, 0, YAM_KEYRING_FLAG_PINNED) != 0) {
        printf("FAIL: SYS_KEYRING_VERIFY rejected valid signature\n");
        return 16;
    }
    uint8_t bad_sig[64];
    memcpy(bad_sig, valid_sig, sizeof(bad_sig));
    bad_sig[0] ^= 0x01;
    if ((int64_t)syscall5(SYS_KEYRING_VERIFY, (u64)(uintptr_t)msg, sizeof(msg) - 1,
                          (u64)(uintptr_t)bad_sig, 0, YAM_KEYRING_FLAG_PINNED) >= 0) {
        printf("FAIL: SYS_KEYRING_VERIFY accepted 1-bit tampered signature\n");
        return 17;
    }

    printf("P3_WX_TEST: ALL PASS\n");
    return 0;
}
