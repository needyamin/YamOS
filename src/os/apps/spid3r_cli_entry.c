#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "../libyam/syscall.h"

extern int spid3r_cli_main(int argc, char **argv);
extern void spid3r_set_keyring_verify_hook(uintptr_t hook);
extern int64_t yam_pal_jit_cap(int64_t op);

static int yam_keyring_verify_hook(const uint8_t *msg, size_t msg_len,
                                   const uint8_t *sig, const uint8_t *pk,
                                   uint32_t flags) {
    return (int)(int64_t)syscall5(SYS_KEYRING_VERIFY,
                                  (uint64_t)(uintptr_t)msg,
                                  (uint64_t)msg_len,
                                  (uint64_t)(uintptr_t)sig,
                                  (uint64_t)(uintptr_t)pk,
                                  (uint64_t)flags);
}

int main(int argc, char **argv) {
    int sandbox = 0;
    int jit_off = 0;
    for (int i = 1; i < argc; i++) {
        if (!argv[i]) continue;
        if (strcmp(argv[i], "--sandbox") == 0 || strcmp(argv[i], "--untrusted") == 0) {
            sandbox = 1;
        } else if (strcmp(argv[i], "--jit=off") == 0) {
            jit_off = 1;
        }
    }

    if (sandbox) {
        yam_pal_jit_cap(YAM_JIT_CAP_LOCK_DENY);
    } else if (!jit_off) {
        yam_pal_jit_cap(YAM_JIT_CAP_GRANT);
    }

    spid3r_set_keyring_verify_hook((uintptr_t)yam_keyring_verify_hook);
    return spid3r_cli_main(argc, argv);
}
