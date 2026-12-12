/* ============================================================================
 * yamtool — the ypkg test package payload.
 *
 * Deliberately tiny: it exists to prove that a binary fetched over HTTPS,
 * authenticated with an ECDSA signature and written to /usr/local/bin actually
 * runs — including after a reboot, which is what makes the package install
 * "durable" rather than a copy into a ramfs.
 * ============================================================================ */
#include "stdio.h"
#include "string.h"
#include "unistd.h"
#include "../libyam/app.h"

int main(int argc, char **argv, char **envp);
void _start(int argc, char **argv, char **envp);

void _start(int argc, char **argv, char **envp) {
    int rc = main(argc, argv, envp);
    syscall1(SYS_EXIT, (u64)rc);
    for (;;)
        syscall0(SYS_YIELD);
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    printf("yamtool 1.0 (ypkg package payload)\n");
    printf("  pid     = %ld\n", (long)getpid());
    printf("  argv[0] = %s\n", (argc > 0 && argv && argv[0]) ? argv[0] : "(none)");
    printf("  argc    = %d\n", argc);
    printf("  status  = installed by ypkg, signature verified\n");
    return 0;
}
