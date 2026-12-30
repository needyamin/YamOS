#include "stdio.h"
#include "stdlib.h"
#include "string.h"
#include "fcntl.h"
#include "unistd.h"
#include "../libyam/syscall.h"

int main(int argc, char **argv);

void _start(int argc, char **argv, char **envp) {
    (void)envp;
    exit(main(argc, argv));
}

/* Executes every *.elf binary inside /disk/p2/ in a child process via
 * fork() + dup2() + execve(), captures its stdout/stderr to files and
 * emits machine-parseable hex-encoded frames over serial stdout so
 * scripts/probes/platform/spid3r_pal_probe.py can compare every case byte-for-byte against
 * `spid3r run --engine tree`. */

static void print_hex(const unsigned char *buf, usize len) {
    static const char hex[] = "0123456789abcdef";
    char out[256];
    usize idx = 0;
    for (usize i = 0; i < len; i++) {
        out[idx++] = hex[(buf[i] >> 4) & 0xF];
        out[idx++] = hex[buf[i] & 0xF];
        if (idx >= sizeof(out) - 2) {
            syscall3(SYS_WRITE, 1, (u64)(usize)out, idx);
            idx = 0;
        }
    }
    if (idx > 0) syscall3(SYS_WRITE, 1, (u64)(usize)out, idx);
}

static int run_one_case(const char *name, const char *elf_path) {
    char out_path[128];
    char err_path[128];
    snprintf(out_path, sizeof(out_path), "/tmp/p2_%s.out", name);
    snprintf(err_path, sizeof(err_path), "/tmp/p2_%s.err", name);
    syscall1(SYS_UNLINK, (u64)(usize)out_path);
    syscall1(SYS_UNLINK, (u64)(usize)err_path);

    int pid = (int)syscall0(SYS_FORK);
    if (pid < 0) {
        printf("P2_CASE_ERR %s fork_failed\n", name);
        return -1;
    }
    if (pid == 0) {
        int fd_out = open(out_path, O_WRONLY | O_CREAT | O_TRUNC);
        if (fd_out >= 0 && fd_out != 10) {
            dup2(fd_out, 10);
            close(fd_out);
            fd_out = 10;
        }
        int fd_err = open(err_path, O_WRONLY | O_CREAT | O_TRUNC);
        if (fd_err >= 0 && fd_err != 11) {
            dup2(fd_err, 11);
            close(fd_err);
            fd_err = 11;
        }
        if (fd_out >= 0) {
            dup2(fd_out, 1);
            close(fd_out);
        }
        if (fd_err >= 0) {
            dup2(fd_err, 2);
            close(fd_err);
        }
        char *argv_exec[2];
        argv_exec[0] = (char *)elf_path;
        argv_exec[1] = NULL;
        syscall3(SYS_EXECVE, (u64)(usize)elf_path, (u64)(usize)argv_exec, 0);
        syscall1(SYS_EXIT, 127);
        for (;;) syscall0(SYS_YIELD);
    }

    int status = 0;
    if ((i64)syscall3(SYS_WAITPID, (u64)(i64)pid, (u64)(usize)&status, 0) < 0) {
        printf("P2_CASE_ERR %s wait_failed\n", name);
        return -1;
    }
    int code = (status >> 8) & 0xFF;

    unsigned char buf_out[4096];
    unsigned char buf_err[2048];
    usize out_len = 0;
    usize err_len = 0;
    int fd_r = open(out_path, O_RDONLY);
    if (fd_r >= 0) {
        isize r = read(fd_r, buf_out, sizeof(buf_out));
        if (r > 0) out_len = (usize)r;
        close(fd_r);
    }
    fd_r = open(err_path, O_RDONLY);
    if (fd_r >= 0) {
        isize r = read(fd_r, buf_err, sizeof(buf_err));
        if (r > 0) err_len = (usize)r;
        close(fd_r);
    }
    syscall1(SYS_UNLINK, (u64)(usize)out_path);
    syscall1(SYS_UNLINK, (u64)(usize)err_path);

    printf("P2_CASE %s %d ", name, code);
    print_hex(buf_out, out_len);
    printf(" ");
    print_hex(buf_err, err_len);
    printf("\n");
    return 0;
}

int main(int argc, char **argv) {
    (void)argc; (void)argv;
    syscall2(SYS_MKDIR, (u64)(usize)"/mnt/vd0/target", 0755);
    syscall1(SYS_CHDIR, (u64)(usize)"/mnt/vd0");
    printf("P2_RUNNER_BEGIN\n");
    int executed = 0;
    for (u32 idx = 0; idx < 256; idx++) {
        yam_dirent_t ent;
        if ((i64)syscall3(SYS_READDIR, (u64)(usize)"/mnt/vd0/p2", idx, (u64)(usize)&ent) < 0) {
            break;
        }
        if (ent.is_dir || !ent.name[0]) continue;
        usize len = strlen(ent.name);
        if (len <= 4 || (strcmp(ent.name + len - 4, ".elf") != 0 &&
                          strcmp(ent.name + len - 4, ".ELF") != 0)) continue;

        char case_name[64];
        usize nlen = len - 4;
        if (nlen >= sizeof(case_name)) nlen = sizeof(case_name) - 1;
        memcpy(case_name, ent.name, nlen);
        case_name[nlen] = '\0';

        char full[128];
        snprintf(full, sizeof(full), "/mnt/vd0/p2/%s", ent.name);
        if (run_one_case(case_name, full) == 0) {
            executed++;
        }
    }
    printf("P2_RUNNER_END count=%d\n", executed);
    return 0;
}
