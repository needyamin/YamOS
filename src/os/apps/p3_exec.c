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

static void read_all_and_hex(const char *path, const char *label) {
    static unsigned char buf[32768];
    int fd = open(path, O_RDONLY);
    usize total = 0;
    if (fd >= 0) {
        while (total < sizeof(buf)) {
            isize n = read(fd, buf + total, sizeof(buf) - total);
            if (n <= 0) break;
            total += (usize)n;
        }
        close(fd);
    }
    printf("%s ", label);
    print_hex(buf, total);
    printf("\n");
}

int main(int argc, char **argv) {
    if (argc < 2) {
        printf("P3_EXEC_ERR usage\n");
        return 2;
    }

    const char *out_path = "/tmp/p3_exec.out";
    const char *err_path = "/tmp/p3_exec.err";
    syscall1(SYS_UNLINK, (u64)(usize)out_path);
    syscall1(SYS_UNLINK, (u64)(usize)err_path);

    int pid = (int)syscall0(SYS_FORK);
    if (pid < 0) {
        printf("P3_EXEC_ERR fork\n");
        return 1;
    }
    if (pid == 0) {
        int fd_in = open("/usr/share/spid3r/p3/empty.txt", O_RDONLY);
        if (fd_in >= 0) {
            if (fd_in != 0) {
                dup2(fd_in, 0);
                close(fd_in);
            }
        }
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
        char *exec_argv[24];
        int n = 0;
        for (int i = 1; i < argc && n < 23; i++) {
            exec_argv[n++] = argv[i];
        }
        exec_argv[n] = NULL;
        syscall3(SYS_EXECVE, (u64)(usize)argv[1], (u64)(usize)exec_argv, 0);
        syscall1(SYS_EXIT, 127);
        for (;;) syscall0(SYS_YIELD);
    }

    int status = 0;
    if ((i64)syscall3(SYS_WAITPID, (u64)(i64)pid, (u64)(usize)&status, 0) < 0) {
        printf("P3_EXEC_ERR waitpid\n");
        return 1;
    }
    int code = (status >> 8) & 0xFF;

    printf("P3_EXEC_BEGIN\n");
    printf("P3_EXEC_CODE %d\n", code);
    read_all_and_hex(out_path, "P3_EXEC_OUT");
    read_all_and_hex(err_path, "P3_EXEC_ERR");
    printf("P3_EXEC_END\n");

    syscall1(SYS_UNLINK, (u64)(usize)out_path);
    syscall1(SYS_UNLINK, (u64)(usize)err_path);
    return 0;
}
