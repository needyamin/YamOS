#include "stdio.h"
#include "stdlib.h"
#include "pthread.h"
#include "unistd.h"
#include "../libyam/syscall.h"

void _start(int argc, char **argv, char **envp);
int main(int argc, char **argv);

void _start(int argc, char **argv, char **envp) {
    (void)envp;
    exit(main(argc, argv));
}

#define PROT_READ   0x1
#define PROT_WRITE  0x2
#define MAP_PRIVATE 0x02

static void *gate_thread_fn(void *arg) {
    u64 v = (u64)(usize)arg;
    u64 x = v * 6364136223846793005ULL + 1ULL;
    syscall0(SYS_YIELD);
    return (void *)(usize)(x ^ v);
}

static void *warmup_fn(void *arg) {
    return arg;
}

int main(int argc, char **argv) {
    int cycles = 20;
    int threads_per_cycle = 1000;
    int wave = 100;
    if (argc > 1 && atoi(argv[1]) > 0) cycles = atoi(argv[1]);
    if (argc > 2 && atoi(argv[2]) > 0) threads_per_cycle = atoi(argv[2]);

    /* One warmup cycle so any one-time kernel init/slabs and files_struct settle before snapshot. */
    {
        int wfd = open("/etc/motd", O_RDONLY);
        if (wfd >= 0) close(wfd);
        pthread_t wt;
        void *rv = NULL;
        if (pthread_create(&wt, NULL, warmup_fn, (void *)1) != 0 ||
            pthread_join(wt, &rv) != 0) {
            printf("P1_GATE_TORTURE FAIL warmup thread\n");
            return 1;
        }
        pid_t wp = fork();
        if (wp < 0) return 2;
        if (wp == 0) _exit(0);
        int wst = 0;
        waitpid(wp, &wst, 0);
        syscall1(SYS_SLEEPMS, 40);
        for (int y = 0; y < 8; y++) syscall0(SYS_YIELD);
    }

    yam_sched_info_t base;
    syscall1(SYS_SCHED_INFO, (u64)(usize)&base);

    pthread_t *th = (pthread_t *)malloc((usize)wave * sizeof(pthread_t));
    if (!th) {
        printf("P1_GATE_TORTURE FAIL malloc\n");
        return 3;
    }

    for (int cyc = 0; cyc < cycles; cyc++) {
        /* 1. 1,000 threads created + joined in waves */
        for (int done = 0; done < threads_per_cycle; done += wave) {
            int n = threads_per_cycle - done;
            if (n > wave) n = wave;
            for (int i = 0; i < n; i++) {
                u64 val = (u64)(cyc * threads_per_cycle + done + i + 1);
                if (pthread_create(&th[i], NULL, gate_thread_fn, (void *)(usize)val) != 0) {
                    printf("P1_GATE_TORTURE FAIL cyc=%d pthread_create %d\n", cyc, done + i);
                    return 4;
                }
            }
            for (int i = 0; i < n; i++) {
                void *rv = NULL;
                u64 val = (u64)(cyc * threads_per_cycle + done + i + 1);
                u64 exp = (val * 6364136223846793005ULL + 1ULL) ^ val;
                if (pthread_join(th[i], &rv) != 0 || (u64)(usize)rv != exp) {
                    printf("P1_GATE_TORTURE FAIL cyc=%d join %d\n", cyc, done + i);
                    return 5;
                }
            }
        }

        /* 2. CoW mmap + fork stress */
        volatile u64 *cow = (volatile u64 *)(usize)syscall6(
            SYS_MMAP, 0, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE, (u64)-1, 0);
        if ((i64)(usize)cow == -1 || !cow) {
            printf("P1_GATE_TORTURE FAIL cyc=%d cow mmap\n", cyc);
            return 6;
        }
        cow[0] = 0xAABB0000ULL | (u64)cyc;
        cow[512] = 0xCCDD0000ULL | (u64)cyc;
        pid_t cp = fork();
        if (cp < 0) {
            printf("P1_GATE_TORTURE FAIL cyc=%d cow fork\n", cyc);
            return 7;
        }
        if (cp == 0) {
            cow[0] = 0x99990000ULL | (u64)cyc;
            cow[512] = 0x88880000ULL | (u64)cyc;
            _exit(0);
        }
        int cst = 0;
        if (waitpid(cp, &cst, 0) != cp || ((cst >> 8) & 0xFF) != 0 ||
            cow[0] != (0xAABB0000ULL | (u64)cyc) ||
            cow[512] != (0xCCDD0000ULL | (u64)cyc)) {
            printf("P1_GATE_TORTURE FAIL cyc=%d cow verify cst=0x%x\n", cyc, cst);
            return 8;
        }
        syscall2(SYS_MUNMAP, (u64)(usize)cow, 8192);

        /* 3. Dynamic ELF fork + execve(/bin/dyn-test) */
        pid_t dp = fork();
        if (dp < 0) {
            printf("P1_GATE_TORTURE FAIL cyc=%d dyn fork\n", cyc);
            return 9;
        }
        if (dp == 0) {
            char *const dargv[] = { "/bin/dyn-test", NULL };
            char *const denvp[] = { "PATH=/bin", NULL };
            execve("/bin/dyn-test", dargv, denvp);
            _exit(127);
        }
        int dst = 0;
        if (waitpid(dp, &dst, 0) != dp || ((dst >> 8) & 0xFF) != 0) {
            printf("P1_GATE_TORTURE FAIL cyc=%d dyn-test status=0x%x\n", cyc, dst);
            return 10;
        }
    }

    free(th);

    /* Wait briefly for deferred task reaps and background workers. */
    syscall1(SYS_SLEEPMS, 60);
    for (int y = 0; y < 12; y++) syscall0(SYS_YIELD);

    yam_sched_info_t end;
    syscall1(SYS_SCHED_INFO, (u64)(usize)&end);

    u64 d_created = end.lifetime_tasks_created - base.lifetime_tasks_created;
    u64 d_reaped  = end.lifetime_tasks_reaped - base.lifetime_tasks_reaped;
    u64 d_freed   = end.lifetime_task_objects_freed - base.lifetime_task_objects_freed;
    u64 d_kstack  = end.lifetime_kernel_stacks_freed - base.lifetime_kernel_stacks_freed;
    u64 d_graph   = end.lifetime_graph_nodes_destroyed - base.lifetime_graph_nodes_destroyed;
    u64 d_fork    = end.lifetime_processes_forked - base.lifetime_processes_forked;
    u64 d_fdt     = end.lifetime_fd_tables_closed - base.lifetime_fd_tables_closed;
    u64 d_pml4    = end.lifetime_user_pml4s_destroyed - base.lifetime_user_pml4s_destroyed;
    i64 leak_tasks = (i64)end.total_tasks - (i64)base.total_tasks;

    printf("[P1_GATE] cycles=%d threads=%lu created=%lu reaped=%lu freed=%lu kstack=%lu "
           "graph=%lu fork=%lu fdt=%lu pml4=%lu task_delta=%ld\n",
           cycles, (unsigned long)(cycles * threads_per_cycle),
           (unsigned long)d_created, (unsigned long)d_reaped,
           (unsigned long)d_freed, (unsigned long)d_kstack,
           (unsigned long)d_graph, (unsigned long)d_fork,
           (unsigned long)d_fdt, (unsigned long)d_pml4, (long)leak_tasks);

    if (leak_tasks != 0 || d_created != d_reaped || d_created != d_freed ||
        d_created != d_kstack || d_created != d_graph ||
        d_fork != d_fdt || d_pml4 != (d_fork + (u64)cycles)) {
        printf("P1_GATE_TORTURE FAIL leak detected\n");
        return 11;
    }

    printf("P1_GATE_TORTURE PASS cycles=%d threads_total=%d leak_delta=0\n",
           cycles, cycles * threads_per_cycle);
    return 0;
}
