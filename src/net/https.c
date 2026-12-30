/* ============================================================================
 * YamKernel — HTTPS Client Delegation to Ring-3 `/bin/tls-worker --client`
 *
 * Phase 3 security boundary: ZERO TLS handshakes or X.509 parsing execute in
 * Ring 0. `https_get()` spawns the sandboxed Ring-3 `/bin/tls-worker --client`
 * process to perform TLS 1.2/1.3 verification and writes the HTTP response to
 * a temporary file in `/tmp/`, which is read back and immediately unlinked.
 * ============================================================================ */
#include "net.h"
#include "../fs/elf.h"
#include "../fs/vfs.h"
#include "../lib/kprintf.h"
#include "../lib/string.h"
#include "../sched/sched.h"
#include "../sched/wait.h"

static u32 g_https_req_seq = 0;

int https_get(const char *host, const char *path, char *out, usize out_cap,
              usize *out_len) {
    if (out_len) *out_len = 0;
    if (!host || !host[0] || !out || out_cap == 0) return -1;
    if (!path || !path[0]) path = "/";
    if (!g_net_iface.is_up) return -2;

    char tmp_path[64];
    u32 seq = __atomic_fetch_add(&g_https_req_seq, 1u, __ATOMIC_RELAXED);
    ksnprintf(tmp_path, sizeof(tmp_path), "/tmp/.https_%u", seq);

    const char *argv[] = { "/bin/tls-worker", "--client", host, path, tmp_path, NULL };
    const char *envp[] = { "PATH=/bin:/usr/bin", "HOME=/", NULL };
    i64 pid = elf_spawn_resolved_argv_envp("/bin/tls-worker", 5, argv, envp);
    if (pid <= 0) {
        kprintf("[HTTPS] Ring-3 /bin/tls-worker unavailable (rc=%ld)\n", (long)pid);
        return -3;
    }
    task_t *t = sched_find_task_by_pid((u64)pid);
    if (t) {
        t->uid = 1000;
        t->gid = 1000;
    }

    int status = -1;
    for (int wait_i = 0; wait_i < 600; wait_i++) {
        task_t *cur = sched_find_task_by_pid((u64)pid);
        if (!cur || cur->state == TASK_DEAD || cur->state == TASK_ZOMBIE) {
            status = cur ? (int)cur->exit_code : 0;
            break;
        }
        task_sleep_ms(25);
    }

    int fd = sys_open(tmp_path, 0);
    if (fd < 0) {
        sys_unlink(tmp_path);
        return status < 0 ? status : -4;
    }
    usize tot = 0;
    while (tot + 1 < out_cap) {
        isize r = sys_read(fd, out + tot, out_cap - 1 - tot);
        if (r <= 0) break;
        tot += (usize)r;
    }
    sys_close(fd);
    sys_unlink(tmp_path);
    out[tot] = '\0';
    if (out_len) *out_len = tot;
    return (tot > 0 && status == 0) ? 0 : -5;
}
