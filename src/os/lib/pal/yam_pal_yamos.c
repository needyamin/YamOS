#include <stddef.h>
#include <stdint.h>

#include "../libyam/syscall.h"
#include "../libyam/ipc.h"

static yam_message_t g_last_msg;
static yam_os_info_t g_os_info_cache;
static yam_sched_info_t g_sched_info_cache;
static int g_os_info_loaded = 0;

static void ensure_os_info(void) {
    if (!g_os_info_loaded) {
        if (syscall1(SYS_OS_INFO, (uint64_t)(uintptr_t)&g_os_info_cache) == 0) {
            g_os_info_loaded = 1;
        }
    }
}

/* ---- Process & Scheduler C-ABI bridge for stdlib/yamos.matrix ---- */
int64_t yam_pal_getpid(void) {
    return (int64_t)syscall0(SYS_GETPID);
}

int64_t yam_pal_getppid(void) {
    return (int64_t)syscall0(SYS_GETPPID);
}

int64_t yam_pal_yield(void) {
    return (int64_t)syscall0(SYS_YIELD);
}

int64_t yam_pal_sleep_ms(int64_t ms) {
    if (ms < 0) ms = 0;
    return (int64_t)syscall1(SYS_SLEEPMS, (uint64_t)ms);
}

int64_t yam_pal_os_abi_version(void) {
    ensure_os_info();
    return (int64_t)g_os_info_cache.abi_version;
}

int64_t yam_pal_os_flags(void) {
    ensure_os_info();
    return (int64_t)g_os_info_cache.flags;
}

int64_t yam_pal_os_syscall_max(void) {
    ensure_os_info();
    return (int64_t)g_os_info_cache.syscall_max;
}

int64_t yam_pal_os_cpu_count(void) {
    ensure_os_info();
    return (int64_t)g_os_info_cache.cpu_count;
}

const char *yam_pal_os_name(void) {
    ensure_os_info();
    return g_os_info_cache.os_name;
}

const char *yam_pal_kernel_name(void) {
    ensure_os_info();
    return g_os_info_cache.kernel_name;
}

int64_t yam_pal_sched_refresh(void) {
    return (int64_t)syscall1(SYS_SCHED_INFO, (uint64_t)(uintptr_t)&g_sched_info_cache);
}

int64_t yam_pal_sched_detected_cpus(void) {
    yam_pal_sched_refresh();
    return (int64_t)g_sched_info_cache.detected_cpus;
}

int64_t yam_pal_sched_schedulable_cpus(void) {
    yam_pal_sched_refresh();
    return (int64_t)g_sched_info_cache.schedulable_cpus;
}

int64_t yam_pal_sched_total_tasks(void) {
    yam_pal_sched_refresh();
    return (int64_t)g_sched_info_cache.total_tasks;
}

int64_t yam_pal_sched_ticks(void) {
    yam_pal_sched_refresh();
    return (int64_t)g_sched_info_cache.ticks;
}

/* ---- YamGraph Channel IPC ---- */
int64_t yam_pal_channel_create(const char *name, int64_t peer_node) {
    if (!name) return -1;
    return (int64_t)syscall2(SYS_CHANNEL_CREATE, (uint64_t)(uintptr_t)name, (uint64_t)(uint32_t)peer_node);
}

int64_t yam_pal_channel_lookup(const char *name) {
    if (!name) return 0;
    return (int64_t)syscall1(SYS_CHANNEL_LOOKUP, (uint64_t)(uintptr_t)name);
}

int64_t yam_pal_channel_send(int64_t chan_node, int64_t msg_type, const char *payload) {
    if (chan_node <= 0 || !payload) return -1;
    size_t len = 0;
    while (payload[len] && len < CHANNEL_MSG_MAX_SIZE - 1) len++;
    return (int64_t)syscall4(SYS_CHANNEL_SEND, (uint64_t)(uint32_t)chan_node,
                             (uint64_t)(uint32_t)msg_type, (uint64_t)(uintptr_t)payload, (uint64_t)len);
}

const char *yam_pal_channel_recv_str(int64_t chan_node) {
    static char buf[CHANNEL_MSG_MAX_SIZE + 1];
    buf[0] = '\0';
    if (chan_node <= 0) return "";
    if (syscall2(SYS_CHANNEL_RECV, (uint64_t)(uint32_t)chan_node, (uint64_t)(uintptr_t)&g_last_msg) != 0) {
        return "";
    }
    uint32_t n = g_last_msg.length;
    if (n >= sizeof(buf)) n = sizeof(buf) - 1;
    for (uint32_t i = 0; i < n; i++) buf[i] = (char)g_last_msg.data[i];
    buf[n] = '\0';
    return buf;
}

int64_t yam_pal_channel_last_msg_type(void) {
    return (int64_t)g_last_msg.msg_type;
}

int64_t yam_pal_channel_last_sender(void) {
    return (int64_t)g_last_msg.sender;
}

/* ---- Driver & rlimit / cgroup Syscalls ---- */
int64_t yam_pal_ioport_read(int64_t port, int64_t width) {
    return (int64_t)syscall2(SYS_IOPORT_READ, (uint64_t)(uint16_t)port, (uint64_t)(uint8_t)width);
}

int64_t yam_pal_ioport_write(int64_t port, int64_t width, int64_t value) {
    return (int64_t)syscall3(SYS_IOPORT_WRITE, (uint64_t)(uint16_t)port, (uint64_t)(uint8_t)width, (uint64_t)value);
}

int64_t yam_pal_map_mmio(int64_t phys_addr, int64_t virt_addr, int64_t size) {
    return (int64_t)syscall3(SYS_MAP_MMIO, (uint64_t)phys_addr, (uint64_t)virt_addr, (uint64_t)size);
}

int64_t yam_pal_irq_subscribe(int64_t irq) {
    return (int64_t)syscall1(SYS_IRQ_SUBSCRIBE, (uint64_t)irq);
}

int64_t yam_pal_rlimit_nofile(void) {
    yam_rlimit_t rl;
    if (syscall2(SYS_GETRLIMIT, YAM_RLIMIT_NOFILE, (uint64_t)(uintptr_t)&rl) != 0) return -1;
    return (int64_t)rl.rlim_cur;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int64_t yam_pal_keyring_verify(const char *msg, const char *sig_hex) {
    if (!msg || !sig_hex) return -1;
    uint8_t sig[64];
    for (int i = 0; i < 64; i++) {
        int hi = hex_nibble(sig_hex[2 * i]);
        int lo = hex_nibble(sig_hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        sig[i] = (uint8_t)((hi << 4) | lo);
    }
    if (sig_hex[128] != '\0') return -1;
    size_t len = 0;
    while (msg[len]) len++;
    return (int64_t)syscall5(SYS_KEYRING_VERIFY, (uint64_t)(uintptr_t)msg, (uint64_t)len,
                             (uint64_t)(uintptr_t)sig, 0, YAM_KEYRING_FLAG_PINNED);
}

int64_t yam_pal_jit_cap(int64_t op) {
    return (int64_t)syscall1(SYS_JIT_CAP, (uint64_t)op);
}
