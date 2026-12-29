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

/* ---- Phase 5: MADV / Cgroup v2 / Memory Pressure / PSI C-ABI Bridge ---- */
int64_t yam_pal_madvise(uint64_t addr, int64_t len, int64_t advice) {
    if (len < 0) return -1;
    return (int64_t)syscall3(SYS_MADVISE, addr, (uint64_t)len, (uint64_t)advice);
}

int64_t yam_pal_cgroup_create(const char *name, int64_t parent_id) {
    if (!name) return -1;
    return (int64_t)syscall3(SYS_CGROUP_CTL, YAM_CG_CREATE,
                             (uint64_t)(uintptr_t)name, (uint64_t)parent_id);
}

int64_t yam_pal_cgroup_attach(int64_t cg_id, int64_t pid) {
    if (cg_id < 0 || pid < 0) return -1;
    return (int64_t)syscall3(SYS_CGROUP_CTL, YAM_CG_ATTACH,
                             (uint64_t)cg_id, (uint64_t)pid);
}

int64_t yam_pal_cgroup_set_limits(int64_t cg_id, int64_t mem_high, int64_t mem_limit,
                                  int64_t cpu_quota_us, int64_t cpu_period_us,
                                  int64_t pid_max, int64_t io_max_bps) {
    if (cg_id < 0) return -1;
    yam_cgroup_cfg_t cfg;
    cfg.mem_high      = mem_high > 0 ? (uint64_t)mem_high : 0;
    cfg.mem_limit     = mem_limit > 0 ? (uint64_t)mem_limit : 0;
    cfg.cpu_quota_us  = cpu_quota_us > 0 ? (uint64_t)cpu_quota_us : 0;
    cfg.cpu_period_us = cpu_period_us > 0 ? (uint64_t)cpu_period_us : 100000ULL;
    cfg.io_max_bps    = io_max_bps > 0 ? (uint64_t)io_max_bps : 0;
    cfg.pid_max       = pid_max > 0 ? (uint32_t)pid_max : 0;
    cfg.cpu_shares    = 1024;
    return (int64_t)syscall3(SYS_CGROUP_CTL, YAM_CG_SET_LIMITS,
                             (uint64_t)cg_id, (uint64_t)(uintptr_t)&cfg);
}

int64_t yam_pal_cgroup_self(void) {
    return (int64_t)syscall3(SYS_CGROUP_CTL, YAM_CG_SELF, 0, 0);
}

int64_t yam_pal_cgroup_mem_usage(int64_t cg_id) {
    yam_cgroup_stats_t st;
    if (cg_id < 0) cg_id = yam_pal_cgroup_self();
    if (syscall3(SYS_CGROUP_CTL, YAM_CG_GET_STATS, (uint64_t)cg_id, (uint64_t)(uintptr_t)&st) != 0)
        return -1;
    return (int64_t)st.mem_usage;
}

int64_t yam_pal_cgroup_oom_kills(int64_t cg_id) {
    yam_cgroup_stats_t st;
    if (cg_id < 0) cg_id = yam_pal_cgroup_self();
    if (syscall3(SYS_CGROUP_CTL, YAM_CG_GET_STATS, (uint64_t)cg_id, (uint64_t)(uintptr_t)&st) != 0)
        return -1;
    return (int64_t)st.oom_kills;
}

int64_t yam_pal_mem_pressure_subscribe(void) {
    uint64_t cid = 0;
    return (int64_t)syscall3(SYS_MEM_PRESSURE, YAM_PRESSURE_OP_SUBSCRIBE,
                             (uint64_t)(uintptr_t)&cid, 0);
}

int64_t yam_pal_mem_pressure_level(void) {
    yam_mem_pressure_t p;
    if (syscall3(SYS_MEM_PRESSURE, YAM_PRESSURE_OP_POLL, (uint64_t)(uintptr_t)&p, 0) != 0)
        return 0;
    return (int64_t)p.level;
}

int64_t yam_pal_mem_pressure_seq(void) {
    yam_mem_pressure_t p;
    if (syscall3(SYS_MEM_PRESSURE, YAM_PRESSURE_OP_POLL, (uint64_t)(uintptr_t)&p, 0) != 0)
        return 0;
    return (int64_t)p.seq;
}

int64_t yam_pal_mem_pressure_inject(int64_t level) {
    return (int64_t)syscall3(SYS_MEM_PRESSURE, YAM_PRESSURE_OP_INJECT, (uint64_t)level, 0);
}

int64_t yam_pal_psi_cpu_some_us(void) {
    yam_psi_info_t psi;
    if (syscall3(SYS_MEM_PRESSURE, YAM_PRESSURE_OP_PSI, (uint64_t)(uintptr_t)&psi, 0) != 0)
        return 0;
    return (int64_t)psi.cpu_some_us;
}

int64_t yam_pal_psi_mem_some_us(void) {
    yam_psi_info_t psi;
    if (syscall3(SYS_MEM_PRESSURE, YAM_PRESSURE_OP_PSI, (uint64_t)(uintptr_t)&psi, 0) != 0)
        return 0;
    return (int64_t)psi.mem_some_us;
}

int64_t yam_pal_psi_io_some_us(void) {
    yam_psi_info_t psi;
    if (syscall3(SYS_MEM_PRESSURE, YAM_PRESSURE_OP_PSI, (uint64_t)(uintptr_t)&psi, 0) != 0)
        return 0;
    return (int64_t)psi.io_some_us;
}

/* ---- Phase 7: YamRing, sendfile, NetCtl & YamFilter C-ABI Bridges ---- */
typedef struct {
    int                  fd;
    yamring_params_t     params;
    yamring_shared_hdr_t *hdr;
    yamring_sqe_t        *sqes;
    yamring_cqe_t        *cqes;
    uint32_t             pending_sq_push;
} pal_yamring_slot_t;

static pal_yamring_slot_t g_pal_rings[16];
static uint64_t g_pal_last_cqe_data = 0;

static pal_yamring_slot_t *pal_ring_find(int fd) {
    for (int i = 0; i < 16; i++) {
        if (g_pal_rings[i].hdr && g_pal_rings[i].fd == fd) return &g_pal_rings[i];
    }
    return NULL;
}

int64_t yam_pal_yamring_setup(int64_t entries) {
    yamring_params_t params;
    int fd = (int)syscall2(SYS_YAMRING_SETUP, (uint64_t)(uint32_t)entries, (uint64_t)(uintptr_t)&params);
    if (fd < 0) return fd;
    for (int i = 0; i < 16; i++) {
        if (!g_pal_rings[i].hdr) {
            g_pal_rings[i].fd = fd;
            g_pal_rings[i].params = params;
            g_pal_rings[i].hdr  = (yamring_shared_hdr_t *)(uintptr_t)params.ring_user_addr;
            g_pal_rings[i].sqes = (yamring_sqe_t *)(uintptr_t)(params.ring_user_addr + params.sqes_offset);
            g_pal_rings[i].cqes = (yamring_cqe_t *)(uintptr_t)(params.ring_user_addr + params.cqes_offset);
            g_pal_rings[i].pending_sq_push = 0;
            return (int64_t)fd;
        }
    }
    syscall1(SYS_CLOSE, (uint64_t)fd);
    return -1;
}

static int64_t pal_ring_queue_sqe(int64_t ring_fd, const yamring_sqe_t *sqe) {
    pal_yamring_slot_t *r = pal_ring_find((int)ring_fd);
    if (!r || !r->hdr) return -1;
    uint32_t tail = __atomic_load_n(&r->hdr->sq_tail, __ATOMIC_RELAXED);
    uint32_t head = __atomic_load_n(&r->hdr->sq_head, __ATOMIC_ACQUIRE);
    if (tail - head >= r->hdr->sq_entries) return -11; /* EAGAIN */
    r->sqes[tail & r->hdr->sq_mask] = *sqe;
    __atomic_store_n(&r->hdr->sq_tail, tail + 1u, __ATOMIC_RELEASE);
    r->pending_sq_push++;
    return 0;
}

int64_t yam_pal_yamring_submit_nop(int64_t ring_fd, int64_t user_data) {
    yamring_sqe_t s;
    for (size_t i = 0; i < sizeof(s); i++) ((uint8_t *)&s)[i] = 0;
    s.opcode = YAMRING_OP_NOP;
    s.user_data = (uint64_t)user_data;
    return pal_ring_queue_sqe(ring_fd, &s);
}

int64_t yam_pal_yamring_submit_poll(int64_t ring_fd, int64_t fd, int64_t events, int64_t user_data) {
    yamring_sqe_t s;
    for (size_t i = 0; i < sizeof(s); i++) ((uint8_t *)&s)[i] = 0;
    s.opcode = YAMRING_OP_POLL_ADD;
    s.fd = (i32)fd;
    s.rw_flags = (u32)events;
    s.user_data = (uint64_t)user_data;
    return pal_ring_queue_sqe(ring_fd, &s);
}

int64_t yam_pal_yamring_submit_recv(int64_t ring_fd, int64_t fd, uint64_t buf_addr, int64_t len, int64_t user_data) {
    yamring_sqe_t s;
    for (size_t i = 0; i < sizeof(s); i++) ((uint8_t *)&s)[i] = 0;
    s.opcode = YAMRING_OP_RECV;
    s.fd = (i32)fd;
    s.addr = buf_addr;
    s.len = (u32)len;
    s.user_data = (uint64_t)user_data;
    return pal_ring_queue_sqe(ring_fd, &s);
}

int64_t yam_pal_yamring_submit_send(int64_t ring_fd, int64_t fd, uint64_t buf_addr, int64_t len, int64_t user_data) {
    yamring_sqe_t s;
    for (size_t i = 0; i < sizeof(s); i++) ((uint8_t *)&s)[i] = 0;
    s.opcode = YAMRING_OP_SEND;
    s.fd = (i32)fd;
    s.addr = buf_addr;
    s.len = (u32)len;
    s.user_data = (uint64_t)user_data;
    return pal_ring_queue_sqe(ring_fd, &s);
}

int64_t yam_pal_yamring_submit_sendfile(int64_t ring_fd, int64_t out_fd, int64_t in_fd, int64_t len, int64_t user_data) {
    yamring_sqe_t s;
    for (size_t i = 0; i < sizeof(s); i++) ((uint8_t *)&s)[i] = 0;
    s.opcode = YAMRING_OP_SENDFILE;
    s.fd = (i32)out_fd;
    s.addr = (u64)in_fd;
    s.addr2 = 0;
    s.len = (u32)len;
    s.user_data = (uint64_t)user_data;
    return pal_ring_queue_sqe(ring_fd, &s);
}

int64_t yam_pal_yamring_submit_pread(int64_t ring_fd, int64_t fd, uint64_t buf_addr, int64_t len, int64_t offset, int64_t user_data) {
    yamring_sqe_t s;
    for (size_t i = 0; i < sizeof(s); i++) ((uint8_t *)&s)[i] = 0;
    s.opcode = YAMRING_OP_READ;
    s.flags = YAMRING_SQE_OFFSET;
    s.fd = (i32)fd;
    s.addr = buf_addr;
    s.addr2 = (u64)offset;
    s.len = (u32)len;
    s.user_data = (uint64_t)user_data;
    return pal_ring_queue_sqe(ring_fd, &s);
}

int64_t yam_pal_yamring_submit_pwrite(int64_t ring_fd, int64_t fd, uint64_t buf_addr, int64_t len, int64_t offset, int64_t user_data) {
    yamring_sqe_t s;
    for (size_t i = 0; i < sizeof(s); i++) ((uint8_t *)&s)[i] = 0;
    s.opcode = YAMRING_OP_WRITE;
    s.flags = YAMRING_SQE_OFFSET;
    s.fd = (i32)fd;
    s.addr = buf_addr;
    s.addr2 = (u64)offset;
    s.len = (u32)len;
    s.user_data = (uint64_t)user_data;
    return pal_ring_queue_sqe(ring_fd, &s);
}

int64_t yam_pal_yamring_submit_fsync(int64_t ring_fd, int64_t fd, int64_t user_data) {
    yamring_sqe_t s;
    for (size_t i = 0; i < sizeof(s); i++) ((uint8_t *)&s)[i] = 0;
    s.opcode = YAMRING_OP_FSYNC;
    s.fd = (i32)fd;
    s.user_data = (uint64_t)user_data;
    return pal_ring_queue_sqe(ring_fd, &s);
}

int64_t yam_pal_yamring_enter(int64_t ring_fd, int64_t to_submit, int64_t min_complete) {
    pal_yamring_slot_t *r = pal_ring_find((int)ring_fd);
    if (!r) return -1;
    uint32_t sub = (to_submit < 0) ? r->pending_sq_push : (uint32_t)to_submit;
    int64_t rc = (int64_t)syscall4(SYS_YAMRING_ENTER, (uint64_t)ring_fd, sub,
                                   (uint64_t)(uint32_t)min_complete, YAMRING_ENTER_GETEVENTS);
    if (rc > 0 && r->pending_sq_push >= (uint32_t)rc) r->pending_sq_push -= (uint32_t)rc;
    else if (rc > 0) r->pending_sq_push = 0;
    return rc;
}

int64_t yam_pal_yamring_cq_ready(int64_t ring_fd) {
    pal_yamring_slot_t *r = pal_ring_find((int)ring_fd);
    if (!r || !r->hdr) return 0;
    uint32_t tail = __atomic_load_n(&r->hdr->cq_tail, __ATOMIC_ACQUIRE);
    uint32_t head = __atomic_load_n(&r->hdr->cq_head, __ATOMIC_RELAXED);
    return (int64_t)(tail - head);
}

int64_t yam_pal_yamring_pop_cqe_res(int64_t ring_fd) {
    pal_yamring_slot_t *r = pal_ring_find((int)ring_fd);
    if (!r || !r->hdr) return -11;
    uint32_t tail = __atomic_load_n(&r->hdr->cq_tail, __ATOMIC_ACQUIRE);
    uint32_t head = __atomic_load_n(&r->hdr->cq_head, __ATOMIC_RELAXED);
    if (tail == head) return -11;
    yamring_cqe_t c = r->cqes[head & r->hdr->cq_mask];
    g_pal_last_cqe_data = c.user_data;
    __atomic_store_n(&r->hdr->cq_head, head + 1u, __ATOMIC_RELEASE);
    return (int64_t)c.res;
}

int64_t yam_pal_yamring_last_cqe_data(void) {
    return (int64_t)g_pal_last_cqe_data;
}

int64_t yam_pal_yamring_close(int64_t ring_fd) {
    pal_yamring_slot_t *r = pal_ring_find((int)ring_fd);
    if (r) {
        r->hdr = NULL;
        r->fd = -1;
    }
    return (int64_t)syscall1(SYS_CLOSE, (uint64_t)ring_fd);
}

int64_t yam_pal_sendfile(int64_t out_fd, int64_t in_fd, int64_t count) {
    return (int64_t)syscall4(SYS_SENDFILE, (uint64_t)out_fd, (uint64_t)in_fd, 0, (uint64_t)count);
}

int64_t yam_pal_yfw_add_rule(int64_t action, int64_t dir, int64_t proto, uint32_t src_ip,
                             uint32_t src_mask, int64_t dst_port, int64_t rate_pps, int64_t burst) {
    yam_yfw_ctl_arg_t arg;
    for (size_t i = 0; i < sizeof(arg); i++) ((uint8_t *)&arg)[i] = 0;
    arg.rule.action = (u8)action;
    arg.rule.dir = (u8)dir;
    arg.rule.proto = (u8)proto;
    arg.rule.src_ip = src_ip;
    arg.rule.src_mask = src_mask;
    arg.rule.dst_port = (u16)dst_port;
    arg.rule.rate_pps = (u16)rate_pps;
    arg.rule.burst = (u32)burst;
    return (int64_t)syscall4(SYS_YFW_CTL, YFW_CTL_ADD_RULE, (uint64_t)(uintptr_t)&arg, 0, 0);
}

int64_t yam_pal_yfw_flush(void) {
    yam_yfw_ctl_arg_t arg;
    for (size_t i = 0; i < sizeof(arg); i++) ((uint8_t *)&arg)[i] = 0;
    return (int64_t)syscall4(SYS_YFW_CTL, YFW_CTL_FLUSH, (uint64_t)(uintptr_t)&arg, 0, 0);
}

int64_t yam_pal_yfw_stat(int64_t which) {
    yam_yfw_ctl_arg_t arg;
    for (size_t i = 0; i < sizeof(arg); i++) ((uint8_t *)&arg)[i] = 0;
    if (syscall4(SYS_YFW_CTL, YFW_CTL_GET_STATS, (uint64_t)(uintptr_t)&arg, 0, 0) != 0) return -1;
    switch (which) {
        case 0: return (int64_t)arg.packets_inspected;
        case 1: return (int64_t)arg.packets_dropped;
        case 2: return (int64_t)arg.packets_ratelimited;
        case 3: return (int64_t)arg.packets_spoof_dropped;
        case 4: return (int64_t)arg.packets_masqueraded;
        case 5: return (int64_t)arg.conntrack_entries;
        case 6: return (int64_t)arg.rule_count;
        default: return 0;
    }
}

int64_t yam_pal_net_tcp_stat(int64_t which) {
    yam_net_ctl_arg_t arg;
    for (size_t i = 0; i < sizeof(arg); i++) ((uint8_t *)&arg)[i] = 0;
    if (syscall2(SYS_NET_CTL, YAM_NET_CTL_TCP_STATS, (uint64_t)(uintptr_t)&arg) != 0) return -1;
    switch (which) {
        case 0: return (int64_t)arg.out1; /* active */
        case 1: return (int64_t)arg.out2; /* established */
        case 2: return (int64_t)arg.out3; /* listen */
        case 3: return (int64_t)arg.out4; /* syncookies_sent */
        case 4: return (int64_t)arg.out5; /* syncookies_verified */
        case 5: return (int64_t)arg.out6; /* reuseport_dispatches */
        case 6: return (int64_t)arg.out7; /* sack_retransmits */
        case 7: return (int64_t)arg.out8; /* cubic_adjusts */
        default: return 0;
    }
}

/* ---- Phase 8: YamGraph Capabilities, UID/GID Drop, Audit Log & Privileged Exec ---- */
int64_t yam_pal_cap_query(int64_t slot) {
    return (int64_t)syscall4(SYS_CAP_CTL, YAM_CAP_OP_QUERY, (uint64_t)slot, 0, 0);
}

int64_t yam_pal_cap_drop(int64_t slot, int64_t drop_mask) {
    return (int64_t)syscall4(SYS_CAP_CTL, YAM_CAP_OP_DROP, (uint64_t)slot, (uint64_t)drop_mask, 0);
}

int64_t yam_pal_cap_delegate(int64_t dst_pid, int64_t slot, int64_t perm_mask) {
    return (int64_t)syscall4(SYS_CAP_CTL, YAM_CAP_OP_DELEGATE, (uint64_t)dst_pid,
                             (uint64_t)slot, (uint64_t)perm_mask);
}

int64_t yam_pal_cap_revoke(int64_t edge_id) {
    return (int64_t)syscall4(SYS_CAP_CTL, YAM_CAP_OP_REVOKE, (uint64_t)edge_id, 0, 0);
}

int64_t yam_pal_cap_get_edge(int64_t slot) {
    return (int64_t)syscall4(SYS_CAP_CTL, YAM_CAP_OP_GET_EDGE, (uint64_t)slot, 0, 0);
}

int64_t yam_pal_getuid(void) {
    return (int64_t)syscall0(SYS_GETUID);
}

int64_t yam_pal_setuid(int64_t uid, int64_t gid) {
    return (int64_t)syscall2(SYS_SETUID, (uint64_t)(uint32_t)uid, (uint64_t)(uint32_t)gid);
}

int64_t yam_pal_audit_log(const char *cat, const char *msg) {
    return (int64_t)syscall3(SYS_AUDIT_LOG, 0, (uint64_t)(uintptr_t)(cat ? cat : "USER"),
                             (uint64_t)(uintptr_t)(msg ? msg : ""));
}

int64_t yam_pal_audit_flush(void) {
    return (int64_t)syscall3(SYS_AUDIT_LOG, 1, 0, 0);
}

int64_t yam_pal_audit_count(void) {
    return (int64_t)syscall3(SYS_AUDIT_LOG, 2, 0, 0);
}

int64_t yam_pal_audit_verify(const char *path) {
    return (int64_t)syscall3(SYS_AUDIT_LOG, 3, (uint64_t)(uintptr_t)(path ? path : ""), 0);
}

int64_t yam_pal_unix_time(void) {
    yam_timespec_t ts;
    ts.tv_sec = 0;
    if (syscall2(SYS_CLOCK_GETTIME, 0, (uint64_t)(uintptr_t)&ts) != 0) return 0;
    return (int64_t)ts.tv_sec;
}

const char *yam_pal_exec_as(const char *cmd, int64_t uid, int64_t gid, int64_t sandbox_caps) {
    static char outbuf[16384];
    outbuf[0] = '\0';
    if (!cmd || !cmd[0]) return "-1:empty command";

    /* Split whitespace-separated arguments (supporting '...' and "...") cleanly in-place */
    static char argstore[1024];
    char *argv[24];
    int argc = 0;
    size_t i = 0;
    while (cmd[i] && i + 1 < sizeof(argstore)) {
        argstore[i] = cmd[i];
        i++;
    }
    argstore[i] = '\0';
    size_t pos = 0;
    while (pos < i && argc < 23) {
        while (pos < i && (argstore[pos] == ' ' || argstore[pos] == '\t' ||
                           argstore[pos] == '\n' || argstore[pos] == '\r')) {
            argstore[pos++] = '\0';
        }
        if (pos >= i) break;
        if (argstore[pos] == '"' || argstore[pos] == '\'') {
            char q = argstore[pos++];
            argv[argc++] = &argstore[pos];
            while (pos < i && argstore[pos] != q) pos++;
            if (pos < i) argstore[pos++] = '\0';
        } else {
            argv[argc++] = &argstore[pos];
            while (pos < i && argstore[pos] != ' ' && argstore[pos] != '\t' &&
                   argstore[pos] != '\n' && argstore[pos] != '\r') {
                pos++;
            }
        }
    }
    if (argc == 0) return "-1:empty argv";
    argv[argc] = NULL;

    /* Resolve bare program name into /bin/<prog> when no '/' given */
    static char prog[256];
    int has_slash = 0;
    for (int k = 0; argv[0][k]; k++) {
        if (argv[0][k] == '/') { has_slash = 1; break; }
    }
    if (!has_slash) {
        size_t plen = 0;
        const char *pfx = "/bin/";
        for (; pfx[plen]; plen++) prog[plen] = pfx[plen];
        for (size_t k = 0; argv[0][k] && plen + 1 < sizeof(prog); k++) prog[plen++] = argv[0][k];
        prog[plen] = '\0';
        argv[0] = prog;
    }

    int pfd[2] = {-1, -1};
    if ((int64_t)syscall1(SYS_PIPE, (uint64_t)(uintptr_t)pfd) != 0) return "-1:pipe failed";

    int64_t pid = (int64_t)syscall0(SYS_FORK);
    if (pid < 0) {
        syscall1(SYS_CLOSE, (uint64_t)pfd[0]);
        syscall1(SYS_CLOSE, (uint64_t)pfd[1]);
        return "-1:fork failed";
    }
    if (pid == 0) {
        syscall1(SYS_CLOSE, (uint64_t)pfd[0]);
        syscall2(SYS_DUP2, (uint64_t)pfd[1], 1);
        syscall2(SYS_DUP2, (uint64_t)pfd[1], 2);
        if (pfd[1] > 2) syscall1(SYS_CLOSE, (uint64_t)pfd[1]);
        if (uid >= 0) {
            syscall2(SYS_SETUID, (uint64_t)(uint32_t)uid, (uint64_t)(uint32_t)(gid >= 0 ? gid : uid));
        }
        if (sandbox_caps) {
            syscall4(SYS_CAP_CTL, YAM_CAP_OP_DROP, 1 /* YAM_CAP_SHADOW */, 0xFF, 0);
            syscall4(SYS_CAP_CTL, YAM_CAP_OP_DROP, 2 /* YAM_CAP_NET */, 0xFF, 0);
            syscall4(SYS_CAP_CTL, YAM_CAP_OP_DROP, 5 /* YAM_CAP_MMIO */, 0xFF, 0);
        }
        const char *envp[2] = { "PATH=/bin:/usr/local/bin", NULL };
        int64_t erc = (int64_t)syscall3(SYS_EXECVE, (uint64_t)(uintptr_t)argv[0],
                                        (uint64_t)(uintptr_t)argv,
                                        (uint64_t)(uintptr_t)envp);
        if (erc == -13) {
            static const char msg[] = "blocked by feature policy (enable in /admin/features)\n";
            syscall3(SYS_WRITE_FD, 2, (uint64_t)(uintptr_t)msg, (uint64_t)(sizeof(msg) - 1));
            syscall1(SYS_EXIT, 126);
        }
        syscall1(SYS_EXIT, 127);
    }

    syscall1(SYS_CLOSE, (uint64_t)pfd[1]);
    size_t hdr_len = 0;
    char body[16000];
    size_t blen = 0;
    while (blen + 1 < sizeof(body)) {
        int64_t n = (int64_t)syscall3(SYS_READ, (uint64_t)pfd[0],
                                      (uint64_t)(uintptr_t)(body + blen),
                                      (uint64_t)(sizeof(body) - 1u - blen));
        if (n <= 0) break;
        blen += (size_t)n;
    }
    body[blen] = '\0';
    syscall1(SYS_CLOSE, (uint64_t)pfd[0]);

    int status = 0;
    syscall3(SYS_WAITPID, (uint64_t)pid, (uint64_t)(uintptr_t)&status, 0);
    int code = (status >> 8) & 0xFF;

    char num[16];
    int nlen = 0;
    if (code == 0) {
        num[nlen++] = '0';
    } else {
        char rev[16];
        int r = 0;
        int v = code;
        while (v > 0 && r < 15) { rev[r++] = (char)('0' + (v % 10)); v /= 10; }
        while (r > 0) num[nlen++] = rev[--r];
    }
    for (int k = 0; k < nlen; k++) outbuf[hdr_len++] = num[k];
    outbuf[hdr_len++] = ':';
    for (size_t k = 0; k < blen && hdr_len + 1 < sizeof(outbuf); k++) outbuf[hdr_len++] = body[k];
    outbuf[hdr_len] = '\0';
    return outbuf;
}

/* ---- Phase 2 (P2-T6): credential provisioning via authd (NoCloud user-data) ---- */
static void pal_buf_append(char *dst, size_t cap, size_t *pos, const char *s) {
    while (s && *s && *pos + 1 < cap) dst[(*pos)++] = *s++;
    dst[*pos] = '\0';
}

static void pal_buf_append_u64(char *dst, size_t cap, size_t *pos, uint64_t v) {
    char tmp[24];
    int n = 0;
    if (v == 0) tmp[n++] = '0';
    while (v > 0 && n < 20) {
        tmp[n++] = (char)('0' + (int)(v % 10));
        v /= 10;
    }
    while (n > 0 && *pos + 1 < cap) dst[(*pos)++] = tmp[--n];
    dst[*pos] = '\0';
}

int64_t yam_pal_account_set(const char *user, const char *password, int64_t admin, int64_t must_change) {
    if (!user || !user[0] || !password || !password[0]) return -1;
    int64_t auth_chan = yam_pal_channel_lookup("auth_channel");
    if (auth_chan <= 0) return -1;

    char rname[48];
    size_t rp = 0;
    pal_buf_append(rname, sizeof(rname), &rp, "prov_rep_");
    pal_buf_append_u64(rname, sizeof(rname), &rp, (uint64_t)(int64_t)yam_pal_getpid());
    int64_t rep = yam_pal_channel_create(rname, auth_chan);
    if (rep <= 0) return -1;

    char wire[512];
    size_t wp = 0;
    pal_buf_append_u64(wire, sizeof(wire), &wp, (uint64_t)rep);
    pal_buf_append(wire, sizeof(wire), &wp, "|SET|");
    pal_buf_append(wire, sizeof(wire), &wp, user);
    pal_buf_append(wire, sizeof(wire), &wp, "|");
    pal_buf_append(wire, sizeof(wire), &wp, password);
    pal_buf_append(wire, sizeof(wire), &wp, admin ? "|1|" : "|0|");
    pal_buf_append(wire, sizeof(wire), &wp, must_change ? "1" : "0");

    if (yam_pal_channel_send(auth_chan, 1, wire) != 0) {
        for (size_t i = 0; i < wp; i++) wire[i] = 0;
        return -1;
    }
    int64_t rc = -1;
    for (int spin = 0; spin < 400; spin++) {
        const char *reply = yam_pal_channel_recv_str(rep);
        if (reply && reply[0]) {
            rc = (reply[0] == 'O' && reply[1] == 'K') ? 0 : -1;
            break;
        }
        syscall1(SYS_SLEEPMS, 10);
    }
    for (size_t i = 0; i < wp; i++) wire[i] = 0;
    return rc;
}
