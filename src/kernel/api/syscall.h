/* YamKernel — SYSCALL/SYSRET fast syscall path v0.3.0 */
#ifndef _CPU_SYSCALL_H
#define _CPU_SYSCALL_H

#include <nexus/types.h>

/* Syscall numbers */
#define SYS_WRITE   1
#define SYS_EXIT    2
#define SYS_GETPID  3
#define SYS_YIELD   4
#define SYS_SLEEPMS 5
#define SYS_OPEN    6
#define SYS_CLOSE   7
#define SYS_READ    8
#define SYS_WRITE_FD 9
#define SYS_MMAP    10
#define SYS_MUNMAP  11
#define SYS_PIPE    12
#define SYS_POLL    13

/* Process management (new in v0.3.0) */
#define SYS_FORK          14
#define SYS_WAITPID       15
#define SYS_BRK           16
#define SYS_MPROTECT      17
#define SYS_CLOCK_GETTIME 18
#define SYS_GETRUSAGE     19

/* Wayland / GUI Syscalls */
/* 20-23 retired: Wayland surface syscalls removed with the compositor (Phase 2) */
#define SYS_LSEEK             24
#define SYS_MKDIR             25
#define SYS_UNLINK            26
#define SYS_READDIR           27
#define SYS_CHDIR             28
#define SYS_GETCWD            29

/* Privileged Driver Syscalls (OS Level) */
#define SYS_IOPORT_READ       30
#define SYS_IOPORT_WRITE      31
#define SYS_IRQ_SUBSCRIBE     32
#define SYS_MAP_MMIO          33
#define SYS_PCI_CONFIG_READ   34

/* Scheduling (new in v0.3.0) */
#define SYS_SCHED_SETAFFINITY 40
#define SYS_SCHED_GETAFFINITY 41
#define SYS_FUTEX             42
#define SYS_KILL              43
#define SYS_GETPPID           44
#define SYS_DUP               45
#define SYS_DUP2              46
#define SYS_SCHED_INFO        47

/* 50-55 were the AI accelerator syscalls. Removed with the driver in plan2
 * Phase 0 — they had no userspace consumers and the "accelerator" answered
 * success for operations it never implemented. Numbers stay reserved. */

/* YamGraph IPC (new in v0.3.0) */
#define SYS_CHANNEL_SEND      60
#define SYS_CHANNEL_RECV      61
#define SYS_CHANNEL_LOOKUP    62

#define SYS_CLIPBOARD_SET     63
#define SYS_CLIPBOARD_GET     64
#define SYS_INSTALLER_STATUS  65
#define SYS_INSTALLER_REQUEST 66
#define SYS_OS_INFO           67
#define SYS_APP_REGISTER      68
#define SYS_APP_QUERY         69
#define SYS_SOCKET            70
#define SYS_BIND              71
#define SYS_CONNECT           72
#define SYS_LISTEN            73
#define SYS_ACCEPT            74
#define SYS_SENDTO            75
#define SYS_RECVFROM          76
#define SYS_SPAWN             77
#define SYS_STAT              78
#define SYS_FSTAT             79
#define SYS_FTRUNCATE         80
#define SYS_RENAME            81
#define SYS_OPENAT            82
#define SYS_FSTATAT           83
#define SYS_MKDIRAT           84
#define SYS_UNLINKAT          85
#define SYS_RENAMEAT          86

/* Kernel Threads & Signals (Phase 1) */
#define SYS_THREAD_CREATE     87
#define SYS_THREAD_EXIT       88
#define SYS_SIGACTION         89
#define SYS_SIGPROCMASK       90
#define SYS_SIGRETURN         91

/* Touchscreen (new in v0.3.0) */
#define SYS_TOUCH_CALIBRATE   56
#define SYS_TOUCH_GET_SLOTS   57
#define SYS_GESTURE_CONFIG    58

/* Phase 3: Non-blocking I/O */
#define SYS_SELECT            92
#define SYS_FCNTL             93
#define SYS_EXECVE            94

/* Phase 1 SMP / POSIX scaling */
#define SYS_EXIT_GROUP        95
#define SYS_SET_ROBUST_LIST   96
#define SYS_SIGALTSTACK       97
#define SYS_GETRLIMIT         98
#define SYS_SETRLIMIT         99
#define SYS_ARCH_PRCTL        100
#define SYS_CHANNEL_CREATE    101
#define SYS_KEYRING_VERIFY    102
#define SYS_JIT_CAP           103
#define SYS_MEM_INFO          104
#define SYS_MEM_RECLAIM       105
#define SYS_MADVISE           106
#define SYS_CGROUP_CTL        107
#define SYS_MEM_PRESSURE      108
#define SYS_SYMLINK           109
#define SYS_READLINK          110
#define SYS_LINK              111
#define SYS_CHMOD             112
#define SYS_CHOWN             113
#define SYS_FSYNC             114
#define SYS_FDATASYNC         115
#define SYS_FLOCK             116
#define SYS_LSTAT             117
#define SYS_SETXATTR          118
#define SYS_GETXATTR          119
#define SYS_LISTXATTR         120
#define SYS_REMOVEXATTR       121
#define SYS_YAMFS_CTL         122

/* Phase 7: Cloud Networking, epoll, YamRing & YamFilter */
#define SYS_SETSOCKOPT        123
#define SYS_GETSOCKOPT        124
#define SYS_SHUTDOWN          125
#define SYS_GETSOCKNAME       126
#define SYS_GETPEERNAME       127
#define SYS_ACCEPT4           128
#define SYS_EPOLL_CREATE1     129
#define SYS_EPOLL_CTL         130
#define SYS_EPOLL_WAIT        131
#define SYS_YAMRING_SETUP     132
#define SYS_YAMRING_ENTER     133
#define SYS_YAMRING_CTL       134
#define SYS_SENDFILE          135
#define SYS_NET_CTL           136
#define SYS_YFW_CTL           137

/* Phase 8: YamGraph Capability Enforcement, Zero-Trust Auth & Audit */
#define SYS_CAP_CTL           138
#define SYS_GETUID            139
#define SYS_SETUID            140
#define SYS_AUDIT_LOG         141

/* Phase 9: AF_UNIX Socket Passing (SCM_RIGHTS) & HugePage SysV/POSIX SHM */
#define SYS_SOCKETPAIR        142
#define SYS_SENDMSG           143
#define SYS_RECVMSG           144
#define SYS_SHM_CTL           145

/* Phase 10: YamPods Namespaces, DB POSIX I/O & Atomic YamFS A/B Boot */
#define SYS_NS_CTL            146
#define SYS_PREAD64           147
#define SYS_PWRITE64          148
#define SYS_MSYNC             149
#define SYS_UNAME             150
#define SYS_BOOT_CTL          151

#define SYS_MAX               152

#define YAM_CAP_OP_QUERY      0u
#define YAM_CAP_OP_DROP       1u
#define YAM_CAP_OP_DELEGATE   2u
#define YAM_CAP_OP_REVOKE     3u
#define YAM_CAP_OP_LIST       4u
#define YAM_CAP_OP_GET_EDGE   5u
#define YAM_NODE_SERVICE_ANY  0xFFFFFFFFu

#ifndef YAM_MADV_OPS_DEFINED
#define YAM_MADV_OPS_DEFINED
#define MADV_NORMAL           0
#define MADV_RANDOM           1
#define MADV_SEQUENTIAL       2
#define MADV_WILLNEED         3
#define MADV_DONTNEED         4
#define MADV_FREE             8
#define MADV_HUGEPAGE         14
#define MADV_NOHUGEPAGE       15
#endif

#ifndef YAM_CGROUP_ABI_DEFINED
#define YAM_CGROUP_ABI_DEFINED
#define YAM_CG_CREATE         1u
#define YAM_CG_ATTACH         2u
#define YAM_CG_SET_LIMITS     3u
#define YAM_CG_GET_STATS      4u
#define YAM_CG_DESTROY        5u
#define YAM_CG_SELF           6u

#define YAM_PRESSURE_NONE     0u
#define YAM_PRESSURE_LOW      1u
#define YAM_PRESSURE_CRITICAL 2u

#define YAM_PRESSURE_OP_SUBSCRIBE 1u
#define YAM_PRESSURE_OP_POLL      2u
#define YAM_PRESSURE_OP_INJECT    3u
#define YAM_PRESSURE_OP_PSI       4u
#endif

#define YAM_JIT_CAP_QUERY     0
#define YAM_JIT_CAP_GRANT     1
#define YAM_JIT_CAP_REVOKE    2
#define YAM_JIT_CAP_LOCK_DENY 3

#define YAM_KEYRING_FLAG_PINNED 1u

#define YAM_RLIMIT_NOFILE     7

#ifndef YAM_ARCH_PRCTL_DEFINED
#define YAM_ARCH_PRCTL_DEFINED
#define YAM_ARCH_SET_FS       0x1002
#define YAM_ARCH_GET_FS       0x1003
#endif

#ifndef YAM_RLIMIT_T_DEFINED
#define YAM_RLIMIT_T_DEFINED
typedef struct {
    u64 rlim_cur;
    u64 rlim_max;
} yam_rlimit_t;
#endif

#define YAM_ABI_VERSION 1
#define YAM_OS_NAME "YamOS"
#define YAM_KERNEL_NAME "YamKernel"

#define YAM_OS_FLAG_PREEMPTIVE        (1u << 0)
#define YAM_OS_FLAG_GRAPH_IPC         (1u << 1)
#define YAM_OS_FLAG_GUI_COMPOSITOR    (1u << 2)
#define YAM_OS_FLAG_DRIVER_SYSCALLS   (1u << 3)
#define YAM_OS_FLAG_NETWORK_STACK     (1u << 4)
#define YAM_OS_FLAG_INSTALLER_SERVICE (1u << 5)
#define YAM_OS_FLAG_SOCKET_ABI        (1u << 6)
#define YAM_OS_FLAG_VFS_SPAWN         (1u << 7)
#define YAM_OS_FLAG_THREADS           (1u << 8)
#define YAM_OS_FLAG_NONBLOCK_IO       (1u << 9)
#define YAM_OS_FLAG_PTHREAD_ABI       (1u << 10) /* futex mutex/cond/keys live */
#define YAM_OS_FLAG_SIGNALS           (1u << 11) /* sigaction/sigprocmask wired */
#define YAM_OS_FLAG_YAM_EXTENSION    (1u << 12) /* spawn resolves *.yam native ELF suffix */

#ifndef YAM_FUTEX_OPS_DEFINED
#define YAM_FUTEX_OPS_DEFINED
#define FUTEX_WAIT             0
#define FUTEX_WAKE             1
#define FUTEX_REQUEUE          3
#define FUTEX_CMP_REQUEUE      4
#define FUTEX_WAIT_BITSET      9
#define FUTEX_WAKE_BITSET      10
#define FUTEX_PRIVATE_FLAG     128
#define FUTEX_CLOCK_REALTIME   256
#define FUTEX_WAKE_PRIVATE     (FUTEX_WAKE | FUTEX_PRIVATE_FLAG)
#define FUTEX_WAIT_PRIVATE     (FUTEX_WAIT | FUTEX_PRIVATE_FLAG)
#define FUTEX_BITSET_MATCH_ANY 0xFFFFFFFFU
#define FUTEX_OWNER_DIED       0x40000000U
#define FUTEX_TID_MASK         0x3FFFFFFFU

typedef struct {
    u64 next;
} yam_robust_list_t;

typedef struct {
    yam_robust_list_t list;
    i64 futex_offset;
    u64 list_op_pending;
} yam_robust_list_head_t;
#endif

#define YAM_APP_TYPE_PROCESS  1
#define YAM_APP_TYPE_SERVICE  2
#define YAM_APP_TYPE_GUI      3
#define YAM_APP_TYPE_DRIVER   4
#define YAM_APP_TYPE_RUNTIME  5

#define YAM_APP_PERM_NONE     0
#define YAM_APP_PERM_FS       (1u << 0)
#define YAM_APP_PERM_NET      (1u << 1)
#define YAM_APP_PERM_IPC      (1u << 2)
#define YAM_APP_PERM_GUI      (1u << 3)
#define YAM_APP_PERM_DEVICE   (1u << 4)
#define YAM_APP_PERM_DRIVER   (1u << 5)
#define YAM_APP_PERM_INSTALL  (1u << 6)
#define YAM_APP_PERM_RUNTIME  (1u << 7)

#define YAM_INSTALL_STATE_EMPTY             0
#define YAM_INSTALL_STATE_AVAILABLE         1
#define YAM_INSTALL_STATE_BLOCKED           2
#define YAM_INSTALL_STATE_READY_TO_DOWNLOAD 3
#define YAM_INSTALL_STATE_DOWNLOADING       4
#define YAM_INSTALL_STATE_INSTALLING        5
#define YAM_INSTALL_STATE_INSTALLED         6
#define YAM_INSTALL_STATE_FAILED            7

#define YAM_INSTALL_ERR_NONE               0
#define YAM_INSTALL_ERR_UNKNOWN_PACKAGE    1
#define YAM_INSTALL_ERR_MISSING_CAPABILITY 2
#define YAM_INSTALL_ERR_MANIFEST           3
#define YAM_INSTALL_ERR_INTEGRITY          4
#define YAM_INSTALL_ERR_DOWNLOAD           5
#define YAM_INSTALL_ERR_IO                 6
#define YAM_INSTALL_ERR_SIGNATURE          7  /* unsigned or bad signature */

#define YAM_INSTALL_CAP_PACKAGE_DB         (1u << 0)
#define YAM_INSTALL_CAP_TEMP_STORAGE       (1u << 1)
#define YAM_INSTALL_CAP_PERSISTENT_STORAGE (1u << 2)
#define YAM_INSTALL_CAP_NET_IFACE          (1u << 3)
#define YAM_INSTALL_CAP_DHCP               (1u << 4)
#define YAM_INSTALL_CAP_DNS                (1u << 5)
#define YAM_INSTALL_CAP_TCP_CONNECT        (1u << 6)
#define YAM_INSTALL_CAP_HTTP_CLIENT        (1u << 7)
#define YAM_INSTALL_CAP_HTTPS_TLS          (1u << 8)
#define YAM_INSTALL_CAP_CERT_STORE         (1u << 9)

typedef struct {
    u64 pid;
    u64 ppid;
    u64 ticks;
    u64 utime;
    u64 stime;
    u64 voluntary_switches;
    u64 involuntary_switches;
    u64 start_tick;
    u64 rss_pages;
    i32 nice;
    u32 cpu;
    u64 affinity;
} yam_rusage_t;

#ifndef YAM_SCHED_INFO_T_DEFINED
#define YAM_SCHED_INFO_T_DEFINED
typedef struct {
    u32 detected_cpus;
    u32 schedulable_cpus;
    u32 total_tasks;
    u32 ready_tasks;
    u32 blocked_tasks;
    u32 running_tasks;
    u64 total_switches;
    u64 ticks;
    u64 rq_load[16];
    u32 rq_ready[16];
    u32 x2apic_enabled;
    u32 pcid_enabled;
    u64 lifetime_tasks_created;
    u64 lifetime_processes_forked;
    u64 lifetime_threads_created;
    u64 lifetime_tasks_reaped;
    u64 lifetime_task_objects_freed;
    u64 lifetime_kernel_stacks_freed;
    u64 lifetime_user_pml4s_destroyed;
    u64 lifetime_vma_lists_destroyed;
    u64 lifetime_fd_tables_closed;
    u64 lifetime_graph_nodes_destroyed;
    u64 lifetime_orphans_detached;
    u64 lifetime_detached_tasks_reaped;
} yam_sched_info_t;
#endif

#ifndef YAM_MEM_INFO_T_DEFINED
#define YAM_MEM_INFO_T_DEFINED
typedef struct {
    u64 total_bytes;
    u64 free_bytes;
    u64 vmemmap_mapped_bytes;
    u64 max_pfn;
    u64 pcp_fast_allocs;
    u64 pcp_fast_frees;
    u64 buddy_fallbacks;
    u64 vmalloc_used_bytes;
    u64 slab_caches;
    u64 slab_pages;
    u64 pagecache_pages;
    u64 pagecache_active;
    u64 pagecache_inactive;
    u64 pagecache_dirty;
    u64 pagecache_hits;
    u64 pagecache_misses;
    u64 pagecache_evictions;
    u64 pagecache_writebacks;
    u64 zero_faults;
    u64 cow_faults;
    u64 huge_faults;
    u64 stack_grows;
    u64 demand_faults;
    u64 madv_free_pages;
    u64 madv_free_reclaimed;
    u64 oom_kills;
} yam_mem_info_t;
#endif

#ifndef YAM_CGROUP_STRUCTS_DEFINED
#define YAM_CGROUP_STRUCTS_DEFINED
typedef struct {
    u64 mem_high;
    u64 mem_limit;
    u64 cpu_quota_us;
    u64 cpu_period_us;
    u64 io_max_bps;
    u32 pid_max;
    u32 cpu_shares;
} yam_cgroup_cfg_t;

typedef struct {
    u32 id;
    u32 pid_current;
    u32 pid_max;
    u32 oom_kills;
    u64 mem_usage;
    u64 mem_high;
    u64 mem_limit;
    u64 rss_pages;
    u64 cpu_quota_us;
    u64 cpu_period_us;
    u64 cpu_used_us;
    u64 cpu_throttled_us;
    u64 cpu_throttled_periods;
    u64 io_max_bps;
    u64 io_window_bytes;
} yam_cgroup_stats_t;

typedef struct {
    u32 level;        /* YAM_PRESSURE_* */
    u32 seq;          /* Monotonic watermark sequence */
    u64 free_kb;
    u64 total_kb;
    u64 cgroup_usage;
    u64 cgroup_limit;
    u64 chan_node_id; /* YAM_NODE_MEMORY channel node if subscribed */
} yam_mem_pressure_t;

typedef struct {
    u64 cpu_some_us;
    u64 cpu_full_us;
    u64 mem_some_us;
    u64 mem_full_us;
    u64 io_some_us;
    u64 io_full_us;
    u32 cpu_some_avg10;  /* percent * 100 (e.g. 1250 = 12.50%) */
    u32 mem_some_avg10;
    u32 io_some_avg10;
    u32 _pad;
} yam_psi_info_t;
#endif

typedef struct {
    u32 state;
    u32 last_error;
    u32 capabilities;
    u32 missing;
    u32 progress;
    char package[32];
    char display_name[64];
    char official_url[160];
    char install_path[128];
    char message[160];
} yam_installer_status_t;

#ifndef YAM_OS_INFO_T_DEFINED
#define YAM_OS_INFO_T_DEFINED
typedef struct {
    u32 abi_version;
    u32 syscall_max;
    u32 page_size;
    u32 pointer_bits;
    u32 cpu_count;
    u32 flags;
    char os_name[32];
    char kernel_name[32];
} yam_os_info_t;
#endif

typedef struct {
    u32 abi_version;
    u32 app_type;
    u32 permissions;
    u32 flags;
    char name[32];
    char publisher[32];
    char version[16];
    char description[96];
} yam_app_manifest_t;

typedef struct {
    u64 pid;
    u32 graph_node;
    u32 app_type;
    u32 permissions;
    u32 flags;
    char task_name[24];
    char name[32];
    char publisher[32];
    char version[16];
    char description[96];
} yam_app_record_t;

#ifndef YAM_DIRENT_T_DEFINED
#define YAM_DIRENT_T_DEFINED
typedef struct {
    char name[192];
    u64 size;
    u32 is_dir;
} yam_dirent_t;
#endif

#ifndef YAM_SIGACTION_T_DEFINED
#define YAM_SIGACTION_T_DEFINED
typedef struct {
    u64 sa_handler;
    u64 sa_mask;
    u32 sa_flags;
    u32 _pad;
    u64 sa_sigaction;
    u64 sa_restorer;
} yam_sigaction_t;
#endif

#ifndef YAM_UCONTEXT_T_DEFINED
#define YAM_UCONTEXT_T_DEFINED
typedef struct {
    u64 ss_sp;
    i32 ss_flags;
    u32 _pad;
    u64 ss_size;
} yam_stack_t;

typedef struct {
    i32 si_signo;
    i32 si_errno;
    i32 si_code;
    i32 _pad;
    u64 si_pid;
    u64 si_addr;
} yam_siginfo_t;

typedef struct {
    u64 r8, r9, r10, r11, r12, r13, r14, r15;
    u64 rdi, rsi, rbp, rbx, rdx, rax, rcx, rsp;
    u64 rip, rflags, oldmask, _pad;
} yam_mcontext_t;

typedef struct {
    u64            uc_flags;
    u64            uc_link;
    yam_stack_t    uc_stack;
    yam_mcontext_t uc_mcontext;
    u64            uc_sigmask;
} yam_ucontext_t;

typedef struct {
    u64            pretcode;
    yam_siginfo_t  info;
    yam_ucontext_t uc;
} yam_sigframe_t;
#endif

#define YAM_S_IFMT  0170000
#define YAM_S_IFLNK 0120000
#define YAM_S_IFDIR 0040000
#define YAM_S_IFCHR 0020000
#define YAM_S_IFREG 0100000
#define YAM_S_IRUSR 0400
#define YAM_S_IWUSR 0200
#define YAM_S_IXUSR 0100

#ifndef YAM_POSIX_LOCK_DEFINED
#define YAM_POSIX_LOCK_DEFINED
#define YAM_O_DIRECT    0x4000u
#define YAM_F_RDLCK     0
#define YAM_F_WRLCK     1
#define YAM_F_UNLCK     2
#define YAM_F_GETLK     5
#define YAM_F_SETLK     6
#define YAM_F_SETLKW    7
#define YAM_LOCK_SH     1
#define YAM_LOCK_EX     2
#define YAM_LOCK_NB     4
#define YAM_LOCK_UN     8

typedef struct {
    i16 l_type;
    i16 l_whence;
    i32 _pad;
    i64 l_start;
    i64 l_len;
    i64 l_pid;
} yam_flock_t;

#define YAMFS_CTL_INFO           1u
#define YAMFS_CTL_SNAP_CREATE    2u
#define YAMFS_CTL_SNAP_CLONE     3u
#define YAMFS_CTL_SNAP_ROLLBACK  4u
#define YAMFS_CTL_SNAP_LIST      5u
#define YAMFS_CTL_SCRUB          6u
#define YAMFS_CTL_CORRUPT_TEST   7u
#define YAMFS_CTL_MKFS           8u
#define YAMFS_CTL_SYNC           9u

typedef struct {
    char volume[64];
    char name[64];
    char name2[64];
    u64  uarg1;
    u64  uarg2;
    u64  gen;
    u64  total_blocks;
    u64  free_blocks;
    u64  root_tree_block;
    u64  crc_errors;
    u64  lz4_saved_bytes;
    u32  snap_count;
    u32  active_sb_slot;
} yamfs_ctl_arg_t;
#endif

#ifndef YAM_STAT_T_DEFINED
#define YAM_STAT_T_DEFINED
typedef struct {
    u64 dev;
    u64 ino;
    u32 mode;
    u32 nlink;
    u32 uid;
    u32 gid;
    u64 rdev;
    i64 size;
    i64 blksize;
    i64 blocks;
    i64 atime;
    i64 mtime;
    i64 ctime;
} yam_stat_t;
#endif

#ifndef YAM_TIMESPEC_T_DEFINED
#define YAM_TIMESPEC_T_DEFINED
typedef struct {
    i64 tv_sec;
    i64 tv_nsec;
} yam_timespec_t;
#endif

#define YAM_CLOCK_REALTIME  0
#define YAM_CLOCK_MONOTONIC 1

#ifndef YAM_PHASE7_ABI_DEFINED
#define YAM_PHASE7_ABI_DEFINED

/* ---- YamRing (io_uring-style shared SQE/CQE ring) ---- */
#define YAMRING_OP_NOP       0u
#define YAMRING_OP_ACCEPT    1u
#define YAMRING_OP_RECV      2u
#define YAMRING_OP_SEND      3u
#define YAMRING_OP_READ      4u
#define YAMRING_OP_WRITE     5u
#define YAMRING_OP_SENDFILE  6u
#define YAMRING_OP_POLL_ADD  7u
#define YAMRING_OP_CLOSE     8u
#define YAMRING_OP_TIMEOUT   9u

#define YAMRING_SQE_FIXED_BUF  (1u << 0)
#define YAMRING_SQE_NONBLOCK   (1u << 1)

#define YAMRING_ENTER_GETEVENTS (1u << 0)
#define YAMRING_CTL_REG_BUFFERS 1u
#define YAMRING_CTL_STATS       2u

typedef struct {
    u8  opcode;
    u8  flags;
    u16 buf_index;
    i32 fd;
    u64 addr;
    u64 addr2;
    u32 len;
    u32 rw_flags;
    u64 user_data;
    u8  pad[16];
} yamring_sqe_t;

typedef struct {
    u64 user_data;
    i32 res;
    u32 flags;
} yamring_cqe_t;

typedef struct {
    volatile u32 sq_head;
    volatile u32 sq_tail;
    u32          sq_mask;
    u32          sq_entries;
    volatile u32 cq_head;
    volatile u32 cq_tail;
    u32          cq_mask;
    u32          cq_entries;
    u32          dropped;
    u32          flags;
    u64          total_submitted;
    u64          total_completed;
} yamring_shared_hdr_t;

typedef struct {
    u32 sq_entries;
    u32 cq_entries;
    u32 flags;
    u32 ring_pages;
    u64 ring_user_addr;
    u64 sqes_offset;
    u64 cqes_offset;
    u64 sq_size;
    u64 cq_size;
} yamring_params_t;

typedef struct {
    u64 base;
    u64 len;
} yamring_iovec_t;

/* ---- SYS_NET_CTL operations ---- */
#define YAM_NET_CTL_IF_COUNT         1u
#define YAM_NET_CTL_IF_GET           2u
#define YAM_NET_CTL_ROUTE_ADD        3u
#define YAM_NET_CTL_ROUTE_DEL        4u
#define YAM_NET_CTL_BRIDGE_CREATE    5u
#define YAM_NET_CTL_BRIDGE_ADD_PORT  6u
#define YAM_NET_CTL_VETH_PAIR        7u
#define YAM_NET_CTL_NETNS_CREATE     8u
#define YAM_NET_CTL_NETNS_ENTER      9u
#define YAM_NET_CTL_ENA_SELFTEST     10u
#define YAM_NET_CTL_GVNIC_SELFTEST   11u
#define YAM_NET_CTL_TCP_STATS        12u
#define YAM_NET_CTL_SYNCOOKIE_FORCE  13u
#define YAM_NET_CTL_RSS_HASH         14u
#define YAM_NET_CTL_NAPI_STATS       15u
#define YAM_NET_CTL_LO_PING          16u
#define YAM_NET_CTL_IF_SET_ADDR      17u

typedef struct {
    char name[24];
    char name2[24];
    u32  u1;
    u32  u2;
    u32  u3;
    u32  u4;
    u32  u5;
    u32  u6;
    u64  out1;
    u64  out2;
    u64  out3;
    u64  out4;
    u64  out5;
    u64  out6;
    u64  out7;
    u64  out8;
} yam_net_ctl_arg_t;

/* ---- SYS_YFW_CTL operations (YamFilter) ---- */
#define YFW_ACT_ALLOW      0u
#define YFW_ACT_DROP       1u
#define YFW_ACT_RATELIMIT  2u
#define YFW_ACT_MASQUERADE 3u

#define YFW_DIR_ANY        0u
#define YFW_DIR_IN         1u
#define YFW_DIR_OUT        2u
#define YFW_DIR_FWD        3u

#define YFW_CTL_ADD_RULE      1u
#define YFW_CTL_DEL_RULE      2u
#define YFW_CTL_FLUSH         3u
#define YFW_CTL_GET_STATS     4u
#define YFW_CTL_LIST_RULES    5u
#define YFW_CTL_TEST_PKT      6u
#define YFW_CTL_SET_NAT_IF    7u

typedef struct {
    u32 id;
    u8  action;
    u8  dir;
    u8  proto;     /* 0=any, 6=tcp, 17=udp, 1=icmp */
    u8  flags;
    u32 src_ip;
    u32 src_mask;
    u32 dst_ip;
    u32 dst_mask;
    u16 dst_port;
    u16 rate_pps;
    u32 burst;
    u64 hits;
    u64 drops;
} yam_yfw_rule_t;

typedef struct {
    yam_yfw_rule_t rule;
    u64 packets_inspected;
    u64 packets_dropped;
    u64 packets_ratelimited;
    u64 packets_spoof_dropped;
    u64 packets_masqueraded;
    u64 conntrack_entries;
    u32 nat_ext_ip;
    u32 rule_count;
} yam_yfw_ctl_arg_t;

#endif /* YAM_PHASE7_ABI_DEFINED */

#ifndef YAM_PHASE9_ABI_DEFINED
#define YAM_PHASE9_ABI_DEFINED

#ifndef AF_UNIX
#define AF_UNIX               1
#endif
#ifndef SCM_RIGHTS
#define SCM_RIGHTS            1
#endif

#define YAM_SHM_HUGETLB       0x01u
#define YAM_SHM_CREATE        0x02u

#define YAM_SHM_OP_GET        1u
#define YAM_SHM_OP_ATTACH     2u
#define YAM_SHM_OP_DETACH     3u
#define YAM_SHM_OP_UNLINK     4u
#define YAM_SHM_OP_STAT       5u

typedef struct {
    char  name[64];
    i32   key;
    u32   flags;
    u64   size;
    i32   shm_id;
    u32   is_huge;
    u64   page_count;
    u32   attach_count;
    u32   _pad;
    u64   phys_base;
} yam_shm_arg_t;

typedef struct {
    void *iov_base;
    usize iov_len;
} yam_iovec_t;

typedef struct {
    usize cmsg_len;
    i32   cmsg_level;
    i32   cmsg_type;
} yam_cmsghdr_t;

typedef struct {
    void        *msg_name;
    u32          msg_namelen;
    u32          _pad0;
    yam_iovec_t *msg_iov;
    usize        msg_iovlen;
    void        *msg_control;
    usize        msg_controllen;
    i32          msg_flags;
    i32          _pad1;
} yam_msghdr_t;

#endif /* YAM_PHASE9_ABI_DEFINED */

#ifndef YAM_PHASE10_ABI_DEFINED
#define YAM_PHASE10_ABI_DEFINED

#define YAM_NS_CLONE_PID      (1u << 0)
#define YAM_NS_CLONE_MNT      (1u << 1)
#define YAM_NS_CLONE_NET      (1u << 2)
#define YAM_NS_CLONE_IPC      (1u << 3)
#define YAM_NS_CLONE_UTS      (1u << 4)
#define YAM_NS_CLONE_USER     (1u << 5)

#define YAM_NS_OP_UNSHARE     1u
#define YAM_NS_OP_ENTER       2u
#define YAM_NS_OP_INFO        3u
#define YAM_NS_OP_SETHOSTNAME 4u
#define YAM_NS_OP_GETHOSTNAME 5u
#define YAM_NS_OP_CHROOT      6u

typedef struct {
    u32  flags;
    u32  ns_id;
    u32  pid_ns_id;
    u32  net_ns_id;
    u32  ipc_ns_id;
    u32  uts_ns_id;
    u32  user_ns_id;
    u32  _pad0;
    u64  vpid;
    u64  real_pid;
    u32  uid_base;
    u32  gid_base;
    u32  ipv4;
    u32  gateway;
    u8   prefix;
    u8   _pad1[3];
    char root_dir[256];
    char hostname[64];
    char net_if_name[16];
} yam_ns_arg_t;

typedef struct {
    char sysname[65];
    char nodename[65];
    char release[65];
    char version[65];
    char machine[65];
} yam_utsname_t;

#define YAM_BOOT_OP_STATUS     1u
#define YAM_BOOT_OP_STAGE      2u
#define YAM_BOOT_OP_CONFIRM    3u
#define YAM_BOOT_OP_FAIL_NEXT  4u
#define YAM_BOOT_OP_ROLLBACK   5u
#define YAM_BOOT_OP_CHECK_BOOT 6u

typedef struct {
    char active_slot;
    char try_slot;
    u8   confirmed;
    u8   health_fail;
    u32  boot_attempts;
    u32  max_attempts;
    u32  rollback_count;
    char volume[64];
    char snap_a[64];
    char snap_b[64];
    char version[32];
    char last_event[64];
} yam_boot_arg_t;

#endif /* YAM_PHASE10_ABI_DEFINED */

typedef struct syscall_frame {
    u64 r10;
    u64 r9;
    u64 r8;
    u64 rdx;
    u64 rsi;
    u64 rdi;
    u64 r15;
    u64 r14;
    u64 r13;
    u64 r12;
    u64 rbp;
    u64 rbx;
    u64 rax;
    u64 r11;      /* user RFLAGS */
    u64 rcx;      /* user RIP */
    u64 user_rsp; /* user RSP */
} syscall_frame_t;

void syscall_init(void);
void syscall_dispatch_frame(syscall_frame_t *frame);
i64  syscall_dispatch(u64 nr, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5);

#endif
