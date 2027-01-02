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
/* 20-23 retired: Wayland surface syscalls removed with the compositor */
#define SYS_LSEEK             24
#define SYS_MKDIR             25
#define SYS_UNLINK            26
#define SYS_READDIR           27
#define SYS_CHDIR             28
#define SYS_GETCWD            29

/* Privileged Driver Syscalls (OS Level) */
#define SYS_IOPORT_READ       30
#define SYS_IOPORT_WRITE      31
#define SYS_IRQ_SUBSCRIBE     32 /* Unsupported: explicitly returns -ENOSYS */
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
 * they had no userspace consumers and the "accelerator" answered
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

/* Kernel Threads & Signals */
#define SYS_THREAD_CREATE     87
#define SYS_THREAD_EXIT       88
#define SYS_SIGACTION         89
#define SYS_SIGPROCMASK       90
#define SYS_SIGRETURN         91

/* Touchscreen (unsupported: explicitly return -ENOSYS) */
#define SYS_TOUCH_CALIBRATE   56
#define SYS_TOUCH_GET_SLOTS   57
#define SYS_GESTURE_CONFIG    58

/* Non-blocking I/O */
#define SYS_SELECT            92
#define SYS_FCNTL             93
#define SYS_EXECVE            94

/* SMP / POSIX scaling */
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

/* Cloud Networking, epoll, YamRing & YamFilter */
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

/* YamGraph Capability Enforcement, Zero-Trust Auth & Audit */
#define SYS_CAP_CTL           138
#define SYS_GETUID            139
#define SYS_SETUID            140
#define SYS_AUDIT_LOG         141

/* AF_UNIX Socket Passing (SCM_RIGHTS) & HugePage SysV/POSIX SHM */
#define SYS_SOCKETPAIR        142
#define SYS_SENDMSG           143
#define SYS_RECVMSG           144
#define SYS_SHM_CTL           145

/* YamPods Namespaces, DB POSIX I/O & Atomic YamFS A/B Boot */
#define SYS_NS_CTL            146
#define SYS_PREAD64           147
#define SYS_PWRITE64          148
#define SYS_MSYNC             149
#define SYS_UNAME             150
#define SYS_BOOT_CTL          151

/* /dev/fb0 GOP/Limine framebuffer control */
#define SYS_FB_CTL            152

/* POSIX & Linux compatibility surface */
#define SYS_IOCTL             153
#define SYS_PTY_CTL           154
#define SYS_INOTIFY_CTL       155
#define SYS_PIDFD_CTL         156
#define SYS_PERSONALITY       157
#define SYS_JOB_CTL           158

/* production security (seccomp, keyring lifecycle, TPM2) */
#define SYS_SECCOMP_CTL       159
#define SYS_METRICS_CTL       166   /* /proc/metrics histograms + trace ring + arch probes */
#define SYS_KEYRING_CTL       160
#define SYS_TPM_CTL           161

/* swap/zram reclaim, bus frameworks, ACPI thermal/power, ext4 interop */
#define SYS_SWAP_CTL          162
#define SYS_BUS_CTL           163
#define SYS_ACPI_CTL          164
#define SYS_EXT4_CTL          165

/* disk installer control plane (TUI + unattended answer file) */
#define SYS_INSTALLER_CTL     168

/* YamOS — VMware guest agent control plane (bounded backdoor) */
#define SYS_GUEST_CTL         169

/* Time, VFS, and POSIX completeness syscalls */
#define SYS_CLOCK_SETTIME     170
#define SYS_STATVFS           171
#define SYS_UTIMENSAT         172
#define SYS_MKFIFO            173
#define SYS_WAITID            174
#define SYS_COPY_FILE_RANGE   175
#define SYS_SPLICE            176
#define SYS_MAX               177

#define YAM_SPLICE_F_NONBLOCK       0x02u
#define YAM_SPLICE_F_PROPAGATE_FIN  0x10u

#ifndef YAM_PHASE0_ABI_DEFINED
#define YAM_PHASE0_ABI_DEFINED
#define YAM_CLOCK_SET_STEP         0u
#define YAM_CLOCK_SET_SLEW         1u
#define YAM_CLOCK_SET_ADJTIMEX     2u
#define YAM_CLOCK_GET_ADJTIMEX     3u

typedef struct {
    u32 modes;
    u32 status;
    i64 offset_ns;
    i64 freq_ppm;
    i64 max_error_us;
    i64 est_error_us;
    u32 stratum;
    u32 leap_indicator;
    i64 drift_alert_ppm;
    u32 synced;
    u32 _pad;
    u64 drift_alerts;
} yam_timex_t;

typedef struct {
    u64 f_bsize;
    u64 f_frsize;
    u64 f_blocks;
    u64 f_bfree;
    u64 f_bavail;
    u64 f_files;
    u64 f_ffree;
    u64 f_favail;
    u64 f_fsid;
    u64 f_flag;
    u64 f_namemax;
    u64 _reserved[6];
} yam_statvfs_t;

#define YAM_P_ALL          0
#define YAM_P_PID          1
#define YAM_P_PGID         2
#define YAM_WNOHANG        1u
#define YAM_WEXITED        4u
#define YAM_WNOWAIT        0x01000000u
#define YAM_CLD_EXITED     1
#define YAM_CLD_KILLED     2

typedef struct {
    i32 si_signo;
    i32 si_errno;
    i32 si_code;
    i32 _pad0;
    i64 si_pid;
    u32 si_uid;
    i32 si_status;
    u64 _pad[4];
} yam_waitid_info_t;

#define YAM_AT_FDCWD       (-100)
#define YAM_UTIME_NOW      ((i64)0x3fffffffL)
#define YAM_UTIME_OMIT     ((i64)0x3ffffffeL)
#ifndef YAM_S_IFIFO
#define YAM_S_IFIFO        0010000u
#endif
#endif

#ifndef YAM_INSTALLER_CTL_ABI_DEFINED
#define YAM_INSTALLER_CTL_ABI_DEFINED
#define YAM_INSTALLER_OP_DISKS        1u
#define YAM_INSTALLER_OP_BLK_READ     2u
#define YAM_INSTALLER_OP_BLK_WRITE    3u
#define YAM_INSTALLER_OP_BLK_FLUSH    4u
#define YAM_INSTALLER_OP_FAT32_MKFS   5u
#define YAM_INSTALLER_OP_YAMFS_MKFS   6u
#define YAM_INSTALLER_OP_UNMOUNT      7u
#define YAM_INSTALLER_OP_SET_ACCOUNT  8u
#define YAM_INSTALLER_OP_TTY_GETC     9u
#define YAM_INSTALLER_OP_READ_SECRET  10u  /* root-only: read /etc/yamos/{shadow,passwd} for target */
#define YAM_INSTALLER_OP_SYSINFO      11u
#define YAM_INSTALLER_OP_SET_SSHKEY   12u
#define YAM_INSTALLER_OP_REBOOT       13u
#define YAM_INSTALLER_OP_POWEROFF     14u

#define YAM_INSTALLER_MAX_IO_BYTES    65536u

typedef struct {
    char name[32];
    u64  sectors;
    u32  sector_size;
    u32  writable;
    u32  kind;
    u32  _pad;
} yam_installer_disk_t;

typedef struct {
    u64  ram_total_bytes;
    u64  ram_free_bytes;
    u32  cpu_count;
    u32  zram_mib;
    u32  firmware_uefi;     /* 1 = UEFI, 0 = Legacy BIOS */
    u32  net_link_up;
    u32  net_ip_host;       /* host byte order IPv4 */
    u32  net_prefix;
    u8   net_mac[6];
    u8   _pad0[2];
    char net_name[32];
    char cpu_brand[64];
    char os_version[32];
} yam_installer_sysinfo_t;

typedef struct {
    char dev[32];
    char name[64];    /* mount point / user */
    char name2[64];   /* passphrase / password */
    u64  lba;
    u64  count;
    u64  out1;
    u64  out2;
    u64  out3;
    u64  out4;
    u32  index;
    u32  flags;       /* YAMFS_MKFS: bit0 = ChaCha20-Poly1305 volume encryption */
    char outstr[128];
} yam_installer_ctl_arg_t;
#endif

/* ---- ABI ---- */
#ifndef YAM_TERMIOS_DEFINED
#define YAM_TERMIOS_DEFINED
#define YAM_NCCS              19
#define YAM_VINTR             0
#define YAM_VQUIT             1
#define YAM_VERASE            2
#define YAM_VKILL             3
#define YAM_VEOF              4
#define YAM_VTIME             5
#define YAM_VMIN              6
#define YAM_VSWTC             7
#define YAM_VSTART            8
#define YAM_VSTOP             9
#define YAM_VSUSP             10
#define YAM_VEOL              11
#define YAM_VREPRINT          12
#define YAM_VDISCARD          13
#define YAM_VWERASE           14
#define YAM_VLNEXT            15
#define YAM_VEOL2             16

#define YAM_IGNBRK            0x0001u
#define YAM_BRKINT            0x0002u
#define YAM_IGNPAR            0x0004u
#define YAM_PARMRK            0x0008u
#define YAM_INPCK             0x0010u
#define YAM_ISTRIP            0x0020u
#define YAM_INLCR             0x0040u
#define YAM_IGNCR             0x0080u
#define YAM_ICRNL             0x0100u
#define YAM_IXON              0x0400u
#define YAM_IXANY             0x0800u
#define YAM_IXOFF             0x1000u

#define YAM_OPOST             0x0001u
#define YAM_ONLCR             0x0004u
#define YAM_OCRNL             0x0008u
#define YAM_ONOCR             0x0010u
#define YAM_ONLRET            0x0020u

#define YAM_CSIZE             0x0030u
#define YAM_CS5               0x0000u
#define YAM_CS6               0x0010u
#define YAM_CS7               0x0020u
#define YAM_CS8               0x0030u
#define YAM_CSTOPB            0x0040u
#define YAM_CREAD             0x0080u
#define YAM_PARENB            0x0100u
#define YAM_PARODD            0x0200u
#define YAM_HUPCL             0x0400u
#define YAM_CLOCAL            0x0800u
#define YAM_B38400            0x000Fu

#define YAM_ISIG              0x0001u
#define YAM_ICANON            0x0002u
#define YAM_ECHO              0x0008u
#define YAM_ECHOE             0x0010u
#define YAM_ECHOK             0x0020u
#define YAM_ECHONL            0x0040u
#define YAM_NOFLSH            0x0080u
#define YAM_TOSTOP            0x0100u
#define YAM_ECHOCTL           0x0200u
#define YAM_ECHOPRT           0x0400u
#define YAM_ECHOKE            0x0800u
#define YAM_FLUSHO            0x1000u
#define YAM_PENDIN            0x2000u
#define YAM_IEXTEN            0x8000u

typedef struct {
    u32 c_iflag;
    u32 c_oflag;
    u32 c_cflag;
    u32 c_lflag;
    u8  c_line;
    u8  c_cc[YAM_NCCS];
    u8  _pad[2];
    u32 c_ispeed;
    u32 c_ospeed;
} yam_termios_t;

typedef struct {
    u16 ws_row;
    u16 ws_col;
    u16 ws_xpixel;
    u16 ws_ypixel;
} yam_winsize_t;

#define YAM_TCGETS            0x5401UL
#define YAM_TCSETS            0x5402UL
#define YAM_TCSETSW           0x5403UL
#define YAM_TCSETSF           0x5404UL
#define YAM_TIOCSCTTY         0x540EUL
#define YAM_TIOCGPGRP         0x540FUL
#define YAM_TIOCSPGRP         0x5410UL
#define YAM_TIOCGWINSZ        0x5413UL
#define YAM_TIOCSWINSZ        0x5414UL
#define YAM_FIONREAD          0x541BUL
#define YAM_TIOCNOTTY         0x5422UL
#define YAM_FIONBIO           0x5421UL
#define YAM_FIOCLEX           0x5451UL
#define YAM_FIONCLEX          0x5450UL
#endif

#ifndef YAM_PTY_CTL_DEFINED
#define YAM_PTY_CTL_DEFINED
#define YAM_PTY_OPEN_MASTER   1u
#define YAM_PTY_OPEN_SLAVE    2u
#define YAM_PTY_GRANT         3u
#define YAM_PTY_UNLOCK        4u
#define YAM_PTY_PTSNAME       5u
#define YAM_PTY_IS_MASTER     6u
#define YAM_PTY_IS_SLAVE      7u
#define YAM_PTY_MAX           16u
#endif

#ifndef YAM_INOTIFY_ABI_DEFINED
#define YAM_INOTIFY_ABI_DEFINED
#define YAM_IN_ACCESS         0x00000001u
#define YAM_IN_MODIFY         0x00000002u
#define YAM_IN_ATTRIB         0x00000004u
#define YAM_IN_CLOSE_WRITE    0x00000008u
#define YAM_IN_CLOSE_NOWRITE  0x00000010u
#define YAM_IN_OPEN           0x00000020u
#define YAM_IN_MOVED_FROM     0x00000040u
#define YAM_IN_MOVED_TO       0x00000080u
#define YAM_IN_CREATE         0x00000100u
#define YAM_IN_DELETE         0x00000200u
#define YAM_IN_DELETE_SELF    0x00000400u
#define YAM_IN_MOVE_SELF      0x00000800u
#define YAM_IN_UNMOUNT        0x00002000u
#define YAM_IN_Q_OVERFLOW     0x00004000u
#define YAM_IN_IGNORED        0x00008000u
#define YAM_IN_ONLYDIR        0x01000000u
#define YAM_IN_DONT_FOLLOW    0x02000000u
#define YAM_IN_EXCL_UNLINK    0x04000000u
#define YAM_IN_MASK_ADD       0x20000000u
#define YAM_IN_ISDIR          0x40000000u
#define YAM_IN_ONESHOT        0x80000000u
#define YAM_IN_ALL_EVENTS     0x00000FFFu
#define YAM_IN_NONBLOCK       0x00000800u
#define YAM_IN_CLOEXEC        0x00080000u

#define YAM_INOTIFY_CTL_INIT       1u
#define YAM_INOTIFY_CTL_ADD_WATCH  2u
#define YAM_INOTIFY_CTL_RM_WATCH   3u

typedef struct {
    i32 wd;
    u32 mask;
    u32 cookie;
    u32 len;
} yam_inotify_event_t;
#endif

#ifndef YAM_PIDFD_ABI_DEFINED
#define YAM_PIDFD_ABI_DEFINED
#define YAM_PIDFD_CTL_OPEN        1u
#define YAM_PIDFD_CTL_SEND_SIGNAL 2u
#define YAM_PIDFD_CTL_GETPID      3u
#define YAM_PIDFD_NONBLOCK        0x00000800u
#define YAM_PIDFD_CLOEXEC         0x00080000u
#endif

#ifndef YAM_JOB_CTL_DEFINED
#define YAM_JOB_CTL_DEFINED
#define YAM_JOB_SETPGID       1u
#define YAM_JOB_GETPGRP       2u
#define YAM_JOB_SETSID        3u
#define YAM_JOB_GETSID        4u
#define YAM_JOB_SETPGID_TASK  5u
#endif

#ifndef YAM_PERSONALITY_DEFINED
#define YAM_PERSONALITY_DEFINED
#define YAM_PERSONA_NATIVE    0u
#define YAM_PERSONA_LINUX     0x0008u
#define YAM_PERSONA_MASK      0x0008u
#define YAM_PERSONALITY_GET   0u
#define YAM_PERSONALITY_SET   1u
#endif

#define YAM_CAP_OP_QUERY      0u
#define YAM_CAP_OP_DROP       1u
#define YAM_CAP_OP_DELEGATE   2u
#define YAM_CAP_OP_REVOKE     3u
#define YAM_CAP_OP_LIST       4u
#define YAM_CAP_OP_GET_EDGE   5u
/* YamGraph MAC control plane (BLP/Biba + signed policy bundles) */
#define YAM_CAP_OP_MAC_STATUS      10u
#define YAM_CAP_OP_MAC_SET_MODE    11u
#define YAM_CAP_OP_MAC_SET_TASK    12u
#define YAM_CAP_OP_MAC_SET_OBJ     13u
#define YAM_CAP_OP_MAC_LOAD_BUNDLE 14u
#define YAM_CAP_OP_MAC_SELFTEST    15u
#define YAM_AUDIT_OP_CHECKPOINT    5u
#define YAM_AUDIT_OP_STATS         6u
#define YAM_AUDIT_OP_WORM_SEAL     7u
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
#define YAM_PRESSURE_OP_FAIL_INJECT 5u
#define YAM_PRESSURE_OP_FAIL_STATS  6u
#endif

#ifndef YAM_FAIL_INJECT_STATS_T_DEFINED
#define YAM_FAIL_INJECT_STATS_T_DEFINED
typedef struct {
    u64 fired;
    u32 remaining;
    u32 reserved;
} yam_fail_inject_stats_t;
#endif

#define YAM_JIT_CAP_QUERY     0
#define YAM_JIT_CAP_GRANT     1
#define YAM_JIT_CAP_REVOKE    2
#define YAM_JIT_CAP_LOCK_DENY 3

#define YAM_KEYRING_FLAG_PINNED 1u

#define YAM_RLIMIT_DATA       2
#define YAM_RLIMIT_NPROC      6
#define YAM_RLIMIT_NOFILE     7
#define YAM_RLIMIT_AS         9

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
#define FUTEX_WAKE_OP          5
#define FUTEX_WAIT_BITSET      9
#define FUTEX_WAKE_BITSET      10
#define FUTEX_PRIVATE_FLAG     128
#define FUTEX_CLOCK_REALTIME   256
#define FUTEX_WAKE_PRIVATE     (FUTEX_WAKE | FUTEX_PRIVATE_FLAG)
#define FUTEX_WAIT_PRIVATE     (FUTEX_WAIT | FUTEX_PRIVATE_FLAG)
#define FUTEX_BITSET_MATCH_ANY 0xFFFFFFFFU
#define FUTEX_OWNER_DIED       0x40000000U
#define FUTEX_TID_MASK         0x3FFFFFFFU

/* FUTEX_WAKE_OP encoded op (val3): [op:4][cmp:4][oparg:12][cmparg:12] */
#define FUTEX_OP_SET           0
#define FUTEX_OP_ADD           1
#define FUTEX_OP_OR            2
#define FUTEX_OP_ANDN          3
#define FUTEX_OP_XOR           4
#define FUTEX_OP_OPARG_SHIFT   8
#define FUTEX_OP_CMP_EQ        0
#define FUTEX_OP_CMP_NE        1
#define FUTEX_OP_CMP_LT        2
#define FUTEX_OP_CMP_LE        3
#define FUTEX_OP_CMP_GT        4
#define FUTEX_OP_CMP_GE        5
#define FUTEX_OP(op, oparg, cmp, cmparg) \
    ((((u32)(op) & 0xFu) << 28) | (((u32)(cmp) & 0xFu) << 24) | \
     (((u32)(oparg) & 0xFFFu) << 12) | ((u32)(cmparg) & 0xFFFu))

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
#define YAM_S_ISUID 04000
#define YAM_S_ISGID 02000
#define YAM_S_IRUSR 0400
#define YAM_S_IWUSR 0200
#define YAM_S_IXUSR 0100
#define YAM_S_IRGRP 0040
#define YAM_S_IWGRP 0020
#define YAM_S_IXGRP 0010
#define YAM_S_IROTH 0004
#define YAM_S_IWOTH 0002
#define YAM_S_IXOTH 0001

#ifndef YAM_POSIX_LOCK_DEFINED
#define YAM_POSIX_LOCK_DEFINED
#define YAM_O_NOFOLLOW  0x1000u
#define YAM_O_DIRECTORY 0x2000u
#define YAM_O_DIRECT    0x4000u
#define YAM_O_CLOEXEC   0x8000u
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
#define YAMFS_CTL_FUZZ_PARSE     10u
/* multi-device YamFS pools (mirror / RAID-Z1), scrub & hot rebuild */
#define YAMFS_CTL_POOL_FORMAT    11u
#define YAMFS_CTL_POOL_MOUNT     12u
#define YAMFS_CTL_POOL_SCRUB     13u
#define YAMFS_CTL_POOL_REBUILD   14u
#define YAMFS_CTL_POOL_INFO      15u
#define YAMFS_CTL_POOL_OFFLINE     16u
/* enterprise RAID-Z2/Z3/RAID-10, bit-rot inject, hot-spare, quotas,
 * online fsck, WORM snapshot locks, and block PR fencing.
 * ABI rule: keep YAMFS_CTL_POOL_MAX_DEVS=4u so sizeof(yamfs_ctl_arg_t) is
 * unchanged for prebuilt Spid3r ELFs; members 4..7 pass via `extra` (128 B). */
#define YAMFS_CTL_POOL_CORRUPT_RAW 17u
#define YAMFS_CTL_POOL_SPARE       18u
#define YAMFS_CTL_QUOTA_SET        19u
#define YAMFS_CTL_QUOTA_GET        20u
#define YAMFS_CTL_FSCK             21u
#define YAMFS_CTL_SNAP_WORM        22u
#define YAMFS_CTL_FENCE_RESERVE    23u
#define YAMFS_CTL_POOL_MAX_DEVS    4u
#define YAMFS_POOL_MODE_MIRROR     1u
#define YAMFS_POOL_MODE_RAIDZ      2u
#define YAMFS_POOL_MODE_RAIDZ2     3u
#define YAMFS_POOL_MODE_RAIDZ3     4u
#define YAMFS_POOL_MODE_RAID10     5u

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
    u32  pool_mode;
    u32  pool_members;
    u32  pool_online;
    u32  _pool_pad;
    u64  pool_degraded_reads;
    u64  pool_repairs;
    u64  pool_errors;
    char pool_dev[YAMFS_CTL_POOL_MAX_DEVS][32];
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
#define YAMRING_OP_FSYNC     10u

#define YAMRING_SQE_FIXED_BUF  (1u << 0)
#define YAMRING_SQE_NONBLOCK   (1u << 1)
#define YAMRING_SQE_OFFSET     (1u << 2)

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
#define YAM_NET_CTL_FUZZ_PARSER      18u
#define YAM_NET_CTL_TCP_CC           19u   /* pluggable CC / BBRv2 */
#define YAM_NET_CTL_VLAN_CREATE      20u   /* 802.1Q VLAN sub-iface */
#define YAM_NET_CTL_VLAN_DEL         21u
#define YAM_NET_CTL_VLAN_SELFTEST    22u
#define YAM_NET_CTL_VLAN_STATS       23u
#define YAM_NET_CTL_VLAN_LIST        24u
#define YAM_NET_CTL_IPV6_ADDR_ADD    25u   /* IPv6 control plane */
#define YAM_NET_CTL_IPV6_ADDR_GET    26u
#define YAM_NET_CTL_IPV6_PING        27u
#define YAM_NET_CTL_IPV6_SELFTEST    28u
#define YAM_NET_CTL_IPV6_NDP_COUNT   29u
#define YAM_NET_CTL_IPV6_ROUTE_ADD   30u
#define YAM_NET_CTL_IPV6_DHCP_START  31u
#define YAM_NET_CTL_WG_CONFIG        32u   /* WireGuard wg0 */
#define YAM_NET_CTL_WG_ADD_PEER      33u
#define YAM_NET_CTL_WG_HANDSHAKE     34u
#define YAM_NET_CTL_WG_SELFTEST      35u
#define YAM_NET_CTL_WG_STATS         36u
#define YAM_NET_CTL_WG_DEL_PEER       39u
#define YAM_NET_CTL_WG_DISABLE        40u
#define YAM_NET_CTL_WG_PEER_STATUS    41u
#define YAM_NET_CTL_WG_LOOPBACK_TEST 42u
#define YAM_NET_CTL_DNS_RESOLVE      43u
#define YAM_NET_CTL_FEATURE_GET      44u
#define YAM_NET_CTL_DATAPATH_STATS   45u   /* mbuf/RPS/GSO/GRO/jumbo */
#define YAM_NET_CTL_VRF_CREATE       46u
#define YAM_NET_CTL_IF_SET_VRF       47u
#define YAM_NET_CTL_BOND_CREATE      48u
#define YAM_NET_CTL_BOND_ADD_SLAVE   49u
#define YAM_NET_CTL_BOND_SET_LINK    50u
#define YAM_NET_CTL_QINQ_CREATE      51u
#define YAM_NET_CTL_PBR_ADD          52u
#define YAM_NET_CTL_ECMP_ADD         53u
#define YAM_NET_CTL_FABRIC_SELFTEST  54u
#define YAM_NET_CTL_WG_REKEY         55u
#define YAM_NET_CTL_WG_PQC_TEST      56u
#define YAM_WG_FLAG_OUTBOUND_ONLY     0x1u
#define YAM_NET_CTL_HCL_COUNT        37u   /* NIC HCL catalog */
#define YAM_NET_CTL_HCL_GET          38u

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
    char outstr[48];   /* textual result (e.g. IPv6 address) */
    u8   addr[16];     /* binary address result (IPv6) */
    /* WireGuard control plane */
    u8   wg_privkey[32];
    u8   wg_peer[32];
    u8   wg_psk[32];
    u32  wg_allowed_ip;
    u32  wg_allowed_mask;
    u32  wg_endpoint_ip;
    u16  wg_endpoint_port;
    u16  wg_flags;
} yam_net_ctl_arg_t;

/* SYS_METRICS_CTL operations */
#define YAM_METRICS_CTL_SELFTEST 0u
#define YAM_METRICS_CTL_RESET    1u
#define YAM_METRICS_CTL_TRACE    2u
#define YAM_METRICS_CTL_INFO     3u
#define YAM_METRICS_CTL_LA57     4u
#define YAM_METRICS_CTL_NUMA     5u
typedef struct {
    u32 op;
    u32 kind;
    u32 arg;
    u32 reserved;
    u64 value;
    u64 out1;
    u64 out2;
    u64 out3;
    u64 out4;
    u64 out5;
    u64 out6;
} yam_metrics_ctl_arg_t;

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
#define YFW_CTL_TEST_PKT          6u
#define YFW_CTL_SET_NAT_IF        7u
#define YFW_CTL_BEGIN_TX          8u
#define YFW_CTL_COMMIT_TX         9u
#define YFW_CTL_CONFIRM_TX        10u
#define YFW_CTL_ROLLBACK_TX       11u
#define YFW_CTL_TRIE_ADD          12u
#define YFW_CTL_SCRUB_CONFIG      13u
#define YFW_CTL_CT_SYNC_TEST      14u
#define YFW_CTL_CARRIER_SELFTEST  15u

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
    /* VLAN + IPv6 matching (appended; Spid3r engine offsets 0..47 unchanged) */
    u16 vlan_id;        /* 0xFFFF = any, 0 = untagged, 1..4094 = 802.1Q VID */
    u16 reserved0;
    u8  family;         /* 0 = any/IPv4, 4 = IPv4, 6 = IPv6 */
    u8  src_v6_prefix;  /* 0..128 */
    u8  dst_v6_prefix;  /* 0..128 */
    u8  reserved1;
    u8  src_v6[16];
    u8  dst_v6[16];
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

/* /dev/fb0 framebuffer control ABI */
#ifndef YAM_PHASE4_FB_DEFINED
#define YAM_PHASE4_FB_DEFINED
#define YAM_FB_OP_QUERY       1u
#define YAM_FBIO_QUERY        0x59464251ul
typedef struct {
    u64 width;
    u64 height;
    u64 pitch;      /* bytes per scanline */
    u32 bpp;
    u32 reserved;
    u64 size;       /* total framebuffer byte size (pitch * height) */
} yam_fb_info_t;
#endif


#ifndef YAM_PHASE7_SEC_ABI_DEFINED
#define YAM_PHASE7_SEC_ABI_DEFINED

/* ---- seccomp-lite syscall sandbox (SYS_SECCOMP_CTL) ---- */
#define YAM_SECCOMP_ACT_ALLOW 0u
#define YAM_SECCOMP_ACT_ERRNO 1u
#define YAM_SECCOMP_ACT_KILL  2u
#define YAM_SECCOMP_ACT_AUDIT 3u

#define YAM_SECCOMP_OP_SET           1u
#define YAM_SECCOMP_OP_GET           2u
#define YAM_SECCOMP_OP_APPLY_PROFILE 3u
#define YAM_SECCOMP_OP_SEAL          4u
#define YAM_SECCOMP_OP_NO_NEW_PRIVS  5u
#define YAM_SECCOMP_OP_STATS         6u

#define YAM_SECCOMP_FLAG_NNP   1u
#define YAM_SECCOMP_FLAG_SEAL  2u

#define YAM_SECCOMP_NR_MAX     256
#define YAM_SECCOMP_MAX_RULES  16

#define YAM_SECCOMP_PROFILE_NONE       0u
#define YAM_SECCOMP_PROFILE_STRICT     1u
#define YAM_SECCOMP_PROFILE_AUTHD      2u
#define YAM_SECCOMP_PROFILE_YAMSSH     3u
#define YAM_SECCOMP_PROFILE_YAMWEB     4u
#define YAM_SECCOMP_PROFILE_MTLS_ADMIN 5u
/* (YamOS 1.1): profiles for the three new least-privilege daemons. */
#define YAM_SECCOMP_PROFILE_GUEST      6u
#define YAM_SECCOMP_PROFILE_UPDATER    7u
#define YAM_SECCOMP_PROFILE_TUNNEL     8u
#define YAM_SECCOMP_PROFILE_ORCHESTRATOR 9u
#define YAM_SECCOMP_PROFILE_NTPD         10u
#define YAM_SECCOMP_PROFILE_MAILPROXY    11u

typedef struct {
    u32 nr;
    u32 action;
    i32 err;
    u32 _pad;
} yam_seccomp_rule_t;

typedef struct {
    u32 active;
    u32 sealed;
    u32 default_act;
    u32 no_new_privs;
    u32 rule_count;
    u32 generation;
    u32 profile;
    u32 _pad;
    u64 allowed;
    u64 denied;
    u64 killed;
    u64 audited;
} yam_seccomp_info_t;

/* ---- t2/t4: keyring lifecycle & volume keys (SYS_KEYRING_CTL) ---- */
#define YAM_KEYRING_CTL_VERIFY_ID   1u
#define YAM_KEYRING_CTL_ADD_KEY     2u
#define YAM_KEYRING_CTL_ROTATE      3u
#define YAM_KEYRING_CTL_REVOKE      4u
#define YAM_KEYRING_CTL_LIST        5u
#define YAM_KEYRING_CTL_COUNT       6u
#define YAM_KEYRING_CTL_VOL_SET     7u
#define YAM_KEYRING_CTL_VOL_GET     8u
#define YAM_KEYRING_CTL_VOL_ZEROIZE 9u
#define YAM_KEYRING_CTL_VOL_STATUS  10u
#define YAM_KEYRING_CTL_GENERATION  11u
#define YAM_KEYRING_CTL_PQC_SELFTEST 12u
#define YAM_KEYRING_CTL_DUAL_VERIFY  13u

#define YAM_KEYRING_KEYNAME_MAX     24

typedef struct {
    u32 id;
    char name[YAM_KEYRING_KEYNAME_MAX];
    u8  pubkey[32];
    u32 generation;
    u32 active;
    u32 revoked;
    u32 builtin;
    u32 _pad;
} yam_keyring_key_desc_t;

/* ---- TPM 2.0 measured boot & attestation (SYS_TPM_CTL) ---- */
#define YAM_TPM_CTL_STATUS        1u
#define YAM_TPM_CTL_PCR_READ      2u
#define YAM_TPM_CTL_QUOTE         3u
#define YAM_TPM_CTL_EVENT_LOG     4u
#define YAM_TPM_CTL_ATTEST_VERIFY 5u
#define YAM_TPM_CTL_SELFTEST      6u
#define YAM_TPM_CTL_EK_INFO       7u
#define YAM_TPM_CTL_PCR_SEAL      8u
#define YAM_TPM_CTL_PCR_UNSEAL    9u

#define YAM_TPM_MAX_PCRS          24
#define YAM_TPM_EVENT_MAX         32
#define YAM_TPM_QUOTE_NONCE_BYTES 32

typedef struct {
    u32 present;
    u32 version;      /* 0 = none, 2 = TPM 2.0 */
    u32 iface;        /* 1 = CRB, 0 = TIS */
    u32 pcr_count;
    u32 event_count;
    u32 measured;
    u64 base_addr;
} yam_tpm_status_t;

typedef struct {
    u32 index;
    u32 _pad;
    u8  digest[32];
} yam_tpm_pcr_t;

typedef struct {
    u8  kind;          /* 1 = kernel, 2 = boot manifest, 3 = cmdline */
    u8  _pad[3];
    u32 pcr;
    u32 data_len;
    u8  digest[32];
} yam_tpm_event_t;

typedef struct {
    u32 pcr_index;
    u32 _pad;
    u8  nonce[YAM_TPM_QUOTE_NONCE_BYTES];
    u8  pcr_digest[32];
    u8  signature[64];
    u8  pubkey[32];
} yam_tpm_quote_t;

#endif /* YAM_PHASE7_SEC_ABI_DEFINED */

/* ---- ABI: swap/zram, low-speed buses, ACPI power/thermal, ext4 ---- */
#ifndef YAM_PHASE8_STORAGE_ABI_DEFINED
#define YAM_PHASE8_STORAGE_ABI_DEFINED

#define YAM_SWAP_CTL_INFO          1u
#define YAM_SWAP_CTL_ENABLE_DISK   2u
#define YAM_SWAP_CTL_DISABLE_DISK  3u
#define YAM_SWAP_CTL_RECLAIM       4u
#define YAM_SWAP_CTL_SELFTEST      5u

typedef struct {
    u64 zram_slots_total;
    u64 zram_slots_used;
    u64 disk_slots_total;
    u64 disk_slots_used;
    u64 swap_out_pages;
    u64 swap_in_pages;
    u64 swap_out_failures;
    u64 swap_in_failures;
    u64 bytes_out;
    u64 bytes_in;
    u64 oom_avoided;
    u64 fork_shared_entries;
    u64 zram_pages_stored;
    u64 zram_pages_loaded;
    u64 zram_bytes_in;
    u64 zram_bytes_stored;
    u64 zram_compressions;
    u64 zram_raw_fallbacks;
    u64 zram_decompress_errors;
    u64 vmm_swap_out;
    u64 vmm_swap_in;
    u64 mglru_aged;
    u64 mglru_evictions;
    u64 mglru_gen_pages[4];
    u64 pagecache_cached;
    u64 pagecache_hits;
    u64 pagecache_misses;
    u64 pagecache_evictions;
    u64 pagecache_hit_permille;
    u64 pagecache_frag_pct;
} yam_swap_info_t;

#define YAM_BUS_I2C                0u
#define YAM_BUS_SPI                1u
#define YAM_BUS_GPIO               2u
#define YAM_BUS_CTL_INFO           1u
#define YAM_BUS_CTL_I2C_XFER       2u
#define YAM_BUS_CTL_SPI_XFER       3u
#define YAM_BUS_CTL_GPIO_GET       4u
#define YAM_BUS_CTL_GPIO_SET       5u
#define YAM_BUS_CTL_SELFTEST       6u
/* AHCI/xHCI hotplug scan + storage/HID telemetry */
#define YAM_BUS_CTL_HOTPLUG_POLL   7u
#define YAM_BUS_CTL_STORAGE_INFO   8u
#define YAM_BUS_CTL_RAS_INFO       9u
#define YAM_BUS_CTL_RAS_INJECT     10u
#define YAM_BUS_CTL_WDT_CTL        11u

/* Capability-gated /dev/i2c0, /dev/spi0, /dev/gpio0, /dev/acpi ioctl commands */
#define YAM_BUSIO_INFO             0x4201u
#define YAM_BUSIO_I2C_XFER         0x4202u
#define YAM_BUSIO_SPI_XFER         0x4203u
#define YAM_BUSIO_GPIO_GET         0x4204u
#define YAM_BUSIO_GPIO_SET         0x4205u
#define YAM_ACPIIO_INFO            0x4301u
#define YAM_ACPIIO_THERMAL         0x4302u
#define YAM_ACPIIO_BATTERY         0x4303u
#define YAM_ACPIIO_POWER_BUTTON    0x4304u

typedef struct {
    u32 kind;       /* YAM_BUS_* */
    u32 index;      /* controller index */
    u32 addr;       /* I2C 7-bit address / SPI device / GPIO pin */
    u32 flags;      /* I2C: 1=read, 0=write; SPI: mode bits */
    u32 len;
    u32 rc;
    u64 value;
    u8  data[64];
} yam_bus_arg_t;

typedef struct {
    u32 kind;       /* YAM_BUS_I2C/SPI/GPIO */
    u32 index;
    u32 present;
    u32 caps;
    u32 base_addr;
    u32 irq;
    char name[32];
} yam_bus_info_t;

typedef struct {
    u32 ahci_ctrls;
    u32 ahci_ports;
    u32 ahci_devices;
    u32 ahci_online;
    u64 ahci_io_count;
    u64 ahci_errors;
    u64 ahci_hotplug_events;
    u32 xhci_ctrls;
    u32 xhci_ports;
    u32 xhci_devices;
    u32 xhci_online;
    u32 xhci_hid;
    u32 xhci_msc;
    u32 _pad;
    u64 xhci_io_count;
    u64 xhci_errors;
    u64 xhci_hotplug_events;
} yam_storage_info_t;

#define YAM_ACPI_CTL_INFO          1u
#define YAM_ACPI_CTL_THERMAL       2u
#define YAM_ACPI_CTL_BATTERY       3u
#define YAM_ACPI_CTL_POWER_BUTTON  4u
#define YAM_ACPI_CTL_AML_SELFTEST  5u

#define YAM_ACPI_MAX_THERMAL       8u
#define YAM_ACPI_MAX_BATTERY       4u

typedef struct {
    u32 thermal_count;
    u32 battery_count;
    u32 power_button_pending;
    u32 power_events;
    u32 has_fadt;
    u32 has_ec;
    u32 aml_tables;
    u32 aml_ops;
    u32 power_button_gpe;
    u32 _pad;
    u64 pm1a_evt_blk;
    u64 aml_steps_max;
} yam_acpi_info_t;

typedef struct {
    u32 index;
    u32 kind;          /* 1 = thermal zone, 2 = battery */
    u32 state;         /* battery: 0 unknown, 1 charging, 2 discharging, 3 full */
    u32 present;
    i32 temp_mc;       /* millidegrees C */
    i32 critical_mc;
    u32 rate_mw;
    u32 capacity_mah;
    u32 voltage_mv;
    u32 percent;
    char name[16];
} yam_acpi_sensor_t;

#define YAM_EXT4_CTL_MOUNT         1u
#define YAM_EXT4_CTL_INFO          2u
#define YAM_EXT4_CTL_SYNC          3u
#define YAM_EXT4_CTL_UMOUNT        4u
#define YAM_EXT4_CTL_STATFS        5u

typedef struct {
    char volume[64];     /* block device name or mount point */
    char name[64];       /* mount point for MOUNT/UMOUNT */
    u64  uarg1;          /* MOUNT: 1 = read-write, 0 = read-only */
    u64  uarg2;
    u64  blocks;
    u64  free_blocks;
    u64  inodes;
    u64  free_inodes;
    u64  files;
    u64  dirs;
    u64  bytes_written;
    u64  bytes_read;
    u64  journal_txns;
    u64  journal_replays;
    u64  extents_read;
    u64  xattrs_read;
    u32  block_size;
    u32  rw;
    u32  journal_present;
    u32  state;
} yam_ext4_ctl_arg_t;

#endif /* YAM_PHASE8_STORAGE_ABI_DEFINED */

/* ---- SYS_GUEST_CTL operations (YamOS — VMware guest agent) ----
 * Bounded backdoor surface for yamguestd: probe, guestinfo get/set, host
 * time, host power request and clean power actions. No arbitrary command
 * execution, no arbitrary port I/O, no network. */
#define YAM_GUEST_OP_PROBE       1u  /* returns backdoor version or -ENODEV */
#define YAM_GUEST_OP_INFO_GET    2u  /* arg.key -> arg.value */
#define YAM_GUEST_OP_INFO_SET    3u  /* arg.key + arg.value (kernel allow-list) */
#define YAM_GUEST_OP_HOST_TIME   4u  /* arg.aux=sec, arg.result=usec */
#define YAM_GUEST_OP_HOST_REQ    5u  /* bitmask: 1=shutdown, 2=reboot (ACPI) */
#define YAM_GUEST_OP_POWER       6u  /* arg.aux: 1=shutdown, 2=reboot */
#define YAM_GUEST_OP_CLOCK_SET   7u  /* arg.aux = epoch seconds */
#define YAM_GUEST_OP_MOCK        8u  /* test harness; needs root + PROC write */

#define YAM_GUEST_POWER_SHUTDOWN 1u
#define YAM_GUEST_POWER_REBOOT   2u

#define YAM_GUEST_MOCK_ENABLE    1u  /* arg.aux=1, arg.result=1 enable / 0 disable */
#define YAM_GUEST_MOCK_RESET     2u
#define YAM_GUEST_MOCK_SET_INFO  3u  /* arg.key + arg.value (host-provided) */
#define YAM_GUEST_MOCK_SET_TIME  4u  /* arg.result = epoch seconds */
#define YAM_GUEST_MOCK_DUMP      5u  /* arg.value <- "key=value\n" lines */

#define YAM_GUEST_KEY_MAX        48u
#define YAM_GUEST_VAL_MAX        512u

#ifndef YAM_GUEST_ARG_T_DEFINED
#define YAM_GUEST_ARG_T_DEFINED
typedef struct {
    char key[YAM_GUEST_KEY_MAX];
    char value[YAM_GUEST_VAL_MAX];
    u64  aux;
    i64  result;
} yam_guest_arg_t;
#endif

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
void syscall_abi_selftest(void);
void syscall_dispatch_frame(syscall_frame_t *frame);
i64  syscall_dispatch(u64 nr, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5);

/* Ring-0 one-shot AF_UNIX client used by the admin gateway to talk
 * to the Ring-3 lifecycle orchestrator (/run/yamos/stackd.sock). Runs with
 * kernel buffers (no copy_from_user) and a bounded poll timeout in ms. */
i64  yam_kunix_request(const char *path, const char *req, usize reqlen,
                       char *resp, usize cap, u32 timeout_ms);

#endif
