/* ============================================================================
 * YamOS — Shared POSIX compatibility ABI (libc + PAL)
 * Termios, inotify, pidfd and posix_spawn definitions shared by Ring-3 libc
 * and the Spid3r PAL runtime. Kernel-side mirrors live in syscall.h.
 * ============================================================================ */
#ifndef _YAM_POSIX_COMPAT_H
#define _YAM_POSIX_COMPAT_H

#include <nexus/types.h>

/* ---- termios ---- */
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

/* ---- PTY control ---- */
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

/* ---- inotify ---- */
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

/* ---- pidfd ---- */
#ifndef YAM_PIDFD_ABI_DEFINED
#define YAM_PIDFD_ABI_DEFINED
#define YAM_PIDFD_CTL_OPEN        1u
#define YAM_PIDFD_CTL_SEND_SIGNAL 2u
#define YAM_PIDFD_CTL_GETPID      3u
#define YAM_PIDFD_NONBLOCK        0x00000800u
#define YAM_PIDFD_CLOEXEC         0x00080000u
#endif

/* ---- job control ---- */
#ifndef YAM_JOB_CTL_DEFINED
#define YAM_JOB_CTL_DEFINED
#define YAM_JOB_SETPGID       1u
#define YAM_JOB_GETPGRP       2u
#define YAM_JOB_SETSID        3u
#define YAM_JOB_GETSID        4u
#define YAM_JOB_SETPGID_TASK  5u
#endif

/* ---- personality ---- */
#ifndef YAM_PERSONALITY_DEFINED
#define YAM_PERSONALITY_DEFINED
#define YAM_PERSONA_NATIVE    0u
#define YAM_PERSONA_LINUX     0x0008u
#define YAM_PERSONA_MASK      0x0008u
#define YAM_PERSONALITY_GET   0u
#define YAM_PERSONALITY_SET   1u
#endif

/* ---- posix_spawn ---- */
#ifndef YAM_POSIX_SPAWN_ABI_DEFINED
#define YAM_POSIX_SPAWN_ABI_DEFINED
#define YAM_SPAWN_MAX_ACTIONS 32
#define YAM_SPAWN_ACTION_DUP2  1
#define YAM_SPAWN_ACTION_OPEN  2
#define YAM_SPAWN_ACTION_CLOSE 3
#define YAM_SPAWN_ACTION_CHDIR 4

typedef struct {
    int  type;
    int  fd;
    int  newfd;
    int  flags;
    int  mode;
    char path[256];
} yam_spawn_action_t;

typedef struct {
    int used;
    int count;
    yam_spawn_action_t acts[YAM_SPAWN_MAX_ACTIONS];
} posix_spawn_file_actions_t;

typedef struct {
    int used;
    short flags;
    int pgroup;
    unsigned long sigmask;
    unsigned long sigdefault;
} posix_spawnattr_t;

#define POSIX_SPAWN_RESETIDS     0x0001
#define POSIX_SPAWN_SETPGROUP    0x0002
#define POSIX_SPAWN_SETSIGDEF    0x0004
#define POSIX_SPAWN_SETSIGMASK   0x0008
#define POSIX_SPAWN_SETSCHEDPARAM 0x0010
#define POSIX_SPAWN_SETSCHEDULER 0x0020
#define POSIX_SPAWN_SETSID       0x0080

int posix_spawn(int *pid, const char *path,
                const posix_spawn_file_actions_t *file_actions,
                const posix_spawnattr_t *attrp,
                char *const argv[], char *const envp[]);
int posix_spawnp(int *pid, const char *file,
                 const posix_spawn_file_actions_t *file_actions,
                 const posix_spawnattr_t *attrp,
                 char *const argv[], char *const envp[]);
int posix_spawn_file_actions_init(posix_spawn_file_actions_t *file_actions);
int posix_spawn_file_actions_destroy(posix_spawn_file_actions_t *file_actions);
int posix_spawn_file_actions_adddup2(posix_spawn_file_actions_t *file_actions,
                                     int fildes, int newfildes);
int posix_spawn_file_actions_addopen(posix_spawn_file_actions_t *file_actions,
                                     int fildes, const char *path, int oflag,
                                     unsigned int mode);
int posix_spawn_file_actions_addclose(posix_spawn_file_actions_t *file_actions,
                                      int fildes);
int posix_spawn_file_actions_addchdir(posix_spawn_file_actions_t *file_actions,
                                      const char *path);
int posix_spawn_file_actions_addchdir_np(posix_spawn_file_actions_t *file_actions,
                                         const char *path);
int posix_spawnattr_init(posix_spawnattr_t *attr);
int posix_spawnattr_destroy(posix_spawnattr_t *attr);
int posix_spawnattr_setflags(posix_spawnattr_t *attr, short flags);
int posix_spawnattr_setpgroup(posix_spawnattr_t *attr, int pgroup);
int posix_spawnattr_setsigdefault(posix_spawnattr_t *attr, const unsigned long *sigdefault);
int posix_spawnattr_setsigmask(posix_spawnattr_t *attr, const unsigned long *sigmask);

int pidfd_open(int pid, unsigned int flags);
int pidfd_send_signal(int pidfd, int sig, void *info, unsigned int flags);
int pidfd_getpid(int pidfd);
int pidfd_spawn(int *pidfd, const char *path,
                const posix_spawn_file_actions_t *file_actions,
                const posix_spawnattr_t *attrp,
                char *const argv[], char *const envp[]);
int pidfd_spawnp(int *pidfd, const char *file,
                 const posix_spawn_file_actions_t *file_actions,
                 const posix_spawnattr_t *attrp,
                 char *const argv[], char *const envp[]);
#endif

#endif /* _YAM_POSIX_COMPAT_H */
