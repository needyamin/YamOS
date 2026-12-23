#ifndef _LIBC_SYS_IOCTL_H
#define _LIBC_SYS_IOCTL_H

#include <nexus/types.h>
#include "../errno.h"
#include "../../libyam/syscall.h"
#include "../../libyam/posix.h"

#define FIOCLEX 0x5451
#define FIONCLEX 0x5450
#define FIONBIO 0x5421
#define FIONREAD YAM_FIONREAD
#define TIOCSCTTY YAM_TIOCSCTTY
#define TIOCGPGRP YAM_TIOCGPGRP
#define TIOCSPGRP YAM_TIOCSPGRP
#define TIOCGWINSZ YAM_TIOCGWINSZ
#define TIOCSWINSZ YAM_TIOCSWINSZ
#define TIOCNOTTY YAM_TIOCNOTTY

struct winsize {
    unsigned short ws_row;
    unsigned short ws_col;
    unsigned short ws_xpixel;
    unsigned short ws_ypixel;
};

/* Phase 4 t5: /dev/fb0 mode/stride query ioctl. `arg` points to yam_fb_info_t.
 * Phase 6: all requests route through SYS_IOCTL (PTY termios/winsize/pgrp,
 * FIONREAD, FIONBIO, FIOCLEX/FIONCLEX, framebuffer query). */
static inline int ioctl(int fd, unsigned long request, ...) {
    __builtin_va_list ap;
    __builtin_va_start(ap, request);
    void *arg = __builtin_va_arg(ap, void *);
    __builtin_va_end(ap);
    long rc = (long)syscall3(SYS_IOCTL, (u64)(i64)fd, (u64)request,
                             (u64)(usize)arg);
    if (rc < 0) {
        long e = -rc;
        if (e <= 0 || e >= 4096) e = EIO;
        errno = (int)e;
        return -1;
    }
    return (int)rc;
}

#endif
