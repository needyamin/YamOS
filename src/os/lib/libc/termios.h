/* ============================================================================
 * YamKernel — POSIX termios (User-Space libc, Phase 6 t1)
 * Layout matches yam_termios_t in libyam/posix.h / kernel syscall.h.
 * ============================================================================ */
#ifndef _LIBC_TERMIOS_H
#define _LIBC_TERMIOS_H

#include <nexus/types.h>
#include "../libyam/posix.h"

typedef unsigned int  tcflag_t;
typedef unsigned char cc_t;
typedef unsigned int  speed_t;

#define NCCS YAM_NCCS

struct termios {
    tcflag_t c_iflag;
    tcflag_t c_oflag;
    tcflag_t c_cflag;
    tcflag_t c_lflag;
    cc_t     c_line;
    cc_t     c_cc[NCCS];
    unsigned char _pad[2];
    speed_t  c_ispeed;
    speed_t  c_ospeed;
};

_Static_assert(sizeof(struct termios) == sizeof(yam_termios_t),
               "struct termios must match yam_termios_t ABI");

/* c_iflag */
#define IGNBRK YAM_IGNBRK
#define BRKINT YAM_BRKINT
#define IGNPAR YAM_IGNPAR
#define PARMRK YAM_PARMRK
#define INPCK  YAM_INPCK
#define ISTRIP YAM_ISTRIP
#define INLCR  YAM_INLCR
#define IGNCR  YAM_IGNCR
#define ICRNL  YAM_ICRNL
#define IXON   YAM_IXON
#define IXANY  YAM_IXANY
#define IXOFF  YAM_IXOFF

/* c_oflag */
#define OPOST  YAM_OPOST
#define ONLCR  YAM_ONLCR
#define OCRNL  YAM_OCRNL
#define ONOCR  YAM_ONOCR
#define ONLRET YAM_ONLRET

/* c_cflag */
#define CSIZE  YAM_CSIZE
#define CS5    YAM_CS5
#define CS6    YAM_CS6
#define CS7    YAM_CS7
#define CS8    YAM_CS8
#define CSTOPB YAM_CSTOPB
#define CREAD  YAM_CREAD
#define PARENB YAM_PARENB
#define PARODD YAM_PARODD
#define HUPCL  YAM_HUPCL
#define CLOCAL YAM_CLOCAL
#define B38400 YAM_B38400

/* c_lflag */
#define ISIG    YAM_ISIG
#define ICANON  YAM_ICANON
#define ECHO    YAM_ECHO
#define ECHOE   YAM_ECHOE
#define ECHOK   YAM_ECHOK
#define ECHONL  YAM_ECHONL
#define NOFLSH  YAM_NOFLSH
#define TOSTOP  YAM_TOSTOP
#define ECHOCTL YAM_ECHOCTL
#define ECHOPRT YAM_ECHOPRT
#define ECHOKE  YAM_ECHOKE
#define FLUSHO  YAM_FLUSHO
#define PENDIN  YAM_PENDIN
#define IEXTEN  YAM_IEXTEN

/* c_cc indices */
#define VINTR    YAM_VINTR
#define VQUIT    YAM_VQUIT
#define VERASE   YAM_VERASE
#define VKILL    YAM_VKILL
#define VEOF     YAM_VEOF
#define VTIME    YAM_VTIME
#define VMIN     YAM_VMIN
#define VSWTC    YAM_VSWTC
#define VSTART   YAM_VSTART
#define VSTOP    YAM_VSTOP
#define VSUSP    YAM_VSUSP
#define VEOL     YAM_VEOL
#define VREPRINT YAM_VREPRINT
#define VDISCARD YAM_VDISCARD
#define VWERASE  YAM_VWERASE
#define VLNEXT   YAM_VLNEXT
#define VEOL2    YAM_VEOL2

/* tcsetattr optional_actions */
#define TCSANOW   0
#define TCSADRAIN 1
#define TCSAFLUSH 2

int posix_openpt(int flags);
int grantpt(int fd);
int unlockpt(int fd);
char *ptsname(int fd);
int ptsname_r(int fd, char *buf, usize buflen);

int tcgetattr(int fd, struct termios *termios_p);
int tcsetattr(int fd, int optional_actions, const struct termios *termios_p);
int tcgetpgrp(int fd);
int tcsetpgrp(int fd, int pgrp);
void cfmakeraw(struct termios *termios_p);
speed_t cfgetispeed(const struct termios *termios_p);
speed_t cfgetospeed(const struct termios *termios_p);
int cfsetispeed(struct termios *termios_p, speed_t speed);
int cfsetospeed(struct termios *termios_p, speed_t speed);

#endif /* _LIBC_TERMIOS_H */
