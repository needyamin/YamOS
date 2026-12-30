#include "time.h"
#include "../libyam/syscall.h"
#include "errno.h"
#include "unistd.h"

long timezone = 0;
int daylight = 0;
char *tzname[2] = { "UTC", "UTC" };

clock_t clock(void) {
    return (clock_t)(time(NULL) * CLOCKS_PER_SEC);
}

clock_t times(struct tms *buf) {
    clock_t now = clock();
    if (buf) {
        buf->tms_utime = now;
        buf->tms_stime = 0;
        buf->tms_cutime = 0;
        buf->tms_cstime = 0;
    }
    return now;
}

time_t time(time_t *tloc) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {
        if (tloc) *tloc = ts.tv_sec;
        return ts.tv_sec;
    }
    time_t t = (time_t)(syscall0(SYS_CLOCK_GETTIME) / 1000);
    if (tloc) *tloc = t;
    return t;
}

int clock_gettime(int clk_id, struct timespec *tp) {
    if (!tp) {
        errno = EINVAL;
        return -1;
    }
    yam_timespec_t yts;
    long rc = (long)syscall2(SYS_CLOCK_GETTIME, (u64)clk_id, (u64)&yts);
    if (rc < 0) {
        __yam_errno_ret(rc);
        return -1;
    }
    tp->tv_sec = (time_t)yts.tv_sec;
    tp->tv_nsec = (long)yts.tv_nsec;
    return 0;
}

int clock_getres(int clk_id, struct timespec *tp) {
    (void)clk_id;
    if (!tp) return -1;
    tp->tv_sec = 0;
    tp->tv_nsec = 100;
    return 0;
}

int clock_settime(int clk_id, const struct timespec *tp) {
    if (!tp || tp->tv_nsec < 0 || tp->tv_nsec >= 1000000000L) {
        errno = EINVAL;
        return -1;
    }
    yam_timespec_t yts;
    yts.tv_sec = (i64)tp->tv_sec;
    yts.tv_nsec = (i64)tp->tv_nsec;
    long rc = (long)syscall3(SYS_CLOCK_SETTIME, (u64)clk_id, (u64)&yts, YAM_CLOCK_SET_STEP);
    if (rc < 0) {
        __yam_errno_ret(rc);
        return -1;
    }
    return 0;
}

int adjtimex(yam_timex_t *tx) {
    if (!tx) {
        errno = EINVAL;
        return -1;
    }
    u32 op = (tx->modes == 0u) ? YAM_CLOCK_GET_ADJTIMEX : YAM_CLOCK_SET_ADJTIMEX;
    long rc = (long)syscall3(SYS_CLOCK_SETTIME, (u64)CLOCK_REALTIME, (u64)tx, (u64)op);
    if (rc < 0) {
        __yam_errno_ret(rc);
        return -1;
    }
    return (int)rc;
}

int clock_nanosleep(clockid_t clock_id, int flags, const struct timespec *request, struct timespec *remain) {
    (void)clock_id;
    (void)flags;
    if (remain) {
        remain->tv_sec = 0;
        remain->tv_nsec = 0;
    }
    if (!request) {
        errno = EINVAL;
        return EINVAL;
    }
    unsigned long ms = (unsigned long)(request->tv_sec * 1000);
    ms += (unsigned long)(request->tv_nsec / 1000000);
    syscall1(SYS_SLEEPMS, ms);
    return 0;
}

struct tm *localtime(const time_t *timep) {
    static struct tm tm;
    i64 t = (i64)(timep ? *timep : time(NULL));
    i64 days = t / 86400;
    i64 rem = t % 86400;
    if (rem < 0) {
        rem += 86400;
        days -= 1;
    }
    tm.tm_hour = (int)(rem / 3600);
    tm.tm_min = (int)((rem % 3600) / 60);
    tm.tm_sec = (int)(rem % 60);

    /* Howard Hinnant civil-from-days UTC breakdown (accurate across leap years) */
    i64 wday = (days + 4) % 7;
    if (wday < 0) wday += 7;
    tm.tm_wday = (int)wday;

    i64 z = days + 719468;
    i64 era = (z >= 0 ? z : z - 146096) / 146097;
    i64 doe = z - era * 146097;
    i64 yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    i64 y = yoe + era * 400;
    i64 doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    i64 mp = (5 * doy + 2) / 153;
    i64 d = doy - (153 * mp + 2) / 5 + 1;
    i64 m = mp + (mp < 10 ? 3 : -9);
    y += (m <= 2);

    int is_leap = (y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)) ? 1 : 0;
    static const int cum_days[12] = {0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334};
    tm.tm_year = (int)(y - 1900);
    tm.tm_mon = (int)(m - 1);
    tm.tm_mday = (int)d;
    tm.tm_yday = cum_days[tm.tm_mon] + (int)(d - 1) + ((tm.tm_mon >= 2) ? is_leap : 0);
    tm.tm_isdst = 0;
    tm.tm_gmtoff = 0;
    tm.tm_zone = "UTC";
    return &tm;
}

struct tm *localtime_r(const time_t *timep, struct tm *result) {
    if (!result) return NULL;
    struct tm *tmp = localtime(timep);
    *result = *tmp;
    return result;
}

struct tm *gmtime_r(const time_t *timep, struct tm *result) {
    return localtime_r(timep, result);
}

time_t mktime(struct tm *tm) {
    if (!tm) return (time_t)-1;
    return (time_t)tm->tm_sec +
           (time_t)tm->tm_min * 60 +
           (time_t)tm->tm_hour * 3600 +
           (time_t)(tm->tm_mday > 0 ? tm->tm_mday - 1 : 0) * 86400 +
           (time_t)tm->tm_yday * 86400;
}

time_t timegm(struct tm *tm) {
    return mktime(tm);
}

void tzset(void) {
    timezone = 0;
    daylight = 0;
    tzname[0] = "UTC";
    tzname[1] = "UTC";
}

static int append_char(char *s, size_t max, size_t *pos, char c) {
    if (*pos + 1 >= max) return 0;
    s[(*pos)++] = c;
    s[*pos] = 0;
    return 1;
}

static int append_int2(char *s, size_t max, size_t *pos, int value) {
    if (value < 0) value = 0;
    return append_char(s, max, pos, (char)('0' + ((value / 10) % 10))) &&
           append_char(s, max, pos, (char)('0' + (value % 10)));
}

static int append_int4(char *s, size_t max, size_t *pos, int value) {
    if (value < 0) value = 0;
    return append_char(s, max, pos, (char)('0' + ((value / 1000) % 10))) &&
           append_char(s, max, pos, (char)('0' + ((value / 100) % 10))) &&
           append_char(s, max, pos, (char)('0' + ((value / 10) % 10))) &&
           append_char(s, max, pos, (char)('0' + (value % 10)));
}

size_t strftime(char *s, size_t max, const char *format, const struct tm *tm) {
    if (!s || max == 0 || !format || !tm) return 0;
    size_t pos = 0;
    s[0] = 0;
    for (size_t i = 0; format[i]; i++) {
        if (format[i] != '%') {
            if (!append_char(s, max, &pos, format[i])) return 0;
            continue;
        }
        char spec = format[++i];
        if (!spec) break;
        int ok = 1;
        switch (spec) {
            case '%': ok = append_char(s, max, &pos, '%'); break;
            case 'Y': ok = append_int4(s, max, &pos, tm->tm_year + 1900); break;
            case 'm': ok = append_int2(s, max, &pos, tm->tm_mon + 1); break;
            case 'd': ok = append_int2(s, max, &pos, tm->tm_mday); break;
            case 'H': ok = append_int2(s, max, &pos, tm->tm_hour); break;
            case 'M': ok = append_int2(s, max, &pos, tm->tm_min); break;
            case 'S': ok = append_int2(s, max, &pos, tm->tm_sec); break;
            case 'F':
                ok = append_int4(s, max, &pos, tm->tm_year + 1900) &&
                     append_char(s, max, &pos, '-') &&
                     append_int2(s, max, &pos, tm->tm_mon + 1) &&
                     append_char(s, max, &pos, '-') &&
                     append_int2(s, max, &pos, tm->tm_mday);
                break;
            case 'T':
                ok = append_int2(s, max, &pos, tm->tm_hour) &&
                     append_char(s, max, &pos, ':') &&
                     append_int2(s, max, &pos, tm->tm_min) &&
                     append_char(s, max, &pos, ':') &&
                     append_int2(s, max, &pos, tm->tm_sec);
                break;
            default:
                ok = append_char(s, max, &pos, '%') &&
                     append_char(s, max, &pos, spec);
                break;
        }
        if (!ok) return 0;
    }
    return pos;
}
