#include <stddef.h>
#include <stdint.h>

/* IEEE-754 double math functions + extra string helpers required by libspid3r_lang.a.
 * Compiled with -msse2 -mfpmath=sse so double math runs fast in YamOS Ring-3. */

static inline double d_abs(double x) {
    uint64_t u;
    __builtin_memcpy(&u, &x, 8);
    u &= 0x7FFFFFFFFFFFFFFFULL;
    __builtin_memcpy(&x, &u, 8);
    return x;
}

static inline double d_sqrt(double x) {
    if (x < 0.0) return __builtin_nan("");
    double res;
    __asm__("sqrtsd %1, %0" : "=x"(res) : "x"(x));
    return res;
}

int bcmp(const void *s1, const void *s2, size_t n) {
    const uint8_t *a = (const uint8_t *)s1;
    const uint8_t *b = (const uint8_t *)s2;
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i]) return (int)a[i] - (int)b[i];
    }
    return 0;
}

size_t strnlen(const char *s, size_t maxlen) {
    size_t i = 0;
    while (i < maxlen && s[i]) i++;
    return i;
}

#define PAL_PI      3.14159265358979323846
#define PAL_TWO_PI  6.28318530717958647692
#define PAL_HALF_PI 1.57079632679489661923
#define PAL_LN2     0.69314718055994530942
#define PAL_LN10    2.30258509299404568402

static double reduce_angle(double x) {
    if (x != x) return x;
    int64_t k = (int64_t)(x / PAL_TWO_PI);
    x -= (double)k * PAL_TWO_PI;
    while (x > PAL_PI) x -= PAL_TWO_PI;
    while (x < -PAL_PI) x += PAL_TWO_PI;
    return x;
}

double sin(double x) {
    x = reduce_angle(x);
    double x2 = x * x;
    double term = x;
    double sum = x;
    for (int i = 1; i <= 11; i++) {
        term *= -x2 / (double)((2 * i) * (2 * i + 1));
        sum += term;
    }
    return sum;
}

double cos(double x) {
    x = reduce_angle(x);
    double x2 = x * x;
    double term = 1.0;
    double sum = 1.0;
    for (int i = 1; i <= 11; i++) {
        term *= -x2 / (double)((2 * i - 1) * (2 * i));
        sum += term;
    }
    return sum;
}

void sincos(double x, double *s, double *c) {
    if (s) *s = sin(x);
    if (c) *c = cos(x);
}

double tan(double x) {
    double c = cos(x);
    if (c == 0.0) return (sin(x) >= 0.0) ? __builtin_inf() : -__builtin_inf();
    return sin(x) / c;
}

double exp(double x) {
    if (x != x) return x;
    if (x > 709.78) return __builtin_inf();
    if (x < -745.13) return 0.0;
    int k = (int)(x / PAL_LN2 + (x >= 0.0 ? 0.5 : -0.5));
    double r = x - (double)k * PAL_LN2;
    double term = 1.0;
    double sum = 1.0;
    for (int i = 1; i <= 18; i++) {
        term *= r / (double)i;
        sum += term;
    }
    if (k > 0) {
        for (int i = 0; i < k; i++) sum *= 2.0;
    } else if (k < 0) {
        for (int i = 0; i < -k; i++) sum *= 0.5;
    }
    return sum;
}

double log(double x) {
    if (x < 0.0) return __builtin_nan("");
    if (x == 0.0) return -__builtin_inf();
    if (x != x) return x;
    int k = 0;
    while (x >= 2.0) { x *= 0.5; k++; }
    while (x < 1.0)  { x *= 2.0; k--; }
    double y = (x - 1.0) / (x + 1.0);
    double y2 = y * y;
    double term = y;
    double sum = 0.0;
    for (int i = 1; i <= 25; i += 2) {
        sum += term / (double)i;
        term *= y2;
    }
    return 2.0 * sum + (double)k * PAL_LN2;
}

double log10(double x) {
    return log(x) / PAL_LN10;
}

double log2(double x) {
    return log(x) / PAL_LN2;
}

double pow(double base, double ex) {
    if (ex == 0.0) return 1.0;
    if (base == 1.0) return 1.0;
    if (base == 0.0) {
        if (ex > 0.0) return 0.0;
        return __builtin_inf();
    }
    int64_t ie = (int64_t)ex;
    if ((double)ie == ex && ie >= -1000 && ie <= 1000) {
        double res = 1.0;
        double b = base;
        uint64_t n = (ie < 0) ? (uint64_t)(-ie) : (uint64_t)ie;
        while (n) {
            if (n & 1u) res *= b;
            b *= b;
            n >>= 1;
        }
        return (ie < 0) ? (1.0 / res) : res;
    }
    if (base < 0.0) return __builtin_nan("");
    return exp(ex * log(base));
}

double atan(double x) {
    if (x != x) return x;
    int neg = 0;
    if (x < 0.0) { neg = 1; x = -x; }
    int recip = 0;
    if (x > 1.0) { recip = 1; x = 1.0 / x; }
    /* Range reduce using identity atan(x) = pi/6 + atan((x*sqrt(3)-1)/(sqrt(3)+x)) */
    double offset = 0.0;
    const double s3 = 1.7320508075688772935;
    if (x > 0.2679491924311227) {
        x = (x * s3 - 1.0) / (s3 + x);
        offset = PAL_PI / 6.0;
    }
    double x2 = x * x;
    double term = x;
    double sum = x;
    for (int i = 1; i <= 15; i++) {
        term *= -x2;
        sum += term / (double)(2 * i + 1);
    }
    double res = offset + sum;
    if (recip) res = PAL_HALF_PI - res;
    return neg ? -res : res;
}

double atan2(double y, double x) {
    if (x > 0.0) return atan(y / x);
    if (x < 0.0 && y >= 0.0) return atan(y / x) + PAL_PI;
    if (x < 0.0 && y < 0.0) return atan(y / x) - PAL_PI;
    if (x == 0.0 && y > 0.0) return PAL_HALF_PI;
    if (x == 0.0 && y < 0.0) return -PAL_HALF_PI;
    return 0.0;
}

double asin(double x) {
    if (x < -1.0 || x > 1.0) return __builtin_nan("");
    if (x == 1.0) return PAL_HALF_PI;
    if (x == -1.0) return -PAL_HALF_PI;
    return atan2(x, d_sqrt(1.0 - x * x));
}

double acos(double x) {
    if (x < -1.0 || x > 1.0) return __builtin_nan("");
    return PAL_HALF_PI - asin(x);
}

double hypot(double x, double y) {
    double ax = d_abs(x), ay = d_abs(y);
    if (ax < ay) { double t = ax; ax = ay; ay = t; }
    if (ax == 0.0) return 0.0;
    double r = ay / ax;
    return ax * d_sqrt(1.0 + r * r);
}
