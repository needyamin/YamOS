/* ============================================================================
 * YamKernel — POSIX libc: stdlib (User-Space) — Extended
 * malloc, free, calloc, realloc, atoi, strtol, qsort, exit
 * ============================================================================ */
#include "stdlib.h"
#include "string.h"
#include "wchar.h"
#include "errno.h"
#include "../libyam/syscall.h"

/* ---- Memory allocation (uses SYS_MMAP syscall) ---- */

/* Thread-safe allocator backed by initial static arena + SYS_MMAP overflow */
#define HEAP_SIZE        (1024 * 1024 * 4)  /* 4 MB fast arena */
#define CHUNK_MMAP_MAGIC 0x4D4D4150u

static u8  g_heap[HEAP_SIZE];
static volatile int g_malloc_lock = 0;

typedef struct chunk {
    usize         size;
    u32           free;
    u32           magic;
    struct chunk *next;
} chunk_t;

static chunk_t *g_first_chunk = NULL;

static inline void malloc_lock(void) {
    while (__atomic_test_and_set(&g_malloc_lock, __ATOMIC_ACQUIRE)) {
        __asm__ volatile ("pause");
    }
}

static inline void malloc_unlock(void) {
    __atomic_clear(&g_malloc_lock, __ATOMIC_RELEASE);
}

static void heap_init(void) {
    if (g_first_chunk) return;
    g_first_chunk = (chunk_t *)g_heap;
    g_first_chunk->size = HEAP_SIZE - sizeof(chunk_t);
    g_first_chunk->free = 1;
    g_first_chunk->magic = 0;
    g_first_chunk->next = NULL;
}

static void *mmap_alloc_chunk(usize size) {
    usize total = (sizeof(chunk_t) + size + 4095u) & ~(usize)4095u;
    i64 ptr = (i64)syscall5(SYS_MMAP, 0, (u64)total, 0x3 /* RW */, 0x22 /* PRIV|ANON */, (u64)-1);
    if (ptr == -1 || ptr == 0) return NULL;
    chunk_t *c = (chunk_t *)(usize)ptr;
    c->size = total - sizeof(chunk_t);
    c->free = 0;
    c->magic = CHUNK_MMAP_MAGIC;
    c->next = NULL;
    return (u8 *)c + sizeof(chunk_t);
}

void *malloc(usize size) {
    if (!size) return NULL;
    size = (size + 15) & ~(usize)15;

    if (size >= 64u * 1024u) {
        return mmap_alloc_chunk(size);
    }

    malloc_lock();
    heap_init();

    chunk_t *c = g_first_chunk;
    while (c) {
        if (c->free && c->size >= size) {
            if (c->size >= size + sizeof(chunk_t) + 16) {
                chunk_t *next = (chunk_t *)((u8 *)c + sizeof(chunk_t) + size);
                next->size = c->size - size - sizeof(chunk_t);
                next->free = 1;
                next->magic = 0;
                next->next = c->next;
                c->next = next;
                c->size = size;
            }
            c->free = 0;
            malloc_unlock();
            return (u8 *)c + sizeof(chunk_t);
        }
        c = c->next;
    }
    malloc_unlock();
    return mmap_alloc_chunk(size);
}

void free(void *ptr) {
    if (!ptr) return;
    chunk_t *c = (chunk_t *)((u8 *)ptr - sizeof(chunk_t));
    if (c->magic == CHUNK_MMAP_MAGIC) {
        usize total = sizeof(chunk_t) + c->size;
        syscall2(SYS_MUNMAP, (u64)(usize)c, (u64)total);
        return;
    }
    malloc_lock();
    c->free = 1;
    while (c->next && c->next->free) {
        c->size += sizeof(chunk_t) + c->next->size;
        c->next = c->next->next;
    }
    malloc_unlock();
}

void *calloc(usize n, usize size) {
    usize total = n * size;
    void *ptr = malloc(total);
    if (ptr) memset(ptr, 0, total);
    return ptr;
}

void *realloc(void *ptr, usize new_size) {
    if (!ptr) return malloc(new_size);
    if (!new_size) { free(ptr); return NULL; }
    chunk_t *c = (chunk_t *)((u8 *)ptr - sizeof(chunk_t));
    if (c->size >= new_size) return ptr;
    void *new_ptr = malloc(new_size);
    if (!new_ptr) return NULL;
    memcpy(new_ptr, ptr, c->size);
    free(ptr);
    return new_ptr;
}

/* ---- String conversions ---- */

int atoi(const char *s) {
    if (!s) return 0;
    int n = 0, sign = 1;
    while (*s == ' ') s++;
    if (*s == '-') { sign = -1; s++; }
    else if (*s == '+') s++;
    while (*s >= '0' && *s <= '9') n = n * 10 + (*s++ - '0');
    return sign * n;
}

long atol(const char *s) {
    if (!s) return 0;
    long n = 0; int sign = 1;
    while (*s == ' ') s++;
    if (*s == '-') { sign = -1; s++; }
    while (*s >= '0' && *s <= '9') n = n * 10 + (*s++ - '0');
    return sign * n;
}

long strtol(const char *s, char **end, int base) {
    while (*s == ' ') s++;
    int sign = 1;
    if (*s == '-') { sign = -1; s++; }
    else if (*s == '+') s++;
    if (base == 0) {
        if (*s == '0' && (s[1] == 'x' || s[1] == 'X')) { base = 16; s += 2; }
        else if (*s == '0') { base = 8; s++; }
        else base = 10;
    }
    long n = 0;
    while (1) {
        int d;
        char c = *s;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else break;
        if (d >= base) break;
        n = n * base + d; s++;
    }
    if (end) *end = (char *)s;
    return sign * n;
}

unsigned long strtoul(const char *s, char **end, int base) {
    return (unsigned long)strtol(s, end, base);
}

long long strtoll(const char *s, char **end, int base) {
    return (long long)strtol(s, end, base);
}

unsigned long long strtoull(const char *s, char **end, int base) {
    return (unsigned long long)strtoul(s, end, base);
}

double strtod(const char *s, char **end) {
    while (*s == ' ' || *s == '\t') s++;
    double sign = 1.0;
    if (*s == '-') {
        sign = -1.0;
        s++;
    } else if (*s == '+') {
        s++;
    }

    double value = 0.0;
    while (*s >= '0' && *s <= '9') {
        value = value * 10.0 + (double)(*s - '0');
        s++;
    }

    if (*s == '.') {
        double place = 0.1;
        s++;
        while (*s >= '0' && *s <= '9') {
            value += (double)(*s - '0') * place;
            place *= 0.1;
            s++;
        }
    }

    if (*s == 'e' || *s == 'E') {
        const char *exp_start = s;
        s++;
        int exp_sign = 1;
        if (*s == '-') {
            exp_sign = -1;
            s++;
        } else if (*s == '+') {
            s++;
        }
        int exp = 0;
        bool have_exp = false;
        while (*s >= '0' && *s <= '9') {
            have_exp = true;
            exp = exp * 10 + (*s - '0');
            s++;
        }
        if (have_exp) {
            while (exp-- > 0) value = (exp_sign > 0) ? value * 10.0 : value / 10.0;
        } else {
            s = exp_start;
        }
    }

    if (end) *end = (char *)s;
    return sign * value;
}

usize mbstowcs(wchar_t *dest, const char *src, usize n) {
    usize i = 0;
    if (!src) return 0;
    if (!dest) {
        while (src[i]) i++;
        return i;
    }
    for (; i < n && src[i]; i++) dest[i] = (unsigned char)src[i];
    if (i < n) dest[i] = 0;
    return i;
}

usize wcstombs(char *dest, const wchar_t *src, usize n) {
    usize i = 0;
    if (!src) return 0;
    if (!dest) {
        while (src[i]) i++;
        return i;
    }
    for (; i < n && src[i]; i++) dest[i] = (char)(src[i] & 0xff);
    if (i < n) dest[i] = 0;
    return i;
}

typedef struct {
    const char *name;
    char value[128];
    bool used;
} env_slot_t;

static env_slot_t g_env[16] = {
    { "PATH", "/bin:/usr/bin", true },
    { "HOME", "/home/root", true },
};

static bool env_name_eq(const char *a, const char *b) {
    while (*a && *b && *a == *b) {
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

char *getenv(const char *name) {
    if (!name) return NULL;
    for (usize i = 0; i < sizeof(g_env) / sizeof(g_env[0]); i++) {
        if (g_env[i].used && env_name_eq(g_env[i].name, name)) return g_env[i].value;
    }
    return NULL;
}

int setenv(const char *name, const char *value, int overwrite) {
    if (!name || !*name || !value) {
        errno = EINVAL;
        return -1;
    }
    for (usize i = 0; i < sizeof(g_env) / sizeof(g_env[0]); i++) {
        if (g_env[i].used && env_name_eq(g_env[i].name, name)) {
            if (!overwrite) return 0;
            strncpy(g_env[i].value, value, sizeof(g_env[i].value) - 1);
            g_env[i].value[sizeof(g_env[i].value) - 1] = 0;
            return 0;
        }
    }
    for (usize i = 0; i < sizeof(g_env) / sizeof(g_env[0]); i++) {
        if (!g_env[i].used) {
            g_env[i].name = name;
            strncpy(g_env[i].value, value, sizeof(g_env[i].value) - 1);
            g_env[i].value[sizeof(g_env[i].value) - 1] = 0;
            g_env[i].used = true;
            return 0;
        }
    }
    errno = ENOMEM;
    return -1;
}

int unsetenv(const char *name) {
    if (!name || !*name) {
        errno = EINVAL;
        return -1;
    }
    for (usize i = 0; i < sizeof(g_env) / sizeof(g_env[0]); i++) {
        if (g_env[i].used && env_name_eq(g_env[i].name, name)) {
            g_env[i].used = false;
            return 0;
        }
    }
    return 0;
}

char *realpath(const char *path, char *resolved_path) {
    if (!path) {
        errno = EINVAL;
        return NULL;
    }
    if (!resolved_path) {
        usize len = strlen(path) + 1;
        resolved_path = (char *)malloc(len);
        if (!resolved_path) {
            errno = ENOMEM;
            return NULL;
        }
    }
    strcpy(resolved_path, path);
    return resolved_path;
}

int atexit(void (*func)(void)) {
    (void)func;
    return 0;
}

int system(const char *command) {
    if (!command) return 1; /* shell is available */
    long pid = (long)syscall0(SYS_FORK);
    if (pid < 0) {
        errno = EAGAIN;
        return -1;
    }
    if (pid == 0) {
        char *argv[4];
        argv[0] = (char *)"/bin/ysh";
        argv[1] = (char *)"-c";
        argv[2] = (char *)command;
        argv[3] = NULL;
        syscall3(SYS_EXECVE, (u64)(usize)"/bin/ysh", (u64)(usize)argv, 0);
        syscall1(SYS_EXIT, 127);
        for (;;) { }
    }
    int st = 0;
    long w = (long)syscall3(SYS_WAITPID, (u64)pid, (u64)(usize)&st, 0);
    if (w < 0) {
        errno = ECHILD;
        return -1;
    }
    return (int)((st >> 8) & 0xff);
}

/* ---- qsort (non-recursive introsort simplified as insertion sort for small N) ---- */

void qsort(void *base, usize nmemb, usize size,
           int (*compar)(const void *, const void *)) {
    if (nmemb <= 1) return;
    u8 *arr = (u8 *)base;
    u8 *tmp = (u8 *)malloc(size);
    if (!tmp) return;

    /* Insertion sort (simple, correct) */
    for (usize i = 1; i < nmemb; i++) {
        memcpy(tmp, arr + i * size, size);
        intptr_t j = (intptr_t)i - 1;
        while (j >= 0 && compar(arr + j * size, tmp) > 0) {
            memcpy(arr + (j + 1) * size, arr + j * size, size);
            j--;
        }
        memcpy(arr + (j + 1) * size, tmp, size);
    }
    free(tmp);
}

void *bsearch(const void *key, const void *base, usize nmemb, usize size,
              int (*compar)(const void *, const void *)) {
    usize lo = 0, hi = nmemb;
    const u8 *arr = (const u8 *)base;
    while (lo < hi) {
        usize mid = lo + (hi - lo) / 2;
        int cmp = compar(key, arr + mid * size);
        if (cmp == 0) return (void *)(arr + mid * size);
        if (cmp < 0) hi = mid; else lo = mid + 1;
    }
    return NULL;
}

int abs(int n)    { return n < 0 ? -n : n; }
long labs(long n) { return n < 0 ? -n : n; }

__attribute__((weak)) void __yam_ldso_run_fini(void);

void exit(int status) {
    if (__yam_ldso_run_fini) __yam_ldso_run_fini();
    syscall1(SYS_EXIT_GROUP, (u64)status);
    syscall1(SYS_EXIT, (u64)status);
    __builtin_unreachable();
}
void abort(void) { exit(-1); }
