/* ============================================================================
 * YamOS PAL — Hybrid Two-Tier HTTP Content Cache (Tier-1 SHM + Tier-2 Disk)
 *
 * Tier-1: 1 MiB shared-memory arena (key=0x59434143) holding lock-sharded LRU
 *         index entries, 32 x 16 KiB hot small-object slots, per-zone stats,
 *         single-flight stampede locks, stale-while-revalidate refresh queue,
 *         and cache-warmer queue.
 * Tier-2: Two-level content-addressed disk store under
 *         /var/cache/yamweb/<ab>/<cd>/<sha256> with fixed 1024-byte header,
 *         Castagnoli CRC32C header/body verification, and atomic tmp+rename.
 * ============================================================================ */
#include <stddef.h>
#include <limits.h>
#undef SIZE_MAX
#undef SSIZE_MAX
#undef PTRDIFF_MIN
#undef PTRDIFF_MAX
#include <stdint.h>
#include <stdbool.h>

#include "../libyam/syscall.h"
#include "mbedtls/sha256.h"

void *malloc(size_t size);
void free(void *ptr);
void *memset(void *dst, int c, size_t n);
void *memcpy(void *dst, const void *src, size_t n);
int memcmp(const void *a, const void *b, size_t n);
size_t strlen(const char *s);
int strcmp(const char *a, const char *b);
int strncmp(const char *a, const char *b, size_t n);

int64_t read(int fd, void *buf, size_t count);
int64_t write(int fd, const void *buf, size_t count);
int close(int fd);
int open64(const char *pathname, int flags, ...);
int mkdir(const char *path, uint32_t mode);
int unlink(const char *path);
int rename(const char *oldpath, const char *newpath);

extern int64_t yam_pal_unix_time(void);

#define YAM_CACHE_DIR          "/var/cache/yamweb"
#define YAM_CACHE_SHM_MAGIC    0x59434143u
#define YAM_CACHE_SHM_VERSION  1u
#define YAM_CACHE_DISK_MAGIC   0x59434432u
#define YAM_CACHE_DISK_HDR_SZ  1024u
#define YAM_CACHE_SHM_CAP      1048576u

#define YAM_CACHE_SHARDS       16u
#define YAM_CACHE_MAX_ZONES    16u
#define YAM_CACHE_MAX_ENTRIES  128u
#define YAM_CACHE_T1_SLOTS     32u
#define YAM_CACHE_T1_SLOT_SZ   16384u
#define YAM_CACHE_MAX_LOCKS    64u
#define YAM_CACHE_MAX_SWR      32u
#define YAM_CACHE_MAX_WARM     32u

#define YAM_O_RDONLY           0
#define YAM_O_WRONLY           1
#define YAM_O_CREAT            0x40
#define YAM_O_TRUNC            0x200

typedef struct {
    char     name[32];
    uint64_t hits;
    uint64_t misses;
    uint64_t bypasses;
    uint64_t expired;
    uint64_t stale;
    uint64_t updating;
    uint64_t revalidated;
    uint64_t evictions;
    uint64_t purges;
    uint64_t t1_bytes;
    uint64_t t2_bytes;
    uint32_t t1_items;
    uint32_t t2_items;
} yam_cache_zone_t;

typedef struct {
    uint32_t in_use;
    int32_t  t1_slot;
    int32_t  status;
    uint32_t body_len;
    uint64_t total_size;
    int64_t  stored_at_s;
    int64_t  expires_at_s;
    int64_t  stale_until_s;
    int64_t  stale_err_until_s;
    int64_t  last_access_s;
    uint64_t lru_tick;
    uint32_t crc32c_hdr;
    uint32_t crc32c_body;
    char     key_hash[65];
    char     base_hash[65];
    char     zone[24];
    char     url[160];
    char     tags[128];
    char     vary_hdrs[96];
    char     etag[64];
    char     last_modified[48];
    char     ctype[64];
    char     extra_hdrs[512];
} yam_cache_entry_t;

typedef struct {
    uint32_t in_use;
    uint32_t owner_pid;
    uint64_t expires_ms;
    char     key_hash[65];
} yam_cache_lock_t;

typedef struct {
    uint32_t pending;
    char     zone[24];
    char     host[64];
    char     path[160];
    char     scheme[8];
    char     vary_hdrs[96];
    char     vary_vals[128];
    char     key_hash[65];
} yam_cache_swr_t;

typedef struct {
    uint32_t pending;
    char     host[64];
    char     path[160];
} yam_cache_warm_t;

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint64_t lru_clock;
    uint32_t zone_lock;
    uint32_t lock_table_lock;
    uint32_t swr_lock;
    uint32_t warm_lock;
    uint32_t t1_lock;
    uint32_t seq;
    uint32_t shard_locks[YAM_CACHE_SHARDS];
    uint32_t t1_owner[YAM_CACHE_T1_SLOTS]; /* entry_idx + 1, 0 = free */
    uint32_t t1_len[YAM_CACHE_T1_SLOTS];
    yam_cache_zone_t  zones[YAM_CACHE_MAX_ZONES];
    yam_cache_entry_t entries[YAM_CACHE_MAX_ENTRIES];
    yam_cache_lock_t  locks[YAM_CACHE_MAX_LOCKS];
    yam_cache_swr_t   swr_q[YAM_CACHE_MAX_SWR];
    yam_cache_warm_t  warm_q[YAM_CACHE_MAX_WARM];
    uint8_t           t1_arena[YAM_CACHE_T1_SLOTS][YAM_CACHE_T1_SLOT_SZ];
} yam_cache_shm_t;

typedef struct {
    uint32_t magic;
    uint32_t hdr_crc32c;
    uint32_t body_crc32c;
    uint32_t body_len;
    int32_t  status;
    uint32_t pad0;
    uint64_t total_size;
    int64_t  stored_at_s;
    int64_t  expires_at_s;
    int64_t  stale_until_s;
    int64_t  stale_err_until_s;
    char     zone[24];
    char     ctype[64];
    char     etag[64];
    char     last_modified[48];
    char     vary_hdrs[96];
    char     tags[128];
    char     url[160];
    char     base_hash[65];
    char     extra_hdrs[311];
} yam_cache_disk_hdr_t;

_Static_assert(sizeof(yam_cache_disk_hdr_t) == YAM_CACHE_DISK_HDR_SZ, "disk hdr must be 1024B");
_Static_assert(sizeof(yam_cache_shm_t) <= YAM_CACHE_SHM_CAP, "cache shm fits 1MiB");

/* ---- Attached SHM cache per process ---- */
static void *g_cshm_ptrs[32];
static uint64_t g_cshm_sizes[32];

/* ---- Scratch output buffer ---- */
static char *g_cbuf = NULL;
static size_t g_cbuf_cap = 0;

static char *c_buf_ensure(size_t need) {
    if (need > g_cbuf_cap) {
        size_t ncap = (need + 4095u) & ~4095u;
        char *nb = (char *)malloc(ncap);
        if (!nb) return NULL;
        if (g_cbuf) free(g_cbuf);
        g_cbuf = nb;
        g_cbuf_cap = ncap;
    }
    return g_cbuf;
}

static inline void c_spin_lock(uint32_t *lk) {
    while (__atomic_exchange_n(lk, 1u, __ATOMIC_ACQUIRE) != 0u) {
        __asm__ volatile("pause");
    }
}

static inline void c_spin_unlock(uint32_t *lk) {
    __atomic_store_n(lk, 0u, __ATOMIC_RELEASE);
}

static inline uint64_t c_mono_ms(void) {
    yam_timespec_t ts;
    ts.tv_sec = 0;
    ts.tv_nsec = 0;
    if ((int64_t)syscall2(SYS_CLOCK_GETTIME, 1ULL, (uint64_t)(uintptr_t)&ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000LL);
    }
    return (uint64_t)yam_pal_unix_time() * 1000ULL;
}

static inline uint32_t c_getpid(void) {
    int64_t p = (int64_t)syscall0(SYS_GETPID);
    return (p > 0) ? (uint32_t)p : 1u;
}

/* ---- Castagnoli CRC32C ---- */
static uint32_t c_crc32c_step(uint32_t crc, const uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint32_t)buf[i];
        for (int b = 0; b < 8; b++) {
            uint32_t m = -(crc & 1u);
            crc = (crc >> 1) ^ (0x82F63B78u & m);
        }
    }
    return crc;
}

static uint32_t c_crc32c(const void *data, size_t len) {
    if (!data || len == 0) return ~0xFFFFFFFFu;
    return ~c_crc32c_step(0xFFFFFFFFu, (const uint8_t *)data, len);
}

static uint32_t c_entry_hdr_crc(const yam_cache_entry_t *e) {
    uint32_t crc = 0xFFFFFFFFu;
    crc = c_crc32c_step(crc, (const uint8_t *)&e->status, sizeof(e->status));
    crc = c_crc32c_step(crc, (const uint8_t *)&e->body_len, sizeof(e->body_len));
    crc = c_crc32c_step(crc, (const uint8_t *)&e->total_size, sizeof(e->total_size));
    crc = c_crc32c_step(crc, (const uint8_t *)&e->stored_at_s, sizeof(e->stored_at_s));
    crc = c_crc32c_step(crc, (const uint8_t *)e->key_hash, strlen(e->key_hash));
    crc = c_crc32c_step(crc, (const uint8_t *)e->ctype, strlen(e->ctype));
    crc = c_crc32c_step(crc, (const uint8_t *)e->etag, strlen(e->etag));
    crc = c_crc32c_step(crc, (const uint8_t *)e->extra_hdrs, strlen(e->extra_hdrs));
    return ~crc;
}

static uint32_t c_disk_hdr_crc(const yam_cache_disk_hdr_t *dh) {
    yam_cache_disk_hdr_t tmp;
    memcpy(&tmp, dh, sizeof(tmp));
    tmp.hdr_crc32c = 0u;
    return c_crc32c(&tmp, sizeof(tmp));
}

/* ---- Formatting & String Helpers ---- */
static void c_copy_str(char *dst, size_t cap, const char *src) {
    if (cap == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t l = strlen(src);
    if (l >= cap) l = cap - 1u;
    memcpy(dst, src, l);
    dst[l] = '\0';
}

static char c_tolower(char ch) {
    return (ch >= 'A' && ch <= 'Z') ? (char)(ch + 32) : ch;
}

static void c_hex_encode(const uint8_t *src, size_t len, char *dst) {
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        dst[i * 2u] = hx[(src[i] >> 4) & 0xFu];
        dst[i * 2u + 1u] = hx[src[i] & 0xFu];
    }
    dst[len * 2u] = '\0';
}

static int c_is_hex64(const char *s) {
    if (!s || strlen(s) != 64u) return 0;
    for (size_t i = 0; i < 64u; i++) {
        char c = s[i];
        int ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!ok) return 0;
    }
    return 1;
}

static size_t c_fmt_u64(uint64_t v, char *out) {
    if (v == 0) { out[0] = '0'; out[1] = '\0'; return 1; }
    char tmp[24];
    size_t n = 0;
    while (v > 0 && n < 24u) { tmp[n++] = (char)('0' + (v % 10ULL)); v /= 10ULL; }
    for (size_t i = 0; i < n; i++) out[i] = tmp[n - 1u - i];
    out[n] = '\0';
    return n;
}

static size_t c_fmt_i64(int64_t v, char *out) {
    if (v < 0) {
        out[0] = '-';
        return 1u + c_fmt_u64((uint64_t)(-(v + 1LL)) + 1ULL, out + 1);
    }
    return c_fmt_u64((uint64_t)v, out);
}

static void c_json_esc(char *dst, size_t cap, size_t *pos, const char *s) {
    if (!s) return;
    size_t p = *pos;
    for (size_t i = 0; s[i] && p + 6u < cap; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"' || c == '\\') { dst[p++] = '\\'; dst[p++] = (char)c; }
        else if (c == '\r') { dst[p++] = '\\'; dst[p++] = 'r'; }
        else if (c == '\n') { dst[p++] = '\\'; dst[p++] = 'n'; }
        else if (c == '\t') { dst[p++] = '\\'; dst[p++] = 't'; }
        else if (c < 0x20u) { dst[p++] = ' '; }
        else { dst[p++] = (char)c; }
    }
    *pos = p;
}

static void c_json_append(char *dst, size_t cap, size_t *pos, const char *lit) {
    size_t l = strlen(lit);
    if (*pos + l >= cap) return;
    memcpy(dst + *pos, lit, l);
    *pos += l;
}

static int c_json_find_key(const char *json, const char *key, const char **out_val) {
    if (!json || !key) return 0;
    size_t klen = strlen(key);
    const char *p = json;
    while (*p) {
        if (*p == '"') {
            p++;
            const char *ks = p;
            while (*p && *p != '"') {
                if (*p == '\\' && p[1]) p++;
                p++;
            }
            size_t kl = (size_t)(p - ks);
            if (*p == '"') p++;
            while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
            if (kl == klen && memcmp(ks, key, klen) == 0 && *p == ':') {
                p++;
                while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
                *out_val = p;
                return 1;
            }
        } else {
            p++;
        }
    }
    return 0;
}

static int c_json_get_str(const char *json, const char *key, char *out, size_t cap) {
    out[0] = '\0';
    const char *v = NULL;
    if (!c_json_find_key(json, key, &v) || *v != '"') return 0;
    v++;
    size_t op = 0;
    while (*v && *v != '"' && op + 1u < cap) {
        if (*v == '\\' && v[1]) {
            v++;
            if (*v == 'n') out[op++] = '\n';
            else if (*v == 'r') out[op++] = '\r';
            else if (*v == 't') out[op++] = '\t';
            else out[op++] = *v;
            v++;
        } else {
            out[op++] = *v++;
        }
    }
    out[op] = '\0';
    return 1;
}

static int c_json_get_i64(const char *json, const char *key, int64_t *out) {
    const char *v = NULL;
    if (!c_json_find_key(json, key, &v)) return 0;
    int neg = 0;
    if (*v == '-') { neg = 1; v++; }
    if (*v < '0' || *v > '9') return 0;
    int64_t val = 0;
    while (*v >= '0' && *v <= '9') {
        val = val * 10LL + (int64_t)(*v - '0');
        v++;
    }
    *out = neg ? -val : val;
    return 1;
}

static int c_str_starts_ci(const char *s, const char *pfx) {
    if (!s || !pfx) return 0;
    for (size_t i = 0; pfx[i]; i++) {
        if (!s[i] || c_tolower(s[i]) != c_tolower(pfx[i])) return 0;
    }
    return 1;
}

static int c_tags_contain(const char *tags_csv, const char *want) {
    if (!tags_csv || !tags_csv[0] || !want || !want[0]) return 0;
    const char *p = tags_csv;
    while (*p) {
        while (*p == ' ' || *p == ',' || *p == '\t') p++;
        if (!*p) break;
        const char *s = p;
        while (*p && *p != ',' && *p != ' ' && *p != '\t') p++;
        size_t l = (size_t)(p - s);
        size_t wl = strlen(want);
        if (l == wl) {
            size_t m = 0;
            while (m < l && c_tolower(s[m]) == c_tolower(want[m])) m++;
            if (m == l) return 1;
        }
    }
    return 0;
}

/* ---- SHM Attach ---- */
static yam_cache_shm_t *c_arena(int64_t shm_id) {
    if (shm_id <= 0 || shm_id >= 32) return NULL;
    if (!g_cshm_ptrs[shm_id]) {
        yam_shm_arg_t st;
        memset(&st, 0, sizeof(st));
        if ((int64_t)syscall4(SYS_SHM_CTL, YAM_SHM_OP_STAT, (uint64_t)shm_id, (uint64_t)(uintptr_t)&st, 0) < 0)
            return NULL;
        int64_t va = (int64_t)syscall4(SYS_SHM_CTL, YAM_SHM_OP_ATTACH, (uint64_t)shm_id, 0x3, 0);
        if (va <= 0) return NULL;
        g_cshm_ptrs[shm_id] = (void *)(uintptr_t)va;
        g_cshm_sizes[shm_id] = st.size;
    }
    if (g_cshm_sizes[shm_id] < sizeof(yam_cache_shm_t)) return NULL;
    return (yam_cache_shm_t *)g_cshm_ptrs[shm_id];
}

int64_t yam_pal_cache_init(int64_t shm_id) {
    yam_cache_shm_t *a = c_arena(shm_id);
    if (!a) return -1;
    uint32_t m = __atomic_load_n(&a->magic, __ATOMIC_ACQUIRE);
    uint32_t v = __atomic_load_n(&a->version, __ATOMIC_ACQUIRE);
    if (m == YAM_CACHE_SHM_MAGIC && v == YAM_CACHE_SHM_VERSION) return 0;
    memset(a, 0, sizeof(*a));
    for (uint32_t i = 0; i < YAM_CACHE_MAX_ENTRIES; i++) a->entries[i].t1_slot = -1;
    __atomic_store_n(&a->version, YAM_CACHE_SHM_VERSION, __ATOMIC_RELEASE);
    __atomic_store_n(&a->magic, YAM_CACHE_SHM_MAGIC, __ATOMIC_RELEASE);
    (void)mkdir("/var", 0755);
    (void)mkdir("/var/cache", 0755);
    (void)mkdir(YAM_CACHE_DIR, 0755);
    return 0;
}

static uint32_t c_shard_of(const char *key_hash) {
    uint8_t b0 = (uint8_t)(key_hash && key_hash[0] ? key_hash[0] : '0');
    uint8_t b1 = (uint8_t)(key_hash && key_hash[1] ? key_hash[1] : '0');
    return (uint32_t)((b0 * 31u + b1) & (YAM_CACHE_SHARDS - 1u));
}

static yam_cache_zone_t *c_zone_get(yam_cache_shm_t *a, const char *zone_name) {
    const char *zn = (zone_name && zone_name[0]) ? zone_name : "default";
    c_spin_lock(&a->zone_lock);
    for (uint32_t i = 0; i < YAM_CACHE_MAX_ZONES; i++) {
        if (a->zones[i].name[0] && strcmp(a->zones[i].name, zn) == 0) {
            c_spin_unlock(&a->zone_lock);
            return &a->zones[i];
        }
    }
    for (uint32_t i = 0; i < YAM_CACHE_MAX_ZONES; i++) {
        if (!a->zones[i].name[0]) {
            c_copy_str(a->zones[i].name, sizeof(a->zones[i].name), zn);
            c_spin_unlock(&a->zone_lock);
            return &a->zones[i];
        }
    }
    c_spin_unlock(&a->zone_lock);
    return &a->zones[0];
}

/* ---- Disk Paths & IO ---- */
static void c_disk_dirs_and_path(const char *key_hash, char *dir1, char *dir2, char *fpath) {
    char p0 = c_tolower(key_hash[0]), p1 = c_tolower(key_hash[1]);
    char p2 = c_tolower(key_hash[2]), p3 = c_tolower(key_hash[3]);
    size_t b = strlen(YAM_CACHE_DIR);
    memcpy(dir1, YAM_CACHE_DIR, b);
    dir1[b] = '/'; dir1[b + 1] = p0; dir1[b + 2] = p1; dir1[b + 3] = '\0';

    memcpy(dir2, dir1, b + 3);
    dir2[b + 3] = '/'; dir2[b + 4] = p2; dir2[b + 5] = p3; dir2[b + 6] = '\0';

    size_t klen = strlen(key_hash);
    if (klen > 64u) klen = 64u;
    memcpy(fpath, dir2, b + 6);
    fpath[b + 6] = '/';
    for (size_t i = 0; i < klen; i++) fpath[b + 7 + i] = c_tolower(key_hash[i]);
    fpath[b + 7 + klen] = '\0';
}

static int c_write_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t rem = len;
    while (rem > 0) {
        int64_t w = write(fd, p, rem);
        if (w <= 0) return -1;
        p += (size_t)w;
        rem -= (size_t)w;
    }
    return 0;
}

static int c_read_all(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t rem = len;
    while (rem > 0) {
        int64_t r = read(fd, p, rem);
        if (r <= 0) return -1;
        p += (size_t)r;
        rem -= (size_t)r;
    }
    return 0;
}

static int c_disk_write_atomic(yam_cache_shm_t *a, const char *key_hash,
                               const yam_cache_disk_hdr_t *dh,
                               const uint8_t *body, uint32_t body_len) {
    if (!c_is_hex64(key_hash)) return -1;
    char dir1[64], dir2[64], fpath[160], tpath[200];
    c_disk_dirs_and_path(key_hash, dir1, dir2, fpath);
    (void)mkdir("/var", 0755);
    (void)mkdir("/var/cache", 0755);
    (void)mkdir(YAM_CACHE_DIR, 0755);
    (void)mkdir(dir1, 0755);
    (void)mkdir(dir2, 0755);

    uint32_t seq = __atomic_add_fetch(&a->seq, 1u, __ATOMIC_RELAXED);
    size_t fp = strlen(fpath);
    memcpy(tpath, fpath, fp);
    memcpy(tpath + fp, ".t", 2);
    size_t tp = fp + 2u;
    tp += c_fmt_u64((uint64_t)c_getpid(), tpath + tp);
    tpath[tp++] = '.';
    tp += c_fmt_u64((uint64_t)seq, tpath + tp);
    tpath[tp] = '\0';

    int fd = open64(tpath, YAM_O_WRONLY | YAM_O_CREAT | YAM_O_TRUNC, 0600);
    if (fd < 0) return -1;
    yam_cache_disk_hdr_t hdr;
    memcpy(&hdr, dh, sizeof(hdr));
    hdr.magic = YAM_CACHE_DISK_MAGIC;
    hdr.hdr_crc32c = c_disk_hdr_crc(&hdr);

    int ok = (c_write_all(fd, &hdr, sizeof(hdr)) == 0);
    if (ok && body_len > 0 && body) {
        ok = (c_write_all(fd, body, body_len) == 0);
    }
    close(fd);
    if (!ok) {
        (void)unlink(tpath);
        return -1;
    }
    if (rename(tpath, fpath) != 0) {
        (void)unlink(fpath);
        if (rename(tpath, fpath) != 0) {
            (void)unlink(tpath);
            return -1;
        }
    }
    return 0;
}

static void c_disk_unlink(const char *key_hash) {
    if (!c_is_hex64(key_hash)) return;
    char dir1[64], dir2[64], fpath[160];
    c_disk_dirs_and_path(key_hash, dir1, dir2, fpath);
    (void)unlink(fpath);
}

static int c_disk_read_verify(const char *key_hash, yam_cache_disk_hdr_t *dh_out,
                              uint8_t *body_out, uint32_t body_cap, int check_body) {
    if (!c_is_hex64(key_hash)) return -1;
    char dir1[64], dir2[64], fpath[160];
    c_disk_dirs_and_path(key_hash, dir1, dir2, fpath);
    int fd = open64(fpath, YAM_O_RDONLY, 0);
    if (fd < 0) return -1;
    yam_cache_disk_hdr_t dh;
    if (c_read_all(fd, &dh, sizeof(dh)) != 0 || dh.magic != YAM_CACHE_DISK_MAGIC ||
        c_disk_hdr_crc(&dh) != dh.hdr_crc32c) {
        close(fd);
        (void)unlink(fpath);
        return -2;
    }
    if (check_body) {
        uint32_t crc = 0xFFFFFFFFu;
        uint32_t rem = dh.body_len;
        uint32_t copied = 0;
        uint8_t scratch[4096];
        while (rem > 0) {
            uint32_t chunk = (rem > sizeof(scratch)) ? (uint32_t)sizeof(scratch) : rem;
            if (c_read_all(fd, scratch, chunk) != 0) {
                close(fd);
                (void)unlink(fpath);
                return -2;
            }
            crc = c_crc32c_step(crc, scratch, chunk);
            if (body_out && copied < body_cap) {
                uint32_t cp = (chunk < body_cap - copied) ? chunk : (body_cap - copied);
                memcpy(body_out + copied, scratch, cp);
                copied += cp;
            }
            rem -= chunk;
        }
        if ((~crc) != dh.body_crc32c) {
            close(fd);
            (void)unlink(fpath);
            return -2;
        }
    }
    close(fd);
    if (dh_out) memcpy(dh_out, &dh, sizeof(dh));
    return 0;
}

static int64_t c_free_disk_mb(void) {
    yam_statvfs_t sv;
    memset(&sv, 0, sizeof(sv));
    if ((int64_t)syscall2(SYS_STATVFS, (uint64_t)(uintptr_t)YAM_CACHE_DIR, (uint64_t)(uintptr_t)&sv) != 0) {
        return -1;
    }
    uint64_t bsz = sv.f_frsize ? sv.f_frsize : sv.f_bsize;
    if (bsz == 0) return -1;
    return (int64_t)((sv.f_bavail * bsz) / (1024ULL * 1024ULL));
}

/* ---- Tier-1 Slot Management ---- */
static void c_t1_free_slot(yam_cache_shm_t *a, yam_cache_entry_t *e, yam_cache_zone_t *z) {
    c_spin_lock(&a->t1_lock);
    if (e->t1_slot >= 0 && (uint32_t)e->t1_slot < YAM_CACHE_T1_SLOTS) {
        int32_t sl = e->t1_slot;
        uint32_t old_len = a->t1_len[sl];
        a->t1_owner[sl] = 0u;
        a->t1_len[sl] = 0u;
        e->t1_slot = -1;
        if (z) {
            if (z->t1_bytes >= old_len) __atomic_sub_fetch(&z->t1_bytes, (uint64_t)old_len, __ATOMIC_RELAXED);
            if (z->t1_items > 0) __atomic_sub_fetch(&z->t1_items, 1u, __ATOMIC_RELAXED);
        }
    }
    c_spin_unlock(&a->t1_lock);
}

static int32_t c_t1_alloc_and_store(yam_cache_shm_t *a, uint32_t eidx,
                                    const uint8_t *body, uint32_t len, yam_cache_zone_t *z) {
    if (len > YAM_CACHE_T1_SLOT_SZ) return -1;
    c_spin_lock(&a->t1_lock);
    int32_t pick = -1;
    uint64_t oldest_tick = 0xFFFFFFFFFFFFFFFFULL;
    for (uint32_t i = 0; i < YAM_CACHE_T1_SLOTS; i++) {
        if (a->t1_owner[i] == 0u || a->t1_owner[i] == eidx + 1u) {
            pick = (int32_t)i;
            break;
        }
        uint32_t oi = a->t1_owner[i] - 1u;
        uint64_t tk = (oi < YAM_CACHE_MAX_ENTRIES) ? a->entries[oi].lru_tick : 0ULL;
        if (tk < oldest_tick) { oldest_tick = tk; pick = (int32_t)i; }
    }
    if (pick >= 0) {
        if (a->t1_owner[pick] != 0u && a->t1_owner[pick] != eidx + 1u) {
            uint32_t oi = a->t1_owner[pick] - 1u;
            uint32_t olen = a->t1_len[pick];
            if (oi < YAM_CACHE_MAX_ENTRIES && a->entries[oi].t1_slot == pick) {
                a->entries[oi].t1_slot = -1;
                yam_cache_zone_t *oz = c_zone_get(a, a->entries[oi].zone);
                if (oz->t1_bytes >= olen) __atomic_sub_fetch(&oz->t1_bytes, (uint64_t)olen, __ATOMIC_RELAXED);
                if (oz->t1_items > 0) __atomic_sub_fetch(&oz->t1_items, 1u, __ATOMIC_RELAXED);
            }
        } else if (a->t1_owner[pick] == eidx + 1u) {
            uint32_t olen = a->t1_len[pick];
            if (z->t1_bytes >= olen) __atomic_sub_fetch(&z->t1_bytes, (uint64_t)olen, __ATOMIC_RELAXED);
            if (z->t1_items > 0) __atomic_sub_fetch(&z->t1_items, 1u, __ATOMIC_RELAXED);
        }
        if (len > 0 && body) memcpy(a->t1_arena[pick], body, len);
        a->t1_owner[pick] = eidx + 1u;
        a->t1_len[pick] = len;
        __atomic_add_fetch(&z->t1_bytes, (uint64_t)len, __ATOMIC_RELAXED);
        __atomic_add_fetch(&z->t1_items, 1u, __ATOMIC_RELAXED);
    }
    c_spin_unlock(&a->t1_lock);
    return pick;
}

static void c_evict_entry_unlocked(yam_cache_shm_t *a, yam_cache_entry_t *e, int is_purge) {
    if (!e->in_use) return;
    yam_cache_zone_t *z = c_zone_get(a, e->zone);
    c_t1_free_slot(a, e, z);
    c_disk_unlink(e->key_hash);
    if (z->t2_bytes >= e->body_len) __atomic_sub_fetch(&z->t2_bytes, (uint64_t)e->body_len, __ATOMIC_RELAXED);
    if (z->t2_items > 0) __atomic_sub_fetch(&z->t2_items, 1u, __ATOMIC_RELAXED);
    if (is_purge) __atomic_add_fetch(&z->purges, 1ULL, __ATOMIC_RELAXED);
    else __atomic_add_fetch(&z->evictions, 1ULL, __ATOMIC_RELAXED);
    memset(e, 0, sizeof(*e));
    e->t1_slot = -1;
}

/* ---- Cache Key Generation (sorted query params + SHA-256) ---- */
static void c_sort_query(const char *query, char *out, size_t cap) {
    out[0] = '\0';
    if (!query || !query[0]) return;
    char parts[24][96];
    uint32_t n = 0;
    const char *p = query;
    while (*p && n < 24u) {
        while (*p == '&' || *p == '?') p++;
        if (!*p) break;
        const char *s = p;
        while (*p && *p != '&') p++;
        size_t l = (size_t)(p - s);
        if (l > 0) {
            if (l >= 95u) l = 95u;
            memcpy(parts[n], s, l);
            parts[n][l] = '\0';
            n++;
        }
    }
    for (uint32_t i = 0; i < n; i++) {
        for (uint32_t j = i + 1u; j < n; j++) {
            if (strcmp(parts[i], parts[j]) > 0) {
                char tmp[96];
                memcpy(tmp, parts[i], sizeof(tmp));
                memcpy(parts[i], parts[j], sizeof(tmp));
                memcpy(parts[j], tmp, sizeof(tmp));
            }
        }
    }
    size_t op = 0;
    for (uint32_t i = 0; i < n; i++) {
        size_t l = strlen(parts[i]);
        if (op + l + 2u >= cap) break;
        if (i > 0) out[op++] = '&';
        memcpy(out + op, parts[i], l);
        op += l;
    }
    out[op] = '\0';
}

const char *yam_pal_cache_key(const char *scheme, const char *method, const char *host,
                              const char *path, const char *query, const char *vary_vals) {
    char *out = c_buf_ensure(128);
    if (!out) return "";
    char norm_q[512];
    c_sort_query(query ? query : "", norm_q, sizeof(norm_q));

    const char *sc = (scheme && scheme[0]) ? scheme : "http";
    const char *mt = (method && method[0]) ? method : "GET";
    /* HEAD shares GET representation cache entries per RFC 9111 */
    if (c_str_starts_ci(mt, "HEAD")) mt = "GET";
    const char *hs = (host && host[0]) ? host : "default";
    const char *pt = (path && path[0]) ? path : "/";

    char canon[1024];
    size_t p = 0;
    for (size_t i = 0; sc[i] && p + 1u < sizeof(canon); i++) canon[p++] = c_tolower(sc[i]);
    canon[p++] = '|';
    for (size_t i = 0; mt[i] && p + 1u < sizeof(canon); i++) canon[p++] = (mt[i] >= 'a' && mt[i] <= 'z') ? (char)(mt[i] - 32) : mt[i];
    canon[p++] = '|';
    for (size_t i = 0; hs[i] && p + 1u < sizeof(canon); i++) canon[p++] = c_tolower(hs[i]);
    canon[p++] = '|';
    for (size_t i = 0; pt[i] && p + 1u < sizeof(canon); i++) canon[p++] = pt[i];
    if (norm_q[0] && p + 2u < sizeof(canon)) {
        canon[p++] = '?';
        size_t ql = strlen(norm_q);
        if (p + ql + 2u >= sizeof(canon)) ql = sizeof(canon) - p - 2u;
        memcpy(canon + p, norm_q, ql);
        p += ql;
    }
    if (vary_vals && vary_vals[0] && p + 2u < sizeof(canon)) {
        canon[p++] = '|';
        size_t vl = strlen(vary_vals);
        if (p + vl + 1u >= sizeof(canon)) vl = sizeof(canon) - p - 1u;
        memcpy(canon + p, vary_vals, vl);
        p += vl;
    }
    uint8_t digest[32];
    (void)mbedtls_sha256((const unsigned char *)canon, p, digest, 0);
    c_hex_encode(digest, 32u, out);
    return out;
}

const char *yam_pal_cache_base_vary(int64_t shm_id, const char *base_hash) {
    if (!base_hash || !base_hash[0]) return "";
    yam_cache_shm_t *a = c_arena(shm_id);
    if (!a) return "";
    char *out = c_buf_ensure(128);
    if (!out) return "";
    out[0] = '\0';
    for (uint32_t i = 0; i < YAM_CACHE_MAX_ENTRIES; i++) {
        if (__atomic_load_n(&a->entries[i].in_use, __ATOMIC_ACQUIRE) &&
            strcmp(a->entries[i].base_hash, base_hash) == 0 &&
            a->entries[i].vary_hdrs[0]) {
            c_copy_str(out, 128u, a->entries[i].vary_hdrs);
            break;
        }
    }
    return out;
}

static int c_find_entry_unlocked(yam_cache_shm_t *a, const char *key_hash) {
    for (uint32_t i = 0; i < YAM_CACHE_MAX_ENTRIES; i++) {
        if (a->entries[i].in_use && strcmp(a->entries[i].key_hash, key_hash) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static int c_rehydrate_from_disk(yam_cache_shm_t *a, const char *key_hash, const char *zone) {
    yam_cache_disk_hdr_t dh;
    if (c_disk_read_verify(key_hash, &dh, NULL, 0, 1) != 0) return -1;
    int slot = -1;
    uint64_t oldest_tk = 0xFFFFFFFFFFFFFFFFULL;
    for (uint32_t i = 0; i < YAM_CACHE_MAX_ENTRIES; i++) {
        if (!a->entries[i].in_use) { slot = (int)i; break; }
        if (a->entries[i].lru_tick < oldest_tk) { oldest_tk = a->entries[i].lru_tick; slot = (int)i; }
    }
    if (slot < 0) return -1;
    if (a->entries[slot].in_use) c_evict_entry_unlocked(a, &a->entries[slot], 0);
    yam_cache_entry_t *e = &a->entries[slot];
    memset(e, 0, sizeof(*e));
    e->t1_slot = -1;
    e->status = dh.status;
    e->body_len = dh.body_len;
    e->total_size = dh.total_size;
    e->stored_at_s = dh.stored_at_s;
    e->expires_at_s = dh.expires_at_s;
    e->stale_until_s = dh.stale_until_s;
    e->stale_err_until_s = dh.stale_err_until_s;
    e->last_access_s = yam_pal_unix_time();
    e->lru_tick = __atomic_add_fetch(&a->lru_clock, 1ULL, __ATOMIC_RELAXED);
    e->crc32c_body = dh.body_crc32c;
    c_copy_str(e->key_hash, sizeof(e->key_hash), key_hash);
    c_copy_str(e->base_hash, sizeof(e->base_hash), dh.base_hash[0] ? dh.base_hash : key_hash);
    c_copy_str(e->zone, sizeof(e->zone), dh.zone[0] ? dh.zone : (zone && zone[0] ? zone : "default"));
    c_copy_str(e->url, sizeof(e->url), dh.url);
    c_copy_str(e->tags, sizeof(e->tags), dh.tags);
    c_copy_str(e->vary_hdrs, sizeof(e->vary_hdrs), dh.vary_hdrs);
    c_copy_str(e->etag, sizeof(e->etag), dh.etag);
    c_copy_str(e->last_modified, sizeof(e->last_modified), dh.last_modified);
    c_copy_str(e->ctype, sizeof(e->ctype), dh.ctype);
    c_copy_str(e->extra_hdrs, sizeof(e->extra_hdrs), dh.extra_hdrs);
    e->crc32c_hdr = c_entry_hdr_crc(e);
    __atomic_store_n(&e->in_use, 1u, __ATOMIC_RELEASE);
    yam_cache_zone_t *z = c_zone_get(a, e->zone);
    __atomic_add_fetch(&z->t2_bytes, (uint64_t)e->body_len, __ATOMIC_RELAXED);
    __atomic_add_fetch(&z->t2_items, 1u, __ATOMIC_RELAXED);
    return slot;
}

const char *yam_pal_cache_lookup(int64_t shm_id, const char *key_hash, const char *zone) {
    if (!c_is_hex64(key_hash)) return "{\"hit\":false}";
    yam_cache_shm_t *a = c_arena(shm_id);
    if (!a) return "{\"hit\":false}";
    uint32_t sh = c_shard_of(key_hash);
    c_spin_lock(&a->shard_locks[sh]);
    int idx = c_find_entry_unlocked(a, key_hash);
    if (idx < 0) {
        idx = c_rehydrate_from_disk(a, key_hash, zone);
        if (idx < 0) {
            c_spin_unlock(&a->shard_locks[sh]);
            return "{\"hit\":false}";
        }
    }
    yam_cache_entry_t *e = &a->entries[idx];
    if (c_entry_hdr_crc(e) != e->crc32c_hdr) {
        c_evict_entry_unlocked(a, e, 0);
        c_spin_unlock(&a->shard_locks[sh]);
        return "{\"hit\":false}";
    }
    int tier = 2;
    if (e->t1_slot >= 0 && (uint32_t)e->t1_slot < YAM_CACHE_T1_SLOTS) {
        c_spin_lock(&a->t1_lock);
        if (a->t1_owner[e->t1_slot] == (uint32_t)idx + 1u && a->t1_len[e->t1_slot] == e->body_len) {
            uint32_t bc = c_crc32c(a->t1_arena[e->t1_slot], e->body_len);
            if (bc == e->crc32c_body) {
                tier = 1;
            } else {
                a->t1_owner[e->t1_slot] = 0u;
                a->t1_len[e->t1_slot] = 0u;
                e->t1_slot = -1;
            }
        } else {
            e->t1_slot = -1;
        }
        c_spin_unlock(&a->t1_lock);
    }
    if (tier == 2) {
        yam_cache_disk_hdr_t dh;
        int rc = c_disk_read_verify(key_hash, &dh, NULL, 0, 1);
        if (rc != 0) {
            c_evict_entry_unlocked(a, e, 0);
            c_spin_unlock(&a->shard_locks[sh]);
            return "{\"hit\":false}";
        }
        if (dh.body_crc32c != e->crc32c_body) {
            c_evict_entry_unlocked(a, e, 0);
            c_spin_unlock(&a->shard_locks[sh]);
            return "{\"hit\":false}";
        }
    }

    int64_t now_s = yam_pal_unix_time();
    e->last_access_s = now_s;
    e->lru_tick = __atomic_add_fetch(&a->lru_clock, 1ULL, __ATOMIC_RELAXED);
    int64_t age_s = (now_s > e->stored_at_s) ? (now_s - e->stored_at_s) : 0LL;
    const char *fresh = "expired";
    if (now_s <= e->expires_at_s) fresh = "fresh";
    else if (now_s <= e->stale_until_s) fresh = "swr";
    else if (now_s <= e->stale_err_until_s) fresh = "stale_err";

    char d1[64], d2[64], fpath[160];
    c_disk_dirs_and_path(key_hash, d1, d2, fpath);

    char *out = c_buf_ensure(2048);
    if (!out) { c_spin_unlock(&a->shard_locks[sh]); return "{\"hit\":false}"; }
    size_t p = 0;
    c_json_append(out, 2048, &p, "{\"hit\":true,\"freshness\":\"");
    c_json_append(out, 2048, &p, fresh);
    c_json_append(out, 2048, &p, "\",\"tier\":"); p += c_fmt_i64(tier, out + p);
    c_json_append(out, 2048, &p, ",\"status\":"); p += c_fmt_i64(e->status, out + p);
    c_json_append(out, 2048, &p, ",\"age_s\":"); p += c_fmt_i64(age_s, out + p);
    c_json_append(out, 2048, &p, ",\"body_len\":"); p += c_fmt_u64(e->body_len, out + p);
    c_json_append(out, 2048, &p, ",\"total_size\":"); p += c_fmt_u64(e->total_size, out + p);
    c_json_append(out, 2048, &p, ",\"body_off\":1024,\"t1_slot\":"); p += c_fmt_i64(e->t1_slot, out + p);
    c_json_append(out, 2048, &p, ",\"disk_path\":\""); c_json_esc(out, 2048, &p, fpath);
    c_json_append(out, 2048, &p, "\",\"zone\":\""); c_json_esc(out, 2048, &p, e->zone);
    c_json_append(out, 2048, &p, "\",\"ctype\":\""); c_json_esc(out, 2048, &p, e->ctype);
    c_json_append(out, 2048, &p, "\",\"etag\":\""); c_json_esc(out, 2048, &p, e->etag);
    c_json_append(out, 2048, &p, "\",\"last_modified\":\""); c_json_esc(out, 2048, &p, e->last_modified);
    c_json_append(out, 2048, &p, "\",\"vary_hdrs\":\""); c_json_esc(out, 2048, &p, e->vary_hdrs);
    c_json_append(out, 2048, &p, "\",\"tags\":\""); c_json_esc(out, 2048, &p, e->tags);
    c_json_append(out, 2048, &p, "\",\"extra_hdrs\":\""); c_json_esc(out, 2048, &p, e->extra_hdrs);
    c_json_append(out, 2048, &p, "\",\"url\":\""); c_json_esc(out, 2048, &p, e->url);
    c_json_append(out, 2048, &p, "\"}");
    out[p] = '\0';
    c_spin_unlock(&a->shard_locks[sh]);
    return out;
}

const char *yam_pal_cache_read_body_str(int64_t shm_id, const char *key_hash) {
    if (!c_is_hex64(key_hash)) return "";
    yam_cache_shm_t *a = c_arena(shm_id);
    if (!a) return "";
    uint32_t sh = c_shard_of(key_hash);
    c_spin_lock(&a->shard_locks[sh]);
    int idx = c_find_entry_unlocked(a, key_hash);
    if (idx < 0) { c_spin_unlock(&a->shard_locks[sh]); return ""; }
    yam_cache_entry_t *e = &a->entries[idx];
    uint32_t blen = e->body_len;
    if (blen > 262144u) { c_spin_unlock(&a->shard_locks[sh]); return ""; }
    char *out = c_buf_ensure((size_t)blen + 4u);
    if (!out) { c_spin_unlock(&a->shard_locks[sh]); return ""; }
    if (e->t1_slot >= 0 && (uint32_t)e->t1_slot < YAM_CACHE_T1_SLOTS) {
        c_spin_lock(&a->t1_lock);
        if (a->t1_owner[e->t1_slot] == (uint32_t)idx + 1u && a->t1_len[e->t1_slot] == blen) {
            if (blen > 0) memcpy(out, a->t1_arena[e->t1_slot], blen);
            out[blen] = '\0';
            c_spin_unlock(&a->t1_lock);
            c_spin_unlock(&a->shard_locks[sh]);
            return out;
        }
        c_spin_unlock(&a->t1_lock);
    }
    yam_cache_disk_hdr_t dh;
    if (c_disk_read_verify(key_hash, &dh, (uint8_t *)out, blen, 1) != 0) {
        c_evict_entry_unlocked(a, e, 0);
        c_spin_unlock(&a->shard_locks[sh]);
        return "";
    }
    out[blen] = '\0';
    c_spin_unlock(&a->shard_locks[sh]);
    return out;
}

static int64_t c_sweep_internal(yam_cache_shm_t *a, const char *zone_name,
                                int64_t max_bytes, int64_t min_free_mb, int64_t inactive_s) {
    int64_t evicted = 0;
    int64_t now_s = yam_pal_unix_time();
    if (inactive_s > 0) {
        for (uint32_t i = 0; i < YAM_CACHE_MAX_ENTRIES; i++) {
            yam_cache_entry_t *e = &a->entries[i];
            if (!e->in_use) continue;
            if (zone_name && zone_name[0] && strcmp(e->zone, zone_name) != 0) continue;
            if (now_s - e->last_access_s >= inactive_s) {
                c_evict_entry_unlocked(a, e, 0);
                evicted++;
            }
        }
    }
    for (int iter = 0; iter < (int)YAM_CACHE_MAX_ENTRIES; iter++) {
        int over_quota = 0;
        if (max_bytes > 0) {
            yam_cache_zone_t *z = c_zone_get(a, zone_name);
            if ((int64_t)z->t2_bytes > max_bytes) over_quota = 1;
        }
        int low_disk = 0;
        if (min_free_mb > 0) {
            int64_t fm = c_free_disk_mb();
            if (fm >= 0 && fm < min_free_mb) low_disk = 1;
        }
        if (!over_quota && !low_disk) break;
        int victim = -1;
        uint64_t oldest_tk = 0xFFFFFFFFFFFFFFFFULL;
        for (uint32_t i = 0; i < YAM_CACHE_MAX_ENTRIES; i++) {
            yam_cache_entry_t *e = &a->entries[i];
            if (!e->in_use) continue;
            if (over_quota && zone_name && zone_name[0] && strcmp(e->zone, zone_name) != 0) continue;
            if (e->lru_tick < oldest_tk) { oldest_tk = e->lru_tick; victim = (int)i; }
        }
        if (victim < 0) break;
        c_evict_entry_unlocked(a, &a->entries[victim], 0);
        evicted++;
    }
    return evicted;
}

static int64_t c_put_bytes(int64_t shm_id, const char *meta_json, const uint8_t *body, uint32_t body_len) {
    if (!meta_json || !meta_json[0]) return -1;
    yam_cache_shm_t *a = c_arena(shm_id);
    if (!a) return -1;
    char key_hash[65], base_hash[65], zone[24], url[160], tags[128], vary_hdrs[96];
    char etag[64], last_mod[48], ctype[64], extra_hdrs[512];
    if (!c_json_get_str(meta_json, "key_hash", key_hash, sizeof(key_hash)) || !c_is_hex64(key_hash)) return -1;
    (void)c_json_get_str(meta_json, "base_hash", base_hash, sizeof(base_hash));
    (void)c_json_get_str(meta_json, "zone", zone, sizeof(zone));
    (void)c_json_get_str(meta_json, "url", url, sizeof(url));
    (void)c_json_get_str(meta_json, "tags", tags, sizeof(tags));
    (void)c_json_get_str(meta_json, "vary_hdrs", vary_hdrs, sizeof(vary_hdrs));
    (void)c_json_get_str(meta_json, "etag", etag, sizeof(etag));
    (void)c_json_get_str(meta_json, "last_modified", last_mod, sizeof(last_mod));
    (void)c_json_get_str(meta_json, "ctype", ctype, sizeof(ctype));
    (void)c_json_get_str(meta_json, "extra_hdrs", extra_hdrs, sizeof(extra_hdrs));
    if (!zone[0]) c_copy_str(zone, sizeof(zone), "default");
    if (!base_hash[0]) c_copy_str(base_hash, sizeof(base_hash), key_hash);

    int64_t status = 200, ttl_s = 60, swr_s = 0, sie_s = 0, total_size = 0;
    int64_t max_bytes = 0, min_free_mb = 0, inactive_s = 0;
    (void)c_json_get_i64(meta_json, "status", &status);
    (void)c_json_get_i64(meta_json, "ttl_s", &ttl_s);
    (void)c_json_get_i64(meta_json, "swr_s", &swr_s);
    (void)c_json_get_i64(meta_json, "sie_s", &sie_s);
    (void)c_json_get_i64(meta_json, "total_size", &total_size);
    (void)c_json_get_i64(meta_json, "max_bytes", &max_bytes);
    (void)c_json_get_i64(meta_json, "min_free_mb", &min_free_mb);
    (void)c_json_get_i64(meta_json, "inactive_s", &inactive_s);
    if (ttl_s < 0) ttl_s = 0;

    int64_t now_s = yam_pal_unix_time();
    uint32_t body_crc = c_crc32c(body, body_len);

    yam_cache_disk_hdr_t dh;
    memset(&dh, 0, sizeof(dh));
    dh.magic = YAM_CACHE_DISK_MAGIC;
    dh.body_crc32c = body_crc;
    dh.body_len = body_len;
    dh.status = (int32_t)status;
    dh.total_size = (total_size > 0) ? (uint64_t)total_size : (uint64_t)body_len;
    dh.stored_at_s = now_s;
    dh.expires_at_s = now_s + ttl_s;
    dh.stale_until_s = dh.expires_at_s + (swr_s > 0 ? swr_s : 0);
    dh.stale_err_until_s = dh.expires_at_s + (sie_s > 0 ? sie_s : 0);
    c_copy_str(dh.zone, sizeof(dh.zone), zone);
    c_copy_str(dh.ctype, sizeof(dh.ctype), ctype);
    c_copy_str(dh.etag, sizeof(dh.etag), etag);
    c_copy_str(dh.last_modified, sizeof(dh.last_modified), last_mod);
    c_copy_str(dh.vary_hdrs, sizeof(dh.vary_hdrs), vary_hdrs);
    c_copy_str(dh.tags, sizeof(dh.tags), tags);
    c_copy_str(dh.url, sizeof(dh.url), url);
    c_copy_str(dh.base_hash, sizeof(dh.base_hash), base_hash);
    c_copy_str(dh.extra_hdrs, sizeof(dh.extra_hdrs), extra_hdrs);

    if (c_disk_write_atomic(a, key_hash, &dh, body, body_len) != 0) return -2;

    uint32_t sh = c_shard_of(key_hash);
    c_spin_lock(&a->shard_locks[sh]);
    yam_cache_zone_t *z = c_zone_get(a, zone);
    int idx = c_find_entry_unlocked(a, key_hash);
    if (idx < 0) {
        uint64_t oldest_tk = 0xFFFFFFFFFFFFFFFFULL;
        for (uint32_t i = 0; i < YAM_CACHE_MAX_ENTRIES; i++) {
            if (!a->entries[i].in_use) { idx = (int)i; break; }
            if (a->entries[i].lru_tick < oldest_tk) { oldest_tk = a->entries[i].lru_tick; idx = (int)i; }
        }
        if (idx >= 0 && a->entries[idx].in_use) {
            c_evict_entry_unlocked(a, &a->entries[idx], 0);
        }
    } else {
        yam_cache_entry_t *old = &a->entries[idx];
        yam_cache_zone_t *oz = c_zone_get(a, old->zone);
        if (oz->t2_bytes >= old->body_len) __atomic_sub_fetch(&oz->t2_bytes, (uint64_t)old->body_len, __ATOMIC_RELAXED);
        if (oz->t2_items > 0) __atomic_sub_fetch(&oz->t2_items, 1u, __ATOMIC_RELAXED);
        c_t1_free_slot(a, old, oz);
    }
    if (idx < 0) { c_spin_unlock(&a->shard_locks[sh]); return -3; }

    yam_cache_entry_t *e = &a->entries[idx];
    memset(e, 0, sizeof(*e));
    e->t1_slot = -1;
    e->status = (int32_t)status;
    e->body_len = body_len;
    e->total_size = dh.total_size;
    e->stored_at_s = dh.stored_at_s;
    e->expires_at_s = dh.expires_at_s;
    e->stale_until_s = dh.stale_until_s;
    e->stale_err_until_s = dh.stale_err_until_s;
    e->last_access_s = now_s;
    e->lru_tick = __atomic_add_fetch(&a->lru_clock, 1ULL, __ATOMIC_RELAXED);
    e->crc32c_body = body_crc;
    c_copy_str(e->key_hash, sizeof(e->key_hash), key_hash);
    c_copy_str(e->base_hash, sizeof(e->base_hash), base_hash);
    c_copy_str(e->zone, sizeof(e->zone), zone);
    c_copy_str(e->url, sizeof(e->url), url);
    c_copy_str(e->tags, sizeof(e->tags), tags);
    c_copy_str(e->vary_hdrs, sizeof(e->vary_hdrs), vary_hdrs);
    c_copy_str(e->etag, sizeof(e->etag), etag);
    c_copy_str(e->last_modified, sizeof(e->last_modified), last_mod);
    c_copy_str(e->ctype, sizeof(e->ctype), ctype);
    c_copy_str(e->extra_hdrs, sizeof(e->extra_hdrs), extra_hdrs);
    if (body_len <= YAM_CACHE_T1_SLOT_SZ) {
        e->t1_slot = c_t1_alloc_and_store(a, (uint32_t)idx, body, body_len, z);
    }
    e->crc32c_hdr = c_entry_hdr_crc(e);
    __atomic_store_n(&e->in_use, 1u, __ATOMIC_RELEASE);
    __atomic_add_fetch(&z->t2_bytes, (uint64_t)body_len, __ATOMIC_RELAXED);
    __atomic_add_fetch(&z->t2_items, 1u, __ATOMIC_RELAXED);

    if (max_bytes > 0 || min_free_mb > 0) {
        (void)c_sweep_internal(a, zone, max_bytes, min_free_mb, inactive_s);
    }
    c_spin_unlock(&a->shard_locks[sh]);
    return (int64_t)body_len;
}

int64_t yam_pal_cache_put_str(int64_t shm_id, const char *meta_json, const char *body) {
    const char *b = body ? body : "";
    return c_put_bytes(shm_id, meta_json, (const uint8_t *)b, (uint32_t)strlen(b));
}

int64_t yam_pal_cache_put_buf(int64_t shm_id, const char *meta_json, const void *buf, int64_t off, int64_t len) {
    if (!buf || off < 0 || len < 0) return -1;
    return c_put_bytes(shm_id, meta_json, (const uint8_t *)buf + (size_t)off, (uint32_t)len);
}

int64_t yam_pal_cache_refresh_meta(int64_t shm_id, const char *key_hash, int64_t ttl_s, int64_t swr_s,
                                   int64_t sie_s, const char *etag, const char *last_mod, const char *extra_hdrs) {
    if (!c_is_hex64(key_hash)) return -1;
    yam_cache_shm_t *a = c_arena(shm_id);
    if (!a) return -1;
    uint32_t sh = c_shard_of(key_hash);
    c_spin_lock(&a->shard_locks[sh]);
    int idx = c_find_entry_unlocked(a, key_hash);
    if (idx < 0) { c_spin_unlock(&a->shard_locks[sh]); return -1; }
    yam_cache_entry_t *e = &a->entries[idx];
    int64_t now_s = yam_pal_unix_time();
    if (ttl_s < 0) ttl_s = 0;
    e->stored_at_s = now_s;
    e->expires_at_s = now_s + ttl_s;
    e->stale_until_s = e->expires_at_s + (swr_s > 0 ? swr_s : 0);
    e->stale_err_until_s = e->expires_at_s + (sie_s > 0 ? sie_s : 0);
    e->last_access_s = now_s;
    e->lru_tick = __atomic_add_fetch(&a->lru_clock, 1ULL, __ATOMIC_RELAXED);
    if (etag && etag[0]) c_copy_str(e->etag, sizeof(e->etag), etag);
    if (last_mod && last_mod[0]) c_copy_str(e->last_modified, sizeof(e->last_modified), last_mod);
    if (extra_hdrs && extra_hdrs[0]) c_copy_str(e->extra_hdrs, sizeof(e->extra_hdrs), extra_hdrs);
    e->crc32c_hdr = c_entry_hdr_crc(e);

    /* Persist refreshed metadata to disk header without re-downloading body */
    char d1[64], d2[64], fpath[160];
    c_disk_dirs_and_path(key_hash, d1, d2, fpath);
    int fd = open64(fpath, YAM_O_RDONLY, 0);
    if (fd >= 0) {
        yam_cache_disk_hdr_t dh;
        if (c_read_all(fd, &dh, sizeof(dh)) == 0 && dh.magic == YAM_CACHE_DISK_MAGIC) {
            uint8_t *bcopy = NULL;
            int bok = 1;
            if (dh.body_len > 0 && dh.body_len <= 1048576u) {
                bcopy = (uint8_t *)malloc(dh.body_len);
                if (!bcopy || c_read_all(fd, bcopy, dh.body_len) != 0) bok = 0;
            }
            close(fd);
            if (bok) {
                dh.stored_at_s = e->stored_at_s;
                dh.expires_at_s = e->expires_at_s;
                dh.stale_until_s = e->stale_until_s;
                dh.stale_err_until_s = e->stale_err_until_s;
                c_copy_str(dh.etag, sizeof(dh.etag), e->etag);
                c_copy_str(dh.last_modified, sizeof(dh.last_modified), e->last_modified);
                c_copy_str(dh.extra_hdrs, sizeof(dh.extra_hdrs), e->extra_hdrs);
                (void)c_disk_write_atomic(a, key_hash, &dh, bcopy, dh.body_len);
            }
            if (bcopy) free(bcopy);
        } else {
            close(fd);
        }
    }
    c_spin_unlock(&a->shard_locks[sh]);
    return 0;
}

int64_t yam_pal_cache_note_status(int64_t shm_id, const char *zone, const char *status_name) {
    yam_cache_shm_t *a = c_arena(shm_id);
    if (!a || !status_name) return -1;
    yam_cache_zone_t *z = c_zone_get(a, zone);
    if (strcmp(status_name, "HIT") == 0) __atomic_add_fetch(&z->hits, 1ULL, __ATOMIC_RELAXED);
    else if (strcmp(status_name, "MISS") == 0) __atomic_add_fetch(&z->misses, 1ULL, __ATOMIC_RELAXED);
    else if (strcmp(status_name, "BYPASS") == 0) __atomic_add_fetch(&z->bypasses, 1ULL, __ATOMIC_RELAXED);
    else if (strcmp(status_name, "EXPIRED") == 0) __atomic_add_fetch(&z->expired, 1ULL, __ATOMIC_RELAXED);
    else if (strcmp(status_name, "STALE") == 0) __atomic_add_fetch(&z->stale, 1ULL, __ATOMIC_RELAXED);
    else if (strcmp(status_name, "UPDATING") == 0) __atomic_add_fetch(&z->updating, 1ULL, __ATOMIC_RELAXED);
    else if (strcmp(status_name, "REVALIDATED") == 0) __atomic_add_fetch(&z->revalidated, 1ULL, __ATOMIC_RELAXED);
    return 0;
}

/* ---- Single-Flight Stampede Lock (proxy_cache_lock) ---- */
int64_t yam_pal_cache_lock_acquire(int64_t shm_id, const char *key_hash, int64_t ttl_ms) {
    if (!c_is_hex64(key_hash)) return 1;
    yam_cache_shm_t *a = c_arena(shm_id);
    if (!a) return 1;
    if (ttl_ms <= 0) ttl_ms = 3000;
    uint64_t now_ms = c_mono_ms();
    uint32_t me = c_getpid();
    c_spin_lock(&a->lock_table_lock);
    int free_s = -1;
    for (uint32_t i = 0; i < YAM_CACHE_MAX_LOCKS; i++) {
        yam_cache_lock_t *lk = &a->locks[i];
        if (lk->in_use && lk->expires_ms > now_ms && strcmp(lk->key_hash, key_hash) == 0) {
            if (lk->owner_pid == me) {
                lk->expires_ms = now_ms + (uint64_t)ttl_ms;
                c_spin_unlock(&a->lock_table_lock);
                return 1;
            }
            c_spin_unlock(&a->lock_table_lock);
            return 0;
        }
        if (free_s < 0 && (!lk->in_use || lk->expires_ms <= now_ms)) free_s = (int)i;
    }
    if (free_s >= 0) {
        yam_cache_lock_t *lk = &a->locks[free_s];
        c_copy_str(lk->key_hash, sizeof(lk->key_hash), key_hash);
        lk->owner_pid = me;
        lk->expires_ms = now_ms + (uint64_t)ttl_ms;
        lk->in_use = 1u;
    }
    c_spin_unlock(&a->lock_table_lock);
    return 1;
}

int64_t yam_pal_cache_lock_release(int64_t shm_id, const char *key_hash) {
    if (!c_is_hex64(key_hash)) return 0;
    yam_cache_shm_t *a = c_arena(shm_id);
    if (!a) return 0;
    c_spin_lock(&a->lock_table_lock);
    for (uint32_t i = 0; i < YAM_CACHE_MAX_LOCKS; i++) {
        if (a->locks[i].in_use && strcmp(a->locks[i].key_hash, key_hash) == 0) {
            a->locks[i].in_use = 0u;
            a->locks[i].key_hash[0] = '\0';
        }
    }
    c_spin_unlock(&a->lock_table_lock);
    return 0;
}

/* ---- SWR Refresh & Cache Warmer Queues ---- */
int64_t yam_pal_cache_swr_enqueue(int64_t shm_id, const char *zone, const char *host, const char *path,
                                  const char *scheme, const char *vary_hdrs, const char *vary_vals, const char *key_hash) {
    yam_cache_shm_t *a = c_arena(shm_id);
    if (!a || !host || !path || !key_hash) return -1;
    c_spin_lock(&a->swr_lock);
    int free_s = -1;
    for (uint32_t i = 0; i < YAM_CACHE_MAX_SWR; i++) {
        if (a->swr_q[i].pending && strcmp(a->swr_q[i].key_hash, key_hash) == 0) {
            c_spin_unlock(&a->swr_lock);
            return 0; /* deduplicated */
        }
        if (free_s < 0 && !a->swr_q[i].pending) free_s = (int)i;
    }
    if (free_s >= 0) {
        yam_cache_swr_t *q = &a->swr_q[free_s];
        c_copy_str(q->zone, sizeof(q->zone), zone ? zone : "default");
        c_copy_str(q->host, sizeof(q->host), host);
        c_copy_str(q->path, sizeof(q->path), path);
        c_copy_str(q->scheme, sizeof(q->scheme), scheme ? scheme : "http");
        c_copy_str(q->vary_hdrs, sizeof(q->vary_hdrs), vary_hdrs ? vary_hdrs : "");
        c_copy_str(q->vary_vals, sizeof(q->vary_vals), vary_vals ? vary_vals : "");
        c_copy_str(q->key_hash, sizeof(q->key_hash), key_hash);
        __atomic_store_n(&q->pending, 1u, __ATOMIC_RELEASE);
    }
    c_spin_unlock(&a->swr_lock);
    return (free_s >= 0) ? 1 : 0;
}

const char *yam_pal_cache_swr_pop(int64_t shm_id) {
    yam_cache_shm_t *a = c_arena(shm_id);
    if (!a) return "";
    char *out = c_buf_ensure(1024);
    if (!out) return "";
    out[0] = '\0';
    c_spin_lock(&a->swr_lock);
    for (uint32_t i = 0; i < YAM_CACHE_MAX_SWR; i++) {
        if (a->swr_q[i].pending) {
            yam_cache_swr_t *q = &a->swr_q[i];
            size_t p = 0;
            c_json_append(out, 1024, &p, "{\"zone\":\""); c_json_esc(out, 1024, &p, q->zone);
            c_json_append(out, 1024, &p, "\",\"host\":\""); c_json_esc(out, 1024, &p, q->host);
            c_json_append(out, 1024, &p, "\",\"path\":\""); c_json_esc(out, 1024, &p, q->path);
            c_json_append(out, 1024, &p, "\",\"scheme\":\""); c_json_esc(out, 1024, &p, q->scheme);
            c_json_append(out, 1024, &p, "\",\"vary_hdrs\":\""); c_json_esc(out, 1024, &p, q->vary_hdrs);
            c_json_append(out, 1024, &p, "\",\"vary_vals\":\""); c_json_esc(out, 1024, &p, q->vary_vals);
            c_json_append(out, 1024, &p, "\",\"key_hash\":\""); c_json_esc(out, 1024, &p, q->key_hash);
            c_json_append(out, 1024, &p, "\"}");
            out[p] = '\0';
            __atomic_store_n(&q->pending, 0u, __ATOMIC_RELEASE);
            break;
        }
    }
    c_spin_unlock(&a->swr_lock);
    return out;
}

int64_t yam_pal_cache_warm_enqueue(int64_t shm_id, const char *host, const char *path) {
    yam_cache_shm_t *a = c_arena(shm_id);
    if (!a || !host || !path) return -1;
    c_spin_lock(&a->warm_lock);
    int free_s = -1;
    for (uint32_t i = 0; i < YAM_CACHE_MAX_WARM; i++) {
        if (a->warm_q[i].pending && strcmp(a->warm_q[i].host, host) == 0 && strcmp(a->warm_q[i].path, path) == 0) {
            c_spin_unlock(&a->warm_lock);
            return 0;
        }
        if (free_s < 0 && !a->warm_q[i].pending) free_s = (int)i;
    }
    if (free_s >= 0) {
        c_copy_str(a->warm_q[free_s].host, sizeof(a->warm_q[free_s].host), host);
        c_copy_str(a->warm_q[free_s].path, sizeof(a->warm_q[free_s].path), path);
        __atomic_store_n(&a->warm_q[free_s].pending, 1u, __ATOMIC_RELEASE);
    }
    c_spin_unlock(&a->warm_lock);
    return (free_s >= 0) ? 1 : 0;
}

const char *yam_pal_cache_warm_pop(int64_t shm_id) {
    yam_cache_shm_t *a = c_arena(shm_id);
    if (!a) return "";
    char *out = c_buf_ensure(512);
    if (!out) return "";
    out[0] = '\0';
    c_spin_lock(&a->warm_lock);
    for (uint32_t i = 0; i < YAM_CACHE_MAX_WARM; i++) {
        if (a->warm_q[i].pending) {
            size_t p = 0;
            c_json_append(out, 512, &p, "{\"host\":\""); c_json_esc(out, 512, &p, a->warm_q[i].host);
            c_json_append(out, 512, &p, "\",\"path\":\""); c_json_esc(out, 512, &p, a->warm_q[i].path);
            c_json_append(out, 512, &p, "\"}");
            out[p] = '\0';
            __atomic_store_n(&a->warm_q[i].pending, 0u, __ATOMIC_RELEASE);
            break;
        }
    }
    c_spin_unlock(&a->warm_lock);
    return out;
}

/* ---- Purge, Sweep & Stats ---- */
int64_t yam_pal_cache_purge(int64_t shm_id, const char *mode, const char *arg) {
    yam_cache_shm_t *a = c_arena(shm_id);
    if (!a || !mode) return -1;
    const char *m = mode;
    const char *av = arg ? arg : "";
    int64_t count = 0;
    for (uint32_t s = 0; s < YAM_CACHE_SHARDS; s++) c_spin_lock(&a->shard_locks[s]);
    for (uint32_t i = 0; i < YAM_CACHE_MAX_ENTRIES; i++) {
        yam_cache_entry_t *e = &a->entries[i];
        if (!e->in_use) continue;
        int match = 0;
        if (strcmp(m, "all") == 0) match = 1;
        else if (strcmp(m, "zone") == 0) match = (av[0] && strcmp(e->zone, av) == 0);
        else if (strcmp(m, "url") == 0) match = (av[0] && (strcmp(e->url, av) == 0 || strcmp(e->key_hash, av) == 0));
        else if (strcmp(m, "prefix") == 0) match = (av[0] && strncmp(e->url, av, strlen(av)) == 0);
        else if (strcmp(m, "tag") == 0) match = c_tags_contain(e->tags, av);
        if (match) {
            c_evict_entry_unlocked(a, e, 1);
            count++;
        }
    }
    for (int s = (int)YAM_CACHE_SHARDS - 1; s >= 0; s--) c_spin_unlock(&a->shard_locks[s]);
    return count;
}

int64_t yam_pal_cache_sweep(int64_t shm_id, const char *zone, int64_t max_bytes,
                            int64_t min_free_mb, int64_t inactive_s) {
    yam_cache_shm_t *a = c_arena(shm_id);
    if (!a) return -1;
    for (uint32_t s = 0; s < YAM_CACHE_SHARDS; s++) c_spin_lock(&a->shard_locks[s]);
    int64_t ev = c_sweep_internal(a, zone, max_bytes, min_free_mb, inactive_s);
    for (int s = (int)YAM_CACHE_SHARDS - 1; s >= 0; s--) c_spin_unlock(&a->shard_locks[s]);
    return ev;
}

const char *yam_pal_cache_stats_json(int64_t shm_id) {
    yam_cache_shm_t *a = c_arena(shm_id);
    if (!a) return "{\"ok\":false,\"zones\":[]}";
    char *out = c_buf_ensure(8192);
    if (!out) return "{\"ok\":false,\"zones\":[]}";
    int64_t free_mb = c_free_disk_mb();
    size_t p = 0;
    c_json_append(out, 8192, &p, "{\"ok\":true,\"version\":1,\"free_disk_mb\":");
    p += c_fmt_i64(free_mb, out + p);
    c_json_append(out, 8192, &p, ",\"zones\":[");
    int first = 1;
    for (uint32_t i = 0; i < YAM_CACHE_MAX_ZONES; i++) {
        yam_cache_zone_t *z = &a->zones[i];
        if (!z->name[0]) continue;
        if (!first) out[p++] = ',';
        first = 0;
        c_json_append(out, 8192, &p, "{\"name\":\""); c_json_esc(out, 8192, &p, z->name);
        c_json_append(out, 8192, &p, "\",\"hits\":"); p += c_fmt_u64(z->hits, out + p);
        c_json_append(out, 8192, &p, ",\"misses\":"); p += c_fmt_u64(z->misses, out + p);
        c_json_append(out, 8192, &p, ",\"bypasses\":"); p += c_fmt_u64(z->bypasses, out + p);
        c_json_append(out, 8192, &p, ",\"expired\":"); p += c_fmt_u64(z->expired, out + p);
        c_json_append(out, 8192, &p, ",\"stale\":"); p += c_fmt_u64(z->stale, out + p);
        c_json_append(out, 8192, &p, ",\"updating\":"); p += c_fmt_u64(z->updating, out + p);
        c_json_append(out, 8192, &p, ",\"revalidated\":"); p += c_fmt_u64(z->revalidated, out + p);
        c_json_append(out, 8192, &p, ",\"evictions\":"); p += c_fmt_u64(z->evictions, out + p);
        c_json_append(out, 8192, &p, ",\"purges\":"); p += c_fmt_u64(z->purges, out + p);
        c_json_append(out, 8192, &p, ",\"t1_bytes\":"); p += c_fmt_u64(z->t1_bytes, out + p);
        c_json_append(out, 8192, &p, ",\"t2_bytes\":"); p += c_fmt_u64(z->t2_bytes, out + p);
        c_json_append(out, 8192, &p, ",\"t1_items\":"); p += c_fmt_u64(z->t1_items, out + p);
        c_json_append(out, 8192, &p, ",\"t2_items\":"); p += c_fmt_u64(z->t2_items, out + p);
        out[p++] = '}';
    }
    c_json_append(out, 8192, &p, "]}");
    out[p] = '\0';
    return out;
}

/* ---- RFC 7231 IMF-fixdate Parser for Expires / If-Modified-Since ---- */
static int c_month_num(const char *m) {
    if (c_str_starts_ci(m, "Jan")) return 1;
    if (c_str_starts_ci(m, "Feb")) return 2;
    if (c_str_starts_ci(m, "Mar")) return 3;
    if (c_str_starts_ci(m, "Apr")) return 4;
    if (c_str_starts_ci(m, "May")) return 5;
    if (c_str_starts_ci(m, "Jun")) return 6;
    if (c_str_starts_ci(m, "Jul")) return 7;
    if (c_str_starts_ci(m, "Aug")) return 8;
    if (c_str_starts_ci(m, "Sep")) return 9;
    if (c_str_starts_ci(m, "Oct")) return 10;
    if (c_str_starts_ci(m, "Nov")) return 11;
    if (c_str_starts_ci(m, "Dec")) return 12;
    return 0;
}

static int c_parse_dec(const char **pp, int max_dig) {
    const char *p = *pp;
    while (*p == ' ' || *p == '\t') p++;
    int v = 0, d = 0;
    while (*p >= '0' && *p <= '9' && d < max_dig) {
        v = v * 10 + (*p - '0');
        p++; d++;
    }
    *pp = p;
    return (d > 0) ? v : -1;
}

static int c_is_leap(int y) {
    return (y % 4 == 0 && (y % 100 != 0 || y % 400 == 0));
}

int64_t yam_pal_cache_parse_http_date(const char *s) {
    if (!s || !s[0]) return 0;
    const char *p = s;
    /* Skip optional weekday + comma ("Sun, ") */
    while (*p && *p != ',' && *p != ' ') p++;
    if (*p == ',') p++;
    while (*p == ' ') p++;
    int day = c_parse_dec(&p, 2);
    while (*p == ' ' || *p == '-') p++;
    int mon = c_month_num(p);
    while (*p && *p != ' ' && *p != '-') p++;
    while (*p == ' ' || *p == '-') p++;
    int year = c_parse_dec(&p, 4);
    while (*p == ' ') p++;
    int hour = c_parse_dec(&p, 2);
    if (*p == ':') p++;
    int min = c_parse_dec(&p, 2);
    if (*p == ':') p++;
    int sec = c_parse_dec(&p, 2);
    if (day < 1 || day > 31 || mon < 1 || mon > 12 || year < 1970 ||
        hour < 0 || hour > 23 || min < 0 || min > 59 || sec < 0 || sec > 60) {
        return 0;
    }
    static const int mdays[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    int64_t days = 0;
    for (int y = 1970; y < year; y++) days += c_is_leap(y) ? 366 : 365;
    for (int m = 1; m < mon; m++) {
        days += mdays[m - 1];
        if (m == 2 && c_is_leap(year)) days += 1;
    }
    days += (int64_t)(day - 1);
    return days * 86400LL + (int64_t)hour * 3600LL + (int64_t)min * 60LL + (int64_t)sec;
}
