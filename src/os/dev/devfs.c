/* ============================================================================
 * YamKernel — /dev Device Filesystem
 * Provides /dev/null, /dev/zero, /dev/urandom, /dev/random, /dev/tty0-5,
 * /dev/fb0, /dev/console
 * ============================================================================ */
#include "../../lib/kprintf.h"
#include "../../lib/string.h"
#include "../../lib/spinlock.h"
#include "../../mem/heap.h"
#include "../../cpu/cpuid.h"
#include "../../cpu/tsc.h"
#include "../../drivers/crypto/virtio_rng.h"
#include "../../drivers/video/framebuffer.h"
#include "../../drivers/watchdog/wdt.h"
#include "../../net/net_socket.h"
#include "pty.h"
#include <nexus/types.h>
#include <nexus/errno.h>

/* Forward declarations */
extern void vtty_write_char(int tty_id, char c);
extern int  vtty_read_char(int tty_id);
extern int  g_active_vtty;

/* ---- /dev/null & /dev/zero ---- */
static isize devnull_read(const char *p, void *buf, usize count, usize off) {
    (void)p; (void)buf; (void)count; (void)off; return 0;
}
static isize devnull_write(const char *p, const void *buf, usize count) {
    (void)p; (void)buf; return (isize)count;
}
static isize devzero_read(const char *p, void *buf, usize count, usize off) {
    (void)p; (void)off;
    if (buf && count > 0) memset(buf, 0, count);
    return (isize)count;
}

/* ---- /dev/urandom ChaCha20 CSPRNG ---- */
static spinlock_t g_rng_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_FILES, "devfs_rng");
static u32 g_rng_key[8];
static u32 g_rng_nonce[2];
static u64 g_rng_counter = 0;
static bool g_rng_seeded = false;
static u64 g_rng_reseed_count = 0;
static u64 g_rng_rdrand_bytes = 0;
static u64 g_rng_rdseed_bytes = 0;
static u64 g_rng_virtio_bytes = 0;
static bool g_rng_health_ok = false;

static inline u32 rng_rotl32(u32 v, int n) {
    return (v << n) | (v >> (32 - n));
}

static void rng_quarter_round(u32 *a, u32 *b, u32 *c, u32 *d) {
    *a += *b; *d = rng_rotl32(*d ^ *a, 16);
    *c += *d; *b = rng_rotl32(*b ^ *c, 12);
    *a += *b; *d = rng_rotl32(*d ^ *a, 8);
    *c += *d; *b = rng_rotl32(*b ^ *c, 7);
}

static void rng_chacha20_block(u32 out[16], const u32 key[8], u64 counter, const u32 nonce[2]) {
    static const u32 sigma[4] = { 0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u };
    u32 x[16];
    x[0] = sigma[0]; x[1] = sigma[1]; x[2] = sigma[2]; x[3] = sigma[3];
    for (int i = 0; i < 8; i++) x[4 + i] = key[i];
    x[12] = (u32)(counter & 0xFFFFFFFFu);
    x[13] = (u32)(counter >> 32);
    x[14] = nonce[0];
    x[15] = nonce[1];
    u32 w[16];
    for (int i = 0; i < 16; i++) w[i] = x[i];
    for (int i = 0; i < 10; i++) {
        rng_quarter_round(&w[0], &w[4], &w[8],  &w[12]);
        rng_quarter_round(&w[1], &w[5], &w[9],  &w[13]);
        rng_quarter_round(&w[2], &w[6], &w[10], &w[14]);
        rng_quarter_round(&w[3], &w[7], &w[11], &w[15]);
        rng_quarter_round(&w[0], &w[5], &w[10], &w[15]);
        rng_quarter_round(&w[1], &w[6], &w[11], &w[12]);
        rng_quarter_round(&w[2], &w[7], &w[8],  &w[13]);
        rng_quarter_round(&w[3], &w[4], &w[9],  &w[14]);
    }
    for (int i = 0; i < 16; i++) out[i] = w[i] + x[i];
}

static u64 rng_hw_entropy(void) {
    const cpuid_info_t *ci = cpuid_get_info();
    u64 v = tsc_read() ^ (clock_monotonic_ns() * 0x9E3779B97F4A7C15ULL);
    if (ci->has_rdrand) {
        u64 r = 0;
        unsigned char ok = 0;
        for (int tries = 0; tries < 8; tries++) {
            __asm__ volatile("rdrand %0; setc %1" : "=r"(r), "=qm"(ok) :: "cc");
            if (ok) {
                v ^= r;
                __atomic_fetch_add(&g_rng_rdrand_bytes, sizeof(u64), __ATOMIC_RELAXED);
                break;
            }
        }
    }
    if (ci->has_rdseed) {
        u64 r = 0;
        unsigned char ok = 0;
        for (int tries = 0; tries < 8; tries++) {
            __asm__ volatile("rdseed %0; setc %1" : "=r"(r), "=qm"(ok) :: "cc");
            if (ok) {
                v ^= (r * 0xD6E8FEB86659FD93ULL);
                __atomic_fetch_add(&g_rng_rdseed_bytes, sizeof(u64), __ATOMIC_RELAXED);
                break;
            }
        }
    }
    return v;
}

static void rng_seed_locked(const u8 *extra, usize len) {
    for (int i = 0; i < 8; i++) {
        u64 e = rng_hw_entropy() ^ ((u64)i * 0xBF58476D1CE4E5B9ULL);
        g_rng_key[i] ^= (u32)(e ^ (e >> 32));
    }
    if (extra && len > 0) {
        for (usize i = 0; i < len; i++) {
            g_rng_key[i & 7] = rng_rotl32(g_rng_key[i & 7], 5) ^ (u32)extra[i];
        }
    }
    u64 n = rng_hw_entropy();
    g_rng_nonce[0] ^= (u32)(n & 0xFFFFFFFFu);
    g_rng_nonce[1] ^= (u32)(n >> 32);
    g_rng_seeded = true;
    g_rng_reseed_count++;
    g_rng_health_ok = virtio_rng_present() ? virtio_rng_health_ok() : true;
}

static void rng_pull_virtio_reseed(void) {
    if (!virtio_rng_present()) return;
    u8 hw_seed[32];
    usize n = virtio_rng_read(hw_seed, sizeof(hw_seed));
    if (n > 0) {
        u64 flags = spin_lock_irqsave(&g_rng_lock);
        rng_seed_locked(hw_seed, n);
        g_rng_virtio_bytes += n;
        spin_unlock_irqrestore(&g_rng_lock, flags);
        memset(hw_seed, 0, sizeof(hw_seed));
    }
}

static isize devurandom_read(const char *p, void *buf, usize count, usize off);

/* Kernel-internal CSPRNG draw (used by WireGuard ephemeral keys etc.). */
void devfs_rng_bytes(u8 *out, usize len) {
    if (!out || len == 0) return;
    (void)devurandom_read("", out, len, 0);
}

void devfs_rng_get_stats(u64 *reseeds, u64 *virtio_b, u64 *rdrand_b, u64 *rdseed_b, bool *health_ok) {
    u64 flags = spin_lock_irqsave(&g_rng_lock);
    if (reseeds) *reseeds = g_rng_reseed_count;
    if (virtio_b) *virtio_b = g_rng_virtio_bytes;
    if (rdrand_b) *rdrand_b = g_rng_rdrand_bytes;
    if (rdseed_b) *rdseed_b = g_rng_rdseed_bytes;
    if (health_ok) *health_ok = g_rng_seeded && (!virtio_rng_present() || virtio_rng_health_ok()) && g_rng_health_ok;
    spin_unlock_irqrestore(&g_rng_lock, flags);
}

static isize devurandom_read(const char *p, void *buf, usize count, usize off) {
    (void)p; (void)off;
    if (!buf) return -1;
    if (count == 0) return 0;

    if (virtio_rng_present() && (__atomic_load_n(&g_rng_counter, __ATOMIC_RELAXED) & 63ULL) == 0) {
        rng_pull_virtio_reseed();
    }

    u8 *out = (u8 *)buf;
    usize pos = 0;
    u32 block[16];
    u32 key[8];
    u32 nonce[2];
    u64 ctr_base;

    u64 flags = spin_lock_irqsave(&g_rng_lock);
    if (!g_rng_seeded) rng_seed_locked(NULL, 0);
    /* Mix fresh TSC entropy into nonce before taking snapshot */
    g_rng_nonce[0] ^= (u32)tsc_read();
    usize blocks = (count + 63u) / 64u;
    ctr_base = g_rng_counter;
    g_rng_counter += blocks;
    for (int i = 0; i < 8; i++) key[i] = g_rng_key[i];
    nonce[0] = g_rng_nonce[0];
    nonce[1] = g_rng_nonce[1];
    spin_unlock_irqrestore(&g_rng_lock, flags);

    for (usize b = 0; b < blocks; b++) {
        rng_chacha20_block(block, key, ctr_base + b, nonce);
        usize avail = count - pos;
        if (avail > 64) avail = 64;
        memcpy(out + pos, block, avail);
        pos += avail;
    }
    memset(block, 0, sizeof(block));
    memset(key, 0, sizeof(key));
    return (isize)count;
}

static isize devurandom_write(const char *p, const void *buf, usize count) {
    (void)p;
    if (!buf && count > 0) return -1;
    u64 flags = spin_lock_irqsave(&g_rng_lock);
    rng_seed_locked((const u8 *)buf, count);
    spin_unlock_irqrestore(&g_rng_lock, flags);
    return (isize)count;
}

/* ---- /dev/tty0..5 ---- */
static int tty_id_from_path(const char *path) {
    /* path = "/tty0" etc. */
    if (path[0] == '/') path++;
    if (path[0] == 't' && path[1] == 't' && path[2] == 'y' && path[3] >= '0' && path[3] <= '5')
        return path[3] - '0';
    if (strcmp(path, "tty") == 0) return g_active_vtty;
    if (strcmp(path, "console") == 0) return g_active_vtty;
    return -1;
}

static isize devtty_read(const char *path, void *buf, usize count, usize off) {
    (void)off;
    int id = tty_id_from_path(path);
    if (id < 0) return -1;
    u8 *out = (u8 *)buf; usize i = 0;
    while (i < count) {
        int c = vtty_read_char(id);
        if (c < 0) break;
        out[i++] = (u8)c;
        if (c == '\n') break;
    }
    return (isize)i;
}

static isize devtty_write(const char *path, const void *buf, usize count) {
    int id = tty_id_from_path(path);
    if (id < 0) id = g_active_vtty;
    const char *s = (const char *)buf;
    for (usize i = 0; i < count; i++) vtty_write_char(id, s[i]);
    return (isize)count;
}

/* ---- /dev/fb0 (Limine/UEFI GOP linear framebuffer, Phase 4 t5) ----
 * Bounds-checked byte access into the linear framebuffer. Headless serial
 * boots have no GOP framebuffer and return -ENODEV. */
static isize devfb_read(const char *p, void *buf, usize count, usize off) {
    (void)p;
    if (!fb_is_ready()) return -ENODEV;
    if (!buf && count > 0) return -EINVAL;
    return fb_read_bytes(off, buf, count);
}
static isize devfb_write(const char *p, const void *buf, usize count) {
    (void)p;
    if (!fb_is_ready()) return -ENODEV;
    if (!buf && count > 0) return -EINVAL;
    return fb_write_bytes(0, buf, count);
}

/* Offset-aware /dev write (pwrite64 on fb0). Other devices ignore the offset. */
isize devfs_write(const char *path, const void *buf, usize count);
isize devfs_write_at(const char *path, const void *buf, usize count, usize offset) {
    if (path[0] == '/') path++;
    if (strcmp(path, "fb0") == 0) {
        if (!fb_is_ready()) return -ENODEV;
        if (!buf && count > 0) return -EINVAL;
        return fb_write_bytes(offset, buf, count);
    }
    return devfs_write(path, buf, count);
}

/* Mode/stride query backing the /dev/fb0 ioctl (YAM_FB_OP_QUERY). */
int devfs_fb_get_geometry(u64 *width, u64 *height, u64 *pitch, u32 *bpp, u64 *size) {
    if (!fb_is_ready()) return -ENODEV;
    if (width)  *width  = (u64)fb_get_width();
    if (height) *height = (u64)fb_get_height();
    if (pitch)  *pitch  = (u64)fb_get_pitch();
    if (bpp)    *bpp    = fb_get_bpp();
    if (size)   *size   = (u64)fb_get_byte_size();
    return 0;
}

/* ---- Dispatch ---- */

bool devfs_exists(const char *path) {
    if (path[0] == '/') path++;
    if (strcmp(path, "null") == 0)    return true;
    if (strcmp(path, "zero") == 0)    return true;
    if (strcmp(path, "urandom") == 0) return true;
    if (strcmp(path, "random") == 0)  return true;
    if (strcmp(path, "fb0") == 0)     return true;
    if (strcmp(path, "i2c0") == 0 || strcmp(path, "spi0") == 0 ||
        strcmp(path, "gpio0") == 0 || strcmp(path, "acpi") == 0 ||
        strcmp(path, "watchdog") == 0) return true;
    if (pty_path_exists(path))        return true;
    if (strcmp(path, "tty") == 0)     return true;
    if (strcmp(path, "console") == 0) return true;
    if (path[0]=='t'&&path[1]=='t'&&path[2]=='y'&&path[3]>='0'&&path[3]<='5') return true;
    return false;
}

isize devfs_read(const char *path, void *buf, usize count, usize offset) {
    if (path[0] == '/') path++;
    if (strcmp(path, "null") == 0)
        return devnull_read(path, buf, count, offset);
    if (strcmp(path, "zero") == 0)
        return devzero_read(path, buf, count, offset);
    if (strcmp(path, "urandom") == 0 || strcmp(path, "random") == 0)
        return devurandom_read(path, buf, count, offset);
    if (strcmp(path, "fb0") == 0) return devfb_read(path, buf, count, offset);
    if (strcmp(path, "watchdog") == 0) return wdt_is_ready() ? 0 : -ENODEV;
    if (strcmp(path, "i2c0") == 0 || strcmp(path, "spi0") == 0 ||
        strcmp(path, "gpio0") == 0 || strcmp(path, "acpi") == 0) return -EINVAL;
    /* tty devices */
    return devtty_read(path, buf, count, offset);
}

isize devfs_write(const char *path, const void *buf, usize count) {
    if (path[0] == '/') path++;
    if (strcmp(path, "null") == 0 || strcmp(path, "zero") == 0)
        return devnull_write(path, buf, count);
    if (strcmp(path, "urandom") == 0 || strcmp(path, "random") == 0)
        return devurandom_write(path, buf, count);
    if (strcmp(path, "fb0") == 0)  return devfb_write(path, buf, count);
    if (strcmp(path, "watchdog") == 0) {
        if (!wdt_is_ready()) return -ENODEV;
        if (buf && count > 0 && ((const char *)buf)[0] == 'V') {
            (void)wdt_disarm();
        } else {
            (void)wdt_pet();
        }
        return (isize)count;
    }
    if (strcmp(path, "i2c0") == 0 || strcmp(path, "spi0") == 0 ||
        strcmp(path, "gpio0") == 0 || strcmp(path, "acpi") == 0) return -EINVAL;
    return devtty_write(path, buf, count);
}

void devfs_init(void) {
    u8 vrng_seed[64];
    usize vrng_n = virtio_rng_read(vrng_seed, sizeof(vrng_seed));
    u64 flags = spin_lock_irqsave(&g_rng_lock);
    rng_seed_locked(vrng_n > 0 ? vrng_seed : NULL, vrng_n);
    g_rng_virtio_bytes += vrng_n;
    spin_unlock_irqrestore(&g_rng_lock, flags);
    memset(vrng_seed, 0, sizeof(vrng_seed));
    kprintf_color(0xFF00FF88,
                  "[DEVFS] /dev ready: null, zero, urandom, random, tty0-5, ptmx/pts, fb0, i2c0, spi0, gpio0, acpi, console (csprng=%s)\n",
                  g_rng_health_ok ? "PASS" : "WARN");
}
