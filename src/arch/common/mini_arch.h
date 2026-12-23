/* ============================================================================
 * YamOS multi-arch bootstrap shared helpers (Phase 10 t5)
 *
 * Freestanding, header-only code shared by the AArch64 and RISC-V 64 QEMU virt
 * bootstrap kernels: a minimal flattened-device-tree (FDT/DTB) parser and an
 * interactive serial shell with `help/uname/arch/echo/mem/ticks/uptime/halt`
 * commands.  No libc is required.
 * ============================================================================ */
#ifndef YAM_ARCH_COMMON_MINI_ARCH_H
#define YAM_ARCH_COMMON_MINI_ARCH_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t  i64;
typedef size_t   usize;

#define MINI_NULL ((void *)0)

/* ---- tiny freestanding string/memory helpers ---------------------------- */
static inline usize mini_strlen(const char *s) {
    usize n = 0;
    while (s && s[n]) n++;
    return n;
}
static inline int mini_strcmp(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return (int)(u8)*a - (int)(u8)*b;
}
static inline int mini_strncmp(const char *a, const char *b, usize n) {
    for (usize i = 0; i < n; i++) {
        if (a[i] != b[i] || !a[i]) return (int)(u8)a[i] - (int)(u8)b[i];
    }
    return 0;
}
static inline void *mini_memset(void *dst, int c, usize n) {
    u8 *d = (u8 *)dst;
    for (usize i = 0; i < n; i++) d[i] = (u8)c;
    return dst;
}
static inline void *mini_memcpy(void *dst, const void *src, usize n) {
    u8 *d = (u8 *)dst;
    const u8 *s = (const u8 *)src;
    for (usize i = 0; i < n; i++) d[i] = s[i];
    return dst;
}

/* ---- minimal FDT (flattened device tree) parser ------------------------- */
typedef struct {
    u64  mem_base;
    u64  mem_size;
    u32  cpu_count;
    u32  timebase_hz;
    bool has_stdout_path;
    char stdout_path[64];
    bool has_bootargs;
    char bootargs[128];
    u32  version;
    u32  total_size;
} fdt_info_t;

static inline u32 fdt_be32(const u8 *p) {
    return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | (u32)p[3];
}
static inline u64 fdt_be64(const u8 *p) {
    return ((u64)fdt_be32(p) << 32) | (u64)fdt_be32(p + 4);
}
static inline u32 fdt_align4(u32 x) { return (x + 3u) & ~3u; }

static inline void fdt_copy_str(char *dst, usize cap, const u8 *src, u32 maxlen) {
    usize i = 0;
    while (i + 1 < cap && i < maxlen && src[i]) {
        dst[i] = (char)src[i];
        i++;
    }
    dst[i] = 0;
}

/* Parse memory, cpus, timebase-frequency, chosen stdout-path and bootargs.
 * Returns false if the blob does not carry the FDT magic. */
static inline bool fdt_parse(const void *dtb, fdt_info_t *out) {
    if (!dtb || !out) return false;
    mini_memset(out, 0, sizeof(*out));
    const u8 *b = (const u8 *)dtb;
    if (fdt_be32(b) != 0xd00dfeedu) return false;
    out->total_size = fdt_be32(b + 4);
    u32 off_struct  = fdt_be32(b + 8);
    u32 off_strings = fdt_be32(b + 12);
    out->version    = fdt_be32(b + 20);
    if (out->total_size < 40u || off_struct >= out->total_size ||
        off_strings >= out->total_size)
        return false;

    const u8 *p = b + off_struct;
    const u8 *end = b + out->total_size;
    const u8 *strs = b + off_strings;

    int depth = 0;
    bool in_memory = false;
    bool in_chosen = false;
    bool in_cpus = false;
    while (p + 4 <= end) {
        u32 tok = fdt_be32(p);
        p += 4;
        if (tok == 1u) { /* FDT_BEGIN_NODE */
            const char *name = (const char *)p;
            u32 len = (u32)mini_strlen(name);
            p += fdt_align4(len + 1u);
            depth++;
            if (depth == 2) {
                in_memory = mini_strncmp(name, "memory", 6) == 0;
                in_chosen = mini_strcmp(name, "chosen") == 0;
                in_cpus   = mini_strcmp(name, "cpus") == 0;
            } else if (depth == 3 && in_cpus && mini_strncmp(name, "cpu@", 4) == 0) {
                out->cpu_count++;
            }
        } else if (tok == 2u) { /* FDT_END_NODE */
            if (depth == 2) { in_memory = false; in_chosen = false; in_cpus = false; }
            if (depth > 0) depth--;
        } else if (tok == 3u) { /* FDT_PROP */
            if (p + 8 > end) break;
            u32 plen = fdt_be32(p);
            u32 nameoff = fdt_be32(p + 4);
            p += 8;
            if (p + plen > end) break;
            const char *pname = (const char *)(strs + nameoff);
            if (in_memory && depth == 2 && mini_strcmp(pname, "reg") == 0 && plen >= 16) {
                out->mem_base = fdt_be64(p);
                out->mem_size = fdt_be64(p + 8);
            } else if (in_chosen && depth == 2 && mini_strcmp(pname, "stdout-path") == 0) {
                fdt_copy_str(out->stdout_path, sizeof(out->stdout_path), p, plen);
                out->has_stdout_path = true;
            } else if (in_chosen && depth == 2 && mini_strcmp(pname, "bootargs") == 0) {
                fdt_copy_str(out->bootargs, sizeof(out->bootargs), p, plen);
                out->has_bootargs = true;
            } else if (in_cpus && depth == 2 && mini_strcmp(pname, "timebase-frequency") == 0 && plen >= 4) {
                out->timebase_hz = fdt_be32(p);
            }
            p += fdt_align4(plen);
        } else if (tok == 4u) { /* FDT_NOP */
            continue;
        } else if (tok == 9u) { /* FDT_END */
            break;
        } else {
            break;
        }
    }
    if (out->mem_base == 0 && out->mem_size == 0) {
        out->mem_base = 0x40000000ULL;
        out->mem_size = 256ULL * 1024 * 1024;
    }
    if (out->cpu_count == 0) out->cpu_count = 1;
    return true;
}

/* ---- serial shell ------------------------------------------------------- */
typedef struct {
    const char *arch;          /* "aarch64" / "riscv64"                      */
    const char *version;       /* YamOS version string                       */
    void (*putc)(char c);
    int  (*getc)(void);        /* non-blocking: -1 when no char available    */
    u64  (*ticks)(void);       /* monotonic timer ticks                      */
    u32  timer_hz;             /* tick frequency in Hz                       */
    u64  mem_base;
    u64  mem_size;
    u32  page_size;
    u32  phys_bits;
    u32  virt_bits;
    u32  cpu_count;
    bool has_dtb;
    const char *stdout_path;
    void (*poweroff)(void);
} mini_platform_t;

static inline void mini_puts(const mini_platform_t *p, const char *s) {
    while (*s) p->putc(*s++);
}
static inline void mini_put_dec(const mini_platform_t *p, u64 v) {
    char buf[24];
    int i = 0;
    if (v == 0) { p->putc('0'); return; }
    while (v && i < 23) { buf[i++] = (char)('0' + (v % 10)); v /= 10; }
    while (i > 0) p->putc(buf[--i]);
}
static inline void mini_put_hex(const mini_platform_t *p, u64 v) {
    static const char hex[] = "0123456789abcdef";
    p->putc('0'); p->putc('x');
    bool started = false;
    for (int shift = 60; shift >= 0; shift -= 4) {
        u32 d = (u32)((v >> shift) & 0xf);
        if (d || started || shift == 0) { p->putc(hex[d]); started = true; }
    }
}

static inline void mini_shell_banner(const mini_platform_t *p) {
    mini_puts(p, "\n[ARCH] YamOS ");
    mini_puts(p, p->arch);
    mini_puts(p, " bootstrap shell ");
    mini_puts(p, p->version);
    mini_puts(p, " (QEMU virt)\n");
}

static inline void mini_shell_run(const mini_platform_t *p) {
    char line[128];
    usize len = 0;
    mini_shell_banner(p);
    mini_puts(p, "yamos-");
    mini_puts(p, p->arch);
    mini_puts(p, "> ");
    for (;;) {
        int c = p->getc();
        if (c < 0) continue;
        if (c == '\r' || c == '\n') {
            p->putc('\r'); p->putc('\n');
            line[len] = 0;
            /* trim leading spaces */
            char *cmd = line;
            while (*cmd == ' ') cmd++;
            if (mini_strcmp(cmd, "help") == 0) {
                mini_puts(p, "commands: help uname arch echo mem ticks uptime halt reboot\r\n");
            } else if (mini_strcmp(cmd, "uname") == 0) {
                mini_puts(p, "YamOS ");
                mini_puts(p, p->arch);
                mini_puts(p, " ");
                mini_puts(p, p->version);
                mini_puts(p, " bootstrap (multi-arch HAL)\r\n");
            } else if (mini_strcmp(cmd, "arch") == 0) {
                mini_puts(p, "arch=");
                mini_puts(p, p->arch);
                mini_puts(p, " page_size=");
                mini_put_dec(p, p->page_size);
                mini_puts(p, " phys_bits=");
                mini_put_dec(p, p->phys_bits);
                mini_puts(p, " virt_bits=");
                mini_put_dec(p, p->virt_bits);
                mini_puts(p, " cpus=");
                mini_put_dec(p, p->cpu_count);
                mini_puts(p, "\r\n");
            } else if (mini_strncmp(cmd, "echo", 4) == 0 && (cmd[4] == 0 || cmd[4] == ' ')) {
                const char *arg = cmd + 4;
                while (*arg == ' ') arg++;
                mini_puts(p, arg);
                mini_puts(p, "\r\n");
            } else if (mini_strcmp(cmd, "mem") == 0) {
                mini_puts(p, "memory base=");
                mini_put_hex(p, p->mem_base);
                mini_puts(p, " size=");
                mini_put_dec(p, p->mem_size / (1024 * 1024));
                mini_puts(p, " MiB dtb=");
                mini_puts(p, p->has_dtb ? "parsed" : "absent");
                if (p->stdout_path && p->stdout_path[0]) {
                    mini_puts(p, " stdout=");
                    mini_puts(p, p->stdout_path);
                }
                mini_puts(p, "\r\n");
            } else if (mini_strcmp(cmd, "ticks") == 0) {
                mini_puts(p, "ticks=");
                mini_put_dec(p, p->ticks());
                mini_puts(p, " hz=");
                mini_put_dec(p, p->timer_hz);
                mini_puts(p, "\r\n");
            } else if (mini_strcmp(cmd, "uptime") == 0) {
                u64 t = p->ticks();
                u64 ms = p->timer_hz ? (t * 1000ULL) / p->timer_hz : 0;
                mini_puts(p, "uptime_ms=");
                mini_put_dec(p, ms);
                mini_puts(p, "\r\n");
            } else if (mini_strcmp(cmd, "halt") == 0 || mini_strcmp(cmd, "reboot") == 0) {
                mini_puts(p, "[ARCH] poweroff via ");
                mini_puts(p, mini_strcmp(cmd, "halt") == 0 ? "halt" : "reboot");
                mini_puts(p, "\r\n");
                p->poweroff();
                mini_puts(p, "[ARCH] poweroff returned; spinning\r\n");
                for (;;) { }
            } else if (cmd[0]) {
                mini_puts(p, "unknown command: ");
                mini_puts(p, cmd);
                mini_puts(p, "\r\n");
            }
            len = 0;
            mini_puts(p, "yamos-");
            mini_puts(p, p->arch);
            mini_puts(p, "> ");
            continue;
        }
        if (c == 0x7f || c == 0x08) {
            if (len > 0) {
                len--;
                mini_puts(p, "\b \b");
            }
            continue;
        }
        if (c >= 0x20 && c < 0x7f && len + 1 < sizeof(line)) {
            line[len++] = (char)c;
            p->putc((char)c);
        }
    }
}

#endif /* YAM_ARCH_COMMON_MINI_ARCH_H */
