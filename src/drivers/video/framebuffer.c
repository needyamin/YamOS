/* ============================================================================
 * YamKernel - Framebuffer Driver
 * Software text rendering plus boot UI drawing.
 * ============================================================================ */

#include "framebuffer.h"
#include "../../lib/string.h"
#include "../../lib/font.h"
#include "../../lib/spinlock.h"
#include "../../mem/vmm.h"

#define FONT_W 8
#define FONT_H 16

static spinlock_t g_fb_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_CONSOLE_SUB, "fb");

static struct limine_framebuffer *g_fb = NULL;
static u32 *g_pixels = NULL;
static u32 g_pitch4 = 0;
static u32 g_cursor_col = 0;
static u32 g_cursor_row = 0;
static u32 g_max_cols = 0;
static u32 g_max_rows = 0;
static bool g_fb_text_enabled = true;

void fb_init(struct limine_framebuffer *fb) {
    g_fb = fb;
    g_pixels = (u32 *)fb->address;
    g_pitch4 = (u32)(fb->pitch / 4);
    g_max_cols = (u32)(fb->width / FONT_W);
    g_max_rows = (u32)(fb->height / FONT_H);
    g_cursor_col = 0;
    g_cursor_row = 0;
    g_fb_text_enabled = true;
    fb_clear(FB_COLOR_DARK_BG);
}

void fb_put_pixel(u32 x, u32 y, u32 color) {
    if (!g_pixels || x >= g_fb->width || y >= g_fb->height) return;
    g_pixels[y * g_pitch4 + x] = color;
}

void fb_clear(u32 color) {
    if (!g_pixels) return;
    u64 f = spin_lock_irqsave(&g_fb_lock);
    u64 total = (u64)g_pitch4 * g_fb->height;
    u32 *p = g_pixels;
    u32 *end = p + total;
    while (p + 8 <= end) {
        p[0] = color; p[1] = color; p[2] = color; p[3] = color;
        p[4] = color; p[5] = color; p[6] = color; p[7] = color;
        p += 8;
    }
    while (p < end) *p++ = color;
    g_cursor_col = 0;
    g_cursor_row = 0;
    spin_unlock_irqrestore(&g_fb_lock, f);
}

static void fb_draw_char(u32 col, u32 row, char c, u32 fg, u32 bg) {
    if (!g_pixels) return;
    fb_draw_char_at(g_pixels, g_pitch4, col * FONT_W, row * FONT_H, c, fg, bg);
}

void fb_draw_char_at(u32 *pixels, u32 pitch_pixels, int x0, int y0, char c, u32 fg, u32 bg) {
    if (!pixels) return;
    int idx = (int)c - 32;
    if (idx < 0 || idx >= 95) idx = 0;

    for (int y = 0; y < FONT_H; y++) {
        u8 row_bits = yam_font_data[idx][y];
        u32 *scanline = pixels + (y0 + y) * pitch_pixels + x0;
        scanline[0] = (row_bits & 0x80) ? fg : bg;
        scanline[1] = (row_bits & 0x40) ? fg : bg;
        scanline[2] = (row_bits & 0x20) ? fg : bg;
        scanline[3] = (row_bits & 0x10) ? fg : bg;
        scanline[4] = (row_bits & 0x08) ? fg : bg;
        scanline[5] = (row_bits & 0x04) ? fg : bg;
        scanline[6] = (row_bits & 0x02) ? fg : bg;
        scanline[7] = (row_bits & 0x01) ? fg : bg;
    }
}

void fb_scroll(void) {
    if (!g_pixels) return;
    u32 line_height = FONT_H;
    u64 copy_size = (u64)g_pitch4 * (g_fb->height - line_height) * sizeof(u32);
    memmove(g_pixels, g_pixels + g_pitch4 * line_height, copy_size);

    u32 *clear_ptr = g_pixels + g_pitch4 * (g_fb->height - line_height);
    u64 clear_count = (u64)g_pitch4 * line_height;
    for (u64 i = 0; i < clear_count; i++) clear_ptr[i] = FB_COLOR_DARK_BG;
    if (g_cursor_row > 0) g_cursor_row--;
}

void fb_putchar(char c, u32 fg, u32 bg) {
    if (!g_pixels || !g_fb_text_enabled) return;

    if (c == '\n') {
        g_cursor_col = 0;
        g_cursor_row++;
    } else if (c == '\r') {
        g_cursor_col = 0;
    } else if (c == '\t') {
        g_cursor_col = (g_cursor_col + 4) & ~3u;
    } else if (c == '\b') {
        if (g_cursor_col > 0) g_cursor_col--;
    } else {
        fb_draw_char(g_cursor_col, g_cursor_row, c, fg, bg);
        g_cursor_col++;
    }

    if (g_cursor_col >= g_max_cols) {
        g_cursor_col = 0;
        g_cursor_row++;
    }
    if (g_cursor_row >= g_max_rows) fb_scroll();
}

void fb_write(const char *str, u32 fg) {
    u64 f = spin_lock_irqsave(&g_fb_lock);
    while (*str) fb_putchar(*str++, fg, FB_COLOR_DARK_BG);
    spin_unlock_irqrestore(&g_fb_lock, f);
}

void fb_puts_user(const char *s, usize len) {
    u64 f = spin_lock_irqsave(&g_fb_lock);
    for (usize i = 0; i < len; i++) fb_putchar(s[i], FB_COLOR_WHITE, FB_COLOR_DARK_BG);
    spin_unlock_irqrestore(&g_fb_lock, f);
}

void fb_set_cursor(u32 col, u32 row) {
    g_cursor_col = col;
    g_cursor_row = row;
}

void fb_enable_text(bool enable) {
    g_fb_text_enabled = enable;
}

void fb_panic_unlock(void) {
    __atomic_clear(&g_fb_lock.locked, __ATOMIC_RELEASE);
}

u32 fb_get_cols(void) { return g_max_cols; }
u32 fb_get_rows(void) { return g_max_rows; }

u32 *fb_get_pixels(void) { return g_pixels; }
u32  fb_get_width(void)  { return g_fb ? (u32)g_fb->width  : 0; }
u32  fb_get_height(void) { return g_fb ? (u32)g_fb->height : 0; }
u32  fb_get_pitch(void)  { return g_pitch4 * 4; }

bool fb_is_ready(void) {
    return g_fb && g_pixels && g_fb->width > 0 && g_fb->height > 0 && g_pitch4 > 0;
}

u32 fb_get_bpp(void) { return g_fb ? (u32)g_fb->bpp : 0; }

u64 fb_get_phys(void) {
    if (!g_fb || !g_fb->address) return 0;
    return vmm_virt_hhdm_to_phys(g_fb->address);
}

usize fb_get_byte_size(void) {
    if (!fb_is_ready()) return 0;
    return (usize)g_pitch4 * 4u * (usize)g_fb->height;
}

isize fb_read_bytes(usize off, void *buf, usize count) {
    if (!fb_is_ready() || !buf) return -1;
    u64 f = spin_lock_irqsave(&g_fb_lock);
    usize total = fb_get_byte_size();
    if (off >= total || count == 0) {
        spin_unlock_irqrestore(&g_fb_lock, f);
        return 0;
    }
    if (count > total - off) count = total - off;
    memcpy(buf, (const u8 *)g_pixels + off, count);
    spin_unlock_irqrestore(&g_fb_lock, f);
    return (isize)count;
}

isize fb_write_bytes(usize off, const void *buf, usize count) {
    if (!fb_is_ready() || !buf) return -1;
    u64 f = spin_lock_irqsave(&g_fb_lock);
    usize total = fb_get_byte_size();
    if (off >= total || count == 0) {
        spin_unlock_irqrestore(&g_fb_lock, f);
        return 0;
    }
    if (count > total - off) count = total - off;
    memcpy((u8 *)g_pixels + off, buf, count);
    spin_unlock_irqrestore(&g_fb_lock, f);
    return (isize)count;
}
