/* ============================================================================
 * YamKernel — Framebuffer Driver
 * Renders text to Limine-provided framebuffer
 * ============================================================================ */

#ifndef _DRIVERS_FRAMEBUFFER_H
#define _DRIVERS_FRAMEBUFFER_H

#include <nexus/types.h>
#include <limine.h>

/* Colors (32-bit ARGB) */
#define FB_COLOR_BLACK      0xFF000000
#define FB_COLOR_WHITE      0xFFFFFFFF
#define FB_COLOR_GREEN      0xFF00FF88
#define FB_COLOR_CYAN       0xFF00DDFF
#define FB_COLOR_YELLOW     0xFFFFDD00
#define FB_COLOR_RED        0xFFFF3333
#define FB_COLOR_ORANGE     0xFFFF8833
#define FB_COLOR_BLUE       0xFF4488FF
#define FB_COLOR_DARK_BG    0xFF0A0A14
#define FB_COLOR_GRAY       0xFF888888

void fb_init(struct limine_framebuffer *fb);
void fb_clear(u32 color);
void fb_putchar(char c, u32 fg, u32 bg);
void fb_write(const char *str, u32 fg);
void fb_puts_user(const char *s, usize len);
void fb_draw_char_at(u32 *pixels, u32 pitch_pixels, int x, int y, char c, u32 fg, u32 bg);
void fb_set_cursor(u32 col, u32 row);
void fb_scroll(void);
void fb_put_pixel(u32 x, u32 y, u32 color);
void fb_enable_text(bool enable);
void fb_panic_unlock(void);

/* Current framebuffer dimensions in characters */
u32  fb_get_cols(void);
u32  fb_get_rows(void);

/* Raw pixel buffer access (text console + direct framebuffer blits) */
u32 *fb_get_pixels(void);
u32  fb_get_width(void);
u32  fb_get_height(void);
u32  fb_get_pitch(void);

/* Phase 4: /dev/fb0 support. A headless serial boot has no GOP framebuffer,
 * so fb_is_ready() is false and fb_get_phys() returns 0. */
bool  fb_is_ready(void);
u32   fb_get_bpp(void);
u64   fb_get_phys(void);       /* physical base of the linear framebuffer */
usize fb_get_byte_size(void);  /* pitch * height */

/* Bounds-checked byte access into the linear framebuffer. Offsets past the
 * end yield 0 bytes; partial requests are clamped to the end of the buffer. */
isize fb_read_bytes(usize off, void *buf, usize count);
isize fb_write_bytes(usize off, const void *buf, usize count);

#endif /* _DRIVERS_FRAMEBUFFER_H */
