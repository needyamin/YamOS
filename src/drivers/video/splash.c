/* ============================================================================
 * YamKernel — Branded boot splash
 * Pure integer framebuffer drawing; no heap, no external assets.
 * ============================================================================ */
#include "splash.h"
#include "framebuffer.h"
#include "../input/keyboard.h"
#include "../../lib/font.h"
#include "../../lib/string.h"
#include "../../drivers/timer/pit.h"
#include <yamos_version.h>

#define SP_BG_TOP     0xFF090B10u
#define SP_BG_BOTTOM  0xFF121722u
#define SP_PANEL      0xFF1C2028u
#define SP_PANEL_EDGE 0xFF3A414Du
#define SP_TEXT       0xFFE8ECF4u
#define SP_MUTED      0xFF9AA3AFu
#define SP_DIM        0xFF687180u
#define SP_ACCENT     0xFF00DDFFu
#define SP_OK         0xFF00FF88u
#define SP_TRACK      0xFF252B36u

static bool g_active;
static int  g_stage;
static u64  g_start_ms;
static volatile u8 g_dismiss_req;

static void fill_rect(u32 *px, u32 pitch_px, u32 w, u32 h,
                      int x, int y, int rw, int rh, u32 color) {
    if (!px || rw <= 0 || rh <= 0) return;
    int x0 = x < 0 ? 0 : x;
    int y0 = y < 0 ? 0 : y;
    int x1 = x + rw > (int)w ? (int)w : x + rw;
    int y1 = y + rh > (int)h ? (int)h : y + rh;
    for (int yy = y0; yy < y1; yy++) {
        u32 *row = px + (u32)yy * pitch_px;
        for (int xx = x0; xx < x1; xx++) row[xx] = color;
    }
}

static void fill_round_rect(u32 *px, u32 pitch_px, u32 w, u32 h,
                            int x, int y, int rw, int rh, int radius, u32 color) {
    if (!px || rw <= 0 || rh <= 0) return;
    if (radius < 1) { fill_rect(px, pitch_px, w, h, x, y, rw, rh, color); return; }
    int x0 = x < 0 ? 0 : x;
    int y0 = y < 0 ? 0 : y;
    int x1 = x + rw > (int)w ? (int)w : x + rw;
    int y1 = y + rh > (int)h ? (int)h : y + rh;
    int rr = radius * radius;
    for (int yy = y0; yy < y1; yy++) {
        for (int xx = x0; xx < x1; xx++) {
            int dx = 0, dy = 0;
            if (xx < x + radius) dx = x + radius - xx;
            else if (xx >= x + rw - radius) dx = xx - (x + rw - radius - 1);
            if (yy < y + radius) dy = y + radius - yy;
            else if (yy >= y + rh - radius) dy = yy - (y + rh - radius - 1);
            if (dx && dy && dx * dx + dy * dy > rr) continue;
            px[(u32)yy * pitch_px + (u32)xx] = color;
        }
    }
}

static void draw_text_scaled(u32 *px, u32 pitch_px, int x, int y,
                             const char *s, int scale, u32 fg, u32 bg) {
    if (!px) return;
    while (*s) {
        int idx = (int)(u8)*s - 32;
        if (idx < 0 || idx >= 95) idx = 0;
        for (int gy = 0; gy < FONT_H; gy++) {
            u8 bits = yam_font_data[idx][gy];
            for (int gx = 0; gx < FONT_W; gx++) {
                bool fgpix = (bits & (0x80u >> gx)) != 0;
                if (!fgpix && bg == 0) continue;   /* transparent background */
                u32 color = fgpix ? fg : bg;
                for (int sy = 0; sy < scale; sy++) {
                    for (int sx = 0; sx < scale; sx++) {
                        int px_x = x + gx * scale + sx;
                        int px_y = y + gy * scale + sy;
                        if (px_x >= 0 && px_y >= 0)
                            px[(u32)px_y * pitch_px + (u32)px_x] = color;
                    }
                }
            }
        }
        x += FONT_W * scale;
        s++;
    }
}

static int text_width(const char *s, int scale) {
    int n = 0;
    while (s[n]) n++;
    return n * FONT_W * scale;
}

static void draw_mark(u32 *px, u32 pitch_px, u32 w, u32 h, int cx, int top) {
    /* Brand mark: rounded square with the stylised "Y" notch (matches YamBoot). */
    int mw = 96;
    int x = cx - mw / 2;
    fill_round_rect(px, pitch_px, w, h, x + 20, top + 8, 56, 64, 20, SP_TEXT);
    fill_round_rect(px, pitch_px, w, h, x + 4, top + 26, 38, 48, 18, SP_TEXT);
    fill_round_rect(px, pitch_px, w, h, x + 58, top + 24, 38, 50, 18, SP_TEXT);
    fill_rect(px, pitch_px, w, h, x + 45, top + 26, 12, 48, SP_BG_TOP);
    fill_round_rect(px, pitch_px, w, h, x + 57, top, 32, 18, 9, SP_ACCENT);
}

static void draw_all(void) {
    u32 *px = fb_get_pixels();
    u32 w = fb_get_width();
    u32 h = fb_get_height();
    u32 pitch = fb_get_pitch();
    if (!px || w == 0 || h == 0) return;
    u32 pitch_px = pitch / 4;

    for (u32 y = 0; y < h; y++) {
        u32 t = y * 255u / h;
        u32 r = (((SP_BG_TOP >> 16) & 0xFF) * (255 - t) + ((SP_BG_BOTTOM >> 16) & 0xFF) * t) / 255;
        u32 g = (((SP_BG_TOP >> 8) & 0xFF) * (255 - t) + ((SP_BG_BOTTOM >> 8) & 0xFF) * t) / 255;
        u32 b = ((SP_BG_TOP & 0xFF) * (255 - t) + (SP_BG_BOTTOM & 0xFF) * t) / 255;
        u32 color = 0xFF000000u | (r << 16) | (g << 8) | b;
        u32 *row = px + y * pitch_px;
        for (u32 x = 0; x < w; x++) row[x] = color;
    }

    int cx = (int)w / 2;
    int top = (int)h / 2 - 190;
    if (top < 24) top = 24;

    draw_mark(px, pitch_px, w, h, cx, top);

    const char *title = "YamOS";
    int tscale = 3;
    int tx = cx - text_width(title, tscale) / 2;
    draw_text_scaled(px, pitch_px, tx, top + 104, title, tscale, SP_TEXT, 0);

    const char *ver = YAMOS_VERSION_LINE "  ·  " YAMOS_ARCH;
    int vs = 1;
    int vx = cx - text_width(ver, vs) / 2;
    draw_text_scaled(px, pitch_px, vx, top + 164, ver, vs, SP_MUTED, 0);

    /* Progress bar: 3 stages. */
    const char *labels[3] = { "kernel", "init", "services ready" };
    int bar_w = 420;
    int bar_x = cx - bar_w / 2;
    int bar_y = top + 206;
    fill_round_rect(px, pitch_px, w, h, bar_x, bar_y, bar_w, 10, 5, SP_TRACK);
    int done = g_stage + 1;
    if (done < 1) done = 1;
    if (done > 3) done = 3;
    int fill_w = bar_w * done / 3;
    fill_round_rect(px, pitch_px, w, h, bar_x, bar_y, fill_w, 10, 5, SP_ACCENT);

    int seg = bar_w / 3;
    for (int i = 0; i < 3; i++) {
        int lw = text_width(labels[i], 1);
        int lx = bar_x + seg * i + (seg - lw) / 2;
        u32 color = (i < g_stage) ? SP_OK : (i == g_stage ? SP_ACCENT : SP_DIM);
        draw_text_scaled(px, pitch_px, lx, bar_y + 22, labels[i], 1, color, 0);
    }

    const char *hint = "Press ESC to skip";
    int hx = cx - text_width(hint, 1) / 2;
    draw_text_scaled(px, pitch_px, hx, bar_y + 68, hint, 1, SP_DIM, 0);
    (void)SP_PANEL;
    (void)SP_PANEL_EDGE;
}

void splash_show(void) {
    if (!fb_is_ready()) { g_active = false; return; }
    g_active = true;
    g_stage = SPLASH_STAGE_KERNEL;
    g_start_ms = pit_uptime_ms();
    __atomic_store_n(&g_dismiss_req, 0, __ATOMIC_RELEASE);
    fb_enable_text(false);   /* keep kernel log lines off the splash */
    draw_all();
}

void splash_stage(splash_stage_t stage) {
    if (!g_active) return;
    if ((int)stage <= g_stage) return;
    g_stage = (int)stage;
    draw_all();
    splash_poll();
}

void splash_request_dismiss(void) {
    __atomic_store_n(&g_dismiss_req, 1, __ATOMIC_RELEASE);
}

void splash_poll(void) {
    if (!g_active) return;
    if (__atomic_load_n(&g_dismiss_req, __ATOMIC_ACQUIRE) != 0) {
        splash_finish();
        return;
    }
    /* Before IRQ1 owns port 0x60, poll PS/2 safely with bounded retries and
     * ignore absent-controller 0xFF and AUX mouse bytes (status bit 5). */
    if (!keyboard_irq_active()) {
        for (int i = 0; i < 32; i++) {
            u8 st = inb(0x64);
            if (st == 0xFF || !(st & 0x01)) break;
            u8 sc = inb(0x60);
            if (st & 0x20) continue;
            if (sc == 0x01 || sc == 0x1C) {
                splash_finish();
                return;
            }
        }
    }
    if (pit_uptime_ms() - g_start_ms > 20000u) {
        splash_finish();
    }
}

void splash_finish(void) {
    if (!g_active) return;
    g_active = false;
    __atomic_store_n(&g_dismiss_req, 0, __ATOMIC_RELEASE);
    fb_clear(FB_COLOR_DARK_BG);
    fb_enable_text(true);
}

bool splash_active(void) { return g_active; }
