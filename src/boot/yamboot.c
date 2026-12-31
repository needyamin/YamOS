/* ============================================================================
 * YamBoot - pre-kernel boot picker
 * Runs after Limine and before full kernel initialization.
 * ============================================================================ */

#include "yamboot.h"
#include "../drivers/video/framebuffer.h"
#include <nexus/types.h>

int g_yamboot_safe = 0;
int g_yamboot_installer = 0;

u32 yamboot_boot_mode(void) {
    return g_yamboot_safe ? 2u : 1u;
}

#define C_BG_TOP      0xFF090B10
#define C_BG_BOTTOM   0xFF121722
#define C_PANEL       0xFF1C2028
#define C_PANEL_EDGE  0xFF3A414D
#define C_TEXT        0xFFE8ECF4
#define C_MUTED       0xFF9AA3AF
#define C_DIM         0xFF687180
#define C_ACCENT      0xFFFFFFFF
#define C_CHIP        0xFF2B313C

static int kbd_poll(void) {
    u8 st = inb(0x64);
    if (st == 0xFF || !(st & 0x01) || (st & 0x20)) return -1;
    return inb(0x60);
}

static void fill_rect(u32 *pixels, u32 pitch, u32 width, u32 height,
                      int x, int y, int w, int h, u32 color) {
    if (!pixels || w <= 0 || h <= 0) return;
    int x0 = x < 0 ? 0 : x;
    int y0 = y < 0 ? 0 : y;
    int x1 = x + w > (int)width ? (int)width : x + w;
    int y1 = y + h > (int)height ? (int)height : y + h;
    for (int yy = y0; yy < y1; yy++) {
        u32 *row = pixels + yy * (pitch / 4);
        for (int xx = x0; xx < x1; xx++) row[xx] = color;
    }
}

static void fill_round_rect(u32 *pixels, u32 pitch, u32 width, u32 height,
                            int x, int y, int w, int h, int radius, u32 color) {
    if (!pixels || w <= 0 || h <= 0) return;
    if (radius < 1) {
        fill_rect(pixels, pitch, width, height, x, y, w, h, color);
        return;
    }

    int x0 = x < 0 ? 0 : x;
    int y0 = y < 0 ? 0 : y;
    int x1 = x + w > (int)width ? (int)width : x + w;
    int y1 = y + h > (int)height ? (int)height : y + h;
    int rr = radius * radius;
    for (int yy = y0; yy < y1; yy++) {
        for (int xx = x0; xx < x1; xx++) {
            int dx = 0, dy = 0;
            if (xx < x + radius) dx = x + radius - xx;
            else if (xx >= x + w - radius) dx = xx - (x + w - radius - 1);
            if (yy < y + radius) dy = y + radius - yy;
            else if (yy >= y + h - radius) dy = yy - (y + h - radius - 1);
            if (dx && dy && dx * dx + dy * dy > rr) continue;
            pixels[yy * (pitch / 4) + xx] = color;
        }
    }
}

static void draw_text(u32 *pixels, u32 pitch, int x, int y, const char *s, u32 fg, u32 bg) {
    while (*s) {
        fb_draw_char_at(pixels, pitch / 4, x, y, *s++, fg, bg);
        x += 8;
    }
}

static void draw_text_center(u32 *pixels, u32 pitch, u32 width,
                             int y, const char *s, u32 fg, u32 bg) {
    int len = 0;
    while (s[len]) len++;
    int x = ((int)width - len * 8) / 2;
    draw_text(pixels, pitch, x, y, s, fg, bg);
}

static void draw_mark(u32 *pixels, u32 pitch, u32 width, u32 height, int cx, int y) {
    int mark_w = 86;
    int x = cx - mark_w / 2;
    fill_round_rect(pixels, pitch, width, height, x + 18, y + 8, 50, 58, 18, C_TEXT);
    fill_round_rect(pixels, pitch, width, height, x + 4, y + 24, 34, 44, 16, C_TEXT);
    fill_round_rect(pixels, pitch, width, height, x + 52, y + 22, 34, 46, 16, C_TEXT);
    fill_rect(pixels, pitch, width, height, x + 40, y + 24, 10, 44, C_BG_TOP);
    fill_round_rect(pixels, pitch, width, height, x + 51, y, 29, 16, 8, C_TEXT);
}

static void draw_option(u32 *pixels, u32 pitch, u32 width, u32 height,
                        int x, int y, const char *key, const char *title,
                        const char *subtitle, bool primary) {
    u32 panel = primary ? 0xFF232A36 : C_PANEL;
    fill_round_rect(pixels, pitch, width, height, x, y, 420, 50, 10, panel);
    fill_round_rect(pixels, pitch, width, height, x, y, 420, 1, 1, C_PANEL_EDGE);
    fill_round_rect(pixels, pitch, width, height, x + 14, y + 13, 25, 24, 7, C_CHIP);
    draw_text(pixels, pitch, x + 22, y + 17, key, C_ACCENT, C_CHIP);
    draw_text(pixels, pitch, x + 52, y + 9, title, C_TEXT, panel);
    draw_text(pixels, pitch, x + 52, y + 27, subtitle, C_MUTED, panel);
}

static void draw_options_and_hint(u32 *pixels, u32 pitch, u32 width, u32 height,
                                  int panel_x, int panel_y, int selected, int secs_left,
                                  bool countdown_active) {
    draw_option(pixels, pitch, width, height, panel_x, panel_y,
                "1", "YamOS", "Normal startup", selected == 0);
    draw_option(pixels, pitch, width, height, panel_x, panel_y + 58,
                "2", "Safe Mode", "Minimal drivers and services", selected == 1);
    draw_option(pixels, pitch, width, height, panel_x, panel_y + 116,
                "3", "Restart", "Reboot this machine", selected == 2);
    draw_option(pixels, pitch, width, height, panel_x, panel_y + 174,
                "4", "Install YamOS", "Interactive disk & system installer", selected == 3);

    /* Clear footer band before drawing updated countdown text */
    fill_rect(pixels, pitch, width, height, 0, panel_y + 236, (int)width, 24, C_BG_BOTTOM);
    if (countdown_active) {
        char hint[96];
        int p = 0;
        const char *pre = "Up/Down + Enter, or 1-4 (I=Install). Auto-start in ";
        while (pre[p]) { hint[p] = pre[p]; p++; }
        if (secs_left >= 10) {
            hint[p++] = (char)('0' + (secs_left / 10));
        }
        hint[p++] = (char)('0' + (secs_left % 10));
        hint[p++] = 's';
        hint[p++] = '.';
        hint[p] = '\0';
        draw_text_center(pixels, pitch, width, panel_y + 240, hint, C_DIM, C_BG_BOTTOM);
    } else {
        draw_text_center(pixels, pitch, width, panel_y + 240,
                         "Use Up/Down + Enter, or 1-4 (I=Install).", C_DIM, C_BG_BOTTOM);
    }
}

static void draw(int selected, int secs_left, bool countdown_active) {
    u32 *pixels = fb_get_pixels();
    u32 width = fb_get_width();
    u32 height = fb_get_height();
    u32 pitch = fb_get_pitch();
    if (!pixels || width == 0 || height == 0) return;

    fb_enable_text(false);
    for (u32 y = 0; y < height; y++) {
        u32 t = y * 255 / height;
        u32 r = (((C_BG_TOP >> 16) & 0xFF) * (255 - t) + ((C_BG_BOTTOM >> 16) & 0xFF) * t) / 255;
        u32 g = (((C_BG_TOP >> 8) & 0xFF) * (255 - t) + ((C_BG_BOTTOM >> 8) & 0xFF) * t) / 255;
        u32 b = ((C_BG_TOP & 0xFF) * (255 - t) + (C_BG_BOTTOM & 0xFF) * t) / 255;
        for (u32 x = 0; x < width; x++) pixels[y * (pitch / 4) + x] = 0xFF000000 | (r << 16) | (g << 8) | b;
    }

    int cx = (int)width / 2;
    int top = (int)height / 2 - 235;
    if (top < 24) top = 24;

    draw_mark(pixels, pitch, width, height, cx, top);
    draw_text_center(pixels, pitch, width, top + 86, "YamOS", C_TEXT, C_BG_TOP);
    draw_text_center(pixels, pitch, width, top + 108, "Choose a startup mode", C_MUTED, C_BG_TOP);

    int panel_x = cx - 210;
    int panel_y = top + 142;
    draw_options_and_hint(pixels, pitch, width, height, panel_x, panel_y, selected, secs_left, countdown_active);
}

static yamboot_choice_t yamboot_choice_for(int selected) {
    fb_enable_text(true);
    if (selected == 1) { g_yamboot_safe = 1; return YAMBOOT_SAFE; }
    if (selected == 2) { return YAMBOOT_REBOOT; }
    if (selected == 3) { g_yamboot_installer = 1; return YAMBOOT_INSTALLER; }
    return YAMBOOT_NORMAL;
}

/* Wait ~10ms using PIT channel 2 one-shot gate, returning immediately with
 * a keyboard scancode if one arrives so input feels instant on KVM and TCG. */
static int yamboot_wait_10ms_or_key(void) {
    u8 v = (inb(0x61) & 0xFDu) | 0x01u;
    outb(0x61, v);
    outb(0x43, 0xB2);                 /* ch2, lobyte/hibyte, mode 0 */
    outb(0x42, 11932u & 0xFFu);       /* ~10 ms at 1193182 Hz */
    outb(0x42, (11932u >> 8) & 0xFFu);
    v = inb(0x61) & 0xFEu;
    outb(0x61, v);
    outb(0x61, v | 0x01u);

    for (u32 guard = 0; guard < 200000u; guard++) {
        int sc = kbd_poll();
        if (sc >= 0) return sc;
        if (inb(0x61) & 0x20u) return -1;
        __asm__ volatile ("pause");
    }
    return -1;
}

yamboot_choice_t yamboot_show(void) {
    for (int i = 0; i < 64; i++) {
        u8 st = inb(0x64);
        if (st == 0xFF || !(st & 0x01)) break;
        (void)inb(0x60);
    }

    u32 *pixels = fb_get_pixels();
    u32 width = fb_get_width();
    u32 height = fb_get_height();
    u32 pitch = fb_get_pitch();
    if (!pixels || width == 0 || height == 0) {
        fb_enable_text(true);
        return YAMBOOT_NORMAL;
    }

    int cx = (int)width / 2;
    int top = (int)height / 2 - 235;
    if (top < 24) top = 24;
    int panel_x = cx - 210;
    int panel_y = top + 142;

    int selected = 0;
    int remaining_10ms = 500;   /* 5 seconds exact on KVM & TCG */
    int last_secs = 5;
    bool countdown_active = true;
    bool ext = false;

    draw(selected, last_secs, countdown_active);

    while (!countdown_active || remaining_10ms > 0) {
        int sc = yamboot_wait_10ms_or_key();
        if (sc >= 0) {
            if (sc == 0xE0) {
                ext = true;
                continue;
            }
            if (sc & 0x80) {
                ext = false;
                continue;
            }
            if (ext) {
                ext = false;
                if (sc == 0x48) { /* Up Arrow */
                    selected = (selected + 3) % 4;
                    countdown_active = false;
                    draw_options_and_hint(pixels, pitch, width, height, panel_x, panel_y, selected, 0, false);
                } else if (sc == 0x50) { /* Down Arrow */
                    selected = (selected + 1) % 4;
                    countdown_active = false;
                    draw_options_and_hint(pixels, pitch, width, height, panel_x, panel_y, selected, 0, false);
                }
                continue;
            }
            switch (sc) {
                case 0x02: return yamboot_choice_for(0); /* '1' */
                case 0x03: return yamboot_choice_for(1); /* '2' */
                case 0x04: return yamboot_choice_for(2); /* '3' */
                case 0x05:                               /* '4' */
                case 0x17: return yamboot_choice_for(3); /* 'I' */
                case 0x1C: return yamboot_choice_for(selected); /* Enter */
            }
        }
        if (countdown_active) {
            remaining_10ms--;
            int secs = (remaining_10ms + 99) / 100;
            if (secs != last_secs && secs > 0) {
                last_secs = secs;
                draw_options_and_hint(pixels, pitch, width, height, panel_x, panel_y, selected, secs, true);
            }
        }
    }

    return yamboot_choice_for(selected);
}
