/* ============================================================================
 * YamKernel — Branded boot splash
 *
 * Framebuffer-only boot splash with the YamOS mark and three progress stages
 * (kernel -> init -> services ready). Serial output is untouched, and on
 * headless boots (no GOP framebuffer) every call is a no-op. Press ESC/Enter
 * to skip; the splash also auto-dismisses after 20 s or when services are up.
 * ============================================================================ */
#ifndef _DRIVERS_VIDEO_SPLASH_H
#define _DRIVERS_VIDEO_SPLASH_H

#include <nexus/types.h>

typedef enum {
    SPLASH_STAGE_KERNEL   = 0,
    SPLASH_STAGE_INIT     = 1,
    SPLASH_STAGE_SERVICES = 2,
} splash_stage_t;

void splash_show(void);
void splash_stage(splash_stage_t stage);
void splash_poll(void);     /* ESC/Enter skip + auto-dismiss timeout */
void splash_request_dismiss(void); /* ISR-safe dismiss request */
void splash_finish(void);   /* restore the framebuffer text console */
bool splash_active(void);

#endif /* _DRIVERS_VIDEO_SPLASH_H */
