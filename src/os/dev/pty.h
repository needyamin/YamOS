/* ============================================================================
 * YamKernel — Pseudo-terminal subsystem (/dev/ptmx, /dev/pts/N) (Phase 6 t1)
 * Master/slave ring buffers, termios canonical/raw line discipline, winsize,
 * foreground process groups and job-control signal generation.
 * ============================================================================ */
#ifndef _OS_DEV_PTY_H
#define _OS_DEV_PTY_H

#include <nexus/types.h>
#include "../../kernel/api/syscall.h"

struct file;

bool pty_path_exists(const char *rel_path);
int  pty_open_master_fd(u32 flags);
int  pty_open_slave_fd(u32 id, u32 flags);
int  pty_grant_fd(int fd);
int  pty_unlock_fd(int fd);
int  pty_ptsname_fd(int fd, char *out, usize cap);
int  pty_is_master_file(struct file *f);
int  pty_is_slave_file(struct file *f);
int  pty_get_termios(struct file *f, yam_termios_t *out);
int  pty_set_termios(struct file *f, const yam_termios_t *in, int flush);
int  pty_get_winsize(struct file *f, yam_winsize_t *out);
int  pty_set_winsize(struct file *f, const yam_winsize_t *in);
int  pty_get_fg_pgrp(struct file *f, i32 *out);
int  pty_set_fg_pgrp(struct file *f, i32 pgid);
int  pty_readable_bytes(struct file *f, i32 *out);
int  pty_flush(struct file *f, int queue);

#endif
