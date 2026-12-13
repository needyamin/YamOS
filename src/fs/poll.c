/* ============================================================================
 * YamKernel — Poll Implementation
 * Implements sys_poll by checking each FD's file_operations->poll callback.
 * If no FDs are ready, sleeps and retries until timeout.
 * ============================================================================ */
#include "poll.h"
#include "vfs.h"
#include "../sched/sched.h"
#include "../sched/wait.h"
#include "../cpu/msr.h"
#include "../cpu/tsc.h"
#include "../lib/string.h"
#include "../lib/kprintf.h"

#define POLL_BATCH_SIZE 256u

static void poll_copy_from_user(void *dst, const void *usrc, usize len) {
    bool smap = (read_cr4() & CR4_SMAP) != 0;
    if (smap) __asm__ volatile ("stac" ::: "memory");
    memcpy(dst, usrc, len);
    if (smap) __asm__ volatile ("clac" ::: "memory");
}

static void poll_copy_to_user(void *udst, const void *src, usize len) {
    bool smap = (read_cr4() & CR4_SMAP) != 0;
    if (smap) __asm__ volatile ("stac" ::: "memory");
    memcpy(udst, src, len);
    if (smap) __asm__ volatile ("clac" ::: "memory");
}

int sys_poll(pollfd_t *fds, u32 nfds, i64 timeout_ms) {
    if (nfds > 0 && !fds) return -1;

    u64 deadline_ns = 0;
    if (timeout_ms > 0) {
        deadline_ns = clock_monotonic_ns() + (u64)timeout_ms * 1000000ULL;
    }

    for (;;) {
        int ready = 0;

        for (u32 base = 0; base < nfds; base += POLL_BATCH_SIZE) {
            pollfd_t batch[POLL_BATCH_SIZE];
            u32 chunk = nfds - base;
            if (chunk > POLL_BATCH_SIZE) chunk = POLL_BATCH_SIZE;

            poll_copy_from_user(batch, fds + base, (usize)chunk * sizeof(pollfd_t));

            for (u32 i = 0; i < chunk; i++) {
                batch[i].revents = 0;
                if (batch[i].fd < 0) continue;

                file_t *f = fd_get_ref(batch[i].fd);
                if (!f) {
                    batch[i].revents = POLLNVAL;
                    ready++;
                    continue;
                }

                if (f->fops && f->fops->poll) {
                    int result = f->fops->poll(f);
                    if (result > 0) {
                        if (result == 1) {
                            /* Legacy drivers return 1 for "ready". */
                            if (batch[i].events & POLLIN)  batch[i].revents |= POLLIN;
                            if (batch[i].events & POLLOUT) batch[i].revents |= POLLOUT;
                        } else {
                            if ((result & POLLIN)  && (batch[i].events & POLLIN))  batch[i].revents |= POLLIN;
                            if ((result & POLLOUT) && (batch[i].events & POLLOUT)) batch[i].revents |= POLLOUT;
                            batch[i].revents |= (u16)(result & (POLLERR | POLLHUP));
                        }
                        if (batch[i].revents) ready++;
                    }
                } else {
                    /* Regular files are always ready for read/write if requested. */
                    if (batch[i].events & (POLLIN | POLLOUT)) {
                        batch[i].revents = (u16)(batch[i].events & (POLLIN | POLLOUT));
                        ready++;
                    }
                }
                vfs_file_release(f);
            }

            poll_copy_to_user(fds + base, batch, (usize)chunk * sizeof(pollfd_t));
        }

        if (ready > 0) return ready;
        if (timeout_ms == 0) return 0;
        if (timeout_ms > 0 && clock_monotonic_ns() >= deadline_ns) return 0;

        task_sleep_ms(1);
    }
}

