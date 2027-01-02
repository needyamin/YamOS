/* ============================================================================
 * YamKernel — Zero-Copy Socket-to-Socket Splice Fast Path
 *
 * Pure-integer Ring-0 transfer between paired TCP sockets with bounded
 * receive-ring draining and clean half-close (SHUT_WR) FIN propagation.
 * ============================================================================ */
#include "net.h"
#include "../kernel/api/syscall.h"

static u64 g_splice_calls    = 0;
static u64 g_splice_bytes    = 0;
static u64 g_splice_fin_prop = 0;
static u64 g_splice_eagain   = 0;

i64 net_splice_tcp_sockets(int src_tcp_fd, int dst_tcp_fd, usize len, u32 flags) {
    __atomic_fetch_add(&g_splice_calls, 1ULL, __ATOMIC_RELAXED);
    i64 rc = tcp_splice_one_way(src_tcp_fd, dst_tcp_fd, len, flags);
    if (rc > 0) {
        __atomic_fetch_add(&g_splice_bytes, (u64)rc, __ATOMIC_RELAXED);
    } else if (rc == 0 && (flags & YAM_SPLICE_F_PROPAGATE_FIN) != 0u) {
        __atomic_fetch_add(&g_splice_fin_prop, 1ULL, __ATOMIC_RELAXED);
    } else if (rc == -EAGAIN) {
        __atomic_fetch_add(&g_splice_eagain, 1ULL, __ATOMIC_RELAXED);
    }
    return rc;
}

void net_splice_get_stats(u64 *calls, u64 *bytes, u64 *fin_prop, u64 *eagain) {
    if (calls)    *calls    = __atomic_load_n(&g_splice_calls, __ATOMIC_RELAXED);
    if (bytes)    *bytes    = __atomic_load_n(&g_splice_bytes, __ATOMIC_RELAXED);
    if (fin_prop) *fin_prop = __atomic_load_n(&g_splice_fin_prop, __ATOMIC_RELAXED);
    if (eagain)   *eagain   = __atomic_load_n(&g_splice_eagain, __ATOMIC_RELAXED);
}
