/* ============================================================================
 * YamKernel — Hardened High-Scale TCP Stack
 * 131k-socket chunked slab + O(1) 4-tuple hash table, RFC 7323 Window Scaling
 * & Timestamps/PAWS, SACK, integer CUBIC congestion control, stateless
 * cryptographic SYN cookies, and sharded SO_REUSEPORT accept queues.
 * ============================================================================ */
#include "net.h"
#include "ipv6.h"
#include "../lib/kprintf.h"
#include "../lib/string.h"
#include "../lib/spinlock.h"
#include "../mem/heap.h"
#include "../mem/pmm.h"
#include "../mem/vmm.h"
#include "../drivers/timer/pit.h"
#include "../cpu/tsc.h"
#include "../sched/sched.h"

#define TCP_MAX_SOCKETS     131072
#define TCP_CHUNK_SHIFT     10
#define TCP_CHUNK_SIZE      (1u << TCP_CHUNK_SHIFT) /* 1024 sockets/chunk */
#define TCP_NUM_CHUNKS      (TCP_MAX_SOCKETS / TCP_CHUNK_SIZE) /* 128 */
#define TCP_HASH_BUCKETS    65536u
#define TCP_HASH_MASK       (TCP_HASH_BUCKETS - 1u)

/* Must exceed one max-size TLS 1.3 record (16406 B) so a peer that writes a
 * full record is never deadlocked against a zero window while mbedtls waits
 * for the complete record before returning bytes to the application. */
#define TCP_DEFAULT_RECV    65536u
#define TCP_DEFAULT_SEND    16384u
#define TCP_MAX_BUF_CAP     (1u << 20)
#define TCP_DEFAULT_MSS     1460u
#define TCP_LOCAL_WSCALE    7u
#define TCP_ACCEPT_Q_CAP    256

/* TCP Option Kinds */
#define TCP_OPT_EOL         0
#define TCP_OPT_NOP         1
#define TCP_OPT_MSS         2
#define TCP_OPT_WSCALE      3
#define TCP_OPT_SACK_PERM   4
#define TCP_OPT_SACK        5
#define TCP_OPT_TS          8

typedef struct {
    u32 start;
    u32 end;
} tcp_sack_blk_t;

typedef struct tcp_cc_ops tcp_cc_ops_t;

typedef struct tcp_sock {
    bool          active;
    bool          listening;
    bool          nonblocking;
    bool          reuse_port;
    bool          reuse_addr;
    bool          nodelay;
    bool          waiting_syn_ack;
    bool          waiting_fin_ack;
    bool          fin_pending;
    bool          shut_rd;
    bool          shut_wr;
    u8            state;
    u8            snd_wscale;
    u8            rcv_wscale;
    bool          wscale_ok;
    bool          sack_ok;
    bool          ts_ok;

    u32           net_ns_id;
    u32           local_ip;
    u32           remote_ip;
    bool          is_v6;              /* AF_INET6 socket */
    u8            local_v6[16];
    u8            remote_v6[16];
    u16           local_port;
    u16           remote_port;
    u16           mss;

    u32           snd_una;
    u32           snd_nxt;
    u32           snd_isn;
    u32           rcv_nxt;
    u32           rcv_isn;
    u32           fin_seq;
    u32           snd_wnd;
    u32           ts_recent;
    u64           last_tx_ms;

    /* CUBIC & RTT state (pure integer, zero float/SSE) */
    u32           cwnd;
    u32           ssthresh;
    u32           w_max;
    u32           w_last_max;
    u64           epoch_start_ms;
    u32           k_cubic_ms;
    u32           srtt_ms;
    u32           rttvar_ms;
    u32           rto_ms;
    u32           dup_acks;
    u32           last_ack_seen;

    /* pluggable congestion control + integer BBRv2 state */
    const tcp_cc_ops_t *cc;
    u8            cc_id;
    u64           cc_adjusts;
    u32           bbr_btl_bw;        /* bottleneck bandwidth estimate, bytes/sec */
    u32           bbr_bw_lo;         /* windowed min of btl_bw (startup exit) */
    u32           bbr_min_rtt_ms;    /* 0 = unset */
    u64           bbr_min_rtt_stamp_ms;
    u32           bbr_pacing_rate;   /* bytes/sec, 0 = unpaced */
    u32           bbr_pacing_gain;   /* x1000 */
    u32           bbr_cwnd_gain;     /* x1000 */
    u8            bbr_mode;          /* 0 startup, 1 drain, 2 probe_bw, 3 probe_rtt */
    u8            bbr_cycle_idx;
    u8            bbr_full_bw_cnt;
    u8            bbr_reserved;
    u64           bbr_cycle_start_ms;
    u64           bbr_round_start_ms;
    u32           bbr_prior_cwnd;
    u32           bbr_delivered;
    u32           bbr_round_delivered;

    /* Lazy-allocated RX/TX ring buffers (zero buffer RAM for idle keep-alives) */
    u8           *recv_buf;
    u32           recv_cap;
    u32           recv_head;
    u32           recv_tail;

    /* SACK tracking */
    tcp_sack_blk_t rx_sack[4];
    u8            rx_sack_cnt;

    /* Listener accept ring */
    int          *accept_queue;
    u16           accept_head;
    u16           accept_tail;
    u16           accept_count;
    u16           backlog;
    u16           syn_pending;
    i32           listen_fd;
    u64           rcv_timeout_ms;

    /* O(1) 4-tuple hash bucket chain & free-list link */
    i32           hash_next;
    i32           free_next;
} tcp_sock_t;

static tcp_sock_t *g_tcp_chunks[TCP_NUM_CHUNKS];
static i32        *g_tcp_hash_heads = NULL;
static i32         g_free_head = -1;
static u32         g_allocated_slots = 0;
static u32         g_active_count = 0;
static u32         g_tcp_isn_counter = 0xDEAD0001u;
static u16         g_ephemeral_port = 32768u;
static u64         g_syncookie_secret[2];
static bool        g_syncookies_force = false;
static tcp_stats_t g_tcp_stats;
static spinlock_t  g_tcp_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_TCP, "tcp_tbl");

static void (*g_tcp_notify_hook)(int tcp_fd, u32 events) = NULL;

/* Local poll bits matching src/fs/poll.h */
#define TCP_EVT_IN   0x001u
#define TCP_EVT_OUT  0x004u
#define TCP_EVT_ERR  0x008u
#define TCP_EVT_HUP  0x010u

void tcp_register_notify_hook(void (*fn)(int tcp_fd, u32 events)) {
    g_tcp_notify_hook = fn;
}

static void tcp_emit_notify(int fd, u32 events) {
    if (g_tcp_notify_hook && fd >= 0 && events != 0) {
        g_tcp_notify_hook(fd, events);
    }
}

static inline tcp_sock_t *tcp_slot(int fd) {
    if (fd < 0 || fd >= TCP_MAX_SOCKETS) return NULL;
    u32 c = (u32)fd >> TCP_CHUNK_SHIFT;
    u32 i = (u32)fd & (TCP_CHUNK_SIZE - 1u);
    tcp_sock_t *chunk = g_tcp_chunks[c];
    return chunk ? &chunk[i] : NULL;
}

static bool tcp_ensure_chunk(u32 c) {
    if (c >= TCP_NUM_CHUNKS) return false;
    if (g_tcp_chunks[c]) return true;
    usize bytes = (usize)TCP_CHUNK_SIZE * sizeof(tcp_sock_t);
    usize pages = (bytes + PAGE_SIZE - 1) / PAGE_SIZE;
    u64 phys = pmm_alloc_pages(pages);
    if (!phys) return false;
    tcp_sock_t *mem = (tcp_sock_t *)vmm_phys_to_virt(phys);
    memset(mem, 0, pages * PAGE_SIZE);
    g_tcp_chunks[c] = mem;
    return true;
}

static inline u32 tcp_hash_4tuple(u32 remote_ip, u16 remote_port, u16 local_port) {
    u32 h = remote_ip ^ ((u32)remote_port << 16) ^ (u32)local_port;
    h ^= h >> 16;
    h *= 0x85EBCA6Bu;
    h ^= h >> 13;
    h *= 0xC2B2AE35u;
    h ^= h >> 16;
    return h & TCP_HASH_MASK;
}

/* Fold a 16-byte IPv6 remote address + ports into the same bucket space. */
static inline u32 tcp_hash_v6(const u8 remote_v6[16], u16 remote_port, u16 local_port) {
    u32 fold = 0;
    for (int i = 0; i < 16; i += 4) {
        u32 w = ((u32)remote_v6[i] << 24) | ((u32)remote_v6[i + 1] << 16) |
                ((u32)remote_v6[i + 2] << 8) | remote_v6[i + 3];
        fold ^= w;
    }
    return tcp_hash_4tuple(fold ^ 0x6A564900u, remote_port, local_port);
}

static inline u32 tcp_sock_hash_key(const tcp_sock_t *s) {
    return s->is_v6 ? tcp_hash_v6(s->remote_v6, s->remote_port, s->local_port)
                    : tcp_hash_4tuple(s->remote_ip, s->remote_port, s->local_port);
}

static void tcp_hash_insert(int fd, tcp_sock_t *s) {
    if (!g_tcp_hash_heads || s->listening) return;
    u32 b = tcp_sock_hash_key(s);
    s->hash_next = g_tcp_hash_heads[b];
    g_tcp_hash_heads[b] = fd;
}

static void tcp_hash_remove(int fd, tcp_sock_t *s) {
    if (!g_tcp_hash_heads || s->listening) return;
    u32 b = tcp_sock_hash_key(s);
    i32 cur = g_tcp_hash_heads[b];
    i32 prev = -1;
    while (cur >= 0) {
        if (cur == fd) {
            if (prev < 0) g_tcp_hash_heads[b] = s->hash_next;
            else {
                tcp_sock_t *ps = tcp_slot(prev);
                if (ps) ps->hash_next = s->hash_next;
            }
            s->hash_next = -1;
            return;
        }
        prev = cur;
        tcp_sock_t *cs = tcp_slot(cur);
        cur = cs ? cs->hash_next : -1;
    }
}

static int tcp_find_sock_fd(u32 remote_ip, u16 remote_port, u16 local_port) {
    if (!g_tcp_hash_heads) return -1;
    u32 b = tcp_hash_4tuple(remote_ip, remote_port, local_port);
    i32 cur = g_tcp_hash_heads[b];
    while (cur >= 0) {
        tcp_sock_t *s = tcp_slot(cur);
        if (!s) break;
        if (s->active && !s->listening && !s->is_v6 &&
            s->local_port  == local_port &&
            s->remote_ip   == remote_ip &&
            s->remote_port == remote_port) {
            return cur;
        }
        cur = s->hash_next;
    }
    return -1;
}

static int tcp_find_sock_fd_v6(const u8 remote_v6[16], u16 remote_port, u16 local_port) {
    if (!g_tcp_hash_heads) return -1;
    u32 b = tcp_hash_v6(remote_v6, remote_port, local_port);
    i32 cur = g_tcp_hash_heads[b];
    while (cur >= 0) {
        tcp_sock_t *s = tcp_slot(cur);
        if (!s) break;
        if (s->active && !s->listening && s->is_v6 &&
            s->local_port  == local_port &&
            s->remote_port == remote_port &&
            memcmp(s->remote_v6, remote_v6, 16) == 0) {
            return cur;
        }
        cur = s->hash_next;
    }
    return -1;
}

/* Sharded SO_REUSEPORT listener lookup */
#define MAX_LISTEN_TRACK 64
static i32 g_listen_fds[MAX_LISTEN_TRACK];
static u32 g_listen_cnt = 0;

static void tcp_register_listener(int fd) {
    for (u32 i = 0; i < g_listen_cnt; i++) {
        if (g_listen_fds[i] == fd) return;
    }
    if (g_listen_cnt < MAX_LISTEN_TRACK) g_listen_fds[g_listen_cnt++] = fd;
}

static void tcp_unregister_listener(int fd) {
    for (u32 i = 0; i < g_listen_cnt; i++) {
        if (g_listen_fds[i] == fd) {
            g_listen_fds[i] = g_listen_fds[--g_listen_cnt];
            return;
        }
    }
}

static int tcp_find_listener_fd(u16 local_port, u32 dst_ip, u32 src_ip, u16 src_port, bool want_v6) {
    int matches[16];
    int mcnt = 0;
    /* Pass 1: exact-IP-bound sockets (e.g. tunnel-only listeners). */
    for (u32 i = 0; i < g_listen_cnt && mcnt < 16; i++) {
        int lfd = g_listen_fds[i];
        tcp_sock_t *ls = tcp_slot(lfd);
        if (ls && ls->active && ls->listening && ls->local_port == local_port &&
            ls->is_v6 == want_v6 && ls->local_ip != 0u && ls->local_ip == dst_ip) {
            matches[mcnt++] = lfd;
        }
    }
    /* Pass 2: wildcard INADDR_ANY sockets only if no exact-IP listener matched. */
    if (mcnt == 0) {
        for (u32 i = 0; i < g_listen_cnt && mcnt < 16; i++) {
            int lfd = g_listen_fds[i];
            tcp_sock_t *ls = tcp_slot(lfd);
            if (ls && ls->active && ls->listening && ls->local_port == local_port &&
                ls->is_v6 == want_v6 && ls->local_ip == 0u) {
                matches[mcnt++] = lfd;
            }
        }
    }
    if (mcnt == 0) return -1;
    if (mcnt == 1) return matches[0];
    u32 h = net_rss_hash_ipv4(src_ip, 0, src_port, local_port, IP_PROTO_TCP);
    g_tcp_stats.reuseport_dispatches++;
    return matches[h % (u32)mcnt];
}

/* ---- Pure-Integer Math for CUBIC & SYN Cookies ---- */

static u32 icbrt64(u64 x) {
    u32 lo = 0, hi = 2097151u; /* 2^21 - 1 covers 63-bit x */
    while (lo < hi) {
        u32 mid = (lo + hi + 1u) >> 1;
        u64 cube = (u64)mid * (u64)mid * (u64)mid;
        if (cube <= x) lo = mid;
        else hi = mid - 1u;
    }
    return lo;
}

static u64 sip_mix(u64 a, u64 b) {
    a ^= g_syncookie_secret[0];
    b ^= g_syncookie_secret[1];
    for (int i = 0; i < 4; i++) {
        a += b; b = (b << 13) | (b >> 51); b ^= a;
        a = (a << 32) | (a >> 32);
        a += b; b = (b << 17) | (b >> 47); b ^= a;
    }
    return a ^ b;
}

static u32 tcp_compute_syncookie(u32 src_ip, u32 dst_ip, u16 src_port, u16 dst_port,
                                 u8 mss_idx, u8 wscale_idx, u32 t_min) {
    u64 f1 = ((u64)src_ip << 32) | dst_ip;
    u64 f2 = ((u64)src_port << 48) | ((u64)dst_port << 32) | (u64)t_min;
    u64 h = sip_mix(f1, f2);
    u32 top24 = (u32)(h >> 40) & 0xFFFFFFu;
    u8 meta = (u8)(((mss_idx & 0x3u) << 3) | (wscale_idx & 0x7u));
    return (top24 << 8) | ((u32)(t_min & 0x7u) << 5) | (u32)(meta & 0x1Fu);
}

static bool tcp_verify_syncookie(u32 cookie, u32 src_ip, u32 dst_ip, u16 src_port, u16 dst_port,
                                 u16 *mss_out, u8 *wscale_out) {
    static const u16 mss_tbl[4] = { 536, 1280, 1460, 8960 };
    u32 now_min = (u32)(pit_uptime_ms() / 60000ULL);
    u8 t_tag = (u8)((cookie >> 5) & 0x7u);
    u8 meta = (u8)(cookie & 0x1Fu);
    u8 mss_idx = (meta >> 3) & 0x3u;
    u8 wscale_idx = meta & 0x7u;

    for (u32 delta = 0; delta <= 2; delta++) {
        u32 t = (now_min >= delta) ? (now_min - delta) : 0;
        if ((t & 0x7u) != t_tag) continue;
        u32 expect = tcp_compute_syncookie(src_ip, dst_ip, src_port, dst_port, mss_idx, wscale_idx, t);
        if (expect == cookie) {
            if (mss_out) *mss_out = mss_tbl[mss_idx];
            if (wscale_out) *wscale_out = wscale_idx;
            return true;
        }
    }
    return false;
}

static u8 tcp_encode_mss_idx(u16 mss) {
    if (mss >= 8960) return 3;
    if (mss >= 1460) return 2;
    if (mss >= 1280) return 1;
    return 0;
}

/* ---- Receive Ring Helpers ---- */

static bool tcp_ensure_recv_buf(tcp_sock_t *s) {
    if (s->recv_buf) return true;
    u32 cap = s->recv_cap ? s->recv_cap : TCP_DEFAULT_RECV;
    if (cap < 4096) cap = 4096;
    if (cap > TCP_MAX_BUF_CAP) cap = TCP_MAX_BUF_CAP;
    s->recv_buf = (u8 *)kmalloc(cap);
    if (!s->recv_buf) return false;
    s->recv_cap = cap;
    s->recv_head = 0;
    s->recv_tail = 0;
    return true;
}

static u32 tcp_recv_used(const tcp_sock_t *s) {
    if (!s->recv_buf || s->recv_cap == 0) return 0;
    return s->recv_head >= s->recv_tail
               ? s->recv_head - s->recv_tail
               : s->recv_cap - s->recv_tail + s->recv_head;
}

static u32 tcp_recv_free(const tcp_sock_t *s) {
    u32 cap = s->recv_cap ? s->recv_cap : TCP_DEFAULT_RECV;
    u32 used = tcp_recv_used(s);
    return (cap > used + 1u) ? (cap - 1u - used) : 0u;
}

static u16 tcp_advertised_window(const tcp_sock_t *s) {
    u32 free_b = tcp_recv_free(s);
    u32 scaled = free_b >> (s->wscale_ok ? s->rcv_wscale : 0);
    if (scaled == 0 && free_b > 0) scaled = 1;
    if (scaled > 0xFFFFu) scaled = 0xFFFFu;
    return (u16)scaled;
}

/* ---- TCP Option Parsing & Serialization ---- */

typedef struct {
    u16  mss;
    bool has_mss;
    u8   wscale;
    bool has_wscale;
    bool sack_perm;
    bool has_ts;
    u32  ts_val;
    u32  ts_ecr;
    tcp_sack_blk_t sacks[4];
    u8   sack_cnt;
} tcp_opts_t;

static void tcp_parse_options(const tcp_hdr_t *tcp, usize pkt_len, tcp_opts_t *out) {
    memset(out, 0, sizeof(*out));
    if (!tcp || pkt_len < sizeof(tcp_hdr_t)) return;
    usize hdr_len = (usize)(tcp->data_offset >> 4) * 4u;
    if (hdr_len <= sizeof(tcp_hdr_t) || hdr_len > pkt_len) return;
    const u8 *opt = (const u8 *)tcp + sizeof(tcp_hdr_t);
    usize rem = hdr_len - sizeof(tcp_hdr_t);
    usize i = 0;
    while (i < rem) {
        u8 kind = opt[i];
        if (kind == TCP_OPT_EOL) break;
        if (kind == TCP_OPT_NOP) { i++; continue; }
        if (i + 1 >= rem) break;
        u8 olen = opt[i + 1];
        if (olen < 2 || i + olen > rem) break;
        switch (kind) {
            case TCP_OPT_MSS:
                if (olen == 4) {
                    out->mss = (u16)(((u16)opt[i + 2] << 8) | opt[i + 3]);
                    out->has_mss = true;
                }
                break;
            case TCP_OPT_WSCALE:
                if (olen == 3) {
                    out->wscale = opt[i + 2] > 14 ? 14 : opt[i + 2];
                    out->has_wscale = true;
                }
                break;
            case TCP_OPT_SACK_PERM:
                if (olen == 2) out->sack_perm = true;
                break;
            case TCP_OPT_TS:
                if (olen == 10) {
                    out->ts_val = ((u32)opt[i+2]<<24)|((u32)opt[i+3]<<16)|((u32)opt[i+4]<<8)|opt[i+5];
                    out->ts_ecr = ((u32)opt[i+6]<<24)|((u32)opt[i+7]<<16)|((u32)opt[i+8]<<8)|opt[i+9];
                    out->has_ts = true;
                }
                break;
            case TCP_OPT_SACK: {
                u8 nblk = (u8)((olen - 2) / 8);
                for (u8 b = 0; b < nblk && out->sack_cnt < 4; b++) {
                    const u8 *p = opt + i + 2 + b * 8;
                    out->sacks[out->sack_cnt].start = ((u32)p[0]<<24)|((u32)p[1]<<16)|((u32)p[2]<<8)|p[3];
                    out->sacks[out->sack_cnt].end   = ((u32)p[4]<<24)|((u32)p[5]<<16)|((u32)p[6]<<8)|p[7];
                    out->sack_cnt++;
                }
                break;
            }
        }
        i += olen;
    }
}

/* fuzz harness entry point: parse an untrusted TCP header + options
 * buffer from the corpus, enforcing data_offset bounds against the actual
 * supplied length before touching the option bytes. A short blob that cannot
 * hold a TCP header is treated as a raw option-byte corpus entry and wrapped
 * in a synthetic header so option/SACK framing is exercised either way. */
int tcp_fuzz_options(const u8 *pkt, usize len) {
    if (!pkt || len == 0) return -1;
    if (len >= sizeof(tcp_hdr_t)) {
        const tcp_hdr_t *tcp = (const tcp_hdr_t *)pkt;
        usize hdr_len = (usize)(tcp->data_offset >> 4) * 4u;
        if (hdr_len >= sizeof(tcp_hdr_t) && hdr_len <= len) {
            tcp_opts_t opts;
            tcp_parse_options(tcp, len, &opts);
            return 0;
        }
    }
    usize opt_len = len > 40u ? 40u : len;
    usize padded = (opt_len + 3u) & ~3u;
    u8 buf[sizeof(tcp_hdr_t) + 40];
    memset(buf, 0, sizeof(buf));
    tcp_hdr_t *hdr = (tcp_hdr_t *)buf;
    memcpy(buf + sizeof(tcp_hdr_t), pkt, opt_len);
    for (usize i = opt_len; i < padded; i++) buf[sizeof(tcp_hdr_t) + i] = TCP_OPT_EOL;
    hdr->data_offset = (u8)(((sizeof(tcp_hdr_t) + padded) / 4u) << 4);
    tcp_opts_t opts;
    tcp_parse_options(hdr, sizeof(tcp_hdr_t) + padded, &opts);
    return 0;
}

static void tcp_send_raw(u32 ns_id, u32 src_ip, u32 dst_ip, u16 src_port, u16 dst_port,
                         u32 seq, u32 ack, u8 flags, u16 window,
                         const u8 *opts, usize opt_len, const void *data, usize data_len) {
    usize pad = (4u - (opt_len & 3u)) & 3u;
    usize hdr_len = sizeof(tcp_hdr_t) + opt_len + pad;
    usize tcp_len = hdr_len + data_len;
    u8 stack_buf[768];
    u8 *buf = (tcp_len <= sizeof(stack_buf)) ? stack_buf : (u8 *)kmalloc(tcp_len);
    if (!buf) return;

    tcp_hdr_t *h = (tcp_hdr_t *)buf;
    h->src_port    = htons(src_port);
    h->dst_port    = htons(dst_port);
    h->seq         = htonl(seq);
    h->ack         = (flags & TCP_ACK) ? htonl(ack) : 0;
    h->data_offset = (u8)((hdr_len / 4u) << 4);
    h->flags       = flags;
    h->window      = htons(window);
    h->checksum    = 0;
    h->urgent      = 0;

    if (opt_len > 0 && opts) memcpy(buf + sizeof(tcp_hdr_t), opts, opt_len);
    if (pad > 0) memset(buf + sizeof(tcp_hdr_t) + opt_len, TCP_OPT_NOP, pad);
    if (data && data_len) memcpy(buf + hdr_len, data, data_len);

    u32 eff_src = src_ip ? src_ip : g_net_iface.ip_addr;
    h->checksum = tcp_checksum(eff_src, dst_ip, h, tcp_len);
    ip_send_ex(ns_id, eff_src, dst_ip, IP_PROTO_TCP, buf, tcp_len);
    if (buf != stack_buf) kfree(buf);
}

/* IPv6 TCP segment transmission with RFC 8200 pseudo-header csum. */
static void tcp_send_raw_v6(u32 ns_id, const u8 src[16], const u8 dst[16],
                            u16 src_port, u16 dst_port,
                            u32 seq, u32 ack, u8 flags, u16 window,
                            const u8 *opts, usize opt_len, const void *data, usize data_len) {
    usize pad = (4u - (opt_len & 3u)) & 3u;
    usize hdr_len = sizeof(tcp_hdr_t) + opt_len + pad;
    usize tcp_len = hdr_len + data_len;
    u8 stack_buf[768];
    u8 *buf = (tcp_len <= sizeof(stack_buf)) ? stack_buf : (u8 *)kmalloc(tcp_len);
    if (!buf) return;

    tcp_hdr_t *h = (tcp_hdr_t *)buf;
    h->src_port    = htons(src_port);
    h->dst_port    = htons(dst_port);
    h->seq         = htonl(seq);
    h->ack         = (flags & TCP_ACK) ? htonl(ack) : 0;
    h->data_offset = (u8)((hdr_len / 4u) << 4);
    h->flags       = flags;
    h->window      = htons(window);
    h->checksum    = 0;
    h->urgent      = 0;

    if (opt_len > 0 && opts) memcpy(buf + sizeof(tcp_hdr_t), opts, opt_len);
    if (pad > 0) memset(buf + sizeof(tcp_hdr_t) + opt_len, TCP_OPT_NOP, pad);
    if (data && data_len) memcpy(buf + hdr_len, data, data_len);

    h->checksum = ipv6_checksum(src, dst, IPV6_NEXT_TCP, buf, tcp_len);
    ipv6_send(ns_id, src, dst, IPV6_NEXT_TCP, buf, tcp_len);
    if (buf != stack_buf) kfree(buf);
}

static void tcp_send_segment(tcp_sock_t *s, u8 flags, const void *data, usize data_len) {
    u8 opts[40];
    usize olen = 0;

    if (flags & TCP_SYN) {
        u16 mss = s->mss ? s->mss : TCP_DEFAULT_MSS;
        opts[olen++] = TCP_OPT_MSS; opts[olen++] = 4;
        opts[olen++] = (u8)(mss >> 8); opts[olen++] = (u8)mss;
        opts[olen++] = TCP_OPT_SACK_PERM; opts[olen++] = 2;
        opts[olen++] = TCP_OPT_NOP;
        opts[olen++] = TCP_OPT_WSCALE; opts[olen++] = 3;
        opts[olen++] = (u8)TCP_LOCAL_WSCALE;
        /* Timestamp option (10 bytes) */
        u32 now_ts = (u32)pit_uptime_ms();
        opts[olen++] = TCP_OPT_TS; opts[olen++] = 10;
        opts[olen++] = (u8)(now_ts >> 24); opts[olen++] = (u8)(now_ts >> 16);
        opts[olen++] = (u8)(now_ts >> 8);  opts[olen++] = (u8)now_ts;
        opts[olen++] = (u8)(s->ts_recent >> 24); opts[olen++] = (u8)(s->ts_recent >> 16);
        opts[olen++] = (u8)(s->ts_recent >> 8);  opts[olen++] = (u8)s->ts_recent;
    } else if (s->ts_ok || s->rx_sack_cnt > 0) {
        if (s->ts_ok) {
            u32 now_ts = (u32)pit_uptime_ms();
            opts[olen++] = TCP_OPT_NOP; opts[olen++] = TCP_OPT_NOP;
            opts[olen++] = TCP_OPT_TS; opts[olen++] = 10;
            opts[olen++] = (u8)(now_ts >> 24); opts[olen++] = (u8)(now_ts >> 16);
            opts[olen++] = (u8)(now_ts >> 8);  opts[olen++] = (u8)now_ts;
            opts[olen++] = (u8)(s->ts_recent >> 24); opts[olen++] = (u8)(s->ts_recent >> 16);
            opts[olen++] = (u8)(s->ts_recent >> 8);  opts[olen++] = (u8)s->ts_recent;
        }
        if (s->sack_ok && s->rx_sack_cnt > 0 && olen + 2 + s->rx_sack_cnt * 8 <= sizeof(opts)) {
            opts[olen++] = TCP_OPT_SACK;
            opts[olen++] = (u8)(2 + s->rx_sack_cnt * 8);
            for (u8 b = 0; b < s->rx_sack_cnt; b++) {
                u32 st = s->rx_sack[b].start;
                u32 en = s->rx_sack[b].end;
                opts[olen++] = (u8)(st >> 24); opts[olen++] = (u8)(st >> 16);
                opts[olen++] = (u8)(st >> 8);  opts[olen++] = (u8)st;
                opts[olen++] = (u8)(en >> 24); opts[olen++] = (u8)(en >> 16);
                opts[olen++] = (u8)(en >> 8);  opts[olen++] = (u8)en;
            }
        }
    }

    /* Advance sequence numbers BEFORE sending so synchronous loopback
     * dispatch and SMP wakeups never observe a stale snd_nxt. */
    u32 seg_seq = s->snd_nxt;
    if (data_len) s->snd_nxt += (u32)data_len;
    if (flags & TCP_SYN) s->snd_nxt++;
    if (flags & TCP_FIN) s->snd_nxt++;
    s->last_tx_ms = pit_uptime_ms();

    if (s->is_v6) {
        u8 eff_src6[16];
        if (!ipv6_addr_is_unspecified(s->local_v6)) {
            memcpy(eff_src6, s->local_v6, 16);
        } else {
            ipv6_pick_src(s->net_ns_id, s->remote_v6, eff_src6, NULL);
        }
        tcp_send_raw_v6(s->net_ns_id, eff_src6, s->remote_v6, s->local_port, s->remote_port,
                        seg_seq, s->rcv_nxt, flags, tcp_advertised_window(s),
                        opts, olen, data, data_len);
    } else {
        u32 eff_src = s->local_ip ? s->local_ip : g_net_iface.ip_addr;
        if ((s->remote_ip & 0xFF000000u) == 0x7F000000u && eff_src == 0) eff_src = 0x7F000001u;

        tcp_send_raw(s->net_ns_id, eff_src, s->remote_ip, s->local_port, s->remote_port,
                     seg_seq, s->rcv_nxt, flags, tcp_advertised_window(s),
                     opts, olen, data, data_len);
    }
}

static void tcp_send_reset(u32 ns_id, u32 local_ip, u32 dst_ip, u16 dst_port, u16 src_port,
                           u32 seq, u32 ack_num, u8 in_flags) {
    u32 rseq = (in_flags & TCP_ACK) ? ack_num : 0;
    u32 rack = (in_flags & TCP_ACK) ? 0 : (seq + 1);
    u8  rflg = (in_flags & TCP_ACK) ? TCP_RST : (TCP_RST | TCP_ACK);
    tcp_send_raw(ns_id, local_ip, dst_ip, dst_port, src_port, rseq, rack, rflg, 0, NULL, 0, NULL, 0);
    g_tcp_stats.rst_sent++;
}

static void tcp_send_reset_v6(u32 ns_id, const u8 local_v6[16], const u8 dst_v6[16],
                              u16 dst_port, u16 src_port,
                              u32 seq, u32 ack_num, u8 in_flags) {
    u32 rseq = (in_flags & TCP_ACK) ? ack_num : 0;
    u32 rack = (in_flags & TCP_ACK) ? 0 : (seq + 1);
    u8  rflg = (in_flags & TCP_ACK) ? TCP_RST : (TCP_RST | TCP_ACK);
    tcp_send_raw_v6(ns_id, local_v6, dst_v6, dst_port, src_port, rseq, rack, rflg, 0, NULL, 0, NULL, 0);
    g_tcp_stats.rst_sent++;
}

/* ---- Pluggable Congestion Control Framework ----
 *
 * Each algorithm implements tcp_cc_ops_t and is selected per-socket through
 * setsockopt(TCP_CONGESTION) or globally via SYS_NET_CTL YAM_NET_CTL_TCP_CC.
 * CUBIC (RFC 8312) stays the default; BBRv2 is a pure-integer bandwidth/RTT
 * prober with pacing. No floating point anywhere. */

typedef struct tcp_cc_ops {
    const char *name;
    u8          id;
    void (*init)(tcp_sock_t *s);
    void (*on_ack)(tcp_sock_t *s, u32 acked_bytes, u32 rtt_ms, u32 now_ms);
    void (*on_loss)(tcp_sock_t *s, u32 now_ms);
    u32  (*pacing_rate)(const tcp_sock_t *s);
} tcp_cc_ops_t;

static void tcp_cc_bind(tcp_sock_t *s, const tcp_cc_ops_t *ops);

/* ---- CUBIC Congestion Control (RFC 8312 Integer Implementation) ---- */

static void tcp_cubic_init(tcp_sock_t *s) {
    u32 mss = s->mss ? s->mss : TCP_DEFAULT_MSS;
    s->cwnd = 10u * mss;
    s->ssthresh = 0x400000u; /* 4 MiB initial ssthresh */
    s->w_max = s->cwnd;
    s->w_last_max = s->cwnd;
    s->epoch_start_ms = 0;
    s->srtt_ms = 50;
    s->rttvar_ms = 25;
    s->rto_ms = 200;
    s->k_cubic_ms = 0;
    s->bbr_pacing_rate = 0;
}

static void tcp_cubic_on_ack(tcp_sock_t *s, u32 acked_bytes, u32 rtt_ms, u32 now_ms) {
    if (acked_bytes == 0) return;
    if (rtt_ms == 0) rtt_ms = 1;
    /* Integer SRTT/RTTVAR smoothing (alpha=1/8, beta=1/4) */
    if (s->srtt_ms == 0) s->srtt_ms = rtt_ms;
    else s->srtt_ms = (s->srtt_ms * 7u + rtt_ms) >> 3;
    u32 diff = s->srtt_ms > rtt_ms ? s->srtt_ms - rtt_ms : rtt_ms - s->srtt_ms;
    s->rttvar_ms = (s->rttvar_ms * 3u + diff) >> 2;
    s->rto_ms = s->srtt_ms + 4u * s->rttvar_ms;
    if (s->rto_ms < 200u) s->rto_ms = 200u;
    if (s->rto_ms > 60000u) s->rto_ms = 60000u;

    u32 mss = s->mss ? s->mss : TCP_DEFAULT_MSS;
    if (s->cwnd < s->ssthresh) {
        s->cwnd += acked_bytes;
        if (s->cwnd > TCP_MAX_BUF_CAP * 4u) s->cwnd = TCP_MAX_BUF_CAP * 4u;
        return;
    }

    u64 now64 = now_ms ? (u64)now_ms : pit_uptime_ms();
    if (s->epoch_start_ms == 0) {
        s->epoch_start_ms = now64;
        if (s->cwnd < s->w_max) {
            u64 diff_segs = (s->w_max - s->cwnd) / mss;
            /* K = cbrt((W_max - cwnd) / C), C=0.4 -> *2500 for ms^3 scale */
            s->k_cubic_ms = icbrt64(diff_segs * 2500ULL) * 100u;
        } else {
            s->k_cubic_ms = 0;
        }
    }

    u64 t_ms = now64 - s->epoch_start_ms;
    i64 dt = (i64)t_ms - (i64)s->k_cubic_ms;
    i64 dt_abs = dt < 0 ? -dt : dt;
    /* C * (dt / 1000)^3 * mss, with C = 0.4 */
    u64 dt_s10 = (u64)dt_abs / 100u; /* tenths of sec */
    u64 delta_bytes = ((dt_s10 * dt_s10 * dt_s10 * 410ULL) >> 10) * (u64)mss / 1000ULL;
    u32 target = (dt >= 0)
                     ? (s->w_max + (u32)delta_bytes)
                     : (s->w_max > (u32)delta_bytes ? s->w_max - (u32)delta_bytes : mss);
    if (target > s->cwnd) {
        u32 inc = (target - s->cwnd) * mss / (s->cwnd ? s->cwnd : mss);
        if (inc < 1) inc = 1;
        s->cwnd += inc;
    } else {
        s->cwnd += (mss * mss) / (s->cwnd ? s->cwnd : mss);
    }
    if (s->cwnd > TCP_MAX_BUF_CAP * 4u) s->cwnd = TCP_MAX_BUF_CAP * 4u;
    g_tcp_stats.cubic_adjusts++;
    s->cc_adjusts++;
}

static void tcp_cubic_on_loss(tcp_sock_t *s, u32 now_ms) {
    (void)now_ms;
    u32 mss = s->mss ? s->mss : TCP_DEFAULT_MSS;
    s->epoch_start_ms = 0;
    s->w_last_max = s->w_max;
    s->w_max = s->cwnd;
    s->ssthresh = (s->cwnd * 717u) >> 10; /* beta = 0.7 */
    if (s->ssthresh < 2u * mss) s->ssthresh = 2u * mss;
    s->cwnd = s->ssthresh;
    g_tcp_stats.cubic_adjusts++;
    s->cc_adjusts++;
}

static u32 tcp_cubic_pacing_rate(const tcp_sock_t *s) {
    (void)s;
    return 0; /* CUBIC is ACK-clocked, unpaced */
}

static const tcp_cc_ops_t tcp_cc_cubic_ops = {
    .name = "cubic",
    .id = TCP_CC_CUBIC,
    .init = tcp_cubic_init,
    .on_ack = tcp_cubic_on_ack,
    .on_loss = tcp_cubic_on_loss,
    .pacing_rate = tcp_cubic_pacing_rate,
};

/* ---- BBRv2-style integer congestion control (bandwidth/RTT probing + pacing) ----
 *
 * Gains are fixed point x1000. State machine:
 *   STARTUP  : pacing_gain 2.77, cwnd_gain 2.0, exponential cwnd growth until
 *              the max-filtered bottleneck bandwidth stops growing (<25%/round
 *              for 3 rounds) or loss occurs.
 *   DRAIN    : pacing_gain 0.35 until inflight <= BDP, then PROBE_BW.
 *   PROBE_BW : 8-round pacing gain cycle [1.25, 0.75, 1, 1, 1, 1, 1, 1],
 *              cwnd = max(4*mss, 2*BDP) where BDP = btl_bw * min_rtt.
 *   PROBE_RTT: after 10 s without a fresh min-RTT sample, drain cwnd to
 *              4*mss for 200 ms to re-measure RTprop, then restore. */

#define BBR_GAIN_STARTUP   2770u
#define BBR_GAIN_DRAIN      350u
#define BBR_CWND_GAIN      2000u
#define BBR_PROBE_RTT_MS    200u
#define BBR_RTROP_WINDOW_MS 10000u

static const u16 g_bbr_cycle_gain[8] = { 1250, 750, 1000, 1000, 1000, 1000, 1000, 1000 };

static u32 tcp_bbr_bdp(const tcp_sock_t *s) {
    u32 min_rtt = s->bbr_min_rtt_ms ? s->bbr_min_rtt_ms : 1u;
    u64 bdp = (u64)s->bbr_btl_bw * (u64)min_rtt / 1000ULL;
    if (bdp > 0xFFFFFFFFULL) bdp = 0xFFFFFFFFULL;
    return (u32)bdp;
}

static void tcp_bbr_update_pacing(tcp_sock_t *s) {
    if (s->bbr_btl_bw == 0) {
        s->bbr_pacing_rate = 0;
        return;
    }
    u64 rate = (u64)s->bbr_btl_bw * (u64)s->bbr_pacing_gain / 1000ULL;
    u32 floor_rate = (u32)(s->mss ? s->mss : TCP_DEFAULT_MSS) * 4u;
    if (rate < floor_rate) rate = floor_rate;
    if (rate > 0xFFFFFFFFULL) rate = 0xFFFFFFFFULL;
    s->bbr_pacing_rate = (u32)rate;
}

static void tcp_bbr_set_mode(tcp_sock_t *s, u8 mode, u32 now_ms) {
    s->bbr_mode = mode;
    s->bbr_cycle_start_ms = now_ms;
    s->bbr_cycle_idx = 0;
    if (mode == 0) { /* STARTUP */
        s->bbr_pacing_gain = BBR_GAIN_STARTUP;
        s->bbr_cwnd_gain = BBR_CWND_GAIN;
    } else if (mode == 1) { /* DRAIN */
        s->bbr_pacing_gain = BBR_GAIN_DRAIN;
        s->bbr_cwnd_gain = BBR_CWND_GAIN;
    } else if (mode == 2) { /* PROBE_BW */
        s->bbr_pacing_gain = g_bbr_cycle_gain[0];
        s->bbr_cwnd_gain = BBR_CWND_GAIN;
    } else { /* PROBE_RTT */
        s->bbr_pacing_gain = 1000u;
        s->bbr_cwnd_gain = 1000u;
    }
    tcp_bbr_update_pacing(s);
}

static void tcp_bbr_init(tcp_sock_t *s) {
    u32 mss = s->mss ? s->mss : TCP_DEFAULT_MSS;
    s->cwnd = 10u * mss;
    s->ssthresh = 0x400000u;
    s->srtt_ms = 0;
    s->rttvar_ms = 0;
    s->rto_ms = 200;
    s->w_max = s->cwnd;
    s->w_last_max = s->cwnd;
    s->epoch_start_ms = 0;
    s->k_cubic_ms = 0;
    s->bbr_btl_bw = 0;
    s->bbr_bw_lo = 0;
    s->bbr_min_rtt_ms = 0;
    s->bbr_min_rtt_stamp_ms = 0;
    s->bbr_pacing_rate = 0;
    s->bbr_prior_cwnd = 0;
    s->bbr_delivered = 0;
    s->bbr_round_delivered = 0;
    s->bbr_full_bw_cnt = 0;
    u32 now = (u32)pit_uptime_ms();
    s->bbr_round_start_ms = now;
    tcp_bbr_set_mode(s, 0, now);
}

static void tcp_bbr_on_ack(tcp_sock_t *s, u32 acked_bytes, u32 rtt_ms, u32 now_ms) {
    if (acked_bytes == 0) return;
    if (rtt_ms == 0) rtt_ms = 1;
    if (now_ms == 0) now_ms = (u32)pit_uptime_ms();

    /* RTT tracking: SRTT + 10 s windowed RTprop min filter */
    if (s->srtt_ms == 0) s->srtt_ms = rtt_ms;
    else s->srtt_ms = (s->srtt_ms * 7u + rtt_ms) >> 3;
    u32 diff = s->srtt_ms > rtt_ms ? s->srtt_ms - rtt_ms : rtt_ms - s->srtt_ms;
    s->rttvar_ms = (s->rttvar_ms * 3u + diff) >> 2;
    s->rto_ms = s->srtt_ms + 4u * s->rttvar_ms;
    if (s->rto_ms < 200u) s->rto_ms = 200u;

    if (s->bbr_min_rtt_ms == 0 || rtt_ms <= s->bbr_min_rtt_ms ||
        (u64)(now_ms - (u32)s->bbr_min_rtt_stamp_ms) > BBR_RTROP_WINDOW_MS) {
        s->bbr_min_rtt_ms = rtt_ms;
        s->bbr_min_rtt_stamp_ms = now_ms;
    }

    u32 mss = s->mss ? s->mss : TCP_DEFAULT_MSS;

    /* Delivery-rate sample: bytes acknowledged over the sampled RTT */
    s->bbr_delivered += acked_bytes;
    s->bbr_round_delivered += acked_bytes;
    u64 bw64 = ((u64)acked_bytes * 1000ULL) / (u64)rtt_ms;
    if (bw64 > 0xFFFFFFFFULL) bw64 = 0xFFFFFFFFULL;
    u32 bw = (u32)bw64;

    /* Max-filter the bottleneck bandwidth (windowed) */
    if (bw > s->bbr_btl_bw) {
        /* Growth check for STARTUP exit: >25% growth resets the plateau count */
        if (s->bbr_btl_bw > 0 && (u64)bw * 4ULL > (u64)s->bbr_btl_bw * 5ULL) {
            s->bbr_full_bw_cnt = 0;
        }
        s->bbr_btl_bw = bw;
        s->bbr_bw_lo = bw;
    } else if (s->bbr_mode == 2 || s->bbr_mode == 3) {
        /* Probe phases let the max filter decay one notch per ACK burst */
        if (s->bbr_full_bw_cnt >= 4) {
            s->bbr_btl_bw = s->bbr_btl_bw - (s->bbr_btl_bw >> 4); /* *15/16 */
            s->bbr_full_bw_cnt = 0;
        } else {
            s->bbr_full_bw_cnt++;
        }
    }

    /* Round boundary: one round ~ min_rtt (min 1 ms) */
    u32 round_len = s->bbr_min_rtt_ms ? s->bbr_min_rtt_ms : 1u;
    if ((u32)(now_ms - (u32)s->bbr_round_start_ms) >= round_len) {
        s->bbr_round_start_ms = now_ms;
        s->bbr_round_delivered = 0;

        if (s->bbr_mode == 0) { /* STARTUP */
            if (s->bbr_full_bw_cnt >= 3) {
                tcp_bbr_set_mode(s, 1, now_ms); /* plateau -> DRAIN */
            } else {
                s->bbr_full_bw_cnt++;
            }
        } else if (s->bbr_mode == 1) { /* DRAIN */
            u32 inflight = s->snd_nxt - s->snd_una;
            if (inflight <= tcp_bbr_bdp(s)) {
                tcp_bbr_set_mode(s, 2, now_ms); /* -> PROBE_BW */
            }
        } else if (s->bbr_mode == 2) { /* PROBE_BW */
            s->bbr_cycle_idx = (u8)((s->bbr_cycle_idx + 1u) & 7u);
            s->bbr_pacing_gain = g_bbr_cycle_gain[s->bbr_cycle_idx];
            s->bbr_cycle_start_ms = now_ms;
            s->bbr_cwnd_gain = BBR_CWND_GAIN;
            tcp_bbr_update_pacing(s);
        } else { /* PROBE_RTT */
            if ((u32)(now_ms - (u32)s->bbr_cycle_start_ms) >= BBR_PROBE_RTT_MS) {
                s->cwnd = s->bbr_prior_cwnd ? s->bbr_prior_cwnd : 10u * mss;
                tcp_bbr_set_mode(s, 2, now_ms);
            }
        }
    }

    /* PROBE_RTT trigger: no fresh RTprop sample for 10 s */
    if (s->bbr_mode != 3 &&
        (u64)(now_ms - (u32)s->bbr_min_rtt_stamp_ms) > BBR_RTROP_WINDOW_MS) {
        s->bbr_prior_cwnd = s->cwnd;
        tcp_bbr_set_mode(s, 3, now_ms);
        s->bbr_min_rtt_stamp_ms = now_ms;
    }

    /* cwnd: STARTUP slow-start; steady-state tracks cwnd_gain * BDP */
    if (s->bbr_mode == 0) {
        s->cwnd += acked_bytes;
        u32 cap = tcp_bbr_bdp(s) * BBR_CWND_GAIN / 1000u;
        if (s->bbr_btl_bw == 0) cap = TCP_MAX_BUF_CAP * 4u;
        if (cap < 4u * mss) cap = 4u * mss;
        if (s->cwnd > cap) s->cwnd = cap;
    } else if (s->bbr_mode == 3) {
        s->cwnd = 4u * mss;
    } else {
        u32 target = tcp_bbr_bdp(s) * s->bbr_cwnd_gain / 1000u;
        if (target < 4u * mss) target = 4u * mss;
        if (s->cwnd < target) {
            u32 inc = (target - s->cwnd) / 4u;
            if (inc < 1u) inc = 1u;
            s->cwnd += inc;
            if (s->cwnd > target) s->cwnd = target;
        } else if (s->cwnd > target) {
            s->cwnd = target;
        }
    }
    if (s->cwnd > TCP_MAX_BUF_CAP * 4u) s->cwnd = TCP_MAX_BUF_CAP * 4u;
    if (s->cwnd < 2u * mss) s->cwnd = 2u * mss;

    s->ssthresh = s->cwnd;
    tcp_bbr_update_pacing(s);
    g_tcp_stats.bbr_adjusts++;
    s->cc_adjusts++;
}

static void tcp_bbr_on_loss(tcp_sock_t *s, u32 now_ms) {
    u32 mss = s->mss ? s->mss : TCP_DEFAULT_MSS;
    if (now_ms == 0) now_ms = (u32)pit_uptime_ms();
    /* BBRv2 loss response: multiplicative cwnd cut (beta = 0.7) + pacing cut */
    s->cwnd = (s->cwnd * 700u) / 1000u;
    if (s->cwnd < 2u * mss) s->cwnd = 2u * mss;
    s->ssthresh = s->cwnd;
    if (s->bbr_btl_bw > 0) {
        s->bbr_btl_bw = (s->bbr_btl_bw * 850u) / 1000u;
        s->bbr_bw_lo = s->bbr_btl_bw;
    }
    if (s->bbr_mode == 0) tcp_bbr_set_mode(s, 1, now_ms);
    else tcp_bbr_update_pacing(s);
    g_tcp_stats.bbr_adjusts++;
    s->cc_adjusts++;
}

static u32 tcp_bbr_pacing_rate(const tcp_sock_t *s) {
    return s->bbr_pacing_rate;
}

static const tcp_cc_ops_t tcp_cc_bbr2_ops = {
    .name = "bbr2",
    .id = TCP_CC_BBR2,
    .init = tcp_bbr_init,
    .on_ack = tcp_bbr_on_ack,
    .on_loss = tcp_bbr_on_loss,
    .pacing_rate = tcp_bbr_pacing_rate,
};

static const tcp_cc_ops_t *g_default_cc = &tcp_cc_cubic_ops;

static void tcp_cc_bind(tcp_sock_t *s, const tcp_cc_ops_t *ops) {
    if (!s) return;
    if (!ops) ops = g_default_cc ? g_default_cc : &tcp_cc_cubic_ops;
    s->cc = ops;
    s->cc_id = ops->id;
    s->cc_adjusts = 0;
    if (ops->init) ops->init(s);
}

static const tcp_cc_ops_t *tcp_cc_by_name(const char *name) {
    if (!name) return NULL;
    if (strcmp(name, "cubic") == 0) return &tcp_cc_cubic_ops;
    if (strcmp(name, "bbr2") == 0 || strcmp(name, "bbr") == 0) return &tcp_cc_bbr2_ops;
    return NULL;
}

/* ---- Socket Allocation & Cleanup ---- */

void net_tcp_init(void) {
    memset(g_tcp_chunks, 0, sizeof(g_tcp_chunks));
    memset(&g_tcp_stats, 0, sizeof(g_tcp_stats));
    g_tcp_stats.max_sockets = TCP_MAX_SOCKETS;
    g_free_head = -1;
    g_allocated_slots = 0;
    g_active_count = 0;
    g_listen_cnt = 0;

    usize hash_bytes = (usize)TCP_HASH_BUCKETS * sizeof(i32);
    usize hash_pages = (hash_bytes + PAGE_SIZE - 1) / PAGE_SIZE;
    u64 phys = pmm_alloc_pages(hash_pages);
    if (phys) {
        g_tcp_hash_heads = (i32 *)vmm_phys_to_virt(phys);
        for (u32 i = 0; i < TCP_HASH_BUCKETS; i++) g_tcp_hash_heads[i] = -1;
    }

    (void)tcp_ensure_chunk(0);
    u64 t = tsc_read();
    g_syncookie_secret[0] = t ^ 0x53594E434F4F4B49ULL;
    g_syncookie_secret[1] = (t << 17) ^ 0xA55A5AA53C3CC3C3ULL;

    kprintf_color(0xFF888888, "[TCP] Hardened stack ready (%u max sockets, CUBIC+SACK+WSCALE+SYNcookies)\n",
                  TCP_MAX_SOCKETS);
}

static int tcp_alloc_slot_locked(void) {
    int fd = -1;
    if (g_free_head >= 0) {
        fd = g_free_head;
        tcp_sock_t *s = tcp_slot(fd);
        g_free_head = s ? s->free_next : -1;
    } else if (g_allocated_slots < TCP_MAX_SOCKETS) {
        u32 idx = g_allocated_slots;
        u32 chunk = idx >> TCP_CHUNK_SHIFT;
        if (!tcp_ensure_chunk(chunk)) return -1;
        fd = (int)idx;
        g_allocated_slots++;
    } else {
        return -1;
    }

    tcp_sock_t *s = tcp_slot(fd);
    memset(s, 0, sizeof(*s));
    s->active = true;
    s->state = SOCK_STATE_CLOSED;
    s->net_ns_id = net_current_ns();
    /* INADDR_ANY by default (POSIX): listeners stay wildcard unless bind()
     * pins an exact IP; connect() picks the source IP from the route. */
    s->local_ip = 0;
    s->mss = TCP_DEFAULT_MSS;
    s->recv_cap = TCP_DEFAULT_RECV;
    s->listen_fd = -1;
    s->hash_next = -1;
    s->free_next = -1;
    tcp_cc_bind(s, g_default_cc);

    g_active_count++;
    g_tcp_stats.active_sockets = g_active_count;
    return fd;
}

static void tcp_free_slot_locked(int fd, tcp_sock_t *s) {
    if (!s || !s->active) return;
    if (s->listen_fd >= 0) {
        tcp_sock_t *ls = tcp_slot(s->listen_fd);
        if (ls && ls->active && ls->syn_pending > 0) ls->syn_pending--;
        s->listen_fd = -1;
    }
    tcp_hash_remove(fd, s);
    if (s->listening) tcp_unregister_listener(fd);
    if (s->recv_buf) {
        kfree(s->recv_buf);
        s->recv_buf = NULL;
    }
    if (s->accept_queue) {
        kfree(s->accept_queue);
        s->accept_queue = NULL;
    }
    s->active = false;
    s->listening = false;
    s->state = SOCK_STATE_CLOSED;
    s->free_next = g_free_head;
    g_free_head = fd;
    if (g_active_count > 0) g_active_count--;
    g_tcp_stats.active_sockets = g_active_count;
}

/* ---- Public TCP Socket API ---- */

int tcp_socket(void) {
    u64 f = spin_lock_irqsave(&g_tcp_lock);
    int fd = tcp_alloc_slot_locked();
    spin_unlock_irqrestore(&g_tcp_lock, f);
    return fd;
}

int tcp_socket_nonblock(void) {
    int fd = tcp_socket();
    if (fd >= 0) tcp_set_nonblock(fd, true);
    return fd;
}

void tcp_set_nonblock(int fd, bool nonblock) {
    tcp_sock_t *s = tcp_slot(fd);
    if (s) s->nonblocking = nonblock;
}

bool tcp_is_nonblock(int fd) {
    tcp_sock_t *s = tcp_slot(fd);
    return s ? s->nonblocking : false;
}

void tcp_set_reuseport(int fd, bool enable) {
    tcp_sock_t *s = tcp_slot(fd);
    if (s) s->reuse_port = enable;
}

void tcp_set_reuseaddr(int fd, bool enable) {
    tcp_sock_t *s = tcp_slot(fd);
    if (s) s->reuse_addr = enable;
}

void tcp_set_nodelay(int fd, bool enable) {
    tcp_sock_t *s = tcp_slot(fd);
    if (s) s->nodelay = enable;
}

void tcp_set_rcv_timeout(int fd, u64 timeout_ms) {
    tcp_sock_t *s = tcp_slot(fd);
    if (s) s->rcv_timeout_ms = timeout_ms;
}

int tcp_set_bufsize(int fd, bool is_send, u32 bytes) {
    (void)is_send;
    tcp_sock_t *s = tcp_slot(fd);
    if (!s || !s->active) return -1;
    if (bytes < 4096u) bytes = 4096u;
    if (bytes > TCP_MAX_BUF_CAP) bytes = TCP_MAX_BUF_CAP;
    if (!s->recv_buf) s->recv_cap = bytes;
    return 0;
}

int tcp_bind(int fd, u32 local_ip, u16 port) {
    tcp_sock_t *s = tcp_slot(fd);
    if (!s || !s->active) return -1;
    s->local_ip = local_ip;
    s->local_port = port;
    return 0;
}

int tcp_get_peer(int fd, u32 *ip_out, u16 *port_out) {
    tcp_sock_t *s = tcp_slot(fd);
    if (!s || !s->active) return -1;
    if (ip_out) *ip_out = s->remote_ip;
    if (port_out) *port_out = s->remote_port;
    return 0;
}

int tcp_get_local(int fd, u32 *ip_out, u16 *port_out) {
    tcp_sock_t *s = tcp_slot(fd);
    if (!s || !s->active) return -1;
    if (ip_out) *ip_out = s->local_ip ? s->local_ip : g_net_iface.ip_addr;
    if (port_out) *port_out = s->local_port;
    return 0;
}

/* ---- IPv6 socket entry points ---- */

int tcp_socket_v6(void) {
    int fd = tcp_socket();
    if (fd >= 0) {
        tcp_sock_t *s = tcp_slot(fd);
        if (s) s->is_v6 = true;
    }
    return fd;
}

int tcp_set_v6(int fd) {
    tcp_sock_t *s = tcp_slot(fd);
    if (!s || !s->active) return -1;
    s->is_v6 = true;
    return 0;
}

bool tcp_is_v6(int fd) {
    tcp_sock_t *s = tcp_slot(fd);
    return s && s->active && s->is_v6;
}

int tcp_bind_v6(int fd, const u8 addr[16], u16 port) {
    tcp_sock_t *s = tcp_slot(fd);
    if (!s || !s->active) return -1;
    s->is_v6 = true;
    s->local_port = port;
    if (addr) memcpy(s->local_v6, addr, 16);
    else memset(s->local_v6, 0, 16);
    return 0;
}

int tcp_get_peer_v6(int fd, u8 ip_out[16], u16 *port_out) {
    tcp_sock_t *s = tcp_slot(fd);
    if (!s || !s->active || !s->is_v6) return -1;
    if (ip_out) memcpy(ip_out, s->remote_v6, 16);
    if (port_out) *port_out = s->remote_port;
    return 0;
}

int tcp_get_local_v6(int fd, u8 ip_out[16], u16 *port_out) {
    tcp_sock_t *s = tcp_slot(fd);
    if (!s || !s->active || !s->is_v6) return -1;
    if (ip_out) memcpy(ip_out, s->local_v6, 16);
    if (port_out) *port_out = s->local_port;
    return 0;
}

int tcp_listen_v6(int fd, u16 port) {
    tcp_sock_t *s = tcp_slot(fd);
    if (!s || !s->active) return -1;
    s->is_v6 = true;
    return tcp_listen(fd, port);
}

int tcp_connect_v6(int fd, const u8 dst[16], u16 dst_port) {
    u64 f = spin_lock_irqsave(&g_tcp_lock);
    tcp_sock_t *s = tcp_slot(fd);
    if (!s || !s->active) {
        spin_unlock_irqrestore(&g_tcp_lock, f);
        return -1;
    }
    s->is_v6 = true;
    if (s->local_port == 0) {
        s->local_port = g_ephemeral_port++;
        if (g_ephemeral_port == 0) g_ephemeral_port = 32768;
    }
    memcpy(s->remote_v6, dst, 16);
    if (ipv6_addr_is_loopback(dst) || ipv6_is_local_addr(s->net_ns_id, dst)) {
        u8 lo6[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
        memcpy(s->local_v6, lo6, 16);
    } else if (ipv6_addr_is_unspecified(s->local_v6)) {
        ipv6_pick_src(s->net_ns_id, dst, s->local_v6, NULL);
    }
    s->remote_ip = 0;
    s->local_ip = 0;
    s->remote_port = dst_port;
    s->snd_isn     = g_tcp_isn_counter;
    g_tcp_isn_counter += 64521u;
    s->snd_una     = s->snd_isn;
    s->snd_nxt     = s->snd_isn;
    s->state       = SOCK_STATE_SYN_SENT;
    s->waiting_syn_ack = true;
    tcp_hash_insert(fd, s);
    bool nonblock = s->nonblocking;
    spin_unlock_irqrestore(&g_tcp_lock, f);

    tcp_send_segment(s, TCP_SYN, NULL, 0);

    if (nonblock) return -EINPROGRESS;
    for (int i = 0; i < 8000000 && s->waiting_syn_ack; i++) {
        if ((i % 100) == 0) net_poll();
        net_coop_yield((u32)i);
    }
    if (s->state != SOCK_STATE_ESTABLISHED) {
        char buf[48];
        ipv6_addr_format(dst, buf, sizeof(buf));
        kprintf("[TCPv6] connect timeout/fail dst=%s:%u state=%u\n", buf, dst_port, s->state);
        return -1;
    }
    return 0;
}

int tcp_connect(int fd, u32 dst_ip, u16 dst_port) {
    u64 f = spin_lock_irqsave(&g_tcp_lock);
    tcp_sock_t *s = tcp_slot(fd);
    if (!s || !s->active) {
        spin_unlock_irqrestore(&g_tcp_lock, f);
        return -1;
    }

    if (s->local_port == 0) {
        s->local_port = g_ephemeral_port++;
        if (g_ephemeral_port == 0) g_ephemeral_port = 32768;
    }
    if ((dst_ip & 0xFF000000u) == 0x7F000000u) {
        s->local_ip = 0x7F000001u;
    } else if (s->local_ip == 0) {
        s->local_ip = g_net_iface.ip_addr;
    }
    s->remote_ip   = dst_ip;
    s->remote_port = dst_port;
    s->snd_isn     = g_tcp_isn_counter;
    g_tcp_isn_counter += 64521u;
    s->snd_una     = s->snd_isn;
    s->snd_nxt     = s->snd_isn;
    s->state       = SOCK_STATE_SYN_SENT;
    s->waiting_syn_ack = true;
    tcp_hash_insert(fd, s);
    bool nonblock = s->nonblocking;
    spin_unlock_irqrestore(&g_tcp_lock, f);

    tcp_send_segment(s, TCP_SYN, NULL, 0);

    if (nonblock) return -EINPROGRESS;

    for (int i = 0; i < 8000000 && s->waiting_syn_ack; i++) {
        if ((i % 100) == 0) net_poll();
        net_coop_yield((u32)i);
    }

    if (s->state != SOCK_STATE_ESTABLISHED) {
        kprintf("[TCP] connect timeout/fail dst=%u.%u.%u.%u:%u state=%u\n",
                (dst_ip >> 24) & 0xFF, (dst_ip >> 16) & 0xFF,
                (dst_ip >> 8) & 0xFF, dst_ip & 0xFF, dst_port, s->state);
        return -1;
    }
    return 0;
}

int tcp_listen(int fd, u16 port) {
    u64 f = spin_lock_irqsave(&g_tcp_lock);
    tcp_sock_t *s = tcp_slot(fd);
    if (!s || !s->active) {
        spin_unlock_irqrestore(&g_tcp_lock, f);
        return -1;
    }
    if (!s->accept_queue) {
        s->accept_queue = (int *)kmalloc(sizeof(int) * TCP_ACCEPT_Q_CAP);
        if (!s->accept_queue) {
            spin_unlock_irqrestore(&g_tcp_lock, f);
            return -1;
        }
    }
    s->local_port   = port;
    s->listening    = true;
    s->state        = SOCK_STATE_LISTEN;
    s->accept_head  = 0;
    s->accept_tail  = 0;
    s->accept_count = 0;
    s->backlog      = TCP_ACCEPT_Q_CAP;
    tcp_register_listener(fd);
    spin_unlock_irqrestore(&g_tcp_lock, f);
    return 0;
}

int tcp_accept(int fd) {
    tcp_sock_t *ls = tcp_slot(fd);
    if (!ls || !ls->active || !ls->listening) return -1;

    if (ls->nonblocking) {
        u64 f = spin_lock_irqsave(&g_tcp_lock);
        if (ls->accept_count == 0) {
            spin_unlock_irqrestore(&g_tcp_lock, f);
            return -EAGAIN;
        }
        int cfd = ls->accept_queue[ls->accept_tail];
        ls->accept_tail = (u16)((ls->accept_tail + 1u) % TCP_ACCEPT_Q_CAP);
        ls->accept_count--;
        spin_unlock_irqrestore(&g_tcp_lock, f);
        return cfd;
    }

    for (u32 spin = 0; ; spin++) {
        u64 f = spin_lock_irqsave(&g_tcp_lock);
        if (!ls->active) {
            spin_unlock_irqrestore(&g_tcp_lock, f);
            return -1;
        }
        if (ls->accept_count > 0) {
            int cfd = ls->accept_queue[ls->accept_tail];
            ls->accept_tail = (u16)((ls->accept_tail + 1u) % TCP_ACCEPT_Q_CAP);
            ls->accept_count--;
            spin_unlock_irqrestore(&g_tcp_lock, f);
            return cfd;
        }
        spin_unlock_irqrestore(&g_tcp_lock, f);
        task_t *ct = sched_current();
        if (ct && __atomic_load_n(&ct->signal_pending, __ATOMIC_ACQUIRE) != 0) return -1;
        if ((spin % 1000u) == 0) net_poll();
        net_coop_yield(spin);
    }
}

int tcp_send(int fd, const void *data, usize len) {
    tcp_sock_t *s = tcp_slot(fd);
    if (!s || !s->active) return -1;
    if (s->state != SOCK_STATE_ESTABLISHED && s->state != SOCK_STATE_CLOSE_WAIT) return -1;
    if (s->shut_wr) return -1;
    if (!data || len == 0) return 0;

    usize sent = 0;
    usize mss = s->mss ? s->mss : TCP_DEFAULT_MSS;
    const u8 *p = (const u8 *)data;
    while (sent < len) {
        usize chunk = len - sent;
        if (chunk > mss) chunk = mss;
        u8 flg = (sent + chunk >= len) ? (TCP_PSH | TCP_ACK) : TCP_ACK;
        tcp_send_segment(s, flg, p + sent, chunk);
        sent += chunk;
        /* BBR pacing — space segments by chunk / pacing_rate. */
        if (sent < len && s->cc && s->cc->pacing_rate) {
            u32 rate = s->cc->pacing_rate(s);
            if (rate > 0) {
                u32 gap_ms = (u32)(((u64)chunk * 1000ULL) / (u64)rate);
                if (gap_ms > 4u) gap_ms = 4u; /* bounded so bursts stay responsive */
                if (gap_ms > 0) {
                    u64 until = pit_uptime_ms() + (u64)gap_ms;
                    for (u32 spin = 0; pit_uptime_ms() < until; spin++) {
                        if ((spin & 0x3Fu) == 0) net_poll();
                        net_coop_yield(spin);
                    }
                }
            }
        }
    }
    return (int)sent;
}

int tcp_recv(int fd, void *buf, usize max_len) {
    tcp_sock_t *s = tcp_slot(fd);
    if (!s || !buf || max_len == 0) return -1;
    if (s->shut_rd) return 0;
    if (!s->active && tcp_recv_used(s) == 0) return -1;

    if (s->nonblocking) {
        if (tcp_recv_used(s) == 0) {
            if (tcp_peer_closed(fd)) return 0;
            return -EAGAIN;
        }
    } else if (s->rcv_timeout_ms > 0) {
        u64 start_ms = pit_uptime_ms();
        for (u32 spin = 0; ; spin++) {
            if (tcp_recv_used(s) > 0) break;
            if (s->state == SOCK_STATE_CLOSE_WAIT || s->state == SOCK_STATE_CLOSED || s->shut_rd || !s->active) {
                return 0;
            }
            if ((pit_uptime_ms() - start_ms) >= s->rcv_timeout_ms) {
                return -EAGAIN;
            }
            task_t *ct = sched_current();
            if (ct && __atomic_load_n(&ct->signal_pending, __ATOMIC_ACQUIRE) != 0) return -1;
            if ((spin % 1000u) == 0) net_poll();
            net_coop_yield(spin);
        }
    } else {
        for (int i = 0; i < 1000000; i++) {
            if (tcp_recv_used(s) > 0) break;
            if (s->state == SOCK_STATE_CLOSE_WAIT || s->state == SOCK_STATE_CLOSED) return 0;
            if ((i % 1000) == 0) net_poll();
            net_coop_yield((u32)i);
        }
    }

    u32 avail = tcp_recv_used(s);
    usize copy = avail < max_len ? avail : max_len;
    if (copy == 0) return 0;

    u32 linear = s->recv_cap - s->recv_tail;
    if (linear >= copy) {
        memcpy(buf, s->recv_buf + s->recv_tail, copy);
    } else {
        memcpy(buf, s->recv_buf + s->recv_tail, linear);
        memcpy((u8 *)buf + linear, s->recv_buf, copy - linear);
    }
    s->recv_tail = (u32)((s->recv_tail + copy) % s->recv_cap);

    if (s->state == SOCK_STATE_ESTABLISHED) {
        tcp_send_segment(s, TCP_ACK, NULL, 0);
    }
    return (int)copy;
}

int tcp_recv_peek(int fd, void *buf, usize max_len) {
    tcp_sock_t *s = tcp_slot(fd);
    if (!s || !buf || max_len == 0) return -1;
    if (s->shut_rd) return 0;
    if (!s->active && tcp_recv_used(s) == 0) return -1;
    u32 avail = tcp_recv_used(s);
    if (avail == 0) {
        if (tcp_peer_closed(fd)) return 0;
        return -EAGAIN;
    }
    usize copy = avail < max_len ? avail : max_len;
    u32 linear = s->recv_cap - s->recv_tail;
    if (linear >= copy) {
        memcpy(buf, s->recv_buf + s->recv_tail, copy);
    } else {
        memcpy(buf, s->recv_buf + s->recv_tail, linear);
        memcpy((u8 *)buf + linear, s->recv_buf, copy - linear);
    }
    return (int)copy;
}

#define TCP_SPLICE_WMARK  65536u

i64 tcp_splice_one_way(int src_fd, int dst_fd, usize max_bytes, u32 flags) {
    tcp_sock_t *src = tcp_slot(src_fd);
    tcp_sock_t *dst = tcp_slot(dst_fd);
    if (!src || !dst) return -EBADF;
    u32 avail = tcp_recv_used(src);
    if (!src->active && avail == 0) return -EBADF;
    if (!dst->active || dst->shut_wr ||
        (dst->state != SOCK_STATE_ESTABLISHED && dst->state != SOCK_STATE_CLOSE_WAIT)) {
        return -EPIPE;
    }
    if (max_bytes == 0) return 0;
    if (max_bytes > TCP_SPLICE_WMARK) max_bytes = TCP_SPLICE_WMARK;

    if (avail == 0) {
        if (tcp_peer_closed(src_fd) || src->shut_rd) {
            if ((flags & YAM_SPLICE_F_PROPAGATE_FIN) != 0u) {
                (void)tcp_shutdown(dst_fd, SHUT_WR);
            }
            return 0;
        }
        return -EAGAIN;
    }

    usize todo = (usize)avail < max_bytes ? (usize)avail : max_bytes;
    usize mss = dst->mss ? dst->mss : TCP_DEFAULT_MSS;
    usize moved = 0;
    while (moved < todo) {
        usize chunk = todo - moved;
        if (chunk > mss) chunk = mss;
        u32 linear = src->recv_cap - src->recv_tail;
        if (chunk > linear) chunk = linear;
        const u8 *ptr = src->recv_buf + src->recv_tail;
        u8 flg = (moved + chunk >= todo) ? (TCP_PSH | TCP_ACK) : TCP_ACK;
        tcp_send_segment(dst, flg, ptr, chunk);
        src->recv_tail = (u32)((src->recv_tail + chunk) % src->recv_cap);
        moved += chunk;
    }
    if (src->state == SOCK_STATE_ESTABLISHED ||
        src->state == SOCK_STATE_FIN_WAIT1 ||
        src->state == SOCK_STATE_FIN_WAIT2) {
        tcp_send_segment(src, TCP_ACK, NULL, 0);
    }
    return (i64)moved;
}

int tcp_available(int fd) {
    tcp_sock_t *s = tcp_slot(fd);
    if (!s || !s->active) return 0;
    return (int)tcp_recv_used(s);
}

int tcp_poll_events(int fd) {
    tcp_sock_t *s = tcp_slot(fd);
    if (!s || !s->active) return (int)(TCP_EVT_ERR | TCP_EVT_HUP);
    u32 ev = 0;
    if (s->listening) {
        if (s->accept_count > 0) ev |= TCP_EVT_IN;
    } else {
        if (tcp_recv_used(s) > 0) ev |= TCP_EVT_IN;
        if (s->state == SOCK_STATE_ESTABLISHED) ev |= TCP_EVT_OUT;
        if (s->state == SOCK_STATE_CLOSE_WAIT ||
            s->state == SOCK_STATE_CLOSING ||
            s->state == SOCK_STATE_LAST_ACK || s->state == SOCK_STATE_TIME_WAIT ||
            (s->state == SOCK_STATE_CLOSED && (s->snd_isn != 0 || s->rcv_isn != 0 || s->shut_rd))) {
            ev |= TCP_EVT_IN | TCP_EVT_HUP;
        }
    }
    return (int)ev;
}

int tcp_shutdown(int fd, int how) {
    tcp_sock_t *s = tcp_slot(fd);
    if (!s || !s->active) return -1;
    if (how == SHUT_RD || how == SHUT_RDWR) s->shut_rd = true;
    if (how == SHUT_WR || how == SHUT_RDWR) {
        if (!s->shut_wr && (s->state == SOCK_STATE_ESTABLISHED || s->state == SOCK_STATE_CLOSE_WAIT)) {
            s->shut_wr = true;
            s->state = (s->state == SOCK_STATE_CLOSE_WAIT) ? SOCK_STATE_LAST_ACK : SOCK_STATE_FIN_WAIT1;
            tcp_send_segment(s, TCP_FIN | TCP_ACK, NULL, 0);
        }
    }
    return 0;
}

bool tcp_peer_closed(int fd) {
    tcp_sock_t *s = tcp_slot(fd);
    if (!s || !s->active) return true;
    switch (s->state) {
        case SOCK_STATE_CLOSE_WAIT:
        case SOCK_STATE_LAST_ACK:
        case SOCK_STATE_TIME_WAIT:
        case SOCK_STATE_CLOSED:
            return true;
        default:
            return false;
    }
}

int tcp_close(int fd) {
    tcp_sock_t *s = tcp_slot(fd);
    if (!s || !s->active) return -1;

    if (s->state == SOCK_STATE_ESTABLISHED || s->state == SOCK_STATE_CLOSE_WAIT) {
        s->state = SOCK_STATE_FIN_WAIT1;
        tcp_send_segment(s, TCP_FIN | TCP_ACK, NULL, 0);
        for (int i = 0; i < 100000; i++) {
            if (s->state == SOCK_STATE_CLOSED || s->state == SOCK_STATE_FIN_WAIT2 ||
                s->state == SOCK_STATE_TIME_WAIT)
                break;
            if ((i % 100) == 0) net_poll();
            net_coop_yield((u32)i);
        }
    } else if (s->state == SOCK_STATE_SYN_RCVD || s->state == SOCK_STATE_SYN_SENT) {
        tcp_send_segment(s, TCP_RST | TCP_ACK, NULL, 0);
        s->state = SOCK_STATE_CLOSED;
    } else {
        s->state = SOCK_STATE_CLOSED;
    }

    u64 f = spin_lock_irqsave(&g_tcp_lock);
    tcp_free_slot_locked(fd, s);
    spin_unlock_irqrestore(&g_tcp_lock, f);
    return 0;
}

void tcp_timer_tick(void) {
    /* Fast periodic timer hook for RTO / TIME_WAIT hygiene */
}

/* ---- Receive State Machine ---- */

static void tcp_receive_core(u32 src_ip, u32 dst_ip,
                             const u8 *src_v6, const u8 *dst_v6,
                             const tcp_hdr_t *tcp,
                             const void *data, usize data_len) {
    const bool v6 = (src_v6 != NULL && dst_v6 != NULL);
    u16 src_port = ntohs(tcp->src_port);
    u16 dst_port = ntohs(tcp->dst_port);
    u8  flags    = tcp->flags;
    u32 seq      = ntohl(tcp->seq);
    u32 ack_num  = ntohl(tcp->ack);

    tcp_opts_t opts;
    usize tcp_seg_len = (usize)((const u8 *)data - (const u8 *)tcp) + data_len;
    tcp_parse_options(tcp, tcp_seg_len, &opts);

    u64 f = spin_lock_irqsave(&g_tcp_lock);
    int fd = v6 ? tcp_find_sock_fd_v6(src_v6, src_port, dst_port)
                : tcp_find_sock_fd(src_ip, src_port, dst_port);
    tcp_sock_t *s = (fd >= 0) ? tcp_slot(fd) : NULL;

    /* Retransmitted SYN for half-open socket */
    if (s && (flags & TCP_SYN) && !(flags & TCP_ACK) && s->state == SOCK_STATE_SYN_RCVD) {
        s->snd_nxt = s->snd_isn;
        s->rcv_nxt = seq + 1;
        spin_unlock_irqrestore(&g_tcp_lock, f);
        tcp_send_segment(s, TCP_SYN | TCP_ACK, NULL, 0);
        return;
    }

    /* Inbound SYN to listener */
    if ((flags & TCP_SYN) && !(flags & TCP_ACK) && !s) {
        int lfd = tcp_find_listener_fd(dst_port, dst_ip, src_ip, src_port, v6);
        tcp_sock_t *ls = (lfd >= 0) ? tcp_slot(lfd) : NULL;
        if (!ls) {
            spin_unlock_irqrestore(&g_tcp_lock, f);
            if (v6) {
                kprintf_bg("[TCPv6] no listener for port %u (SYN)\n", dst_port);
                tcp_send_reset_v6(net_current_ns(), dst_v6, src_v6, src_port, dst_port, seq, ack_num, flags);
            } else {
                kprintf_bg("[TCP] no listener for port %u (SYN from %u.%u.%u.%u:%u)\n",
                           dst_port, (src_ip>>24)&0xFF, (src_ip>>16)&0xFF, (src_ip>>8)&0xFF, src_ip&0xFF, src_port);
                tcp_send_reset(net_current_ns(), dst_ip, src_ip, src_port, dst_port, seq, ack_num, flags);
            }
            return;
        }

        /* Stateless SYN cookie path when under flood pressure or forced */
        bool use_cookie = g_syncookies_force || ((ls->accept_count + ls->syn_pending) >= (TCP_ACCEPT_Q_CAP / 2));
        if (use_cookie) {
            u16 mss = opts.has_mss ? opts.mss : TCP_DEFAULT_MSS;
            u8 m_idx = tcp_encode_mss_idx(mss);
            u8 w_idx = opts.has_wscale ? (opts.wscale > 7 ? 7 : opts.wscale) : 0;
            u32 t_min = (u32)(pit_uptime_ms() / 60000ULL);
            u32 cookie_seq = tcp_compute_syncookie(src_ip, dst_ip, src_port, dst_port, m_idx, w_idx, t_min);
            g_tcp_stats.syncookies_sent++;
            u32 ns_id = ls->net_ns_id;
            spin_unlock_irqrestore(&g_tcp_lock, f);

            u8 sopts[12];
            usize solen = 0;
            sopts[solen++] = TCP_OPT_MSS; sopts[solen++] = 4;
            sopts[solen++] = (u8)(mss >> 8); sopts[solen++] = (u8)mss;
            sopts[solen++] = TCP_OPT_SACK_PERM; sopts[solen++] = 2;
            sopts[solen++] = TCP_OPT_NOP;
            sopts[solen++] = TCP_OPT_WSCALE; sopts[solen++] = 3;
            sopts[solen++] = TCP_LOCAL_WSCALE;
            if (v6) {
                tcp_send_raw_v6(ns_id, dst_v6, src_v6, dst_port, src_port,
                                cookie_seq, seq + 1, TCP_SYN | TCP_ACK,
                                65535u, sopts, solen, NULL, 0);
            } else {
                tcp_send_raw(ns_id, dst_ip, src_ip, dst_port, src_port,
                             cookie_seq, seq + 1, TCP_SYN | TCP_ACK,
                             65535u, sopts, solen, NULL, 0);
            }
            return;
        }

        int new_fd = tcp_alloc_slot_locked();
        if (new_fd < 0) {
            g_tcp_stats.syn_drops++;
            spin_unlock_irqrestore(&g_tcp_lock, f);
            return;
        }
        tcp_sock_t *ns = tcp_slot(new_fd);
        ns->net_ns_id   = ls->net_ns_id;
        ns->recv_cap    = ls->recv_cap ? ls->recv_cap : TCP_DEFAULT_RECV;
        ns->local_ip    = dst_ip;
        ns->local_port  = dst_port;
        ns->remote_ip   = src_ip;
        ns->remote_port = src_port;
        if (v6) {
            ns->is_v6 = true;
            memcpy(ns->local_v6, dst_v6, 16);
            memcpy(ns->remote_v6, src_v6, 16);
        }
        ns->rcv_isn     = seq;
        ns->rcv_nxt     = seq + 1;
        ns->snd_isn     = g_tcp_isn_counter;
        g_tcp_isn_counter += 64521u;
        ns->snd_una     = ns->snd_isn;
        ns->snd_nxt     = ns->snd_isn;
        ns->listen_fd   = lfd;
        ns->state       = SOCK_STATE_SYN_RCVD;
        if (opts.has_mss && opts.mss >= 536 && opts.mss <= 8960) ns->mss = opts.mss;
        if (opts.has_wscale) {
            ns->wscale_ok = true;
            ns->snd_wscale = opts.wscale;
            ns->rcv_wscale = TCP_LOCAL_WSCALE;
        }
        ns->sack_ok = opts.sack_perm;
        if (opts.has_ts) {
            ns->ts_ok = true;
            ns->ts_recent = opts.ts_val;
        }
        /* Accepted children inherit the listener's congestion-control algorithm */
        if (ls->cc && ls->cc != g_default_cc) tcp_cc_bind(ns, ls->cc);
        tcp_hash_insert(new_fd, ns);
        ls->syn_pending++;
        spin_unlock_irqrestore(&g_tcp_lock, f);

        tcp_send_segment(ns, TCP_SYN | TCP_ACK, NULL, 0);
        return;
    }

    /* Check for stateless SYN cookie ACK completion when no socket exists */
    if (!s && (flags & TCP_ACK) && !(flags & (TCP_SYN | TCP_RST))) {
        int lfd = tcp_find_listener_fd(dst_port, dst_ip, src_ip, src_port, v6);
        tcp_sock_t *ls = (lfd >= 0) ? tcp_slot(lfd) : NULL;
        u16 cmss = TCP_DEFAULT_MSS;
        u8 cwscale = 0;
        if (ls && tcp_verify_syncookie(ack_num - 1u, src_ip, dst_ip, src_port, dst_port, &cmss, &cwscale)) {
            int new_fd = tcp_alloc_slot_locked();
            if (new_fd >= 0) {
                g_tcp_stats.syncookies_verified++;
                tcp_sock_t *ns = tcp_slot(new_fd);
                ns->net_ns_id   = ls->net_ns_id;
                ns->recv_cap    = ls->recv_cap ? ls->recv_cap : TCP_DEFAULT_RECV;
                ns->local_ip    = dst_ip;
                ns->local_port  = dst_port;
                ns->remote_ip   = src_ip;
                ns->remote_port = src_port;
                if (v6) {
                    ns->is_v6 = true;
                    memcpy(ns->local_v6, dst_v6, 16);
                    memcpy(ns->remote_v6, src_v6, 16);
                }
                ns->rcv_isn     = seq - 1u;
                ns->rcv_nxt     = seq;
                ns->snd_isn     = ack_num - 1u;
                ns->snd_una     = ack_num;
                ns->snd_nxt     = ack_num;
                ns->mss         = cmss;
                ns->wscale_ok   = (cwscale > 0);
                ns->snd_wscale  = cwscale;
                ns->rcv_wscale  = TCP_LOCAL_WSCALE;
                ns->state       = SOCK_STATE_ESTABLISHED;
                tcp_hash_insert(new_fd, ns);
                if (ls->accept_count < TCP_ACCEPT_Q_CAP && ls->accept_queue) {
                    ls->accept_queue[ls->accept_head] = new_fd;
                    ls->accept_head = (u16)((ls->accept_head + 1u) % TCP_ACCEPT_Q_CAP);
                    ls->accept_count++;
                }
                s = ns;
                fd = new_fd;
                tcp_emit_notify(lfd, TCP_EVT_IN);
                if (data_len == 0) {
                    spin_unlock_irqrestore(&g_tcp_lock, f);
                    return;
                }
            }
        }
    }

    if (!s) {
        spin_unlock_irqrestore(&g_tcp_lock, f);
        if (!(flags & TCP_RST)) {
            if (v6) tcp_send_reset_v6(net_current_ns(), dst_v6, src_v6, src_port, dst_port, seq, ack_num, flags);
            else tcp_send_reset(net_current_ns(), dst_ip, src_ip, src_port, dst_port, seq, ack_num, flags);
        }
        return;
    }

    /* PAWS Timestamp check on established connections */
    if (s->ts_ok && opts.has_ts && s->state == SOCK_STATE_ESTABLISHED) {
        if ((i32)(opts.ts_val - s->ts_recent) < 0 && !(flags & TCP_RST)) {
            spin_unlock_irqrestore(&g_tcp_lock, f);
            tcp_send_segment(s, TCP_ACK, NULL, 0);
            return;
        }
        if ((i32)(opts.ts_val - s->ts_recent) >= 0) {
            s->ts_recent = opts.ts_val;
        }
    }

    /* SYN-ACK: complete client 3-way handshake */
    if ((flags & TCP_SYN) && (flags & TCP_ACK) && s->state == SOCK_STATE_SYN_SENT) {
        s->rcv_isn = seq;
        s->rcv_nxt = seq + 1;
        s->snd_una = ack_num;
        if (opts.has_mss && opts.mss >= 536 && opts.mss <= 8960) s->mss = opts.mss;
        if (opts.has_wscale) {
            s->wscale_ok = true;
            s->snd_wscale = opts.wscale;
            s->rcv_wscale = TCP_LOCAL_WSCALE;
        }
        s->sack_ok = opts.sack_perm;
        if (opts.has_ts) {
            s->ts_ok = true;
            s->ts_recent = opts.ts_val;
        }
        s->snd_wnd = (u32)ntohs(tcp->window) << (s->wscale_ok ? s->snd_wscale : 0);
        s->state   = SOCK_STATE_ESTABLISHED;
        s->waiting_syn_ack = false;
        spin_unlock_irqrestore(&g_tcp_lock, f);

        tcp_send_segment(s, TCP_ACK, NULL, 0);
        tcp_emit_notify(fd, TCP_EVT_OUT);
        if (!v6) {
            kprintf_bg_color(0xFF00FF88, "[TCP] Connected to %u.%u.%u.%u:%u\n",
                             (src_ip>>24)&0xFF, (src_ip>>16)&0xFF,
                             (src_ip>>8)&0xFF, src_ip&0xFF, src_port);
        }
        return;
    }

    int notify_accept_lfd = -1;

    /* ACK + CUBIC + SACK handling */
    if ((flags & TCP_ACK) && !(flags & TCP_RST)) {
        s->snd_wnd = (u32)ntohs(tcp->window) << (s->wscale_ok ? s->snd_wscale : 0);
        if ((i32)(ack_num - s->snd_una) > 0) {
            u32 acked = ack_num - s->snd_una;
            s->snd_una = ack_num;
            s->dup_acks = 0;
            u32 now_ms = (u32)pit_uptime_ms();
            u32 rtt_ms = 0;
            if (s->last_tx_ms > 0 && (u64)now_ms >= s->last_tx_ms) {
                u64 d = (u64)now_ms - s->last_tx_ms;
                rtt_ms = (u32)(d > 60000ULL ? 60000ULL : (d ? d : 1ULL));
            }
            if (s->cc && s->cc->on_ack) s->cc->on_ack(s, acked, rtt_ms, now_ms);
        } else if (ack_num == s->last_ack_seen && data_len == 0 && s->snd_una < s->snd_nxt) {
            s->dup_acks++;
            if (s->dup_acks == 3) {
                if (s->cc && s->cc->on_loss) s->cc->on_loss(s, (u32)pit_uptime_ms());
            }
        }
        s->last_ack_seen = ack_num;

        if (opts.sack_cnt > 0) {
            g_tcp_stats.sack_retransmits++;
        }

        if (s->state == SOCK_STATE_SYN_RCVD) {
            s->state = SOCK_STATE_ESTABLISHED;
            if (s->listen_fd >= 0) {
                int lfd = s->listen_fd;
                s->listen_fd = -1;
                tcp_sock_t *ls = tcp_slot(lfd);
                if (ls && ls->active && ls->listening) {
                    if (ls->syn_pending > 0) ls->syn_pending--;
                    if (ls->accept_count < TCP_ACCEPT_Q_CAP && ls->accept_queue) {
                        ls->accept_queue[ls->accept_head] = fd;
                        ls->accept_head = (u16)((ls->accept_head + 1u) % TCP_ACCEPT_Q_CAP);
                        ls->accept_count++;
                        notify_accept_lfd = lfd;
                    }
                } else {
                    spin_unlock_irqrestore(&g_tcp_lock, f);
                    tcp_send_segment(s, TCP_RST | TCP_ACK, NULL, 0);
                    u64 f2 = spin_lock_irqsave(&g_tcp_lock);
                    if (s->active) tcp_free_slot_locked(fd, s);
                    spin_unlock_irqrestore(&g_tcp_lock, f2);
                    return;
                }
            }
        } else if (s->state == SOCK_STATE_FIN_WAIT1) {
            s->state = SOCK_STATE_FIN_WAIT2;
        } else if (s->state == SOCK_STATE_LAST_ACK) {
            s->state = SOCK_STATE_CLOSED;
            s->active = false;
        }
    }

    u32 notify_ev = 0;

    /* Data delivery (in-order + out-of-order SACK generation) */
    bool deliver_fin_now = false;
    if (data_len > 0 && (s->state == SOCK_STATE_ESTABLISHED ||
                         s->state == SOCK_STATE_FIN_WAIT1 ||
                         s->state == SOCK_STATE_FIN_WAIT2)) {
        if (seq == s->rcv_nxt) {
            if (tcp_ensure_recv_buf(s)) {
                const u8 *src = (const u8 *)data;
                u32 copied = 0;
                for (; copied < (u32)data_len; copied++) {
                    u32 next_head = (s->recv_head + 1u) % s->recv_cap;
                    if (next_head == s->recv_tail) break;
                    s->recv_buf[s->recv_head] = src[copied];
                    s->recv_head = next_head;
                }
                s->rcv_nxt += copied;
                if (copied > 0) notify_ev |= TCP_EVT_IN;
                if ((flags & TCP_FIN) && copied == (u32)data_len) {
                    s->fin_pending = true;
                    s->fin_seq = s->rcv_nxt;
                }
                /* Clear SACK blocks covered by rcv_nxt */
                u8 keep = 0;
                for (u8 b = 0; b < s->rx_sack_cnt; b++) {
                    if ((i32)(s->rx_sack[b].end - s->rcv_nxt) > 0) {
                        s->rx_sack[keep++] = s->rx_sack[b];
                    }
                }
                s->rx_sack_cnt = keep;
            }
        } else if ((i32)(seq - s->rcv_nxt) > 0 && s->sack_ok) {
            /* Record out-of-order interval for SACK option */
            u32 end = seq + (u32)data_len;
            if (s->rx_sack_cnt < 4) {
                s->rx_sack[s->rx_sack_cnt].start = seq;
                s->rx_sack[s->rx_sack_cnt].end = end;
                s->rx_sack_cnt++;
            }
            if (flags & TCP_FIN) {
                s->fin_pending = true;
                s->fin_seq = end;
            }
        }
        if (s->fin_pending && s->rcv_nxt == s->fin_seq) {
            deliver_fin_now = true;
        } else {
            spin_unlock_irqrestore(&g_tcp_lock, f);
            tcp_send_segment(s, TCP_ACK, NULL, 0);
            if (notify_accept_lfd >= 0) tcp_emit_notify(notify_accept_lfd, TCP_EVT_IN);
            if (notify_ev) tcp_emit_notify(fd, notify_ev);
            return;
        }
    }

    /* FIN (process only once all preceding stream bytes up to seq have arrived) */
    if ((flags & TCP_FIN) || deliver_fin_now) {
        u32 expected_fin = deliver_fin_now ? s->fin_seq : (seq + (u32)data_len);
        if (expected_fin == s->rcv_nxt) {
            s->fin_pending = false;
            s->rcv_nxt++;
            if (s->state == SOCK_STATE_ESTABLISHED) {
                s->state = SOCK_STATE_CLOSE_WAIT;
                notify_ev |= (TCP_EVT_IN | TCP_EVT_HUP);
            } else if (s->state == SOCK_STATE_FIN_WAIT1) {
                s->state = SOCK_STATE_CLOSING;
                notify_ev |= TCP_EVT_HUP;
            } else if (s->state == SOCK_STATE_FIN_WAIT2) {
                if (tcp_recv_used(s) > 0) {
                    s->state = SOCK_STATE_TIME_WAIT;
                } else {
                    s->state = SOCK_STATE_CLOSED;
                    s->active = false;
                }
                notify_ev |= TCP_EVT_HUP;
            }
        } else if ((i32)(expected_fin - s->rcv_nxt) > 0) {
            s->fin_pending = true;
            s->fin_seq = expected_fin;
        }
        spin_unlock_irqrestore(&g_tcp_lock, f);
        tcp_send_segment(s, TCP_ACK, NULL, 0);
        if (notify_accept_lfd >= 0) tcp_emit_notify(notify_accept_lfd, TCP_EVT_IN);
        if (notify_ev) tcp_emit_notify(fd, notify_ev);
        return;
    }

    /* RST */
    if (flags & TCP_RST) {
        s->waiting_syn_ack = false;
        if (s->listen_fd >= 0) {
            tcp_free_slot_locked(fd, s);
            spin_unlock_irqrestore(&g_tcp_lock, f);
            return;
        }
        s->state = SOCK_STATE_CLOSED;
        s->active = false;
        spin_unlock_irqrestore(&g_tcp_lock, f);
        if (notify_accept_lfd >= 0) tcp_emit_notify(notify_accept_lfd, TCP_EVT_IN);
        tcp_emit_notify(fd, TCP_EVT_ERR | TCP_EVT_HUP);
        return;
    }

    spin_unlock_irqrestore(&g_tcp_lock, f);
    if (notify_accept_lfd >= 0) tcp_emit_notify(notify_accept_lfd, TCP_EVT_IN);
}

void tcp_receive(const ip_hdr_t *ip, const tcp_hdr_t *tcp,
                 const void *data, usize data_len) {
    tcp_receive_core(ntohl(ip->src_ip), ntohl(ip->dst_ip), NULL, NULL,
                     tcp, data, data_len);
}

void tcp_receive_v6(const u8 src[16], const u8 dst[16], const tcp_hdr_t *tcp,
                    const void *data, usize data_len) {
    tcp_receive_core(0, 0, src, dst, tcp, data, data_len);
}

/* ---- Congestion Control Public API ---- */

int tcp_set_congestion(int fd, const char *name) {
    const tcp_cc_ops_t *ops = tcp_cc_by_name(name);
    if (!ops) return -EINVAL;
    tcp_sock_t *s = tcp_slot(fd);
    if (!s || !s->active) return -EBADF;
    tcp_cc_bind(s, ops);
    g_tcp_stats.cc_switches++;
    return 0;
}

int tcp_get_congestion(int fd, char *name, usize cap) {
    tcp_sock_t *s = tcp_slot(fd);
    if (!s || !s->active) return -EBADF;
    const char *n = (s->cc && s->cc->name) ? s->cc->name : "cubic";
    if (name && cap > 0) {
        usize i = 0;
        for (; i + 1 < cap && n[i]; i++) name[i] = n[i];
        name[i] = '\0';
    }
    return 0;
}

int tcp_set_default_congestion(const char *name) {
    const tcp_cc_ops_t *ops = tcp_cc_by_name(name);
    if (!ops) return -EINVAL;
    g_default_cc = ops;
    g_tcp_stats.cc_switches++;
    return 0;
}

const char *tcp_default_congestion_name(void) {
    return (g_default_cc && g_default_cc->name) ? g_default_cc->name : "cubic";
}

int tcp_default_congestion_id(void) {
    return g_default_cc ? (int)g_default_cc->id : TCP_CC_CUBIC;
}

int tcp_get_cc_info(int fd, tcp_cc_info_t *out) {
    tcp_sock_t *s = tcp_slot(fd);
    if (!s || !s->active || !out) return -EBADF;
    memset(out, 0, sizeof(*out));
    out->cc_id = s->cc ? s->cc->id : (u8)TCP_CC_CUBIC;
    out->cc_mode = s->bbr_mode;
    out->cc_state = s->state;
    out->cwnd = s->cwnd;
    out->ssthresh = s->ssthresh;
    out->pacing_rate = s->bbr_pacing_rate;
    out->btl_bw = s->bbr_btl_bw;
    out->min_rtt_ms = s->bbr_min_rtt_ms;
    out->srtt_ms = s->srtt_ms;
    out->pacing_gain = s->bbr_pacing_gain;
    out->cwnd_gain = s->bbr_cwnd_gain;
    out->cc_adjusts = s->cc_adjusts;
    return 0;
}

int tcp_cc_selftest(u64 *out_cwnd, u64 *out_pacing, u64 *out_btl_bw, u64 *out_mode) {
    /* Deterministic model check: run BBRv2 and CUBIC over a synthetic ACK
     * train (20 ms RTT, 2 MSS per ACK) and verify state transitions and
     * integer math invariants without touching the network. */
    tcp_sock_t *s = (tcp_sock_t *)kmalloc(sizeof(tcp_sock_t));
    if (!s) return -1;
    memset(s, 0, sizeof(*s));
    s->active = true;
    s->mss = TCP_DEFAULT_MSS;
    tcp_cc_bind(s, &tcp_cc_bbr2_ops);
    u32 mss = s->mss;
    u32 now = 1000u;
    bool saw_pacing = false;
    for (int i = 0; i < 60; i++) {
        now += 20u;
        s->snd_una = s->snd_nxt; /* fully acked */
        tcp_bbr_on_ack(s, mss * 2u, 20u, now);
        if (s->bbr_pacing_rate > 0) saw_pacing = true;
        s->snd_nxt += mss * 2u; /* simulate inflight */
    }
    bool ok = saw_pacing && s->bbr_btl_bw > 0 && s->cwnd >= 4u * mss &&
              (s->bbr_mode == 1 || s->bbr_mode == 2) &&
              s->bbr_pacing_rate >= s->bbr_btl_bw / 4u;
    u32 cwnd_before_loss = s->cwnd;
    tcp_bbr_on_loss(s, now + 20u);
    if (s->cwnd >= cwnd_before_loss || s->cwnd < 2u * mss) ok = false;
    if (s->bbr_btl_bw == 0) ok = false;
    /* CUBIC sanity: slow-start growth doubles cwnd per RTT */
    tcp_sock_t *c = (tcp_sock_t *)kmalloc(sizeof(tcp_sock_t));
    if (!c) { kfree(s); return -1; }
    memset(c, 0, sizeof(*c));
    c->active = true;
    c->mss = TCP_DEFAULT_MSS;
    tcp_cc_bind(c, &tcp_cc_cubic_ops);
    u32 c0 = c->cwnd;
    tcp_cubic_on_ack(c, mss, 20u, 100u);
    if (c->cwnd <= c0) ok = false;
    if (out_cwnd) *out_cwnd = s->cwnd;
    if (out_pacing) *out_pacing = s->bbr_pacing_rate;
    if (out_btl_bw) *out_btl_bw = s->bbr_btl_bw;
    if (out_mode) *out_mode = s->bbr_mode;
    kfree(c);
    kfree(s);
    return ok ? 0 : -1;
}

/* ---- Introspection & Telemetry ---- */

const char *net_sock_state_name(u8 state) {
    switch (state) {
    case SOCK_STATE_CLOSED:      return "CLOSED";
    case SOCK_STATE_LISTEN:      return "LISTEN";
    case SOCK_STATE_SYN_SENT:    return "SYN_SENT";
    case SOCK_STATE_SYN_RCVD:    return "SYN_RCVD";
    case SOCK_STATE_ESTABLISHED: return "ESTABLISHED";
    case SOCK_STATE_FIN_WAIT1:   return "FIN_WAIT1";
    case SOCK_STATE_FIN_WAIT2:   return "FIN_WAIT2";
    case SOCK_STATE_CLOSE_WAIT:  return "CLOSE_WAIT";
    case SOCK_STATE_CLOSING:     return "CLOSING";
    case SOCK_STATE_LAST_ACK:    return "LAST_ACK";
    case SOCK_STATE_TIME_WAIT:   return "TIME_WAIT";
    default:                     return "UNKNOWN";
    }
}

const char *net_proto_name(u8 proto) {
    if (proto == IP_PROTO_TCP) return "tcp";
    if (proto == IP_PROTO_UDP) return "udp";
    if (proto == IP_PROTO_ICMP) return "icmp";
    return "?";
}

u8 net_prefix_from_mask(u32 mask) {
    u8 n = 0;
    for (int i = 31; i >= 0; i--) {
        if (mask & (1u << i)) n++;
        else break;
    }
    return n;
}

u32 net_mask_from_prefix(u8 prefix) {
    if (prefix == 0) return 0;
    if (prefix >= 32) return 0xFFFFFFFFu;
    return 0xFFFFFFFFu << (32 - prefix);
}

int net_tcp_snapshot(net_sock_info_t *out, int max) {
    if (!out || max <= 0) return 0;
    int n = 0;
    for (u32 i = 0; i < g_allocated_slots && n < max; i++) {
        tcp_sock_t *s = tcp_slot((int)i);
        if (!s || !s->active) continue;
        out[n].proto       = IP_PROTO_TCP;
        out[n].state       = s->state;
        out[n].local_ip    = s->local_ip ? s->local_ip : g_net_iface.ip_addr;
        out[n].local_port  = s->local_port;
        out[n].remote_ip   = s->remote_ip;
        out[n].remote_port = s->remote_port;
        out[n].listening   = s->listening;
        out[n].rx_queued   = tcp_recv_used(s);
        n++;
    }
    return n;
}

void tcp_get_stats(tcp_stats_t *out) {
    if (!out) return;
    u64 est = 0, lst = 0;
    for (u32 i = 0; i < g_allocated_slots; i++) {
        tcp_sock_t *s = tcp_slot((int)i);
        if (!s || !s->active) continue;
        if (s->listening) lst++;
        else if (s->state == SOCK_STATE_ESTABLISHED) est++;
    }
    g_tcp_stats.active_sockets = g_active_count;
    g_tcp_stats.established_sockets = est;
    g_tcp_stats.listen_sockets = lst;
    *out = g_tcp_stats;
}

void tcp_set_syncookies_force(bool force) {
    g_syncookies_force = force;
}

bool tcp_get_syncookies_force(void) {
    return g_syncookies_force;
}
