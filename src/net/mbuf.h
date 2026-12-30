/* ============================================================================
 * YamKernel — Zero-Copy Jumbo Mbuf Pool, TCP/IPv4 GSO/GRO & Per-CPU RPS
 * ============================================================================ */
#ifndef _NET_MBUF_H
#define _NET_MBUF_H

#include <nexus/types.h>

#define NET_MBUF_DATA_SIZE    9216u  /* Supports jumbo MTU 9000 + L2/QinQ/L3/L4 headers */
#define NET_MBUF_HEADROOM     128u
#define NET_MBUF_POOL_CAP     256u   /* Fixed pool (~2.3 MiB, lazy-allocated) */
#define NET_RPS_MAX_CPUS      32u
#define NET_RPS_RING_CAP      256u   /* Power of 2 */
#define NET_GRO_BUCKETS       32u

#define NET_CSUM_RX_VALID     (1u << 0)
#define NET_CSUM_TX_IPV4      (1u << 1)
#define NET_CSUM_TX_TCP       (1u << 2)
#define NET_CSUM_TX_UDP       (1u << 3)
#define NET_MBUF_F_JUMBO      (1u << 4)
#define NET_MBUF_F_GSO_TCP4   (1u << 5)

struct net_if;

typedef struct net_mbuf {
    struct net_mbuf *next;
    struct net_if   *nif;
    u8              *data;
    u32              head;
    u32              len;
    u32              cap;
    volatile i32     refcnt;
    u16              pool_idx;
    u16              in_use;
    u16              vrf_id;
    u16              vlan_tci;
    u16              s_vlan_tci;
    u16              gso_size;
    u16              gro_count;
    u16              csum_flags;
    u32              rss_hash;
    u64              rx_tick;
} net_mbuf_t;

typedef struct {
    u64 rx_allocs;
    u64 rx_frees;
    u64 alloc_fails;
    u64 rps_enqueued;
    u64 rps_drained;
    u64 rps_drops;
    u64 backpressure_drops;
    u64 gso_segs;
    u64 gro_merges;
    u64 jumbo_frames;
    u64 csum_offload_tx;
    u64 csum_offload_rx;
    u32 pool_cap;
    u32 pool_used;
    u32 max_mtu;
} net_datapath_stats_t;

void        net_mbuf_init(void);
net_mbuf_t *net_mbuf_alloc(u32 headroom);
net_mbuf_t *net_mbuf_alloc_copy(const void *frame, usize len, struct net_if *nif, u16 vrf_id);
void        net_mbuf_ref(net_mbuf_t *m);
void        net_mbuf_free(net_mbuf_t *m);
u8         *net_mbuf_push(net_mbuf_t *m, u32 n);
u8         *net_mbuf_pull(net_mbuf_t *m, u32 n);
int         net_mbuf_append(net_mbuf_t *m, const void *src, u32 n);

/* GSO (segmentation) & GRO (coalescing) for IPv4/TCP */
int net_gso_segment_tcp4(const void *eth_frame, usize frame_len, u16 mss,
                         void (*emit)(const void *seg, usize seg_len, void *ctx),
                         void *ctx);
int net_gro_coalesce_tcp4(net_mbuf_t *m, net_mbuf_t **out_ready);
int net_gro_flush_all(net_mbuf_t **out_arr, int max_out);

/* Per-CPU RPS steering rings */
int  net_rps_enqueue(u32 target_cpu, net_mbuf_t *m);
int  net_rps_drain_cpu(u32 cpu_id, int budget,
                       void (*deliver)(net_mbuf_t *m));
int  net_rps_drain_all(int budget);

/* Telemetry & self-test */
void net_datapath_get_stats(net_datapath_stats_t *out);
void net_datapath_record_drop(void);
void net_datapath_record_jumbo(void);
void net_datapath_record_csum_rx(void);
void net_datapath_record_csum_tx(void);
int  net_datapath_selftest(void);

#endif /* _NET_MBUF_H */
