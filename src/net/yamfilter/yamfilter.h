/* ============================================================================
 * YamKernel — Carrier-Grade YamFilter Firewall, 1M+ Sharded Conntrack,
 * Early RX-Ring DDoS Scrubber, Radix-Trie Prefix Sets, HA Sync & Atomic Tx
 *
 * Uses Spid3r `--profile=kernel` (`src/kernel/yamfilter.matrix`) for rule
 * evaluation, 5-tuple hashing, spoof checks, and token-bucket rate limiting.
 * ============================================================================ */
#ifndef _NET_YAMFILTER_H
#define _NET_YAMFILTER_H

#include <nexus/types.h>
#include "kernel/api/syscall.h"

#define YFW_MAX_RULES      64
#define YFW_BUCKET_CAP     512

/* 1M+ concurrent flow capacity via 64 lock-sharded lazy 1024-slot chunks */
#define YFW_CT_SHARDS      64u
#define YFW_CT_CHUNK_CAP   1024u
#define YFW_CT_CHUNKS_PER_SHARD 16u
#define YFW_CT_MAX_CAPACITY (YFW_CT_SHARDS * YFW_CT_CHUNKS_PER_SHARD * YFW_CT_CHUNK_CAP) /* 1,048,576 */

#define YFW_TRIE_MAX_NODES 2048u

/* Extended SYS_YFW_CTL sub-operations (preserving 1..7) */
#define YFW_CTL_BEGIN_TX          8u
#define YFW_CTL_COMMIT_TX         9u
#define YFW_CTL_CONFIRM_TX        10u
#define YFW_CTL_ROLLBACK_TX       11u
#define YFW_CTL_TRIE_ADD          12u
#define YFW_CTL_SCRUB_CONFIG      13u
#define YFW_CTL_CT_SYNC_TEST      14u
#define YFW_CTL_CARRIER_SELFTEST  15u

typedef struct __attribute__((packed)) {
    u32 src_ip;
    u32 tokens_milli;
    u64 last_ms;
    u64 drops;
} yfw_bucket_t;

typedef struct {
    bool valid;
    u32  src_ip;
    u32  dst_ip;
    u16  src_port;
    u16  dst_port;
    u8   proto;
    u8   state;      /* 0=NEW, 1=ESTABLISHED, 2=SYN_SEEN */
    bool nat_active;
    u32  nat_ip;
    u16  nat_port;
    u64  last_ms;
    u64  packets;
    u64  bytes;
} yfw_conntrack_t;

typedef struct __attribute__((packed)) {
    u32 magic;       /* 'YFCS' = 0x59464353 */
    u32 count;
    u32 crc32c;
    u32 reserved;
} yfw_ct_sync_hdr_t;

typedef struct {
    bool enabled;
    u32  syn_pps_limit;
    u32  udp_amp_pps_limit;
    u32  icmp_pps_limit;
    u64  syn_flood_drops;
    u64  udp_amp_drops;
    u64  icmp_flood_drops;
    u64  trie_drops;
    u64  quic_initial_drops;
} yfw_scrub_stats_t;

struct net_if;

/* Compiled Spid3r `--profile=kernel` engine functions (`src/kernel/yamfilter.matrix`) */
extern i64 yamfilter_k_hash5(i64 src_ip, i64 dst_ip, i64 ports_proto);
extern i64 yamfilter_k_spoof_check(i64 yfw_dir, i64 if_is_lo, i64 src_ip);
extern i64 yamfilter_k_token_bucket(i64 bucket_addr, i64 now_ms, i64 rate_pps, i64 burst);
extern i64 yamfilter_k_eval_rule(i64 rule_addr, i64 yfw_dir, i64 proto,
                                 i64 src_ip, i64 dst_ip, i64 dst_port);

void yamfilter_init(void);
int  yamfilter_rx_scrub(struct net_if *nif, u8 family, const void *l3_hdr, usize ip_len);
int  yamfilter_add_rule(const yam_yfw_rule_t *rule);
int  yamfilter_del_rule(u32 id);
void yamfilter_flush(void);
void yamfilter_get_stats(yam_yfw_ctl_arg_t *out);
void yamfilter_get_scrub_stats(yfw_scrub_stats_t *out);
int  yamfilter_list_rules(yam_yfw_rule_t *out, int max);
int  yamfilter_test_packet(const yam_yfw_rule_t *pkt_desc, bool if_is_lo);
void yamfilter_set_nat_ip(u32 ext_ip);

/* Radix-trie IP/ASN/geo-prefix sets */
int  yfw_trie_insert4(u32 ip, u8 prefix_len, u32 tag, u8 action);
bool yfw_trie_lookup4(u32 ip, u32 *out_tag, u8 *out_action);
int  yfw_trie_insert6(const u8 ip6[16], u8 prefix_len, u32 tag, u8 action);
bool yfw_trie_lookup6(const u8 ip6[16], u32 *out_tag, u8 *out_action);

/* HA conntrack sync (CRC32C-checked binary snapshot) */
int  yfw_ct_sync_export(u8 *buf, usize cap, u32 max_entries);
int  yfw_ct_sync_import(const u8 *buf, usize len);

/* Atomic ruleset transaction with dead-man auto-rollback */
int  yfw_tx_begin(void);
int  yfw_tx_commit(u32 deadman_timeout_ms);
int  yfw_tx_confirm(void);
int  yfw_tx_rollback(void);
void yfw_tx_check_deadman(void);

/* Comprehensive carrier self-test */
int  yfw_carrier_selftest(u64 *out_mask, u64 *out_ct_cap, u64 *out_scrub_drops);

#endif
