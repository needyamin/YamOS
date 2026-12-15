/* ============================================================================
 * YamKernel — YamFilter Firewall, Stateful Conntrack, NAT & DDoS Limiter
 *
 * Uses Spid3r `--profile=kernel` (`src/kernel/yamfilter.matrix`) for packet
 * evaluation, 5-tuple hashing, spoof checks, and token-bucket rate limiting.
 * ============================================================================ */
#ifndef _NET_YAMFILTER_H
#define _NET_YAMFILTER_H

#include <nexus/types.h>
#include "kernel/api/syscall.h"

#define YFW_MAX_RULES     64
#define YFW_CT_CAP        4096
#define YFW_BUCKET_CAP    512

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

/* Compiled Spid3r `--profile=kernel` engine functions (`src/kernel/yamfilter.matrix`) */
extern i64 yamfilter_k_hash5(i64 src_ip, i64 dst_ip, i64 ports_proto);
extern i64 yamfilter_k_spoof_check(i64 yfw_dir, i64 if_is_lo, i64 src_ip);
extern i64 yamfilter_k_token_bucket(i64 bucket_addr, i64 now_ms, i64 rate_pps, i64 burst);
extern i64 yamfilter_k_eval_rule(i64 rule_addr, i64 yfw_dir, i64 proto,
                                 i64 src_ip, i64 dst_ip, i64 dst_port);

void yamfilter_init(void);
int  yamfilter_add_rule(const yam_yfw_rule_t *rule);
int  yamfilter_del_rule(u32 id);
void yamfilter_flush(void);
void yamfilter_get_stats(yam_yfw_ctl_arg_t *out);
int  yamfilter_list_rules(yam_yfw_rule_t *out, int max);
int  yamfilter_test_packet(const yam_yfw_rule_t *pkt_desc, bool if_is_lo);
void yamfilter_set_nat_ip(u32 ext_ip);

#endif
