/* ============================================================================
 * YamKernel — WireGuard-compatible encrypted tunnel interfaces (wg0)
 * Noise_IKpsk2 handshake, ChaCha20-Poly1305 transport, anti-replay window,
 * keepalive/rekey timers, peer AllowedIPs routing.
 * ============================================================================ */
#ifndef _NET_WIREGUARD_H
#define _NET_WIREGUARD_H

#include <nexus/types.h>
#include "net.h"

void wireguard_init(void);
void wireguard_poll(void);

/* net_ctl control plane (YAM_NET_CTL_WG_*). */
int  wireguard_ctl_config(const u8 privkey[32], u16 listen_port, u32 ip,
                          u8 prefix, u32 ns_id);
int  wireguard_ctl_add_peer(const u8 pubkey[32], const u8 psk[32],
                            u32 allowed_ip, u32 allowed_mask,
                            u32 endpoint_ip, u16 endpoint_port, u32 keepalive_s);
int  wireguard_ctl_handshake(const u8 pubkey[32], u64 *out_local_idx,
                             u64 *out_remote_idx);
void wireguard_ctl_stats(u64 *enabled, u64 *peers, u64 *tx_pkts, u64 *rx_pkts,
                         u64 *tx_bytes, u64 *rx_bytes, u64 *replay_drops,
                         u64 *handshakes);
int  wireguard_selftest(u64 *out_mask, u64 *out_x25519, u64 *out_blake2s,
                        u64 *out_hs, u64 *out_transport, u64 *out_replay);

#endif
