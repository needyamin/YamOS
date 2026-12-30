/* ============================================================================
 * YamKernel — WireGuard-compatible encrypted tunnel interfaces (wg0)
 *
 * Implements the WireGuard v1 protocol:
 *   - Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s handshake (messages 1 & 2)
 *   - ChaCha20-Poly1305 transport framing (message 4) with 64-bit counter
 *   - 2048-entry anti-replay sliding window
 *   - Persistent keepalive / rekey / handshake retry timers
 *   - Peer AllowedIPs lookup + wg0 net_if_t (kind NET_IF_WIREGUARD)
 * ============================================================================ */
#include "wireguard.h"
#include "net_socket.h"
#include "../crypto/blake2s.h"
#include "../crypto/x25519.h"
#include "../crypto/chacha20poly1305.h"
#include "../lib/kprintf.h"
#include "../lib/string.h"
#include "../lib/spinlock.h"
#include "../mem/heap.h"
#include "../cpu/tsc.h"
#include "../sched/sched.h"
#include "../drivers/timer/pit.h"

extern void devfs_rng_bytes(u8 *out, usize len);

#define WG_PORT_DEFAULT   51820u
#define WG_MAX_PEERS      8
#define WG_REPLAY_WINDOW  2048u
#define WG_REPLAY_WORDS   (WG_REPLAY_WINDOW / 64u)
#define WG_KEEPALIVE_MS   25000ULL
#define WG_REKEY_MS       120000ULL
#define WG_RETRY_MS       5000ULL
#define WG_HANDSHAKE_INIT_LEN 148u
#define WG_HANDSHAKE_RESP_LEN 92u

static const char WG_CONSTRUCTION[] = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
static const char WG_IDENTIFIER[]   = "WireGuard v1 zx2c4 Jason@zx2c4.com";
static const char WG_LABEL_MAC1[]   = "mac1----";

static inline u32 rd_le32(const u8 *p) {
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}
static inline void wr_le32(u8 *p, u32 v) {
    p[0] = (u8)(v & 0xFF); p[1] = (u8)((v >> 8) & 0xFF);
    p[2] = (u8)((v >> 16) & 0xFF); p[3] = (u8)((v >> 24) & 0xFF);
}
static inline u64 rd_le64(const u8 *p) {
    return (u64)rd_le32(p) | ((u64)rd_le32(p + 4) << 32);
}
static inline void wr_le64(u8 *p, u64 v) {
    wr_le32(p, (u32)(v & 0xFFFFFFFFu));
    wr_le32(p + 4, (u32)(v >> 32));
}

static void wg_nonce(u8 nonce[12], u64 counter) {
    memset(nonce, 0, 4);
    wr_le64(nonce + 4, counter);
}

/* KDF_n(key, input): T0 = HMAC(key, input); Ti = HMAC(key, T{i-1} || i) */
static void wg_kdf(const u8 key[32], const u8 *input, usize len, u8 out[32], int n) {
    u8 t[32];
    yam_hmac_blake2s(key, 32, input, len, t);
    for (int i = 1; i <= n; i++) {
        u8 buf[33];
        memcpy(buf, t, 32);
        buf[32] = (u8)i;
        yam_hmac_blake2s(key, 32, buf, 33, t);
        memcpy(out + (i - 1) * 32, t, 32);
    }
    memset(t, 0, sizeof(t));
}

static void wg_mix_hash(u8 h[32], const u8 *data, usize len) {
    yam_blake2s_ctx_t ctx;
    yam_blake2s_init(&ctx, 32);
    yam_blake2s_update(&ctx, h, 32);
    yam_blake2s_update(&ctx, data, len);
    yam_blake2s_final(&ctx, h);
}

static void wg_mix_key(u8 ck[32], const u8 *data, usize len) {
    u8 tmp[32];
    wg_kdf(ck, data, len, tmp, 1);
    memcpy(ck, tmp, 32);
    memset(tmp, 0, sizeof(tmp));
}

static void wg_aead_seal_n(const u8 key[32], u64 counter, const u8 *aad, usize aad_len,
                           const u8 *pt, usize pt_len, u8 *ct, u8 tag[16]) {
    u8 nonce[12];
    wg_nonce(nonce, counter);
    yam_aead_seal(key, nonce, aad, aad_len, pt, pt_len, ct, tag);
}

static int wg_aead_open_n(const u8 key[32], u64 counter, const u8 *aad, usize aad_len,
                          const u8 *ct, usize ct_len, const u8 tag[16], u8 *pt) {
    u8 nonce[12];
    wg_nonce(nonce, counter);
    return yam_aead_open(key, nonce, aad, aad_len, ct, ct_len, tag, pt);
}

static void wg_mac1(const u8 peer_pub[32], const u8 *msg, usize len, u8 out[16]) {
    u8 cat[8 + 32];
    memcpy(cat, WG_LABEL_MAC1, 8);
    memcpy(cat + 8, peer_pub, 32);
    u8 key[32], mac[32];
    yam_blake2s(cat, 40, key);
    yam_hmac_blake2s(key, 32, msg, len, mac);
    memcpy(out, mac, 16);
    memset(key, 0, sizeof(key));
    memset(mac, 0, sizeof(mac));
}

typedef struct {
    u8  s_priv[32];
    u8  s_pub[32];
    u8  remote_pub[32];
    u8  psk[32];
    u8  e_priv[32];
    u8  e_pub[32];
    u8  remote_e[32];
    u8  ck[32];
    u8  hash[32];
    u32 local_index;
    u32 remote_index;
    u8  send_key[32];
    u8  recv_key[32];
    u64 send_ctr;
    bool is_initiator;
} wg_hs_t;

typedef struct {
    bool active;
    u8   pubkey[32];
    u8   psk[32];
    bool has_psk;
    u32  allowed_ip;
    u32  allowed_mask;
    u32  endpoint_ip;
    u16  endpoint_port;
    u32  keepalive_s;
    wg_hs_t hs;
    bool established;
    u64  last_handshake_ms;
    u64  last_tx_ms;
    u64  last_rx_ms;
    u64  hs_started_ms;
    bool hs_pending;
    /* anti-replay */
    bool replay_has;
    u64  replay_highest;
    u64  replay_bitmap[WG_REPLAY_WORDS];
    u64  tx_packets, rx_packets, tx_bytes, rx_bytes;
    u64  replay_drops, handshakes;
} wg_peer_t;

static spinlock_t g_wg_lock = SPINLOCK_INIT; /* rank NONE: calls into rng/udp under lock */
/* Set while wireguard_loopback_test runs: keeps other vCPUs out of the
 * peer table / TX queue so the loopback handshake is deterministic. */
static volatile bool g_wg_lb_active = false;
static bool g_wg_enabled = false;
static u8 g_wg_priv[32];
static u8 g_wg_pub[32];
static u16 g_wg_port = WG_PORT_DEFAULT;
static u32 g_wg_if_id = 0;
static u32 g_wg_ns_id = 0;
static int g_wg_udp_fd = -1;
static u16 g_wg_cb_port = 0;
static bool g_wg_outbound_only = false;

/* Deferred UDP TX ring: WireGuard control/transport paths hold g_wg_lock (IRQs
 * disabled) and must never call kmalloc/IP output/udp_sendto under that lock.
 * Frames are enqueued here and flushed with the lock released. */
#define WG_TXQ_MAX 16u
#define WG_TXQ_CAP 1664u
typedef struct { u8 buf[WG_TXQ_CAP]; usize len; u32 ip; u16 port; } wg_txq_ent_t;
static wg_txq_ent_t g_wg_txq[WG_TXQ_MAX];
static u32 g_wg_txq_head = 0, g_wg_txq_count = 0;
static wg_peer_t g_wg_peers[WG_MAX_PEERS];
static u64 g_wg_tx_packets, g_wg_rx_packets, g_wg_tx_bytes, g_wg_rx_bytes;
static u64 g_wg_replay_drops, g_wg_handshakes;

static u64 wg_now_ms(void) {
    return clock_monotonic_ns() / 1000000ULL;
}

static u32 wg_rand_u32(void) {
    u32 v = 0;
    devfs_rng_bytes((u8 *)&v, sizeof(v));
    return v ? v : 0x12345678u;
}

static void wg_rand_bytes(u8 *out, usize len) {
    devfs_rng_bytes(out, len);
}

/* ---- Handshake ---- */

static void wg_hs_init_state(wg_hs_t *hs, const u8 *construction, usize clen) {
    u8 ci[32];
    yam_blake2s(construction, clen, ci);
    yam_blake2s_ctx_t ctx;
    yam_blake2s_init(&ctx, 32);
    yam_blake2s_update(&ctx, ci, 32);
    yam_blake2s_update(&ctx, WG_IDENTIFIER, sizeof(WG_IDENTIFIER) - 1);
    yam_blake2s_final(&ctx, hs->hash);
    memcpy(hs->ck, ci, 32);
}

static void wg_hs_initial_hash_responder(wg_hs_t *hs) {
    wg_hs_init_state(hs, (const u8 *)WG_CONSTRUCTION, sizeof(WG_CONSTRUCTION) - 1);
    wg_mix_hash(hs->hash, hs->s_pub, 32);
}

static void wg_hs_initial_hash_initiator(wg_hs_t *hs) {
    wg_hs_init_state(hs, (const u8 *)WG_CONSTRUCTION, sizeof(WG_CONSTRUCTION) - 1);
    wg_mix_hash(hs->hash, hs->remote_pub, 32);
}

static int wg_hs_create_init(wg_hs_t *hs, u8 msg[WG_HANDSHAKE_INIT_LEN]) {
    memset(msg, 0, WG_HANDSHAKE_INIT_LEN);
    hs->is_initiator = true;
    hs->local_index = wg_rand_u32();
    wg_rand_bytes(hs->e_priv, 32);
    yam_x25519_base(hs->e_pub, hs->e_priv);
    wg_hs_initial_hash_initiator(hs);

    msg[0] = 1;
    wr_le32(msg + 4, hs->local_index);
    memcpy(msg + 8, hs->e_pub, 32);

    wg_mix_hash(hs->hash, hs->e_pub, 32);
    wg_mix_key(hs->ck, hs->e_pub, 32);

    u8 dh[32], keys[64];
    yam_x25519(dh, hs->e_priv, hs->remote_pub);
    wg_kdf(hs->ck, dh, 32, keys, 2);
    memcpy(hs->ck, keys, 32);
    const u8 *k = keys + 32;
    u8 tag[16];
    wg_aead_seal_n(k, 0, hs->hash, 32, hs->s_pub, 32, msg + 40, tag);
    memcpy(msg + 72, tag, 16);
    wg_mix_hash(hs->hash, msg + 40, 48);
    wg_mix_key(hs->ck, msg + 40, 48);

    yam_x25519(dh, hs->s_priv, hs->remote_pub);
    wg_kdf(hs->ck, dh, 32, keys, 2);
    memcpy(hs->ck, keys, 32);
    k = keys + 32;
    u8 ts[12];
    u64 sec = clock_monotonic_ns() / 1000000000ULL;
    u64 tai = sec + 0x400000000000000AULL;
    for (int i = 0; i < 8; i++) ts[i] = (u8)(tai >> (56 - i * 8));
    wr_le32(ts + 8, (u32)((clock_monotonic_ns() / 1000ULL) % 1000000000ULL));
    wg_aead_seal_n(k, 0, hs->hash, 32, ts, 12, msg + 88, tag);
    memcpy(msg + 100, tag, 16);
    wg_mix_hash(hs->hash, msg + 88, 28);
    wg_mix_key(hs->ck, msg + 88, 28);

    u8 mac[16];
    wg_mac1(hs->remote_pub, msg, 116, mac);
    memcpy(msg + 116, mac, 16);
    memset(msg + 132, 0, 16);

    memset(dh, 0, sizeof(dh));
    memset(keys, 0, sizeof(keys));
    return 0;
}

static int wg_hs_consume_init(wg_hs_t *hs, const u8 msg[WG_HANDSHAKE_INIT_LEN],
                              u8 resp[WG_HANDSHAKE_RESP_LEN]) {
    if (msg[0] != 1) return -1;
    u8 mac[16];
    wg_mac1(hs->s_pub, msg, 116, mac);
    if (memcmp(mac, msg + 116, 16) != 0) return -2;

    hs->is_initiator = false;
    hs->remote_index = rd_le32(msg + 4);
    memcpy(hs->remote_e, msg + 8, 32);
    wg_hs_initial_hash_responder(hs);
    wg_mix_hash(hs->hash, hs->remote_e, 32);
    wg_mix_key(hs->ck, hs->remote_e, 32);

    u8 dh[32], keys[64], tmp[32];
    yam_x25519(dh, hs->s_priv, hs->remote_e);
    wg_kdf(hs->ck, dh, 32, keys, 2);
    memcpy(hs->ck, keys, 32);
    const u8 *k = keys + 32;
    if (wg_aead_open_n(k, 0, hs->hash, 32, msg + 40, 32, msg + 72, hs->remote_pub) != 0)
        return -3;
    wg_mix_hash(hs->hash, msg + 40, 48);
    wg_mix_key(hs->ck, msg + 40, 48);

    yam_x25519(dh, hs->s_priv, hs->remote_pub);
    wg_kdf(hs->ck, dh, 32, keys, 2);
    memcpy(hs->ck, keys, 32);
    k = keys + 32;
    if (wg_aead_open_n(k, 0, hs->hash, 32, msg + 88, 12, msg + 100, tmp) != 0)
        return -4;
    wg_mix_hash(hs->hash, msg + 88, 28);
    wg_mix_key(hs->ck, msg + 88, 28);

    /* Build response */
    memset(resp, 0, WG_HANDSHAKE_RESP_LEN);
    hs->local_index = wg_rand_u32();
    wg_rand_bytes(hs->e_priv, 32);
    yam_x25519_base(hs->e_pub, hs->e_priv);
    resp[0] = 2;
    wr_le32(resp + 4, hs->local_index);
    wr_le32(resp + 8, hs->remote_index);
    memcpy(resp + 12, hs->e_pub, 32);

    wg_mix_hash(hs->hash, hs->e_pub, 32);
    wg_mix_key(hs->ck, hs->e_pub, 32);
    yam_x25519(dh, hs->e_priv, hs->remote_e);
    wg_mix_key(hs->ck, dh, 32);
    yam_x25519(dh, hs->e_priv, hs->remote_pub);
    wg_mix_key(hs->ck, dh, 32);
    yam_x25519(dh, hs->s_priv, hs->remote_e);
    wg_kdf(hs->ck, dh, 32, keys, 2);
    memcpy(hs->ck, keys, 32);
    k = keys + 32;
    u8 tag[16];
    wg_aead_seal_n(k, 0, hs->hash, 32, NULL, 0, NULL, tag);
    memcpy(resp + 44, tag, 16);
    wg_mix_key(hs->ck, resp + 44, 16);
    wg_mix_hash(hs->hash, resp + 44, 16);

    wg_kdf(hs->ck, hs->psk, 32, keys, 2);
    memcpy(hs->ck, keys, 32);
    const u8 *tau = keys + 32;
    wg_mix_key(hs->ck, tau, 32);
    wg_mix_hash(hs->hash, tau, 32);

    /* Transport keys: responder recv = T1, send = T2 */
    wg_kdf(hs->ck, NULL, 0, keys, 2);
    memcpy(hs->recv_key, keys, 32);
    memcpy(hs->send_key, keys + 32, 32);
    hs->send_ctr = 0;

    wg_mac1(hs->remote_pub, resp, 60, mac);
    memcpy(resp + 60, mac, 16);
    memset(resp + 76, 0, 16);

    memset(dh, 0, sizeof(dh));
    memset(keys, 0, sizeof(keys));
    memset(tmp, 0, sizeof(tmp));
    return 0;
}

static int wg_hs_consume_resp(wg_hs_t *hs, const u8 msg[WG_HANDSHAKE_RESP_LEN]) {
    if (msg[0] != 2) return -1;
    u8 mac[16];
    /* mac1 is keyed by the recipient's static public key (the initiator). */
    wg_mac1(hs->s_pub, msg, 60, mac);
    if (memcmp(mac, msg + 60, 16) != 0) return -2;
    if (rd_le32(msg + 8) != hs->local_index) return -3;

    hs->remote_index = rd_le32(msg + 4);
    memcpy(hs->remote_e, msg + 12, 32);
    wg_mix_hash(hs->hash, hs->remote_e, 32);
    wg_mix_key(hs->ck, hs->remote_e, 32);

    u8 dh[32], keys[64], tmp[32];
    yam_x25519(dh, hs->e_priv, hs->remote_e);
    wg_mix_key(hs->ck, dh, 32);
    yam_x25519(dh, hs->s_priv, hs->remote_e);
    wg_mix_key(hs->ck, dh, 32);
    yam_x25519(dh, hs->e_priv, hs->remote_pub);
    wg_kdf(hs->ck, dh, 32, keys, 2);
    memcpy(hs->ck, keys, 32);
    const u8 *k = keys + 32;
    if (wg_aead_open_n(k, 0, hs->hash, 32, NULL, 0, msg + 44, tmp) != 0)
        return -4;
    wg_mix_key(hs->ck, msg + 44, 16);
    wg_mix_hash(hs->hash, msg + 44, 16);

    wg_kdf(hs->ck, hs->psk, 32, keys, 2);
    memcpy(hs->ck, keys, 32);
    const u8 *tau = keys + 32;
    wg_mix_key(hs->ck, tau, 32);
    wg_mix_hash(hs->hash, tau, 32);

    /* Transport keys: initiator send = T1, recv = T2 */
    wg_kdf(hs->ck, NULL, 0, keys, 2);
    memcpy(hs->send_key, keys, 32);
    memcpy(hs->recv_key, keys + 32, 32);
    hs->send_ctr = 0;

    memset(dh, 0, sizeof(dh));
    memset(keys, 0, sizeof(keys));
    memset(tmp, 0, sizeof(tmp));
    return 0;
}

/* ---- Transport framing & anti-replay ---- */

static bool wg_replay_check(wg_peer_t *p, u64 ctr) {
    if (!p->replay_has) {
        p->replay_has = true;
        p->replay_highest = ctr;
        memset(p->replay_bitmap, 0, sizeof(p->replay_bitmap));
        p->replay_bitmap[(ctr >> 6) & (WG_REPLAY_WORDS - 1)] |= (1ULL << (ctr & 63));
        return true;
    }
    if (ctr > p->replay_highest) {
        u64 diff = ctr - p->replay_highest;
        if (diff >= WG_REPLAY_WINDOW) {
            memset(p->replay_bitmap, 0, sizeof(p->replay_bitmap));
        } else {
            for (u64 c = p->replay_highest + 1; c <= ctr; c++)
                p->replay_bitmap[(c >> 6) & (WG_REPLAY_WORDS - 1)] &= ~(1ULL << (c & 63));
        }
        p->replay_highest = ctr;
        p->replay_bitmap[(ctr >> 6) & (WG_REPLAY_WORDS - 1)] |= (1ULL << (ctr & 63));
        return true;
    }
    if (p->replay_highest - ctr >= WG_REPLAY_WINDOW) return false;
    u64 bit = 1ULL << (ctr & 63);
    u64 *word = &p->replay_bitmap[(ctr >> 6) & (WG_REPLAY_WORDS - 1)];
    if (*word & bit) return false;
    *word |= bit;
    return true;
}

static int wg_transport_seal(wg_hs_t *hs, const u8 *pt, usize len, u8 *out, usize *out_len) {
    if (!hs || len > 1500) return -1;
    usize padded = (len + 15u) & ~15u;
    if (len == 0) padded = 0;
    u8 pbuf[1600];
    memset(pbuf, 0, padded);
    if (len) memcpy(pbuf, pt, len);
    out[0] = 4;
    wr_le32(out + 4, hs->remote_index);
    wr_le64(out + 8, hs->send_ctr);
    u8 tag[16];
    wg_aead_seal_n(hs->send_key, hs->send_ctr, NULL, 0, pbuf, padded, out + 16, tag);
    memcpy(out + 16 + padded, tag, 16);
    *out_len = 16 + padded + 16;
    hs->send_ctr++;
    memset(pbuf, 0, sizeof(pbuf));
    return 0;
}

static int wg_transport_open(wg_hs_t *hs, wg_peer_t *p, const u8 *msg, usize len,
                             u8 *out, usize *out_len) {
    if (len < 32) return -1;
    if (rd_le32(msg + 4) != hs->local_index) return -2;
    u64 ctr = rd_le64(msg + 8);
    if (!wg_replay_check(p, ctr)) return -3;
    usize ct_len = len - 16 - 16;
    const u8 *ct = msg + 16;
    const u8 *tag = msg + 16 + ct_len;
    if (wg_aead_open_n(hs->recv_key, ctr, NULL, 0, ct, ct_len, tag, out) != 0) return -4;
    *out_len = ct_len;
    return 0;
}

/* ---- Device / peer management ---- */

static wg_peer_t *wg_find_peer(const u8 pub[32]) {
    for (int i = 0; i < WG_MAX_PEERS; i++) {
        if (g_wg_peers[i].active && memcmp(g_wg_peers[i].pubkey, pub, 32) == 0)
            return &g_wg_peers[i];
    }
    return NULL;
}

static wg_peer_t *wg_peer_for_ip(u32 dst_ip) {
    wg_peer_t *fallback = NULL;
    for (int i = 0; i < WG_MAX_PEERS; i++) {
        wg_peer_t *p = &g_wg_peers[i];
        if (!p->active) continue;
        if (!fallback) fallback = p;
        if (p->allowed_mask && (dst_ip & p->allowed_mask) == (p->allowed_ip & p->allowed_mask))
            return p;
    }
    return fallback;
}

static void wg_udp_rx_cb(u32 src_ip, u16 src_port, const void *data, usize len);

/* Called with g_wg_lock held. Enqueues only (no kmalloc, no network output). */
static void wg_udp_send(const u8 *data, usize len, u32 ip, u16 port) {
    if (!data || len == 0 || len > WG_TXQ_CAP || ip == 0 || port == 0) return;
    if (g_wg_txq_count >= WG_TXQ_MAX) return;
    u32 idx = (g_wg_txq_head + g_wg_txq_count) % WG_TXQ_MAX;
    wg_txq_ent_t *e = &g_wg_txq[idx];
    memcpy(e->buf, data, len);
    e->len = len;
    e->ip = ip;
    e->port = port;
    g_wg_txq_count++;
}

void wireguard_flush_tx(void) {
    while (1) {
        u8 fbuf[WG_TXQ_CAP];
        usize flen = 0;
        u32 fip = 0;
        u16 fport = 0;
        int fd = -1;
        u64 flags = spin_lock_irqsave(&g_wg_lock);
        if (g_wg_txq_count == 0 || g_wg_udp_fd < 0) {
            spin_unlock_irqrestore(&g_wg_lock, flags);
            break;
        }
        wg_txq_ent_t *e = &g_wg_txq[g_wg_txq_head];
        flen = e->len;
        fip = e->ip;
        fport = e->port;
        fd = g_wg_udp_fd;
        memcpy(fbuf, e->buf, flen);
        g_wg_txq_head = (g_wg_txq_head + 1u) % WG_TXQ_MAX;
        g_wg_txq_count--;
        spin_unlock_irqrestore(&g_wg_lock, flags);

        /* Send outside the spinlock: loopback UDP RX may synchronously call
         * back into WireGuard and re-acquire g_wg_lock. */
        udp_sendto(fd, fbuf, flen, fip, fport);
        memset(fbuf, 0, sizeof(fbuf));
    }
}

static void wg_start_handshake_locked(wg_peer_t *p) {
    if (!g_wg_enabled) return;
    memset(&p->hs, 0, sizeof(p->hs));
    memcpy(p->hs.s_priv, g_wg_priv, 32);
    memcpy(p->hs.s_pub, g_wg_pub, 32);
    memcpy(p->hs.remote_pub, p->pubkey, 32);
    memcpy(p->hs.psk, p->psk, 32);
    u8 msg[WG_HANDSHAKE_INIT_LEN];
    if (wg_hs_create_init(&p->hs, msg) == 0) {
        p->hs_pending = true;
        p->hs_started_ms = wg_now_ms();
        p->last_tx_ms = p->hs_started_ms;
        wg_udp_send(msg, sizeof(msg), p->endpoint_ip, p->endpoint_port);
    }
    memset(msg, 0, sizeof(msg));
}

static void wg_send_keepalive_locked(wg_peer_t *p) {
    if (!p->established) return;
    u8 out[64];
    usize out_len = 0;
    if (wg_transport_seal(&p->hs, NULL, 0, out, &out_len) == 0) {
        wg_udp_send(out, out_len, p->endpoint_ip, p->endpoint_port);
        p->last_tx_ms = wg_now_ms();
        g_wg_tx_packets++;
        p->tx_packets++;
    }
}

static void wg_send_fn(net_if_t *nif, u16 qid, const void *buf, usize len) {
    (void)qid;
    if (!nif || !buf || len <= ETH_HLEN + sizeof(ip_hdr_t)) return;
    const u8 *frame = (const u8 *)buf;
    const ip_hdr_t *ip = (const ip_hdr_t *)(frame + ETH_HLEN);
    usize ip_len = len - ETH_HLEN;
    u32 dst_ip = ntohl(ip->dst_ip);

    u64 flags = spin_lock_irqsave(&g_wg_lock);
    wg_peer_t *p = wg_peer_for_ip(dst_ip);
    if (!p) {
        spin_unlock_irqrestore(&g_wg_lock, flags);
        nif->tx_errors++;
        return;
    }
    if (!p->established) {
        if (!p->hs_pending) wg_start_handshake_locked(p);
        spin_unlock_irqrestore(&g_wg_lock, flags);
        nif->tx_errors++;
        return;
    }
    u8 out[1600];
    usize out_len = 0;
    int rc = wg_transport_seal(&p->hs, (const u8 *)(frame + ETH_HLEN), ip_len, out, &out_len);
    if (rc == 0) {
        wg_udp_send(out, out_len, p->endpoint_ip, p->endpoint_port);
        p->last_tx_ms = wg_now_ms();
        p->tx_packets++;
        p->tx_bytes += ip_len;
        g_wg_tx_packets++;
        g_wg_tx_bytes += ip_len;
        nif->tx_packets++;
        nif->tx_bytes += ip_len;
    } else {
        nif->tx_errors++;
    }
    spin_unlock_irqrestore(&g_wg_lock, flags);
    memset(out, 0, sizeof(out));
}

static bool wg_link_up(net_if_t *nif) {
    return nif && nif->is_up && g_wg_enabled;
}

static void wg_deliver_inner(const u8 *ip_pkt, usize len) {
    net_if_t *wgif = net_if_by_id(g_wg_if_id);
    if (!wgif || len < sizeof(ip_hdr_t)) return;
    u16 total = ntohs(((const ip_hdr_t *)ip_pkt)->total_len);
    if (total >= sizeof(ip_hdr_t) && total <= len) len = total;
    if (len > 1500) len = 1500;
    u8 frame[1600];
    if (ETH_HLEN + len > sizeof(frame)) return;
    memset(frame, 0, ETH_HLEN);
    memcpy(frame, wgif->mac_addr, 6);
    memcpy(frame + 6, wgif->mac_addr, 6);
    frame[12] = 0x08; frame[13] = 0x00;
    memcpy(frame + ETH_HLEN, ip_pkt, len);
    wgif->rx_packets++;
    wgif->rx_bytes += len;
    net_receive_if(wgif, frame, ETH_HLEN + len);
}

static void wg_udp_rx_cb(u32 src_ip, u16 src_port, const void *data, usize len) {
    if (!g_wg_enabled || !data || len < 4) return;
    const u8 *msg = (const u8 *)data;
    u64 flags = spin_lock_irqsave(&g_wg_lock);

    /* Outbound-only client mode: never answer unsolicited handshake INITs. */
    if (g_wg_outbound_only && msg[0] == 1) {
        spin_unlock_irqrestore(&g_wg_lock, flags);
        return;
    }

    if (msg[0] == 1 && len == WG_HANDSHAKE_INIT_LEN) {
        u8 resp[WG_HANDSHAKE_RESP_LEN];
        for (int i = 0; i < WG_MAX_PEERS; i++) {
            wg_peer_t *p = &g_wg_peers[i];
            if (!p->active) continue;
            wg_hs_t tmp;
            memset(&tmp, 0, sizeof(tmp));
            memcpy(tmp.s_priv, g_wg_priv, 32);
            memcpy(tmp.s_pub, g_wg_pub, 32);
            memcpy(tmp.psk, p->psk, 32);
            if (wg_hs_consume_init(&tmp, msg, resp) != 0) continue;
            if (memcmp(tmp.remote_pub, p->pubkey, 32) != 0) continue;
            p->hs = tmp;
            p->established = true;
            p->hs_pending = false;
            p->last_handshake_ms = wg_now_ms();
            p->last_rx_ms = p->last_handshake_ms;
            p->last_tx_ms = p->last_handshake_ms;
            p->handshakes++;
            g_wg_handshakes++;
            if (p->endpoint_ip == 0 || p->endpoint_port == 0) {
                p->endpoint_ip = src_ip;
                p->endpoint_port = src_port;
            }
            wg_udp_send(resp, sizeof(resp), src_ip, src_port);
            break;
        }
        spin_unlock_irqrestore(&g_wg_lock, flags);
        return;
    }
    if (msg[0] == 2 && len == WG_HANDSHAKE_RESP_LEN) {
        u32 recv_idx = rd_le32(msg + 8);
        for (int i = 0; i < WG_MAX_PEERS; i++) {
            wg_peer_t *p = &g_wg_peers[i];
            if (!p->active || !p->hs_pending || p->hs.local_index != recv_idx) continue;
            if (wg_hs_consume_resp(&p->hs, msg) == 0) {
                p->established = true;
                p->hs_pending = false;
                p->last_handshake_ms = wg_now_ms();
                p->last_rx_ms = p->last_handshake_ms;
                p->handshakes++;
                g_wg_handshakes++;
                p->replay_has = false;
                /* Send keepalive to confirm session */
                u8 out[64];
                usize out_len = 0;
                if (wg_transport_seal(&p->hs, NULL, 0, out, &out_len) == 0) {
                    wg_udp_send(out, out_len, p->endpoint_ip, p->endpoint_port);
                    p->last_tx_ms = wg_now_ms();
                    g_wg_tx_packets++;
                    p->tx_packets++;
                }
            }
            break;
        }
        spin_unlock_irqrestore(&g_wg_lock, flags);
        return;
    }
    if (msg[0] == 4 && len >= 32) {
        u32 recv_idx = rd_le32(msg + 4);
        for (int i = 0; i < WG_MAX_PEERS; i++) {
            wg_peer_t *p = &g_wg_peers[i];
            if (!p->active || !p->established || p->hs.local_index != recv_idx) continue;
            u8 inner[1600];
            usize inner_len = 0;
            int rc = wg_transport_open(&p->hs, p, msg, len, inner, &inner_len);
            if (rc == 0) {
                /* Authenticated roaming: update peer endpoint ONLY after AEAD passes. */
                if (src_ip != 0 && src_port != 0 &&
                    (p->endpoint_ip != src_ip || p->endpoint_port != src_port)) {
                    p->endpoint_ip = src_ip;
                    p->endpoint_port = src_port;
                }
                p->last_rx_ms = wg_now_ms();
                p->rx_packets++;
                p->rx_bytes += inner_len;
                g_wg_rx_packets++;
                g_wg_rx_bytes += inner_len;
                if (inner_len > 0) {
                    spin_unlock_irqrestore(&g_wg_lock, flags);
                    wg_deliver_inner(inner, inner_len);
                    memset(inner, 0, sizeof(inner));
                    return;
                }
            } else if (rc == -3) {
                p->replay_drops++;
                g_wg_replay_drops++;
            }
            break;
        }
        spin_unlock_irqrestore(&g_wg_lock, flags);
        return;
    }
    spin_unlock_irqrestore(&g_wg_lock, flags);
}

void wireguard_init(void) {
    memset(g_wg_peers, 0, sizeof(g_wg_peers));
    memset(g_wg_priv, 0, sizeof(g_wg_priv));
    memset(g_wg_pub, 0, sizeof(g_wg_pub));
    g_wg_enabled = false;
    g_wg_udp_fd = -1;
    g_wg_cb_port = 0;
    g_wg_outbound_only = false;
    g_wg_txq_head = 0;
    g_wg_txq_count = 0;
    g_wg_if_id = 0;
    kprintf_color(0xFF888888, "[WG] WireGuard (Noise_IKpsk2/BLAKE2s/ChaCha20-Poly1305) ready\n");
}

int wireguard_ctl_config(const u8 privkey[32], u16 listen_port, u32 ip,
                         u8 prefix, u32 ns_id, u32 cfg_flags) {
    if (!privkey) return -1;
    u64 flags = spin_lock_irqsave(&g_wg_lock);
    if (g_wg_cb_port) {
        udp_unregister_callback(g_wg_cb_port, wg_udp_rx_cb);
        g_wg_cb_port = 0;
    }
    memcpy(g_wg_priv, privkey, 32);
    yam_x25519_base(g_wg_pub, g_wg_priv);
    g_wg_outbound_only = (cfg_flags & YAM_WG_FLAG_OUTBOUND_ONLY) != 0;
    g_wg_port = listen_port ? listen_port : WG_PORT_DEFAULT;
    g_wg_ns_id = ns_id;
    g_wg_enabled = true;
    if (g_wg_udp_fd >= 0) { udp_close(g_wg_udp_fd); g_wg_udp_fd = -1; }
    g_wg_udp_fd = udp_socket();
    if (g_wg_outbound_only) {
        /* Outbound-only client: ephemeral source port, no 51820 listener. */
        g_wg_port = udp_local_port(g_wg_udp_fd);
        if (g_wg_port) {
            udp_register_callback(g_wg_port, wg_udp_rx_cb);
            g_wg_cb_port = g_wg_port;
        }
    } else {
        if (g_wg_udp_fd >= 0) udp_bind(g_wg_udp_fd, g_wg_port);
        udp_register_callback(g_wg_port, wg_udp_rx_cb);
        g_wg_cb_port = g_wg_port;
    }

    net_if_t *wgif = g_wg_if_id ? net_if_by_id(g_wg_if_id) : net_if_by_name("wg0");
    if (!wgif) {
        net_if_t t;
        memset(&t, 0, sizeof(t));
        strncpy(t.name, "wg0", sizeof(t.name) - 1);
        t.kind = NET_IF_WIREGUARD;
        t.is_up = true;
        t.ns_id = ns_id;
        t.mac_addr[0] = 0x02; t.mac_addr[1] = 0x57; t.mac_addr[2] = 0x47;
        t.mac_addr[3] = (u8)(g_wg_pub[0] ^ 0x47);
        t.mac_addr[4] = g_wg_pub[1];
        t.mac_addr[5] = g_wg_pub[2];
        t.ip_addr = ip;
        t.netmask = prefix ? (prefix >= 32 ? 0xFFFFFFFFu : (0xFFFFFFFFu << (32 - prefix))) : 0;
        t.mtu = 1420;
        t.vrf_id = ns_id;
        t.send_fn = wg_send_fn;
        t.link_up_fn = wg_link_up;
        int id = net_if_register(&t);
        if (id > 0) g_wg_if_id = (u32)id;
    } else if (ip) {
        wgif->ip_addr = ip;
        wgif->netmask = prefix ? (prefix >= 32 ? 0xFFFFFFFFu : (0xFFFFFFFFu << (32 - prefix))) : 0;
        wgif->is_up = true;
    }
    g_wg_txq_head = 0;
    g_wg_txq_count = 0;
    spin_unlock_irqrestore(&g_wg_lock, flags);
    return g_wg_if_id ? (int)g_wg_if_id : 0;
}

int wireguard_ctl_add_peer(const u8 pubkey[32], const u8 psk[32],
                           u32 allowed_ip, u32 allowed_mask,
                           u32 endpoint_ip, u16 endpoint_port, u32 keepalive_s) {
    if (!pubkey) return -1;
    u64 flags = spin_lock_irqsave(&g_wg_lock);
    wg_peer_t *p = wg_find_peer(pubkey);
    if (!p) {
        for (int i = 0; i < WG_MAX_PEERS; i++) {
            if (!g_wg_peers[i].active) { p = &g_wg_peers[i]; break; }
        }
    }
    if (!p) { spin_unlock_irqrestore(&g_wg_lock, flags); return -ENOSPC; }
    memset(p, 0, sizeof(*p));
    p->active = true;
    memcpy(p->pubkey, pubkey, 32);
    if (psk && !(psk[0] == 0 && psk[1] == 0 && psk[2] == 0)) {
        memcpy(p->psk, psk, 32);
        p->has_psk = true;
    }
    p->allowed_ip = allowed_ip;
    p->allowed_mask = allowed_mask;
    p->endpoint_ip = endpoint_ip;
    p->endpoint_port = endpoint_port;
    p->keepalive_s = keepalive_s;
    if (g_wg_if_id && allowed_ip && allowed_mask) {
        u8 pfx = 0;
        u32 m = allowed_mask;
        while (m & 0x80000000u) { pfx++; m <<= 1; }
        net_route_add(g_wg_ns_id, allowed_ip & allowed_mask, pfx, 0, g_wg_if_id, 5);
    }
    spin_unlock_irqrestore(&g_wg_lock, flags);
    return 0;
}

int wireguard_ctl_disable(void) {
    u64 flags = spin_lock_irqsave(&g_wg_lock);
    if (g_wg_cb_port) {
        udp_unregister_callback(g_wg_cb_port, wg_udp_rx_cb);
        g_wg_cb_port = 0;
    }
    if (g_wg_udp_fd >= 0) { udp_close(g_wg_udp_fd); g_wg_udp_fd = -1; }
    for (int i = 0; i < WG_MAX_PEERS; i++) g_wg_peers[i].active = false;
    g_wg_enabled = false;
    g_wg_outbound_only = false;
    if (g_wg_if_id) {
        net_if_t *wgif = net_if_by_id(g_wg_if_id);
        if (wgif) wgif->is_up = false;
    }
    spin_unlock_irqrestore(&g_wg_lock, flags);
    return 0;
}

int wireguard_ctl_del_peer(const u8 pubkey[32]) {
    if (!pubkey) return -1;
    u64 flags = spin_lock_irqsave(&g_wg_lock);
    wg_peer_t *p = wg_find_peer(pubkey);
    if (!p) { spin_unlock_irqrestore(&g_wg_lock, flags); return -ENOENT; }
    u32 old_ip = p->allowed_ip;
    u32 old_mask = p->allowed_mask;
    memset(p, 0, sizeof(*p));
    if (old_ip && old_mask) {
        u8 pfx = 0;
        u32 m = old_mask;
        while (m & 0x80000000u) { pfx++; m <<= 1; }
        net_route_del(g_wg_ns_id, old_ip & old_mask, pfx);
    }
    spin_unlock_irqrestore(&g_wg_lock, flags);
    return 0;
}

u64 wireguard_ctl_peer_last_hs_age(const u8 pubkey[32]) {
    if (!pubkey) return 0;
    u64 flags = spin_lock_irqsave(&g_wg_lock);
    wg_peer_t *p = wg_find_peer(pubkey);
    u64 age = 0;
    if (p && p->active && p->established && p->last_handshake_ms) {
        u64 now = wg_now_ms();
        if (now >= p->last_handshake_ms) age = now - p->last_handshake_ms;
    }
    spin_unlock_irqrestore(&g_wg_lock, flags);
    return age;
}

int wireguard_ctl_peer_status(const u8 pubkey[32]) {
    wireguard_flush_tx();
    if (!pubkey) return -1;
    u64 flags = spin_lock_irqsave(&g_wg_lock);
    wg_peer_t *p = wg_find_peer(pubkey);
    if (!p || !p->active) { spin_unlock_irqrestore(&g_wg_lock, flags); return -ENOENT; }
    int st = p->established ? 2 : (p->hs_pending ? 1 : 0);
    spin_unlock_irqrestore(&g_wg_lock, flags);
    return st;
}

int wireguard_ctl_handshake(const u8 pubkey[32], u64 *out_local_idx, u64 *out_remote_idx) {
    if (!pubkey) return -1;
    u64 flags = spin_lock_irqsave(&g_wg_lock);
    wg_peer_t *p = wg_find_peer(pubkey);
    if (!p || !g_wg_enabled) { spin_unlock_irqrestore(&g_wg_lock, flags); return -ENOENT; }
    if (!p->hs_pending) wg_start_handshake_locked(p);
    if (out_local_idx) *out_local_idx = p->hs.local_index;
    if (out_remote_idx) *out_remote_idx = p->hs.remote_index;
    bool est = p->established;
    spin_unlock_irqrestore(&g_wg_lock, flags);
    wireguard_flush_tx();
    return est ? 0 : -EINPROGRESS;
}

/* Explicit peer key rotation: volatile zeroize old session keys and trigger fresh Noise_IKpsk2 handshake */
int wireguard_ctl_rekey(const u8 pubkey[32]) {
    if (!pubkey) return -EINVAL;
    u64 flags = spin_lock_irqsave(&g_wg_lock);
    wg_peer_t *p = wg_find_peer(pubkey);
    if (!p || !g_wg_enabled) {
        spin_unlock_irqrestore(&g_wg_lock, flags);
        return -ENOENT;
    }
    volatile u8 *sk = (volatile u8 *)p->hs.send_key;
    volatile u8 *rk = (volatile u8 *)p->hs.recv_key;
    for (usize i = 0; i < 32; i++) { sk[i] = 0; rk[i] = 0; }
    p->established = false;
    wg_start_handshake_locked(p);
    spin_unlock_irqrestore(&g_wg_lock, flags);
    wireguard_flush_tx();
    return 0;
}

void wireguard_ctl_stats(u64 *enabled, u64 *peers, u64 *tx_pkts, u64 *rx_pkts,
                         u64 *tx_bytes, u64 *rx_bytes, u64 *replay_drops,
                         u64 *handshakes) {
    u64 flags = spin_lock_irqsave(&g_wg_lock);
    u64 np = 0;
    for (int i = 0; i < WG_MAX_PEERS; i++) if (g_wg_peers[i].active) np++;
    if (enabled) *enabled = g_wg_enabled ? 1 : 0;
    if (peers) *peers = np;
    if (tx_pkts) *tx_pkts = g_wg_tx_packets;
    if (rx_pkts) *rx_pkts = g_wg_rx_packets;
    if (tx_bytes) *tx_bytes = g_wg_tx_bytes;
    if (rx_bytes) *rx_bytes = g_wg_rx_bytes;
    if (replay_drops) *replay_drops = g_wg_replay_drops;
    if (handshakes) *handshakes = g_wg_handshakes;
    spin_unlock_irqrestore(&g_wg_lock, flags);
}

void wireguard_poll(void) {
    if (!g_wg_enabled) return;
    if (__atomic_load_n(&g_wg_lb_active, __ATOMIC_ACQUIRE)) return;
    u64 now = wg_now_ms();
    u64 flags = spin_lock_irqsave(&g_wg_lock);
    for (int i = 0; i < WG_MAX_PEERS; i++) {
        wg_peer_t *p = &g_wg_peers[i];
        if (!p->active) continue;
        if (!p->established) {
            /* Guard against cross-CPU monotonic skew (now < started) making
             * the unsigned subtraction wrap and firing an instant retry. */
            if (p->hs_pending && now >= p->hs_started_ms &&
                now - p->hs_started_ms >= WG_RETRY_MS)
                wg_start_handshake_locked(p);
            continue;
        }
        if (now >= p->last_handshake_ms && now - p->last_handshake_ms >= WG_REKEY_MS) {
            wg_start_handshake_locked(p);
            continue;
        }
        u64 ka = p->keepalive_s ? (u64)p->keepalive_s * 1000ULL : WG_KEEPALIVE_MS;
        if (now >= p->last_tx_ms && now - p->last_tx_ms >= ka)
            wg_send_keepalive_locked(p);
    }
    spin_unlock_irqrestore(&g_wg_lock, flags);
    wireguard_flush_tx();
}

/* ---- Live wg0 loopback handshake over 127.0.0.1 UDP ----
 * Exercises the real wg0 UDP socket, callback table, route lookup and Noise_IK
 * state machine against an independent responder keypair/socket on loopback.
 *
 * State shared with the responder callback (which may run on another vCPU when
 * the TX queue is flushed by net_poll) is protected by g_lb_lock; keys are
 * only zeroed after the test disarms the responder. */
static wg_hs_t g_lb_resp_tmpl;
static u8 g_lb_resp_priv[32], g_lb_resp_pub[32];
static int g_lb_resp_fd = -1;
static u16 g_lb_resp_port = 0;
static bool g_lb_armed = false;
static bool g_lb_resp_done = false;
static u8 g_lb_resp_pkt[WG_HANDSHAKE_RESP_LEN];
static bool g_lb_resp_pkt_pending = false;
static u32 g_lb_cb_init_seen = 0;
static u32 g_lb_resp_dst_ip = 0;
static u16 g_lb_resp_dst_port = 0;
static spinlock_t g_lb_lock = SPINLOCK_INIT; /* leaf lock, no nested locks */

static void wg_lb_resp_cb(u32 src_ip, u16 src_port, const void *data, usize len) {
    u64 f = spin_lock_irqsave(&g_lb_lock);
    g_lb_cb_init_seen++;
    const u8 *m = (const u8 *)data;
    bool armed = g_lb_armed && !g_lb_resp_done && data &&
                 len == WG_HANDSHAKE_INIT_LEN && m[0] == 1;
    wg_hs_t tmp;
    if (armed) {
        memset(&tmp, 0, sizeof(tmp));
        memcpy(tmp.s_priv, g_lb_resp_priv, 32);
        memcpy(tmp.s_pub, g_lb_resp_pub, 32);
        memcpy(tmp.psk, g_lb_resp_tmpl.psk, 32);
    }
    spin_unlock_irqrestore(&g_lb_lock, f);
    if (!armed) return;

    u8 resp[WG_HANDSHAKE_RESP_LEN];
    if (wg_hs_consume_init(&tmp, m, resp) != 0) return;

    /* Defer TX to the flat test loop: nested loopback UDP inside an RX
     * callback doubles IP+crypto stack frames on 16 KiB kernel stacks. */
    f = spin_lock_irqsave(&g_lb_lock);
    if (g_lb_armed && !g_lb_resp_done) {
        g_lb_resp_tmpl = tmp;
        memcpy(g_lb_resp_pkt, resp, sizeof(resp));
        g_lb_resp_dst_ip = src_ip;
        g_lb_resp_dst_port = src_port;
        g_lb_resp_done = true;
        g_lb_resp_pkt_pending = true;
    }
    spin_unlock_irqrestore(&g_lb_lock, f);
}

int wireguard_loopback_test(u64 *out_est, u64 *out_resp) {
    __atomic_store_n(&g_wg_lb_active, true, __ATOMIC_RELEASE);
    u8 loc_priv[32], loc_pub[32];
    wg_rand_bytes(loc_priv, sizeof(loc_priv));
    wg_rand_bytes(g_lb_resp_priv, sizeof(g_lb_resp_priv));
    yam_x25519_base(loc_pub, loc_priv);
    yam_x25519_base(g_lb_resp_pub, g_lb_resp_priv);
    u64 lf = spin_lock_irqsave(&g_lb_lock);
    memset(&g_lb_resp_tmpl, 0, sizeof(g_lb_resp_tmpl));
    g_lb_resp_done = false;
    g_lb_resp_pkt_pending = false;
    g_lb_cb_init_seen = 0;
    g_lb_armed = true;
    spin_unlock_irqrestore(&g_lb_lock, lf);

    wireguard_ctl_disable();
    int cfg_rc = wireguard_ctl_config(loc_priv, 51955, 0x0A634D01u, 24, 0, 0);
    int rfd = -1;
    u16 rport = 0;
    int est_ok = 0;
    int resp_ok = 0;
    if (cfg_rc > 0) {
        rfd = udp_socket();
        if (rfd >= 0) {
            rport = udp_local_port(rfd);
            g_lb_resp_fd = rfd;
            g_lb_resp_port = rport;
            udp_register_callback(rport, wg_lb_resp_cb);
            if (wireguard_ctl_add_peer(g_lb_resp_pub, NULL, 0x0A634D02u, 0xFFFFFFFFu,
                                      0x7F000001u, rport, 25) == 0) {
                u64 li = 0, ri = 0;
                /* Loopback TX is synchronous: the responder callback may already
                 * have queued the RESP during handshake() — keep that pending
                 * flag so the loop below transmits it. */
                (void)wireguard_ctl_handshake(g_lb_resp_pub, &li, &ri);
                /* Another vCPU's net_poll may flush the INIT and run the
                 * responder callback concurrently; allow up to ~1s. */
                for (int i = 0; i < 200; i++) {
                    wireguard_flush_tx();
                    u8 resp[WG_HANDSHAKE_RESP_LEN];
                    u32 dip = 0;
                    u16 dport = 0;
                    bool have = false;
                    lf = spin_lock_irqsave(&g_lb_lock);
                    if (g_lb_resp_pkt_pending) {
                        g_lb_resp_pkt_pending = false;
                        memcpy(resp, g_lb_resp_pkt, sizeof(resp));
                        dip = g_lb_resp_dst_ip;
                        dport = g_lb_resp_dst_port;
                        have = true;
                    }
                    spin_unlock_irqrestore(&g_lb_lock, lf);
                    if (have && g_lb_resp_fd >= 0)
                        udp_sendto(g_lb_resp_fd, resp, sizeof(resp), dip, dport);
                    int st = wireguard_ctl_peer_status(g_lb_resp_pub);
                    if (st == 2) break;
                    pit_sleep_ms(5);
                    wireguard_poll();
                }
                est_ok = (wireguard_ctl_peer_status(g_lb_resp_pub) == 2) ? 1 : 0;
            }
        }
    }
    lf = spin_lock_irqsave(&g_lb_lock);
    g_lb_armed = false;
    resp_ok = g_lb_resp_done ? 1 : 0;
    u32 seen = g_lb_cb_init_seen;
    memset(g_lb_resp_priv, 0, sizeof(g_lb_resp_priv));
    memset(&g_lb_resp_tmpl, 0, sizeof(g_lb_resp_tmpl));
    spin_unlock_irqrestore(&g_lb_lock, lf);
    if (g_lb_resp_port) {
        udp_unregister_callback(g_lb_resp_port, wg_lb_resp_cb);
        g_lb_resp_port = 0;
    }
    if (rfd >= 0) udp_close(rfd);
    g_lb_resp_fd = -1;
    wireguard_ctl_disable();
    memset(loc_priv, 0, sizeof(loc_priv));
    __atomic_store_n(&g_wg_lb_active, false, __ATOMIC_RELEASE);
    if (out_est) *out_est = (u64)est_ok;
    if (out_resp) *out_resp = (u64)(resp_ok | ((u64)seen << 8));
    return (est_ok && resp_ok) ? 0 : -ETIMEDOUT;
}

/* ---- Self-test (two-party handshake + transport + replay) ---- */
int wireguard_selftest(u64 *out_mask, u64 *out_x25519, u64 *out_blake2s,
                       u64 *out_hs, u64 *out_transport, u64 *out_replay) {
    u64 mask = 0;
    int x_ok = (yam_x25519_selftest() == 0);
    if (x_ok) mask |= 1ULL;
    int b_ok = (yam_blake2s_selftest() == 0);
    if (b_ok) mask |= 2ULL;

    /* Deterministic static keys for A and B */
    u8 a_priv[32], b_priv[32], a_pub[32], b_pub[32];
    memset(a_priv, 0x11, 32); a_priv[0] = 0x10;
    memset(b_priv, 0x22, 32); b_priv[0] = 0x20;
    yam_x25519_base(a_pub, a_priv);
    yam_x25519_base(b_pub, b_priv);

    wg_hs_t A, B;
    memset(&A, 0, sizeof(A));
    memset(&B, 0, sizeof(B));
    memcpy(A.s_priv, a_priv, 32); memcpy(A.s_pub, a_pub, 32);
    memcpy(A.remote_pub, b_pub, 32);
    memset(A.psk, 0, 32);
    memcpy(B.s_priv, b_priv, 32); memcpy(B.s_pub, b_pub, 32);
    memset(B.psk, 0, 32);

    u8 init[WG_HANDSHAKE_INIT_LEN], resp[WG_HANDSHAKE_RESP_LEN];
    int hs_ok = 0;
    if (wg_hs_create_init(&A, init) == 0 &&
        wg_hs_consume_init(&B, init, resp) == 0 &&
        memcmp(B.remote_pub, a_pub, 32) == 0 &&
        wg_hs_consume_resp(&A, resp) == 0 &&
        memcmp(A.send_key, B.recv_key, 32) == 0 &&
        memcmp(A.recv_key, B.send_key, 32) == 0 &&
        memcmp(A.send_key, A.recv_key, 32) != 0) {
        hs_ok = 1;
        mask |= 4ULL;
    }

    /* Tampered mac1 must be rejected */
    u8 bad[WG_HANDSHAKE_INIT_LEN];
    memcpy(bad, init, sizeof(bad));
    bad[116] ^= 0x01;
    wg_hs_t C;
    memset(&C, 0, sizeof(C));
    memcpy(C.s_priv, b_priv, 32); memcpy(C.s_pub, b_pub, 32);
    u8 dummy_resp[WG_HANDSHAKE_RESP_LEN];
    int tamper_rejected = (wg_hs_consume_init(&C, bad, dummy_resp) != 0);
    if (tamper_rejected) mask |= 8ULL;

    /* Transport roundtrip + tamper + replay */
    int trans_ok = 0, replay_ok = 0;
    if (hs_ok) {
        const u8 pt[] = "YamOS WireGuard transport payload";
        u8 ct[256], dec[256];
        usize ct_len = 0, dec_len = 0;
        wg_peer_t rp;
        memset(&rp, 0, sizeof(rp));
        if (wg_transport_seal(&A, pt, sizeof(pt), ct, &ct_len) == 0 &&
            wg_transport_open(&B, &rp, ct, ct_len, dec, &dec_len) == 0 &&
            dec_len >= sizeof(pt) && memcmp(dec, pt, sizeof(pt)) == 0) {
            trans_ok = 1;
            mask |= 16ULL;
        }
        /* Tampered ciphertext fails */
        if (trans_ok) {
            u8 badct[256];
            memcpy(badct, ct, ct_len);
            badct[20] ^= 0x80;
            wg_peer_t rp2;
            memset(&rp2, 0, sizeof(rp2));
            if (wg_transport_open(&B, &rp2, badct, ct_len, dec, &dec_len) != 0)
                mask |= 32ULL;
        }
        /* Replay of same packet rejected (counter reuse) */
        if (trans_ok) {
            u8 dec2[256];
            usize dec2_len = 0;
            if (wg_transport_open(&B, &rp, ct, ct_len, dec2, &dec2_len) != 0)
                replay_ok = 1;
        }
        /* Fresh packet with next counter accepted */
        if (replay_ok) {
            u8 ct2[256], dec2[256];
            usize ct2_len = 0, dec2_len = 0;
            if (wg_transport_seal(&A, pt, sizeof(pt), ct2, &ct2_len) == 0 &&
                wg_transport_open(&B, &rp, ct2, ct2_len, dec2, &dec2_len) == 0 &&
                dec2_len >= sizeof(pt) && memcmp(dec2, pt, sizeof(pt)) == 0) {
                mask |= 64ULL;
            }
        }
    }

    if (out_mask) *out_mask = mask;
    if (out_x25519) *out_x25519 = (u64)x_ok;
    if (out_blake2s) *out_blake2s = (u64)b_ok;
    if (out_hs) *out_hs = (u64)hs_ok;
    if (out_transport) *out_transport = (u64)trans_ok;
    if (out_replay) *out_replay = (u64)replay_ok;
    memset(a_priv, 0, sizeof(a_priv));
    memset(b_priv, 0, sizeof(b_priv));
    memset(&A, 0, sizeof(A));
    memset(&B, 0, sizeof(B));
    return (mask == 0x7FULL) ? 0 : -1;
}

#include "../crypto/pqc_fips202.h"
#include "../crypto/ml_kem768.h"

int wireguard_pqc_hybrid_selftest(void) {
    u8 *buf = (u8 *)kmalloc(MLKEM768_EK_BYTES + MLKEM768_DK_BYTES + MLKEM768_CT_BYTES);
    if (!buf) return -1;
    u8 *ek = buf;
    u8 *dk = buf + MLKEM768_EK_BYTES;
    u8 *ct = buf + MLKEM768_EK_BYTES + MLKEM768_DK_BYTES;

    u8 seed[64], m[32], ss_e[32], ss_d[32], a_priv[32], b_priv[32], a_pub[32], b_pub[32];
    u8 x_ab[32], x_ba[32], psk_a[32], psk_b[32];
    for (int i = 0; i < 64; i++) seed[i] = (u8)(0x31 ^ (i * 7));
    for (int i = 0; i < 32; i++) {
        m[i] = (u8)(0x6D + i * 5);
        a_priv[i] = (u8)(0x23 + i * 3);
        b_priv[i] = (u8)(0x89 + i * 11);
    }
    int rc = 0;
    if (mlkem768_keygen(seed, ek, dk) != 0 ||
        mlkem768_encaps(ek, m, ct, ss_e) != 0 ||
        mlkem768_decaps(dk, ct, ss_d) != 0) {
        rc = -2;
    } else {
        yam_x25519_base(a_pub, a_priv);
        yam_x25519_base(b_pub, b_priv);
        yam_x25519(x_ab, a_priv, b_pub);
        yam_x25519(x_ba, b_priv, a_pub);
        pqc_hybrid_kex_combine(ss_e, x_ab, ct, ek, psk_a);
        pqc_hybrid_kex_combine(ss_d, x_ba, ct, ek, psk_b);
        if (pqc_ct_memcmp(psk_a, psk_b, 32) != 0) rc = -3;
        /* Verify downgrade rejection when YAM_WG_FLAG_PQC_REQUIRED is set */
        if (pqc_kex_policy_check(0, 1) == 0) rc = -4;
        /* Feed hybrid PSK into full Noise_IKpsk2 handshake */
        if (rc == 0) {
            wg_hs_t A, B;
            memset(&A, 0, sizeof(A));
            memset(&B, 0, sizeof(B));
            memcpy(A.s_priv, a_priv, 32); memcpy(A.s_pub, a_pub, 32);
            memcpy(A.remote_pub, b_pub, 32); memcpy(A.psk, psk_a, 32);
            memcpy(B.s_priv, b_priv, 32); memcpy(B.s_pub, b_pub, 32);
            memcpy(B.psk, psk_b, 32);
            u8 init[WG_HANDSHAKE_INIT_LEN], resp[WG_HANDSHAKE_RESP_LEN];
            if (wg_hs_create_init(&A, init) != 0 ||
                wg_hs_consume_init(&B, init, resp) != 0 ||
                wg_hs_consume_resp(&A, resp) != 0 ||
                pqc_ct_memcmp(A.send_key, B.recv_key, 32) != 0) {
                rc = -5;
            }
            pqc_zeroize(&A, sizeof(A));
            pqc_zeroize(&B, sizeof(B));
        }
    }
    pqc_zeroize(psk_a, sizeof(psk_a));
    pqc_zeroize(psk_b, sizeof(psk_b));
    pqc_zeroize(buf, MLKEM768_EK_BYTES + MLKEM768_DK_BYTES + MLKEM768_CT_BYTES);
    kfree(buf);
    return rc;
}
