/* ============================================================================
 * YamOS Phase 9 t5 — QUIC v1 / HTTP/3 minimal transport (userland/PAL)
 * Pure-integer: SHA-256 HKDF, ChaCha20-Poly1305 packet protection, QUIC
 * varints/long+short headers, STREAM frame mux, HTTP/3 HEADERS/DATA framing.
 * ============================================================================ */
#ifndef _NETP9_QUIC_H3_H
#define _NETP9_QUIC_H3_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define QUIC_H3_MAX_STREAMS 8
#define QUIC_H3_MAX_PAYLOAD 1200

typedef struct {
    uint8_t dcid[8];
    uint8_t scid[8];
    uint8_t dcid_len;
    uint8_t scid_len;
    uint64_t pkt_num;
    uint8_t type; /* 0=initial(0x00) 1=handshake(0x02) 2=1rtt(short) */
    uint8_t payload[QUIC_H3_MAX_PAYLOAD];
    size_t payload_len;
} quic_packet_t;

typedef struct {
    uint64_t stream_id;
    uint8_t data[1024];
    size_t len;
    size_t offset;
    bool fin;
    bool open;
} quic_stream_t;

typedef struct {
    uint8_t write_key[32], write_iv[12], write_hp[32];
    uint8_t read_key[32], read_iv[12], read_hp[32];
    uint64_t write_pn;
    uint64_t read_pn;
    quic_stream_t streams[QUIC_H3_MAX_STREAMS];
} quic_conn_t;

/* Varints (RFC 9000 §16) */
size_t quic_varint_put(uint8_t *out, uint64_t v);
bool   quic_varint_get(const uint8_t *in, size_t len, uint64_t *out, size_t *used);

/* Derive 1-RTT keys from a 32-byte secret (HKDF-Expand-Label) */
void quic_derive_keys(const uint8_t secret[32], const char *label,
                      uint8_t key[32], uint8_t iv[12], uint8_t hp[32]);

/* Packet protection: seal/open a QUIC packet (header protection + AEAD) */
int quic_seal_packet(quic_conn_t *c, quic_packet_t *p, uint8_t *out, size_t cap,
                     size_t *out_len);
int quic_open_packet(quic_conn_t *c, const uint8_t *in, size_t len,
                     quic_packet_t *p);

/* Stream multiplexing */
int  quic_stream_open(quic_conn_t *c, uint64_t stream_id);
int  quic_stream_write(quic_conn_t *c, uint64_t stream_id,
                       const uint8_t *data, size_t len, bool fin);
int  quic_stream_read(quic_conn_t *c, uint64_t stream_id,
                      uint8_t *out, size_t cap, size_t *out_len);
int  quic_encode_stream_frame(uint64_t stream_id, uint64_t offset,
                              const uint8_t *data, size_t len, bool fin,
                              uint8_t *out, size_t cap, size_t *out_len);
int  quic_decode_stream_frame(const uint8_t *in, size_t len, quic_conn_t *c);

/* HTTP/3 framing + minimal QPACK static-table request/response */
int  h3_encode_request(const char *authority, const char *path,
                       uint8_t *out, size_t cap, size_t *out_len);
int  h3_encode_response(int status, const char *content_type,
                        const uint8_t *body, size_t body_len,
                        uint8_t *out, size_t cap, size_t *out_len);
int  h3_parse_request(const uint8_t *in, size_t len, char *method, size_t mcap,
                      char *path, size_t pcap);
int  h3_parse_response(const uint8_t *in, size_t len, int *status,
                       char *body, size_t bcap, size_t *body_len);

/* Capability-sandboxed worker entry: runs a Wasm module behind route caps. */
typedef int (*h3_worker_fn)(const uint8_t *req, size_t req_len,
                            uint8_t *resp, size_t rcap, size_t *resp_len,
                            uint64_t fuel, uint32_t mem_pages, uint32_t caps);
int  h3_dispatch_worker(h3_worker_fn fn, const uint8_t *req, size_t req_len,
                        uint8_t *resp, size_t rcap, size_t *resp_len,
                        uint64_t fuel, uint32_t mem_pages, uint32_t caps,
                        uint32_t route_caps);

int  quic_h3_selftest(uint64_t *out_mask);

#endif
