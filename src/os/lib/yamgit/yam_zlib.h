#ifndef YAM_ZLIB_H
#define YAM_ZLIB_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define YAM_ZLIB_DEFAULT_MAX_OUT (64u * 1024u * 1024u)

uint32_t yam_adler32(const uint8_t *data, size_t len);

/* Inflate an RFC 1950 zlib stream starting at `in`.
 * On success returns 0, sets `*out_buf` (caller frees with free()),
 * `*out_len`, and if `consumed_out` is non-NULL sets exact input bytes
 * consumed including the 2-byte header and 4-byte Adler-32 trailer. */
int yam_zlib_inflate(const uint8_t *in, size_t in_len, size_t *consumed_out,
                     uint8_t **out_buf, size_t *out_len, size_t max_out);

/* Deflate `in` into an RFC 1950 zlib stream (LZ77 + fixed Huffman, with
 * stored-block fallback when incompressible). Returns 0 on success. */
int yam_zlib_deflate(const uint8_t *in, size_t in_len,
                     uint8_t **out_buf, size_t *out_len);

/* Raw RFC 1951 DEFLATE helpers (shared by RFC 1952 gzip/gunzip). */
int yam_deflate_raw(const uint8_t *in, size_t in_len,
                    uint8_t **out_buf, size_t *out_len);
int yam_inflate_raw(const uint8_t *in, size_t in_len, size_t *consumed_out,
                    uint8_t **out_buf, size_t *out_len, size_t max_out);

/* IEEE 802.3 CRC-32 (used by RFC 1952 gzip/gunzip). */
uint32_t yam_crc32(const uint8_t *data, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* YAM_ZLIB_H */
