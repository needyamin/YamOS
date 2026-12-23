/* ============================================================================
 * YamKernel — X25519 (RFC 7748, Curve25519 Montgomery ladder, pure integer)
 * ============================================================================ */
#ifndef _CRYPTO_X25519_H
#define _CRYPTO_X25519_H

#include <nexus/types.h>

/* Compute scalar * point (X25519). out may alias scalar/point. */
void yam_x25519(u8 out[32], const u8 scalar[32], const u8 point[32]);
/* Compute scalar * basepoint(9). */
void yam_x25519_base(u8 out[32], const u8 scalar[32]);
int  yam_x25519_selftest(void);

#endif
