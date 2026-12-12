/* ============================================================================
 * YamOS — lwIP compiler/platform abstraction (arch/cc.h)
 *
 * x86_64, GCC, little-endian, freestanding. The string primitives come from
 * the kernel's own lib (src/lib/string.c) rather than a libc, because lwIP's
 * MEMCPY/MEMSET defaults call memcpy()/memset() and nothing here declares them
 * otherwise.
 * ============================================================================ */
#ifndef LWIP_ARCH_CC_H
#define LWIP_ARCH_CC_H

#include <lib/string.h>

/* ---- Byte order (arch.h defines LITTLE_ENDIAN before including this) ---- */
#define BYTE_ORDER LITTLE_ENDIAN

/* ---- Struct packing ---- */
#define PACK_STRUCT_BEGIN
#define PACK_STRUCT_STRUCT  __attribute__((packed))
#define PACK_STRUCT_END
#define PACK_STRUCT_FIELD(x) x

/* ---- No platform byteswap helpers: the generic C path is correct ---- */
#define LWIP_PLATFORM_BYTESWAP 0

/* Diagnostics and asserts are defined in lwipopts.h so that lwip/arch.h never
 * pulls in <stdio.h>/<stdlib.h>. These are fallbacks for any translation unit
 * that reaches arch.h without going through opt.h first. */
#ifndef LWIP_PLATFORM_DIAG
#define LWIP_PLATFORM_DIAG(x) do { } while (0)
#endif
#ifndef LWIP_PLATFORM_ASSERT
#define LWIP_PLATFORM_ASSERT(x) do { } while (0)
#endif

#endif /* LWIP_ARCH_CC_H */
