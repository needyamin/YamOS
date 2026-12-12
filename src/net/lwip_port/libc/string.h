/* ============================================================================
 * YamOS — freestanding <string.h> for the lwIP build
 *
 * lwIP includes <string.h> unconditionally in several translation units. The
 * kernel has no libc, so this shim forwards to src/lib/string.c instead of
 * letting the compiler pick up the host's glibc header (which drags in fortify
 * wrappers and _chk symbols the kernel does not link).
 * ============================================================================ */
#ifndef _LWIP_PORT_STRING_H
#define _LWIP_PORT_STRING_H

#include <lib/string.h>

#endif /* _LWIP_PORT_STRING_H */
