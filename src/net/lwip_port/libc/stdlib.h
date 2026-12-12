/* ============================================================================
 * YamOS — freestanding <stdlib.h> for the lwIP build
 *
 * lwIP only needs strtol/atoi here (netif hostname parsing and address
 * conversion). malloc/free are deliberately NOT declared: MEM_LIBC_MALLOC is 0,
 * so lwIP uses its own pool, and a missing declaration keeps it that way.
 * ============================================================================ */
#ifndef _LWIP_PORT_STDLIB_H
#define _LWIP_PORT_STDLIB_H

#include <nexus/types.h>

long          strtol(const char *s, char **end, int base);
unsigned long strtoul(const char *s, char **end, int base);
int           atoi(const char *s);

#endif /* _LWIP_PORT_STDLIB_H */
