/* ============================================================================
 * YamOS — freestanding <ctype.h> for the lwIP build
 *
 * Only the ASCII predicates lwIP actually uses. Written as macros so nothing
 * references glibc's __ctype_b_loc table, which the kernel cannot link.
 * ============================================================================ */
#ifndef _LWIP_PORT_CTYPE_H
#define _LWIP_PORT_CTYPE_H

#define isdigit(c)  ((c) >= '0' && (c) <= '9')
#define isxdigit(c) (((c) >= '0' && (c) <= '9') || \
                     ((c) >= 'a' && (c) <= 'f') || \
                     ((c) >= 'A' && (c) <= 'F'))
#define islower(c)  ((c) >= 'a' && (c) <= 'z')
#define isupper(c)  ((c) >= 'A' && (c) <= 'Z')
#define isalpha(c)  (islower(c) || isupper(c))
#define isalnum(c)  (isalpha(c) || isdigit(c))
#define isspace(c)  ((c) == ' ' || ((c) >= '\t' && (c) <= '\r'))
#define isprint(c)  ((c) >= 0x20 && (c) <= 0x7E)
#define iscntrl(c)  ((c) < 0x20 || (c) == 0x7F)

#define tolower(c)  (isupper(c) ? ((c) - 'A' + 'a') : (c))
#define toupper(c)  (islower(c) ? ((c) - 'a' + 'A') : (c))

#endif /* _LWIP_PORT_CTYPE_H */
