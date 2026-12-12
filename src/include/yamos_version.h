/* ============================================================================
 * YamOS — the one version string
 *
 * Every banner, motd, `uname` line and build stamp includes this header. No
 * other file may spell a version out: the audit that started the server pivot
 * found v0.2.0, v0.3.0 and v0.4.0 all claiming to be the current release in
 * three different boot messages.
 * ============================================================================ */

#ifndef _YAMOS_VERSION_H
#define _YAMOS_VERSION_H

#define YAMOS_NAME          "YamOS"
#define YAMOS_VERSION       "0.6.0-server"
#define YAMOS_ARCH          "x86_64"
#define YAMOS_MODEL         "YamGraph resource graph"

/* "YamOS v0.6.0-server" — for banners that print a name and version together. */
#define YAMOS_VERSION_LINE  YAMOS_NAME " v" YAMOS_VERSION

#endif /* _YAMOS_VERSION_H */
