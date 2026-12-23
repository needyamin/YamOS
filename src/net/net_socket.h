/* ============================================================================
 * YamKernel — POSIX-compatible Socket API Types (Kernel Internal)
 * ============================================================================ */
#pragma once
#include <nexus/types.h>
#include <nexus/errno.h>

/* Address families */
#define AF_INET     2
#define AF_INET6    10

/* Socket types & flags */
#define SOCK_STREAM   1   /* TCP */
#define SOCK_DGRAM    2   /* UDP */
#define SOCK_RAW      3   /* Raw IP */
#define SOCK_NONBLOCK 0x800 /* Non-blocking mode (ORed with type) */
#define SOCK_CLOEXEC  0x80000

/* Socket levels & options */
#define SOL_SOCKET    1
#define SO_REUSEADDR  2
#define SO_ERROR      4
#define SO_SNDBUF     7
#define SO_RCVBUF     8
#define SO_KEEPALIVE  9
#define SO_REUSEPORT  15
#define SO_RCVTIMEO   20
#define SO_SNDTIMEO   21
#define SO_RCVTIMEO_NEW 66
#define TCP_NODELAY   1
#define TCP_CONGESTION 13
#define TCP_CC_INFO   0x1001   /* YamOS: per-socket congestion-control telemetry */

/* Congestion-control algorithm identifiers (Phase 9 t4) */
#define TCP_CC_CUBIC  0
#define TCP_CC_BBR2   1
#define TCP_CC_COUNT  2

/* Shutdown modes */
#define SHUT_RD       0
#define SHUT_WR       1
#define SHUT_RDWR     2

/* Send/recv flags */
#define MSG_DONTWAIT  0x40
#define MSG_NOSIGNAL  0x4000

/* fcntl commands */
#define F_GETFL  3
#define F_SETFL  4
#define O_NONBLOCK 0x800

/* Error codes are shared via <nexus/errno.h> */

/* Protocol numbers */
#define IPPROTO_ICMP 1
#define IPPROTO_TCP  6
#define IPPROTO_UDP  17

/* Socket states */
typedef enum {
    SOCK_STATE_CLOSED = 0,
    SOCK_STATE_LISTEN,
    SOCK_STATE_SYN_SENT,
    SOCK_STATE_SYN_RCVD,
    SOCK_STATE_ESTABLISHED,
    SOCK_STATE_FIN_WAIT1,
    SOCK_STATE_FIN_WAIT2,
    SOCK_STATE_CLOSE_WAIT,
    SOCK_STATE_CLOSING,
    SOCK_STATE_LAST_ACK,
    SOCK_STATE_TIME_WAIT,
} sock_state_t;

/* IPv4 address structure */
typedef struct {
    u32 s_addr; /* Network byte order */
} in_addr_t;

typedef struct {
    u16      sin_family;  /* AF_INET */
    u16      sin_port;    /* Network byte order */
    in_addr_t sin_addr;
    u8       sin_zero[8];
} sockaddr_in_t;

/* IPv6 address structure (Phase 9 t1) */
typedef struct {
    u16 sin6_family;   /* AF_INET6 */
    u16 sin6_port;     /* Network byte order */
    u32 sin6_flowinfo;
    u8  sin6_addr[16]; /* Network byte order */
    u32 sin6_scope_id;
} sockaddr_in6_t;

/* Generic socket address */
typedef struct {
    u16 sa_family;
    u8  sa_data[14];
} sockaddr_t;

/* Byte order helpers */
static inline u16 htons(u16 x) {
    return (u16)((x >> 8) | (x << 8));
}
static inline u32 htonl(u32 x) {
    return ((x & 0xFF000000) >> 24) |
           ((x & 0x00FF0000) >> 8)  |
           ((x & 0x0000FF00) << 8)  |
           ((x & 0x000000FF) << 24);
}
#define ntohs(x) htons(x)
#define ntohl(x) htonl(x)

/* IP address from a.b.c.d notation */
static inline u32 make_ip(u8 a, u8 b, u8 c, u8 d) {
    return ((u32)a << 24) | ((u32)b << 16) | ((u32)c << 8) | d;
}

/* Syscall numbers live in src/kernel/api/syscall.h. */
