/* ============================================================================
 * YamOS — /bin/yamfsctl: Enterprise YamFS Storage, Pool, Quota, FSCK, WORM,
 *         PR Fencing & Encrypted Incremental Snapshot Replication Utility
 *
 * Commands (all legacy commands preserved):
 *   yamfsctl snapshot <vol> <name>
 *   yamfsctl rollback <vol> <name>
 *   yamfsctl clone <vol> <src> <dst>
 *   yamfsctl snap-worm <vol> <name> <days>
 *   yamfsctl info <vol>
 *   yamfsctl scrub <vol>
 *   yamfsctl fsck <vol>
 *   yamfsctl quota-set <vol> <prefix> <limit_bytes> [reserve_bytes]
 *   yamfsctl quota-get <vol> <prefix>
 *   yamfsctl pool-format <mp> <mirror|raid1|raid5|raidz|raid6|raidz2|raidz3|raid10> <d1> <d2> [...]
 *   yamfsctl pool-mount  <mp> <auto|mirror|raidz|raidz2|raidz3|raid10> <d1> <d2> [...]
 *   yamfsctl pool-info   [vol]
 *   yamfsctl pool-scrub  [vol]
 *   yamfsctl pool-offline <vol> <slot>
 *   yamfsctl pool-rebuild <vol> <slot> <newdev>
 *   yamfsctl pool-spare  <vol> <spare_dev>
 *   yamfsctl pool-corrupt-raw <vol> <slot> <raw_blk|auto>
 *   yamfsctl fence-reserve <dev> <owner_key> [victim_key]
 *   yamfsctl fence-check <dev> <caller_key>
 *   yamfsctl send <src_dir> [--out <file> | --target <ip:port>] [--base <base_dir>]
 *                 [--key-file <kf>] [--bw-limit-kbps <N>] [--worm-days <D>]
 *   yamfsctl recv <file> --dst <dst_dir> [--key-file <kf>] [--resume] [--verify-only]
 *   yamfsctl recv-tcp <port> --dst <dst_dir> [--key-file <kf>]
 * ============================================================================ */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <limits.h>
#undef SIZE_MAX
#undef SSIZE_MAX
#undef PTRDIFF_MIN
#undef PTRDIFF_MAX
#include <stdint.h>
#include "../../os/lib/libyam/syscall.h"
#include "../../crypto/ed25519.h"
#include "mbedtls/chachapoly.h"

#define AF_INET_U      2
#define SOCK_STREAM_U  1
#define IPPROTO_TCP_U  6

#define YAMSEND_MAGIC     "YAMSEND1"
#define YAMSEND_CHUNK_MAX 4096u
#define YAMSEND_MAX_FILES 128u

#define REC_FILE_DATA  1u
#define REC_DELETE     2u
#define REC_TRAILER    3u

typedef struct __attribute__((packed)) {
    u16 sin_family;
    u16 sin_port;
    u32 sin_addr;
    u8  sin_zero[8];
} sockaddr_in_u_t;

typedef struct __attribute__((packed)) {
    char magic[8];
    u8   stream_id[16];
    u32  flags;
    u32  worm_days;
    u32  total_records;
    u32  reserved;
    u8   base_hash[32];
    u8   stream_digest[32];
} yamsend_hdr_t;

typedef struct __attribute__((packed)) {
    u32 rec_type;
    u32 chunk_seq;
    u32 path_len;
    u32 data_len;
    u32 total_size;
    u32 offset;
    u8  file_sha256[32];
    u8  tag[16];
} yamsend_rec_hdr_t;

typedef struct {
    char rel[128];
    u32  size;
    u8   sha256[32];
} file_ent_t;

typedef struct {
    u8  stream_id[16];
    u32 last_seq;
    u32 applied;
    u8  digest[32];
} recv_ckpt_t;

/* mbedTLS platform hooks */
void explicit_bzero(void *s, size_t n) {
    volatile unsigned char *p = (volatile unsigned char *)s;
    while (n--) *p++ = 0;
}

int mbedtls_hardware_poll(void *data, unsigned char *output, size_t len, size_t *olen) {
    (void)data;
    size_t got = 0;
    int fd = open("/dev/urandom", 0);
    if (fd >= 0) {
        while (got < len) {
            isize n = read(fd, output + got, len - got);
            if (n <= 0) break;
            got += (size_t)n;
        }
        close(fd);
    }
    while (got < len) {
        u32 lo = 0, hi = 0;
        __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
        u64 v = ((u64)hi << 32) | lo;
        for (int b = 0; b < 8 && got < len; b++) output[got++] = (unsigned char)(v >> (b * 8));
    }
    if (olen) *olen = len;
    return 0;
}

int rand(void) {
    unsigned int r = 0; size_t d = 0;
    mbedtls_hardware_poll(NULL, (unsigned char *)&r, sizeof(r), &d);
    return (int)(r & 0x7FFFFFFFu);
}

static u16 u_htons(u16 x) { return (u16)((x >> 8) | (x << 8)); }

static int parse_ipv4_be(const char *s, u32 *out) {
    u8 b[4]; int idx = 0; u32 val = 0; int dig = 0;
    for (const char *p = s; ; p++) {
        if (*p >= '0' && *p <= '9') { val = val * 10u + (u32)(*p - '0'); if (val > 255u) return -1; dig = 1; }
        else if (*p == '.' || *p == '\0') { if (!dig || idx >= 4) return -1; b[idx++] = (u8)val; val = 0; dig = 0; if (*p == '\0') break; }
        else return -1;
    }
    if (idx != 4) return -1;
    memcpy(out, b, 4);
    return 0;
}

static const char *flag_val(int argc, char **argv, const char *name, const char *dflt) {
    for (int i = 1; i + 1 < argc; i++) {
        if (strcmp(argv[i], name) == 0) return argv[i + 1];
    }
    return dflt;
}

static int has_flag(int argc, char **argv, const char *name) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], name) == 0) return 1;
    }
    return 0;
}

static u64 now_ns(void) {
    yam_timespec_t ts;
    memset(&ts, 0, sizeof(ts));
    (void)syscall2(SYS_CLOCK_GETTIME, YAM_CLOCK_MONOTONIC, (u64)(uintptr_t)&ts);
    return (u64)ts.tv_sec * 1000000000ULL + (u64)ts.tv_nsec;
}

static u64 parse_u64(const char *s) {
    if (!s || !*s) return 0;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) return (u64)strtoul(s + 2, NULL, 16);
    return (u64)strtoul(s, NULL, 10);
}

static void derive_stream_key(const char *key_file, u8 key_out[32]) {
    u8 raw[512];
    usize n = 0;
    if (key_file && key_file[0]) {
        int fd = open(key_file, O_RDONLY);
        if (fd >= 0) {
            isize r = read(fd, raw, sizeof(raw));
            close(fd);
            if (r > 0) n = (usize)r;
        }
    }
    if (n == 0) {
        const char *d = "yamos-default-repl-key-v1";
        n = strlen(d);
        memcpy(raw, d, n);
    }
    yam_sha256(raw, n, key_out);
    explicit_bzero(raw, sizeof(raw));
}

static void make_chunk_nonce(const u8 stream_id[16], u32 seq, u8 nonce[12]) {
    memcpy(nonce, stream_id, 4);
    for (int i = 0; i < 4; i++) nonce[4 + i] = (u8)((seq >> (i * 8)) & 0xFFu);
    memcpy(nonce + 8, stream_id + 4, 4);
}

static int write_all(int fd, const void *buf, usize len) {
    const u8 *p = (const u8 *)buf;
    usize off = 0;
    while (off < len) {
        isize w = write(fd, p + off, len - off);
        if (w <= 0) return -1;
        off += (usize)w;
    }
    return 0;
}

static int read_all(int fd, void *buf, usize len) {
    u8 *p = (u8 *)buf;
    usize off = 0;
    while (off < len) {
        isize r = read(fd, p + off, len - off);
        if (r <= 0) return -1;
        off += (usize)r;
    }
    return 0;
}

static void ensure_parent_dirs(const char *path) {
    char tmp[256];
    strncpy(tmp, path, sizeof(tmp) - 1);
    tmp[sizeof(tmp) - 1] = '\0';
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)syscall2(SYS_MKDIR, (u64)(uintptr_t)tmp, 0755);
            *p = '/';
        }
    }
}

static int hash_file_sha256(const char *path, u8 out[32], u32 *size_out) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    static u8 fbuf[65536];
    usize tot = 0;
    while (tot < sizeof(fbuf)) {
        isize r = read(fd, fbuf + tot, sizeof(fbuf) - tot);
        if (r <= 0) break;
        tot += (usize)r;
    }
    close(fd);
    yam_sha256(fbuf, tot, out);
    if (size_out) *size_out = (u32)tot;
    return 0;
}

static file_ent_t g_src_files[YAMSEND_MAX_FILES];
static u32 g_src_count = 0;
static file_ent_t g_base_files[YAMSEND_MAX_FILES];
static u32 g_base_count = 0;

static void scan_dir_flat(const char *root, const char *rel, file_ent_t *list, u32 *cnt) {
    char dirpath[256];
    if (rel[0]) snprintf(dirpath, sizeof(dirpath), "%s/%s", root, rel);
    else snprintf(dirpath, sizeof(dirpath), "%s", root);
    for (u32 idx = 0; idx < 256 && *cnt < YAMSEND_MAX_FILES; idx++) {
        yam_dirent_t de;
        memset(&de, 0, sizeof(de));
        if (syscall3(SYS_READDIR, (u64)(uintptr_t)dirpath, idx, (u64)(uintptr_t)&de) != 0) break;
        if (!de.name[0] || strcmp(de.name, ".") == 0 || strcmp(de.name, "..") == 0) continue;
        if (strcmp(de.name, ".yamfs_recv.ckpt") == 0) continue;
        char nrel[128];
        if (rel[0]) snprintf(nrel, sizeof(nrel), "%s/%s", rel, de.name);
        else snprintf(nrel, sizeof(nrel), "%s", de.name);
        if (de.is_dir) {
            scan_dir_flat(root, nrel, list, cnt);
        } else {
            char full[256];
            snprintf(full, sizeof(full), "%s/%s", root, nrel);
            u32 sz = 0;
            u8 h[32];
            if (hash_file_sha256(full, h, &sz) == 0) {
                strncpy(list[*cnt].rel, nrel, sizeof(list[*cnt].rel) - 1);
                list[*cnt].size = sz;
                memcpy(list[*cnt].sha256, h, 32);
                (*cnt)++;
            }
        }
    }
}

static int find_ent(const file_ent_t *list, u32 cnt, const char *rel) {
    for (u32 i = 0; i < cnt; i++) {
        if (strcmp(list[i].rel, rel) == 0) return (int)i;
    }
    return -1;
}

static void mix_digest(u8 acc[32], const void *data, usize len) {
    u8 buf[32 + 64];
    memcpy(buf, acc, 32);
    if (len > 64) {
        yam_sha256((const u8 *)data, len, buf + 32);
        yam_sha256(buf, 64, acc);
    } else {
        if (len > 0) memcpy(buf + 32, data, len);
        yam_sha256(buf, 32 + len, acc);
    }
}

static int cmd_send(int argc, char **argv) {
    if (argc < 3) { printf("usage: yamfsctl send <src_dir> [--out <file> | --target <ip:port>] [--base <dir>] [--key-file <kf>] [--bw-limit-kbps <N>] [--worm-days <D>]\n"); return 2; }
    const char *src_dir = argv[2];
    const char *out_file = flag_val(argc, argv, "--out", "");
    const char *target = flag_val(argc, argv, "--target", "");
    const char *base_dir = flag_val(argc, argv, "--base", "");
    const char *key_file = flag_val(argc, argv, "--key-file", "");
    u32 bw_kbps = (u32)parse_u64(flag_val(argc, argv, "--bw-limit-kbps", "0"));
    u32 worm_days = (u32)parse_u64(flag_val(argc, argv, "--worm-days", "0"));

    if (!out_file[0] && !target[0]) {
        printf("YAMFS_SEND FAIL reason=missing_out_or_target\n");
        return 2;
    }

    g_src_count = 0; g_base_count = 0;
    memset(g_src_files, 0, sizeof(g_src_files));
    memset(g_base_files, 0, sizeof(g_base_files));
    scan_dir_flat(src_dir, "", g_src_files, &g_src_count);
    if (base_dir[0]) scan_dir_flat(base_dir, "", g_base_files, &g_base_count);

    int out_fd = -1;
    if (target[0]) {
        char host[64];
        const char *colon = strchr(target, ':');
        if (!colon) { printf("YAMFS_SEND FAIL reason=bad_target\n"); return 2; }
        usize hl = (usize)(colon - target);
        if (hl >= sizeof(host)) hl = sizeof(host) - 1;
        memcpy(host, target, hl); host[hl] = '\0';
        int port = atoi(colon + 1);
        u32 ip_be = 0;
        if (parse_ipv4_be(host, &ip_be) != 0 || port <= 0) {
            printf("YAMFS_SEND FAIL reason=bad_target_ip\n"); return 2;
        }
        out_fd = (int)syscall3(SYS_SOCKET, AF_INET_U, SOCK_STREAM_U, IPPROTO_TCP_U);
        if (out_fd < 0) { printf("YAMFS_SEND FAIL reason=socket\n"); return 1; }
        sockaddr_in_u_t sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET_U;
        sa.sin_port = u_htons((u16)port);
        sa.sin_addr = ip_be;
        if (syscall3(SYS_CONNECT, (u64)out_fd, (u64)(uintptr_t)&sa, sizeof(sa)) != 0) {
            close(out_fd);
            printf("YAMFS_SEND FAIL reason=connect\n");
            return 1;
        }
    } else {
        ensure_parent_dirs(out_file);
        out_fd = open(out_file, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (out_fd < 0) { printf("YAMFS_SEND FAIL reason=open_out\n"); return 1; }
    }

    u8 key[32];
    derive_stream_key(key_file, key);
    yamsend_hdr_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    memcpy(hdr.magic, YAMSEND_MAGIC, 8);
    size_t d = 0;
    (void)mbedtls_hardware_poll(NULL, hdr.stream_id, 16, &d);
    hdr.flags = base_dir[0] ? 1u : 0u; /* bit0 = incremental */
    hdr.worm_days = worm_days;

    /* Count records first */
    u32 rec_count = 0;
    for (u32 i = 0; i < g_src_count; i++) {
        int bi = base_dir[0] ? find_ent(g_base_files, g_base_count, g_src_files[i].rel) : -1;
        if (bi >= 0 && g_base_files[bi].size == g_src_files[i].size &&
            memcmp(g_base_files[bi].sha256, g_src_files[i].sha256, 32) == 0) {
            continue;
        }
        u32 chunks = (g_src_files[i].size == 0) ? 1u : ((g_src_files[i].size + YAMSEND_CHUNK_MAX - 1u) / YAMSEND_CHUNK_MAX);
        rec_count += chunks;
    }
    if (base_dir[0]) {
        for (u32 i = 0; i < g_base_count; i++) {
            if (find_ent(g_src_files, g_src_count, g_base_files[i].rel) < 0) rec_count++;
        }
    }
    hdr.total_records = rec_count;

    u8 base_acc[32]; memset(base_acc, 0, 32);
    for (u32 i = 0; i < g_base_count; i++) mix_digest(base_acc, g_base_files[i].sha256, 32);
    memcpy(hdr.base_hash, base_acc, 32);

    u8 stream_acc[32]; memset(stream_acc, 0, 32);
    for (u32 i = 0; i < g_src_count; i++) {
        mix_digest(stream_acc, g_src_files[i].rel, strlen(g_src_files[i].rel));
        mix_digest(stream_acc, g_src_files[i].sha256, 32);
    }
    memcpy(hdr.stream_digest, stream_acc, 32);

    if (write_all(out_fd, &hdr, sizeof(hdr)) != 0) {
        close(out_fd); explicit_bzero(key, 32);
        printf("YAMFS_SEND FAIL reason=write_hdr\n"); return 1;
    }

    mbedtls_chachapoly_context cp;
    mbedtls_chachapoly_init(&cp);
    (void)mbedtls_chachapoly_setkey(&cp, key);

    static u8 plain[128 + YAMSEND_CHUNK_MAX];
    static u8 ct[128 + YAMSEND_CHUNK_MAX];
    u32 seq = 0, sent_files = 0, skipped_files = 0, deleted_files = 0;
    u64 sent_bytes = sizeof(hdr);
    u64 t_start = now_ns();

    for (u32 i = 0; i < g_src_count; i++) {
        int bi = base_dir[0] ? find_ent(g_base_files, g_base_count, g_src_files[i].rel) : -1;
        if (bi >= 0 && g_base_files[bi].size == g_src_files[i].size &&
            memcmp(g_base_files[bi].sha256, g_src_files[i].sha256, 32) == 0) {
            skipped_files++;
            continue;
        }
        char full[256];
        snprintf(full, sizeof(full), "%s/%s", src_dir, g_src_files[i].rel);
        int fd = open(full, O_RDONLY);
        if (fd < 0) continue;
        u32 off = 0;
        u32 plen = (u32)strlen(g_src_files[i].rel);
        sent_files++;
        do {
            u32 want = (g_src_files[i].size > off) ? (g_src_files[i].size - off) : 0u;
            if (want > YAMSEND_CHUNK_MAX) want = YAMSEND_CHUNK_MAX;
            usize got = 0;
            if (want > 0) {
                isize r = read(fd, plain + plen, want);
                if (r > 0) got = (usize)r;
            }
            memcpy(plain, g_src_files[i].rel, plen);
            usize pt_len = plen + got;
            yamsend_rec_hdr_t rh;
            memset(&rh, 0, sizeof(rh));
            rh.rec_type = REC_FILE_DATA;
            rh.chunk_seq = seq;
            rh.path_len = plen;
            rh.data_len = (u32)got;
            rh.total_size = g_src_files[i].size;
            rh.offset = off;
            memcpy(rh.file_sha256, g_src_files[i].sha256, 32);
            u8 nonce[12];
            make_chunk_nonce(hdr.stream_id, seq, nonce);
            u8 aad[28];
            memcpy(aad, hdr.stream_id, 16);
            memcpy(aad + 16, &rh.rec_type, 4);
            memcpy(aad + 20, &rh.chunk_seq, 4);
            memcpy(aad + 24, &rh.data_len, 4);
            int cr = mbedtls_chachapoly_encrypt_and_tag(&cp, pt_len, nonce, aad, sizeof(aad), plain, ct, rh.tag);
            if (cr != 0 || write_all(out_fd, &rh, sizeof(rh)) != 0 || (pt_len > 0 && write_all(out_fd, ct, pt_len) != 0)) {
                close(fd); close(out_fd); mbedtls_chachapoly_free(&cp); explicit_bzero(key, 32);
                printf("YAMFS_SEND FAIL reason=encrypt_write\n"); return 1;
            }
            sent_bytes += sizeof(rh) + pt_len;
            off += (u32)got;
            seq++;
            if (bw_kbps > 0) {
                u64 elapsed_ms = (now_ns() - t_start) / 1000000ULL;
                u64 target_ms = (sent_bytes * 1000ULL) / ((u64)bw_kbps * 1024ULL);
                if (target_ms > elapsed_ms) (void)syscall1(SYS_SLEEPMS, target_ms - elapsed_ms);
            }
        } while (off < g_src_files[i].size);
        close(fd);
    }

    if (base_dir[0]) {
        for (u32 i = 0; i < g_base_count; i++) {
            if (find_ent(g_src_files, g_src_count, g_base_files[i].rel) >= 0) continue;
            u32 plen = (u32)strlen(g_base_files[i].rel);
            memcpy(plain, g_base_files[i].rel, plen);
            yamsend_rec_hdr_t rh;
            memset(&rh, 0, sizeof(rh));
            rh.rec_type = REC_DELETE;
            rh.chunk_seq = seq;
            rh.path_len = plen;
            u8 nonce[12]; make_chunk_nonce(hdr.stream_id, seq, nonce);
            u8 aad[28];
            memcpy(aad, hdr.stream_id, 16);
            memcpy(aad + 16, &rh.rec_type, 4);
            memcpy(aad + 20, &rh.chunk_seq, 4);
            memcpy(aad + 24, &rh.data_len, 4);
            (void)mbedtls_chachapoly_encrypt_and_tag(&cp, plen, nonce, aad, sizeof(aad), plain, ct, rh.tag);
            (void)write_all(out_fd, &rh, sizeof(rh));
            (void)write_all(out_fd, ct, plen);
            sent_bytes += sizeof(rh) + plen;
            deleted_files++;
            seq++;
        }
    }

    /* Authenticated trailer */
    yamsend_rec_hdr_t tr;
    memset(&tr, 0, sizeof(tr));
    tr.rec_type = REC_TRAILER;
    tr.chunk_seq = seq;
    tr.data_len = 32;
    u8 tnonce[12]; make_chunk_nonce(hdr.stream_id, seq, tnonce);
    u8 taad[28];
    memcpy(taad, hdr.stream_id, 16);
    memcpy(taad + 16, &tr.rec_type, 4);
    memcpy(taad + 20, &tr.chunk_seq, 4);
    memcpy(taad + 24, &tr.data_len, 4);
    (void)mbedtls_chachapoly_encrypt_and_tag(&cp, 32, tnonce, taad, sizeof(taad), hdr.stream_digest, ct, tr.tag);
    (void)write_all(out_fd, &tr, sizeof(tr));
    (void)write_all(out_fd, ct, 32);
    sent_bytes += sizeof(tr) + 32;

    mbedtls_chachapoly_free(&cp);
    explicit_bzero(key, 32);
    close(out_fd);
    printf("YAMFS_SEND PASS records=%u files=%u skipped=%u deleted=%u bytes=%lu incremental=%u worm_days=%u\n",
           seq, sent_files, skipped_files, deleted_files, (unsigned long)sent_bytes,
           hdr.flags & 1u, hdr.worm_days);
    return 0;
}

static int recv_from_fd(int in_fd, const char *dst_dir, const char *key_file, int do_resume, int verify_only) {
    yamsend_hdr_t hdr;
    if (read_all(in_fd, &hdr, sizeof(hdr)) != 0 || memcmp(hdr.magic, YAMSEND_MAGIC, 8) != 0) {
        printf("YAMFS_RECV FAIL reason=bad_header\n");
        return 1;
    }
    u8 key[32];
    derive_stream_key(key_file, key);

    char ckpt_path[256];
    snprintf(ckpt_path, sizeof(ckpt_path), "%s/.yamfs_recv.ckpt", dst_dir);
    recv_ckpt_t ckpt;
    memset(&ckpt, 0, sizeof(ckpt));
    int has_ckpt = 0;
    if (do_resume) {
        int cfd = open(ckpt_path, O_RDONLY);
        if (cfd >= 0) {
            if (read(cfd, &ckpt, sizeof(ckpt)) == (isize)sizeof(ckpt) &&
                memcmp(ckpt.stream_id, hdr.stream_id, 16) == 0) {
                has_ckpt = 1;
            }
            close(cfd);
        }
    }

    if (!verify_only) {
        (void)syscall2(SYS_MKDIR, (u64)(uintptr_t)dst_dir, 0755);
    }

    mbedtls_chachapoly_context cp;
    mbedtls_chachapoly_init(&cp);
    (void)mbedtls_chachapoly_setkey(&cp, key);

    static u8 ct[128 + YAMSEND_CHUNK_MAX];
    static u8 plain[128 + YAMSEND_CHUNK_MAX];
    u32 applied = 0, skipped = 0, trailer_ok = 0;
    int rc = 0;

    for (;;) {
        yamsend_rec_hdr_t rh;
        if (read_all(in_fd, &rh, sizeof(rh)) != 0) {
            printf("YAMFS_RECV FAIL reason=truncated_stream applied=%u\n", applied);
            rc = 1;
            break;
        }
        usize total_len = (usize)rh.path_len + (usize)rh.data_len;
        if (total_len > sizeof(ct) || rh.path_len >= 128) {
            printf("YAMFS_RECV FAIL reason=bad_record_len\n");
            rc = 1;
            break;
        }
        if (total_len > 0 && read_all(in_fd, ct, total_len) != 0) {
            printf("YAMFS_RECV FAIL reason=truncated_payload applied=%u\n", applied);
            rc = 1;
            break;
        }
        u8 nonce[12]; make_chunk_nonce(hdr.stream_id, rh.chunk_seq, nonce);
        u8 aad[28];
        memcpy(aad, hdr.stream_id, 16);
        memcpy(aad + 16, &rh.rec_type, 4);
        memcpy(aad + 20, &rh.chunk_seq, 4);
        memcpy(aad + 24, &rh.data_len, 4);
        int ar = mbedtls_chachapoly_auth_decrypt(&cp, total_len, nonce, aad, sizeof(aad), rh.tag, ct, plain);
        if (ar != 0) {
            printf("YAMFS_RECV FAIL reason=aead_tamper_rejected seq=%u\n", rh.chunk_seq);
            rc = 1;
            break;
        }
        if (rh.rec_type == REC_TRAILER) {
            if (rh.data_len == 32 && memcmp(plain, hdr.stream_digest, 32) == 0) trailer_ok = 1;
            else { printf("YAMFS_RECV FAIL reason=digest_mismatch\n"); rc = 1; }
            break;
        }
        if (has_ckpt && rh.chunk_seq <= ckpt.last_seq) {
            skipped++;
            continue;
        }
        if (!verify_only) {
            char rel[128];
            memcpy(rel, plain, rh.path_len);
            rel[rh.path_len] = '\0';
            char full[256];
            snprintf(full, sizeof(full), "%s/%s", dst_dir, rel);
            if (rh.rec_type == REC_DELETE) {
                (void)syscall1(SYS_UNLINK, (u64)(uintptr_t)full);
            } else if (rh.rec_type == REC_FILE_DATA) {
                ensure_parent_dirs(full);
                int flags = (rh.offset == 0) ? (O_WRONLY | O_CREAT | O_TRUNC) : (O_WRONLY | O_CREAT);
                int fd = open(full, flags, 0644);
                if (fd < 0) { printf("YAMFS_RECV FAIL reason=open_dst\n"); rc = 1; break; }
                if (rh.offset > 0) (void)syscall3(SYS_LSEEK, (u64)fd, rh.offset, 0);
                if (rh.data_len > 0 && write_all(fd, plain + rh.path_len, rh.data_len) != 0) {
                    close(fd); printf("YAMFS_RECV FAIL reason=write_dst\n"); rc = 1; break;
                }
                close(fd);
                if (rh.offset + rh.data_len >= rh.total_size) {
                    u8 got_h[32]; u32 got_sz = 0;
                    if (hash_file_sha256(full, got_h, &got_sz) != 0 ||
                        got_sz != rh.total_size || memcmp(got_h, rh.file_sha256, 32) != 0) {
                        printf("YAMFS_RECV FAIL reason=file_checksum_mismatch path=%s\n", rel);
                        rc = 1;
                        break;
                    }
                }
            }
            memcpy(ckpt.stream_id, hdr.stream_id, 16);
            ckpt.last_seq = rh.chunk_seq;
            ckpt.applied = applied + 1;
            memcpy(ckpt.digest, hdr.stream_digest, 32);
            int cfd = open(ckpt_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
            if (cfd >= 0) { (void)write_all(cfd, &ckpt, sizeof(ckpt)); close(cfd); }
        }
        applied++;
    }

    mbedtls_chachapoly_free(&cp);
    explicit_bzero(key, 32);
    if (rc == 0 && trailer_ok) {
        if (!verify_only) (void)syscall1(SYS_UNLINK, (u64)(uintptr_t)ckpt_path);
        printf("YAMFS_RECV PASS applied=%u skipped=%u incremental=%u worm_days=%u verify_only=%d\n",
               applied, skipped, hdr.flags & 1u, hdr.worm_days, verify_only);
        return 0;
    }
    return 1;
}

static int cmd_recv(int argc, char **argv) {
    if (argc < 3) { printf("usage: yamfsctl recv <file> --dst <dir> [--key-file <kf>] [--resume] [--verify-only]\n"); return 2; }
    const char *in_file = argv[2];
    const char *dst_dir = flag_val(argc, argv, "--dst", "");
    const char *key_file = flag_val(argc, argv, "--key-file", "");
    int do_resume = has_flag(argc, argv, "--resume");
    int verify_only = has_flag(argc, argv, "--verify-only");
    if (!dst_dir[0]) { printf("YAMFS_RECV FAIL reason=missing_dst\n"); return 2; }
    int fd = open(in_file, O_RDONLY);
    if (fd < 0) { printf("YAMFS_RECV FAIL reason=open_in\n"); return 1; }
    int rc = recv_from_fd(fd, dst_dir, key_file, do_resume, verify_only);
    close(fd);
    return rc;
}

static int cmd_recv_tcp(int argc, char **argv) {
    if (argc < 3) { printf("usage: yamfsctl recv-tcp <port> --dst <dir> [--key-file <kf>]\n"); return 2; }
    int port = atoi(argv[2]);
    const char *dst_dir = flag_val(argc, argv, "--dst", "");
    const char *key_file = flag_val(argc, argv, "--key-file", "");
    if (port <= 0 || !dst_dir[0]) { printf("YAMFS_RECV FAIL reason=bad_args\n"); return 2; }
    int lfd = (int)syscall3(SYS_SOCKET, AF_INET_U, SOCK_STREAM_U, IPPROTO_TCP_U);
    if (lfd < 0) return 1;
    sockaddr_in_u_t sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET_U;
    sa.sin_port = u_htons((u16)port);
    sa.sin_addr = 0;
    if (syscall3(SYS_BIND, (u64)lfd, (u64)(uintptr_t)&sa, sizeof(sa)) != 0 ||
        syscall2(SYS_LISTEN, (u64)lfd, 2) != 0) {
        close(lfd);
        printf("YAMFS_RECV FAIL reason=bind_listen\n");
        return 1;
    }
    printf("YAMFS_RECV_READY port=%d\n", port);
    sockaddr_in_u_t cli; u32 clen = sizeof(cli);
    int cfd = (int)syscall3(SYS_ACCEPT, (u64)lfd, (u64)(uintptr_t)&cli, (u64)(uintptr_t)&clen);
    if (cfd < 0) { close(lfd); return 1; }
    int rc = recv_from_fd(cfd, dst_dir, key_file, 0, 0);
    close(cfd);
    close(lfd);
    return rc;
}

static void usage(void) {
    printf("usage: yamfsctl <snapshot|rollback|clone|info|scrub|fsck> <vol> [arg1] [arg2]\n"
           "       yamfsctl snap-worm <vol> <snap> <days>\n"
           "       yamfsctl quota-set <vol> <prefix> <limit_bytes> [reserve_bytes]\n"
           "       yamfsctl quota-get <vol> <prefix>\n"
           "       yamfsctl <pool-format|pool-mount> <mp> <mirror|raidz|raidz2|raidz3|raid10|auto> <d1> <d2> [...]\n"
           "       yamfsctl <pool-info|pool-scrub> [vol]\n"
           "       yamfsctl pool-offline <vol> <slot>\n"
           "       yamfsctl pool-rebuild <vol> <slot> <newdev>\n"
           "       yamfsctl pool-spare <vol> <spare_dev>\n"
           "       yamfsctl pool-corrupt-raw <vol> <slot> <raw_blk|auto>\n"
           "       yamfsctl fence-reserve <dev> <owner_key> [victim_key]\n"
           "       yamfsctl fence-check <dev> <caller_key>\n"
           "       yamfsctl send <src_dir> --out <file>|--target <ip:port> [--base <dir>] [--key-file <kf>] [--bw-limit-kbps <N>] [--worm-days <D>]\n"
           "       yamfsctl recv <file> --dst <dir> [--key-file <kf>] [--resume] [--verify-only]\n"
           "       yamfsctl recv-tcp <port> --dst <dir> [--key-file <kf>]\n");
}

static u32 parse_mode(const char *s) {
    if (strcmp(s, "mirror") == 0 || strcmp(s, "raid1") == 0) return YAMFS_POOL_MODE_MIRROR;
    if (strcmp(s, "raidz") == 0 || strcmp(s, "raid-z") == 0 || strcmp(s, "raidz1") == 0 || strcmp(s, "raid5") == 0)
        return YAMFS_POOL_MODE_RAIDZ;
    if (strcmp(s, "raidz2") == 0 || strcmp(s, "raid-z2") == 0 || strcmp(s, "raid6") == 0)
        return YAMFS_POOL_MODE_RAIDZ2;
    if (strcmp(s, "raidz3") == 0 || strcmp(s, "raid-z3") == 0)
        return YAMFS_POOL_MODE_RAIDZ3;
    if (strcmp(s, "raid10") == 0 || strcmp(s, "raid-10") == 0)
        return YAMFS_POOL_MODE_RAID10;
    return 0; /* auto / infer */
}

int main(int argc, char **argv) {
    if (argc < 2) { usage(); return 2; }
    if (strcmp(argv[1], "send") == 0) return cmd_send(argc, argv);
    if (strcmp(argv[1], "recv") == 0) return cmd_recv(argc, argv);
    if (strcmp(argv[1], "recv-tcp") == 0) return cmd_recv_tcp(argc, argv);

    yamfs_ctl_arg_t ctl;
    memset(&ctl, 0, sizeof(ctl));

    if (strcmp(argv[1], "fence-reserve") == 0 && argc >= 4) {
        strncpy(ctl.volume, argv[2], sizeof(ctl.volume) - 1);
        ctl.uarg1 = parse_u64(argv[3]);
        ctl.uarg2 = (argc >= 5) ? parse_u64(argv[4]) : 0ULL;
        i64 rc = syscall4(SYS_YAMFS_CTL, YAMFS_CTL_FENCE_RESERVE, (u64)(uintptr_t)&ctl, 0, 0);
        printf("yamfsctl fence-reserve dev=%s owner=0x%lx victim=0x%lx gen=%lu -> rc=%ld\n",
               ctl.volume, (unsigned long)ctl.uarg1, (unsigned long)ctl.uarg2,
               (unsigned long)ctl.gen, (long)rc);
        return rc == 0 ? 0 : 1;
    }
    if (strcmp(argv[1], "fence-check") == 0 && argc >= 4) {
        strncpy(ctl.volume, argv[2], sizeof(ctl.volume) - 1);
        ctl.uarg1 = parse_u64(argv[3]);
        ctl.uarg2 = 0xFFFFFFFFFFFFFFFFULL;
        i64 rc = syscall4(SYS_YAMFS_CTL, YAMFS_CTL_FENCE_RESERVE, (u64)(uintptr_t)&ctl, 0, 0);
        printf("yamfsctl fence-check dev=%s caller=0x%lx -> rc=%ld\n",
               ctl.volume, (unsigned long)ctl.uarg1, (long)rc);
        return rc == 0 ? 0 : 1;
    }

    if (strcmp(argv[1], "pool-info") == 0 || strcmp(argv[1], "pool-scrub") == 0) {
        bool scrub = (strcmp(argv[1], "pool-scrub") == 0);
        if (argc >= 3) strncpy(ctl.volume, argv[2], sizeof(ctl.volume) - 1);
        u32 op = scrub ? YAMFS_CTL_POOL_SCRUB : YAMFS_CTL_POOL_INFO;
        i64 rc = syscall4(SYS_YAMFS_CTL, op, (u64)(uintptr_t)&ctl, 0, 0);
        if (rc != 0) {
            printf("yamfsctl %s: rc=%ld\n", argv[1], (long)rc);
            return 1;
        }
        if (scrub) {
            printf("yamfs pool-scrub checked=%lu repaired=%lu errors=%lu\n",
                   (unsigned long)ctl.uarg1, (unsigned long)ctl.uarg2,
                   (unsigned long)ctl.pool_errors);
        } else {
            printf("yamfs pool mode=%u members=%u online=%u degraded=%lu repairs=%lu errors=%lu\n",
                   (unsigned)ctl.pool_mode, (unsigned)ctl.pool_members,
                   (unsigned)ctl.pool_online,
                   (unsigned long)ctl.pool_degraded_reads,
                   (unsigned long)ctl.pool_repairs,
                   (unsigned long)ctl.pool_errors);
            for (u32 i = 0; i < ctl.pool_members && i < YAMFS_CTL_POOL_MAX_DEVS; i++)
                printf("  member[%u]=%s\n", (unsigned)i, ctl.pool_dev[i]);
        }
        return 0;
    }

    if (strcmp(argv[1], "pool-format") == 0 || strcmp(argv[1], "pool-mount") == 0) {
        bool fmt = (strcmp(argv[1], "pool-format") == 0);
        if (argc < 6) { usage(); return 2; }
        strncpy(ctl.name, argv[2], sizeof(ctl.name) - 1);
        ctl.pool_mode = parse_mode(argv[3]);
        if (fmt && ctl.pool_mode == 0) {
            printf("yamfsctl: pool-format requires mirror/raidz/raidz2/raidz3/raid10\n");
            return 2;
        }
        u32 ndevs = (u32)(argc - 4);
        if (ndevs > 8u) ndevs = 8u;
        ctl.pool_members = ndevs;
        char ext_devs[4][32];
        memset(ext_devs, 0, sizeof(ext_devs));
        for (u32 i = 0; i < ndevs; i++) {
            if (i < YAMFS_CTL_POOL_MAX_DEVS)
                strncpy(ctl.pool_dev[i], argv[4 + i], sizeof(ctl.pool_dev[i]) - 1);
            else
                strncpy(ext_devs[i - YAMFS_CTL_POOL_MAX_DEVS], argv[4 + i], 31);
        }
        u32 op = fmt ? YAMFS_CTL_POOL_FORMAT : YAMFS_CTL_POOL_MOUNT;
        i64 rc = syscall4(SYS_YAMFS_CTL, op, (u64)(uintptr_t)&ctl,
                          ndevs > 4u ? (u64)(uintptr_t)ext_devs : 0ULL,
                          ndevs > 4u ? sizeof(ext_devs) : 0ULL);
        printf("yamfsctl %s %s mode=%s members=%u -> rc=%ld\n",
               argv[1], ctl.name, argv[3], (unsigned)ndevs, (long)rc);
        return rc == 0 ? 0 : 1;
    }

    if (strcmp(argv[1], "pool-offline") == 0) {
        if (argc < 4) { usage(); return 2; }
        strncpy(ctl.volume, argv[2], sizeof(ctl.volume) - 1);
        ctl.uarg1 = parse_u64(argv[3]);
        i64 rc = syscall4(SYS_YAMFS_CTL, YAMFS_CTL_POOL_OFFLINE, (u64)(uintptr_t)&ctl, 0, 0);
        printf("yamfsctl pool-offline slot=%lu -> rc=%ld\n",
               (unsigned long)ctl.uarg1, (long)rc);
        return rc == 0 ? 0 : 1;
    }

    if (strcmp(argv[1], "pool-rebuild") == 0) {
        if (argc < 5) { usage(); return 2; }
        strncpy(ctl.volume, argv[2], sizeof(ctl.volume) - 1);
        ctl.uarg1 = parse_u64(argv[3]);
        strncpy(ctl.pool_dev[0], argv[4], sizeof(ctl.pool_dev[0]) - 1);
        i64 rc = syscall4(SYS_YAMFS_CTL, YAMFS_CTL_POOL_REBUILD, (u64)(uintptr_t)&ctl, 0, 0);
        printf("yamfsctl pool-rebuild slot=%lu dev=%s -> rc=%ld\n",
               (unsigned long)ctl.uarg1, ctl.pool_dev[0], (long)rc);
        return rc == 0 ? 0 : 1;
    }

    if (strcmp(argv[1], "pool-spare") == 0) {
        if (argc < 4) { usage(); return 2; }
        strncpy(ctl.volume, argv[2], sizeof(ctl.volume) - 1);
        strncpy(ctl.pool_dev[0], argv[3], sizeof(ctl.pool_dev[0]) - 1);
        i64 rc = syscall4(SYS_YAMFS_CTL, YAMFS_CTL_POOL_SPARE, (u64)(uintptr_t)&ctl, 0, 0);
        printf("yamfsctl pool-spare vol=%s spare=%s -> rc=%ld\n",
               ctl.volume, ctl.pool_dev[0], (long)rc);
        return rc == 0 ? 0 : 1;
    }

    if (strcmp(argv[1], "pool-corrupt-raw") == 0) {
        if (argc < 5) { usage(); return 2; }
        strncpy(ctl.volume, argv[2], sizeof(ctl.volume) - 1);
        ctl.uarg1 = parse_u64(argv[3]);
        ctl.uarg2 = (strcmp(argv[4], "auto") == 0) ? 0xFFFFFFFFFFFFFFFFULL : parse_u64(argv[4]);
        i64 rc = syscall4(SYS_YAMFS_CTL, YAMFS_CTL_POOL_CORRUPT_RAW, (u64)(uintptr_t)&ctl, 0, 0);
        printf("yamfsctl pool-corrupt-raw vol=%s slot=%lu -> rc=%ld\n",
               ctl.volume, (unsigned long)ctl.uarg1, (long)rc);
        return rc == 0 ? 0 : 1;
    }

    if (argc < 3) { usage(); return 2; }
    strncpy(ctl.volume, argv[2], sizeof(ctl.volume) - 1);

    if (strcmp(argv[1], "quota-set") == 0 && argc >= 5) {
        strncpy(ctl.name, argv[3], sizeof(ctl.name) - 1);
        ctl.uarg1 = parse_u64(argv[4]);
        ctl.uarg2 = (argc >= 6) ? parse_u64(argv[5]) : 0ULL;
        i64 rc = syscall4(SYS_YAMFS_CTL, YAMFS_CTL_QUOTA_SET, (u64)(uintptr_t)&ctl, 0, 0);
        printf("yamfsctl quota-set vol=%s prefix=%s limit=%lu reserve=%lu -> rc=%ld\n",
               ctl.volume, ctl.name, (unsigned long)ctl.uarg1, (unsigned long)ctl.uarg2, (long)rc);
        return rc == 0 ? 0 : 1;
    }
    if (strcmp(argv[1], "quota-get") == 0 && argc >= 4) {
        strncpy(ctl.name, argv[3], sizeof(ctl.name) - 1);
        i64 rc = syscall4(SYS_YAMFS_CTL, YAMFS_CTL_QUOTA_GET, (u64)(uintptr_t)&ctl, 0, 0);
        printf("yamfsctl quota-get prefix=%s limit=%lu reserve=%lu used=%lu -> rc=%ld\n",
               ctl.name, (unsigned long)ctl.uarg1, (unsigned long)ctl.total_blocks,
               (unsigned long)ctl.uarg2, (long)rc);
        return rc == 0 ? 0 : 1;
    }
    if (strcmp(argv[1], "fsck") == 0) {
        i64 rc = syscall4(SYS_YAMFS_CTL, YAMFS_CTL_FSCK, (u64)(uintptr_t)&ctl, 0, 0);
        printf("yamfsctl fsck %s extents=%lu inodes=%lu errors=%lu -> rc=%ld\n",
               ctl.volume, (unsigned long)ctl.uarg1, (unsigned long)ctl.uarg2,
               (unsigned long)ctl.crc_errors, (long)rc);
        return rc == 0 ? 0 : 1;
    }
    if (strcmp(argv[1], "snap-worm") == 0 && argc >= 5) {
        strncpy(ctl.name, argv[3], sizeof(ctl.name) - 1);
        ctl.uarg1 = parse_u64(argv[4]);
        i64 rc = syscall4(SYS_YAMFS_CTL, YAMFS_CTL_SNAP_WORM, (u64)(uintptr_t)&ctl, 0, 0);
        printf("yamfsctl snap-worm %s days=%lu -> rc=%ld\n",
               ctl.name, (unsigned long)ctl.uarg1, (long)rc);
        return rc == 0 ? 0 : 1;
    }

    if (strcmp(argv[1], "info") == 0) {
        if (syscall4(SYS_YAMFS_CTL, YAMFS_CTL_INFO, (u64)(uintptr_t)&ctl, 0, 0) != 0) {
            printf("yamfsctl: info failed on %s\n", ctl.volume);
            return 1;
        }
        printf("yamfs vol=%s gen=%lu total=%lu free=%lu snaps=%u crc_err=%lu\n",
               ctl.volume, (unsigned long)ctl.gen, (unsigned long)ctl.total_blocks,
               (unsigned long)ctl.free_blocks, (unsigned)ctl.snap_count,
               (unsigned long)ctl.crc_errors);
        return 0;
    }
    if (strcmp(argv[1], "scrub") == 0) {
        i64 rc = syscall4(SYS_YAMFS_CTL, YAMFS_CTL_SCRUB, (u64)(uintptr_t)&ctl, 0, 0);
        printf("yamfsctl scrub %s checked=%lu errors=%lu -> rc=%ld\n",
               ctl.volume, (unsigned long)ctl.uarg1, (unsigned long)ctl.uarg2,
               (long)rc);
        return rc == 0 ? 0 : 1;
    }
    if (strcmp(argv[1], "snapshot") == 0 && argc >= 4) {
        strncpy(ctl.name, argv[3], sizeof(ctl.name) - 1);
        i64 rc = syscall4(SYS_YAMFS_CTL, YAMFS_CTL_SNAP_CREATE, (u64)(uintptr_t)&ctl, 0, 0);
        printf("yamfsctl snapshot %s -> rc=%ld\n", ctl.name, (long)rc);
        return rc == 0 ? 0 : 1;
    }
    if (strcmp(argv[1], "rollback") == 0 && argc >= 4) {
        strncpy(ctl.name, argv[3], sizeof(ctl.name) - 1);
        i64 rc = syscall4(SYS_YAMFS_CTL, YAMFS_CTL_SNAP_ROLLBACK, (u64)(uintptr_t)&ctl, 0, 0);
        printf("yamfsctl rollback %s -> rc=%ld\n", ctl.name, (long)rc);
        return rc == 0 ? 0 : 1;
    }
    if (strcmp(argv[1], "clone") == 0 && argc >= 5) {
        strncpy(ctl.name, argv[3], sizeof(ctl.name) - 1);
        strncpy(ctl.name2, argv[4], sizeof(ctl.name2) - 1);
        i64 rc = syscall4(SYS_YAMFS_CTL, YAMFS_CTL_SNAP_CLONE, (u64)(uintptr_t)&ctl, 0, 0);
        printf("yamfsctl clone %s -> %s rc=%ld\n", ctl.name, ctl.name2, (long)rc);
        return rc == 0 ? 0 : 1;
    }
    usage();
    return 2;
}

void _start(int argc, char **argv, char **envp) {
    (void)envp;
    exit(main(argc, argv));
}
