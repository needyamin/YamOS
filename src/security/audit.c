/* ============================================================================
 * YamKernel — Tamper-Evident SHA-256 Hash-Chained Audit Log (/var/log/audit.yamlog)
 * ============================================================================ */
#include "audit.h"
#include "../cpu/tsc.h"
#include "../drivers/timer/hpet.h"
#include "../fs/vfs.h"
#include "../lib/kprintf.h"
#include "../lib/spinlock.h"
#include "../lib/string.h"
#include "../sched/sched.h"
#include "../cpu/percpu.h"
#include "../crypto/ed25519.h"

#define AUDIT_LINE_MAX   384
#define AUDIT_PEND_CAP   1024
#define AUDIT_LEAF_CAP   128

static spinlock_t g_audit_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_AUDIT, "audit");
static volatile u32 g_audit_flush_busy = 0;
static u64  g_audit_seq = 0;
static u64  g_audit_cp_start_seq = 1;
static char g_audit_tip[65];
static char g_audit_pend[AUDIT_PEND_CAP][AUDIT_LINE_MAX];
static u32  g_audit_pend_head = 0;
static u32  g_audit_pend_count = 0;
static bool g_audit_init_done = false;
static bool g_audit_worm_sealed = false;
static u32  g_audit_bp_policy = AUDIT_BP_FLUSH;
static u64  g_audit_hwm_hits = 0;
static u64  g_audit_bp_flushes = 0;
static u64  g_audit_dropped = 0;
static u8   g_audit_leaves[AUDIT_LEAF_CAP][32];
static u32  g_audit_leaf_count = 0;
static yam_audit_checkpoint_t g_audit_cps[AUDIT_MAX_CHECKPOINTS];
static u32  g_audit_cp_count = 0;
static u8   g_audit_sign_seed[32];
static u8   g_audit_sign_pub[32];

static void audit_hex_lower(const u8 bin[32], char out[65]) {
    static const char xd[] = "0123456789abcdef";
    for (u32 i = 0; i < 32; i++) {
        out[i * 2] = xd[(bin[i] >> 4) & 0xF];
        out[i * 2 + 1] = xd[bin[i] & 0xF];
    }
    out[64] = 0;
}

static void audit_sanitize(const char *src, char *dst, usize cap) {
    if (!dst || cap == 0) return;
    if (!src) { dst[0] = 0; return; }
    usize i = 0;
    for (; i + 1 < cap && src[i]; i++) {
        char c = src[i];
        if (c == '|' || c == '\n' || c == '\r') c = '_';
        else if ((unsigned char)c < 0x20 || (unsigned char)c > 0x7E) c = '?';
        dst[i] = c;
    }
    dst[i] = 0;
}

static void audit_compute_hash(const char prev[65], u64 seq, u64 ts,
                               const char *cat, u64 pid, u32 uid,
                               const char *msg, char out_hex[65]) {
    char payload[512];
    int n = ksnprintf(payload, sizeof(payload), "%s|%lu|%lu|%s|%lu|%u|%s",
                      prev, seq, ts, cat, pid, uid, msg);
    if (n < 0) n = 0;
    if ((usize)n >= sizeof(payload)) n = (int)sizeof(payload) - 1;
    u8 digest[32];
    yam_sha256(payload, (usize)n, digest);
    audit_hex_lower(digest, out_hex);
}

void audit_init(void) {
    u64 fl = spin_lock_irqsave(&g_audit_lock);
    for (u32 i = 0; i < 64; i++) g_audit_tip[i] = '0';
    g_audit_tip[64] = 0;
    g_audit_seq = 0;
    g_audit_pend_head = 0;
    g_audit_pend_count = 0;
    g_audit_cp_start_seq = 1;
    g_audit_leaf_count = 0;
    g_audit_cp_count = 0;
    g_audit_worm_sealed = false;
    g_audit_bp_policy = AUDIT_BP_FLUSH;
    g_audit_hwm_hits = 0;
    g_audit_bp_flushes = 0;
    g_audit_dropped = 0;
    for (u32 i = 0; i < 32; i++) g_audit_sign_seed[i] = (u8)(0xA7u ^ (i * 19u + 3u));
    ed25519_pubkey(g_audit_sign_seed, g_audit_sign_pub);
    g_audit_init_done = true;
    spin_unlock_irqrestore(&g_audit_lock, fl);

    audit_log("BOOT", 0, 0, "YamKernel Phase 8 audit chain initialized");
}

void audit_log(const char *cat, u64 pid, u32 uid, const char *msg) {
    if (!g_audit_init_done) return;
    char scat[32];
    char smsg[160];
    audit_sanitize(cat ? cat : "GEN", scat, sizeof(scat));
    audit_sanitize(msg ? msg : "", smsg, sizeof(smsg));

    u64 ts = clock_monotonic_ns();
    u64 fl = spin_lock_irqsave(&g_audit_lock);
    u64 seq = ++g_audit_seq;
    char next_hash[65];
    audit_compute_hash(g_audit_tip, seq, ts, scat, pid, uid, smsg, next_hash);

    char line[AUDIT_LINE_MAX];
    int n = ksnprintf(line, sizeof(line),
                      "seq=%lu|ts=%lu|prev=%s|cat=%s|pid=%lu|uid=%u|msg=%s|hash=%s\n",
                      seq, ts, g_audit_tip, scat, pid, uid, smsg, next_hash);
    memcpy(g_audit_tip, next_hash, 65);

    if (n > 0) {
        if ((usize)n >= AUDIT_LINE_MAX) {
            line[AUDIT_LINE_MAX - 2] = '\n';
            line[AUDIT_LINE_MAX - 1] = 0;
        }
        /* Record leaf digest for Merkle checkpointing */
        u8 leaf[32];
        yam_sha256(next_hash, 64, leaf);
        if (g_audit_leaf_count < AUDIT_LEAF_CAP) {
            memcpy(g_audit_leaves[g_audit_leaf_count++], leaf, 32);
        }
        if (g_audit_pend_count >= (AUDIT_PEND_CAP * 3u) / 4u) {
            g_audit_hwm_hits++;
        }
        u32 slot = (g_audit_pend_head + g_audit_pend_count) % AUDIT_PEND_CAP;
        if (g_audit_pend_count == AUDIT_PEND_CAP) {
            if (g_audit_bp_policy == AUDIT_BP_DROP) {
                g_audit_dropped++;
                spin_unlock_irqrestore(&g_audit_lock, fl);
                return;
            }
            g_audit_pend_head = (g_audit_pend_head + 1) % AUDIT_PEND_CAP;
            g_audit_bp_flushes++;
        } else {
            g_audit_pend_count++;
        }
        memcpy(g_audit_pend[slot], line, AUDIT_LINE_MAX);
    }
    spin_unlock_irqrestore(&g_audit_lock, fl);
}

int audit_flush(void) {
    if (!g_audit_init_done) return 0;

    while (__atomic_exchange_n(&g_audit_flush_busy, 1u, __ATOMIC_ACQUIRE) != 0u) {
        sched_yield();
    }

    static char batch[8192];
    static bool first_boot_flush = true;
    int total_drained = 0;
    int rc = 0;

    for (;;) {
        usize bpos = 0;
        int drained = 0;

        u64 fl = spin_lock_irqsave(&g_audit_lock);
        while (g_audit_pend_count > 0) {
            const char *ln = g_audit_pend[g_audit_pend_head];
            usize l = strlen(ln);
            if (bpos + l >= sizeof(batch)) break;
            memcpy(batch + bpos, ln, l);
            bpos += l;
            g_audit_pend_head = (g_audit_pend_head + 1) % AUDIT_PEND_CAP;
            g_audit_pend_count--;
            drained++;
        }
        spin_unlock_irqrestore(&g_audit_lock, fl);

        if (bpos == 0) break;

        /* Must run with kernel audit_bypass so Ring-0 audit_flush succeeds even if
         * triggered synchronously from a Ring-3 syscall while tasks remain denied. */
        percpu_preempt_inc();
        this_cpu()->audit_bypass = 1;
        sys_mkdir("/var", 0755);
        sys_mkdir("/var/log", 0755);
        u32 open_flags = 0x0001u | 0x0040u | (first_boot_flush ? 0x0200u /* O_TRUNC */ : 0x0400u /* O_APPEND */);
        int fd = sys_open(AUDIT_LOG_PATH, open_flags);
        isize wr = (fd >= 0) ? sys_write(fd, batch, bpos) : -1;
        if (fd >= 0) {
            sys_close(fd);
            first_boot_flush = false;
        }
        this_cpu()->audit_bypass = 0;
        percpu_preempt_dec();

        if (wr != (isize)bpos) {
            rc = -1;
            break;
        }
        total_drained += drained;
    }

    __atomic_store_n(&g_audit_flush_busy, 0u, __ATOMIC_RELEASE);
    return (rc < 0) ? -1 : total_drained;
}

u64 audit_entry_count(void) {
    u64 fl = spin_lock_irqsave(&g_audit_lock);
    u64 s = g_audit_seq;
    spin_unlock_irqrestore(&g_audit_lock, fl);
    return s;
}

void audit_get_tip_hash(char out_hex[65]) {
    u64 fl = spin_lock_irqsave(&g_audit_lock);
    memcpy(out_hex, g_audit_tip, 65);
    spin_unlock_irqrestore(&g_audit_lock, fl);
}

static bool parse_u64_dec(const char *s, u64 *out) {
    if (!s || !*s) return false;
    u64 v = 0;
    for (; *s; s++) {
        if (*s < '0' || *s > '9') return false;
        v = v * 10ULL + (u64)(*s - '0');
    }
    *out = v;
    return true;
}

static bool verify_audit_line(char *line, char expected_prev[65], u64 expected_seq, u64 *bad_seq) {
    /* Fields: seq=..|ts=..|prev=..|cat=..|pid=..|uid=..|msg=..|hash=.. */
    char *parts[8] = {0};
    int np = 0;
    char *p = line;
    parts[np++] = p;
    while (*p && np < 8) {
        if (*p == '|') {
            *p++ = 0;
            parts[np++] = p;
        } else {
            p++;
        }
    }
    if (np != 8) {
        if (bad_seq) *bad_seq = expected_seq;
        return false;
    }
    if (strncmp(parts[0], "seq=", 4) != 0 || strncmp(parts[1], "ts=", 3) != 0 ||
        strncmp(parts[2], "prev=", 5) != 0 || strncmp(parts[3], "cat=", 4) != 0 ||
        strncmp(parts[4], "pid=", 4) != 0 || strncmp(parts[5], "uid=", 4) != 0 ||
        strncmp(parts[6], "msg=", 4) != 0 || strncmp(parts[7], "hash=", 5) != 0) {
        if (bad_seq) *bad_seq = expected_seq;
        return false;
    }

    u64 seq = 0, ts = 0, pid = 0, uid64 = 0;
    if (!parse_u64_dec(parts[0] + 4, &seq) || !parse_u64_dec(parts[1] + 3, &ts) ||
        !parse_u64_dec(parts[4] + 4, &pid) || !parse_u64_dec(parts[5] + 4, &uid64)) {
        if (bad_seq) *bad_seq = expected_seq;
        return false;
    }
    const char *prev = parts[2] + 5;
    const char *cat  = parts[3] + 4;
    const char *msg  = parts[6] + 4;
    const char *hash = parts[7] + 5;

    if (seq != expected_seq || strcmp(prev, expected_prev) != 0 || strlen(hash) != 64) {
        if (bad_seq) *bad_seq = seq ? seq : expected_seq;
        return false;
    }

    char calc[65];
    audit_compute_hash(prev, seq, ts, cat, pid, (u32)uid64, msg, calc);
    if (strcmp(calc, hash) != 0) {
        if (bad_seq) *bad_seq = seq;
        return false;
    }
    memcpy(expected_prev, calc, 65);
    return true;
}

bool audit_verify_file(const char *path, u64 *entries_ok, u64 *bad_seq) {
    if (entries_ok) *entries_ok = 0;
    if (bad_seq) *bad_seq = 0;
    int fd = sys_open(path ? path : AUDIT_LOG_PATH, 0);
    if (fd < 0) return false;

    char expected_prev[65];
    for (u32 i = 0; i < 64; i++) expected_prev[i] = '0';
    expected_prev[64] = 0;

    char rbuf[512];
    char line[AUDIT_LINE_MAX];
    usize lpos = 0;
    u64 seq = 1;
    bool ok = true;

    for (;;) {
        isize n = sys_read(fd, rbuf, sizeof(rbuf));
        if (n <= 0) break;
        for (isize i = 0; i < n; i++) {
            char c = rbuf[i];
            if (c == '\n') {
                if (lpos > 0) {
                    line[lpos] = 0;
                    if (!verify_audit_line(line, expected_prev, seq, bad_seq)) {
                        ok = false;
                        break;
                    }
                    seq++;
                    lpos = 0;
                }
            } else if (lpos + 1 < sizeof(line)) {
                line[lpos++] = c;
            } else {
                if (bad_seq) *bad_seq = seq;
                ok = false;
                break;
            }
        }
        if (!ok) break;
    }
    if (ok && lpos > 0) {
        line[lpos] = 0;
        if (!verify_audit_line(line, expected_prev, seq, bad_seq)) {
            ok = false;
        } else {
            seq++;
        }
    }
    sys_close(fd);
    if (!ok) return false;
    if (entries_ok) *entries_ok = seq - 1;
    return true;
}

void audit_self_test(void) {
    char prev[65];
    for (u32 i = 0; i < 64; i++) prev[i] = '0';
    prev[64] = 0;

    char h1[65], h2[65];
    audit_compute_hash(prev, 1, 1000ULL, "TEST", 1, 0, "hello", h1);
    audit_compute_hash(h1, 2, 2000ULL, "TEST", 1, 0, "world", h2);

    char line1[AUDIT_LINE_MAX], line2[AUDIT_LINE_MAX];
    ksnprintf(line1, sizeof(line1),
              "seq=1|ts=1000|prev=%s|cat=TEST|pid=1|uid=0|msg=hello|hash=%s", prev, h1);
    ksnprintf(line2, sizeof(line2),
              "seq=2|ts=2000|prev=%s|cat=TEST|pid=1|uid=0|msg=world|hash=%s", h1, h2);

    char exp[65];
    memcpy(exp, prev, 65);
    u64 bad = 0;
    bool ok1 = verify_audit_line(line1, exp, 1, &bad);
    bool ok2 = verify_audit_line(line2, exp, 2, &bad);

    /* Tamper 1 byte in message and ensure chain rejects it */
    char tampered[AUDIT_LINE_MAX];
    ksnprintf(tampered, sizeof(tampered),
              "seq=2|ts=2000|prev=%s|cat=TEST|pid=1|uid=0|msg=worle|hash=%s", h1, h2);
    char exp2[65];
    memcpy(exp2, h1, 65);
    u64 tamper_seq = 0;
    bool ok_tamper = verify_audit_line(tampered, exp2, 2, &tamper_seq);

    if (!ok1 || !ok2 || ok_tamper || tamper_seq != 2) {
        extern void kpanic(const char *msg);
        kpanic("[AUDIT] Hash-chain self-test failed");
    }
    yam_audit_checkpoint_t cp;
    if (audit_emit_checkpoint(&cp) != 0) {
        extern void kpanic(const char *msg);
        kpanic("[AUDIT] Merkle checkpoint emit failed");
    }
    u8 sig_msg[8 + 8 + 8 + 32];
    memcpy(sig_msg, &cp.start_seq, 8);
    memcpy(sig_msg + 8, &cp.end_seq, 8);
    memcpy(sig_msg + 16, &cp.ts_ns, 8);
    memcpy(sig_msg + 24, cp.merkle_root, 32);
    if (!ed25519_verify(sig_msg, sizeof(sig_msg), cp.ed25519_sig, cp.pubkey)) {
        extern void kpanic(const char *msg);
        kpanic("[AUDIT] Merkle checkpoint signature verify failed");
    }
    kprintf_color(0xFF00FF88,
                  "[AUDIT] SHA-256 hash-chain + signed Merkle checkpoint self-test: PASS (tamper caught at seq=2, checkpoints=%u)\n",
                  audit_checkpoint_count());
}

void audit_worm_seal(void) {
    __atomic_store_n(&g_audit_worm_sealed, true, __ATOMIC_RELEASE);
}

bool audit_is_worm_sealed(void) {
    return __atomic_load_n(&g_audit_worm_sealed, __ATOMIC_ACQUIRE);
}

void audit_set_backpressure_policy(u32 policy) {
    if (policy <= AUDIT_BP_DROP) {
        __atomic_store_n(&g_audit_bp_policy, policy, __ATOMIC_RELEASE);
    }
}

static void audit_merkle_root_locked(u8 out_root[32]) {
    if (g_audit_leaf_count == 0) {
        yam_sha256(g_audit_tip, 64, out_root);
        return;
    }
    u8 cur[AUDIT_LEAF_CAP][32];
    u32 n = g_audit_leaf_count;
    memcpy(cur, g_audit_leaves, (usize)n * 32u);
    while (n > 1u) {
        u32 next_n = 0;
        for (u32 i = 0; i < n; i += 2u) {
            u8 pair[64];
            memcpy(pair, cur[i], 32);
            memcpy(pair + 32, (i + 1u < n) ? cur[i + 1u] : cur[i], 32);
            yam_sha256(pair, 64, cur[next_n++]);
        }
        n = next_n;
    }
    memcpy(out_root, cur[0], 32);
}

int audit_emit_checkpoint(yam_audit_checkpoint_t *out) {
    if (!g_audit_init_done) return -1;
    yam_audit_checkpoint_t cp;
    memset(&cp, 0, sizeof(cp));
    u64 ts = clock_monotonic_ns();
    u64 fl = spin_lock_irqsave(&g_audit_lock);
    cp.start_seq = g_audit_cp_start_seq;
    cp.end_seq = g_audit_seq;
    cp.ts_ns = ts;
    audit_merkle_root_locked(cp.merkle_root);
    g_audit_cp_start_seq = g_audit_seq + 1u;
    g_audit_leaf_count = 0;
    spin_unlock_irqrestore(&g_audit_lock, fl);

    /* Simulated RFC 3161 TST hash binding merkle_root || ts_ns */
    u8 tst_in[40];
    memcpy(tst_in, cp.merkle_root, 32);
    memcpy(tst_in + 32, &cp.ts_ns, 8);
    yam_sha256(tst_in, sizeof(tst_in), cp.rfc3161_hash);

    u8 sig_msg[8 + 8 + 8 + 32];
    memcpy(sig_msg, &cp.start_seq, 8);
    memcpy(sig_msg + 8, &cp.end_seq, 8);
    memcpy(sig_msg + 16, &cp.ts_ns, 8);
    memcpy(sig_msg + 24, cp.merkle_root, 32);
    ed25519_sign(g_audit_sign_seed, sig_msg, sizeof(sig_msg), cp.ed25519_sig);
    memcpy(cp.pubkey, g_audit_sign_pub, 32);
    cp.key_id = 0x41554431u; /* "AUD1" */

    fl = spin_lock_irqsave(&g_audit_lock);
    u32 idx = g_audit_cp_count % AUDIT_MAX_CHECKPOINTS;
    g_audit_cps[idx] = cp;
    g_audit_cp_count++;
    spin_unlock_irqrestore(&g_audit_lock, fl);

    if (out) *out = cp;
    return 0;
}

u32 audit_checkpoint_count(void) {
    u64 fl = spin_lock_irqsave(&g_audit_lock);
    u32 c = g_audit_cp_count;
    spin_unlock_irqrestore(&g_audit_lock, fl);
    return c;
}

bool audit_checkpoint_get(u32 index, yam_audit_checkpoint_t *out) {
    if (!out) return false;
    u64 fl = spin_lock_irqsave(&g_audit_lock);
    if (index >= g_audit_cp_count || index >= AUDIT_MAX_CHECKPOINTS) {
        spin_unlock_irqrestore(&g_audit_lock, fl);
        return false;
    }
    *out = g_audit_cps[index];
    spin_unlock_irqrestore(&g_audit_lock, fl);
    return true;
}

usize audit_format_merkle_proc(char *buf, usize cap) {
    if (!buf || cap == 0) return 0;
    u64 fl = spin_lock_irqsave(&g_audit_lock);
    u64 seq = g_audit_seq;
    u32 cps = g_audit_cp_count;
    u64 hwm = g_audit_hwm_hits;
    u64 bpf = g_audit_bp_flushes;
    u64 drp = g_audit_dropped;
    u32 bp = g_audit_bp_policy;
    char root_hex[65];
    memset(root_hex, '0', 64);
    root_hex[64] = '\0';
    if (cps > 0) {
        audit_hex_lower(g_audit_cps[(cps - 1u) % AUDIT_MAX_CHECKPOINTS].merkle_root, root_hex);
    }
    spin_unlock_irqrestore(&g_audit_lock, fl);
    int n = ksnprintf(buf, cap,
                      "worm_sealed=%u seq=%lu checkpoints=%u bp_policy=%u hwm_hits=%lu bp_flushes=%lu dropped=%lu latest_merkle=%s\n",
                      audit_is_worm_sealed() ? 1u : 0u,
                      (unsigned long)seq, cps, bp,
                      (unsigned long)hwm, (unsigned long)bpf, (unsigned long)drp, root_hex);
    if (n < 0) return 0;
    return ((usize)n >= cap) ? (cap - 1) : (usize)n;
}
