/* ============================================================================
 * YamKernel — Minimal QR Code encoder
 * Byte mode, ECC level L, versions 1..5, mask 0.
 * ============================================================================ */
#include "qr.h"
#include "string.h"
#include "kprintf.h"

typedef struct {
    int version;
    int size;
    int data_cw;
    int ec_cw;
    int capacity; /* byte-mode capacity */
} qr_spec_t;

static const qr_spec_t g_specs[] = {
    { 1, 21, 19, 7, 17 },
    { 2, 25, 34, 10, 32 },
    { 3, 29, 55, 15, 53 },
    { 4, 33, 80, 20, 78 },
    { 5, 37, 108, 26, 106 },
};

static u8 gf_mul(u8 a, u8 b) {
    u8 p = 0;
    for (int i = 0; i < 8; i++) {
        if (b & 1) p ^= a;
        u8 hi = (u8)(a & 0x80);
        a = (u8)(a << 1);
        if (hi) a ^= 0x1D;
        b >>= 1;
    }
    return p;
}

static u8 gf_pow2(int e) {
    u8 r = 1;
    for (int i = 0; i < e; i++) r = gf_mul(r, 2);
    return r;
}

/* Compute EC codewords for data[0..n-1] with generator degree ec. */
static void rs_ecc(const u8 *data, int n, int ec, u8 *ecc) {
    u8 gen[32];
    memset(gen, 0, sizeof(gen));
    gen[0] = 1;
    int deg = 0;
    for (int i = 0; i < ec; i++) {
        u8 r = gf_pow2(i);
        for (int j = deg + 1; j >= 0; j--) {
            u8 v = 0;
            if (j <= deg) v ^= gen[j];
            if (j >= 1) v ^= gf_mul(gen[j - 1], r);
            gen[j] = v;
        }
        deg++;
    }
    u8 rem[32];
    memset(rem, 0, sizeof(rem));
    for (int i = 0; i < n; i++) {
        u8 factor = (u8)(data[i] ^ rem[0]);
        for (int j = 0; j < ec - 1; j++) rem[j] = rem[j + 1];
        rem[ec - 1] = 0;
        for (int j = 0; j < ec; j++) rem[j] ^= gf_mul(gen[j + 1], factor);
    }
    for (int j = 0; j < ec; j++) ecc[j] = rem[j];
}

static void set_func(qr_code_t *q, int x, int y, u8 dark) {
    if (x < 0 || y < 0 || x >= q->size || y >= q->size) return;
    q->m[y][x] = dark ? 1 : 0;
}

static void draw_finder(qr_code_t *q, int cx, int cy) {
    for (int dy = -4; dy <= 4; dy++) {
        for (int dx = -4; dx <= 4; dx++) {
            int x = cx + dx, y = cy + dy;
            if (x < 0 || y < 0 || x >= q->size || y >= q->size) continue;
            int ax = dx < 0 ? -dx : dx;
            int ay = dy < 0 ? -dy : dy;
            int d = ax > ay ? ax : ay;
            /* d<=1 or d==3 -> dark; d==2 or d==4 (separator) -> light */
            u8 dark = (d <= 1 || d == 3) ? 1 : 0;
            set_func(q, x, y, dark);
        }
    }
}

static void draw_alignment(qr_code_t *q, int cx, int cy) {
    for (int dy = -2; dy <= 2; dy++) {
        for (int dx = -2; dx <= 2; dx++) {
            int ax = dx < 0 ? -dx : dx;
            int ay = dy < 0 ? -dy : dy;
            int d = ax > ay ? ax : ay;
            set_func(q, cx + dx, cy + dy, d != 1 ? 1 : 0);
        }
    }
}

static u32 format_bits_l_mask0(void) {
    /* ECC L format bits = 01; mask 0 -> data = 01000b */
    u32 data = (1u << 3) | 0u;
    u32 rem = data;
    for (int i = 0; i < 10; i++) {
        rem = (rem << 1) ^ ((rem >> 9) * 0x537u);
    }
    return ((data << 10) | (rem & 0x3FFu)) ^ 0x5412u;
}

bool qr_encode(const char *text, qr_code_t *out) {
    if (!text || !out) return false;
    int len = (int)strlen(text);
    if (len <= 0) return false;

    const qr_spec_t *sp = NULL;
    for (usize i = 0; i < sizeof(g_specs) / sizeof(g_specs[0]); i++) {
        if (len <= g_specs[i].capacity) { sp = &g_specs[i]; break; }
    }
    if (!sp) return false;

    u8 cw[160];
    memset(cw, 0, sizeof(cw));
    int bitpos = 0;
    #define PUTBIT(bit) do { \
        if ((bit) & 1) cw[bitpos >> 3] |= (u8)(1u << (7 - (bitpos & 7))); \
        bitpos++; \
    } while (0)
    #define PUTBITS(val, n) do { \
        for (int _b = (n) - 1; _b >= 0; _b--) PUTBIT(((val) >> _b) & 1); \
    } while (0)

    PUTBITS(4, 4);          /* byte mode */
    PUTBITS(len, 8);        /* char count (versions 1-9) */
    for (int i = 0; i < len; i++) PUTBITS((u8)text[i], 8);
    int capbits = sp->data_cw * 8;
    int term = capbits - bitpos;
    if (term > 4) term = 4;
    for (int i = 0; i < term; i++) PUTBIT(0);
    while ((bitpos & 7) != 0) PUTBIT(0);
    int bytepos = bitpos >> 3;
    u8 pad = 0xEC;
    while (bytepos < sp->data_cw) {
        cw[bytepos++] = pad;
        pad = (pad == 0xEC) ? 0x11 : 0xEC;
    }
    #undef PUTBIT
    #undef PUTBITS

    u8 ecc[32];
    rs_ecc(cw, sp->data_cw, sp->ec_cw, ecc);
    for (int i = 0; i < sp->ec_cw; i++) cw[sp->data_cw + i] = ecc[i];
    int total_cw = sp->data_cw + sp->ec_cw;

    int n = sp->size;
    memset(out, 0, sizeof(*out));
    out->size = n;
    u8 reserved[QR_MAX_SIZE][QR_MAX_SIZE];
    memset(reserved, 0, sizeof(reserved));

    /* Finder + separator: 8x8 blocks at three corners. */
    for (int dy = 0; dy < 8; dy++) {
        for (int dx = 0; dx < 8; dx++) {
            reserved[dy][dx] = 1;
            reserved[dy][n - 1 - dx] = 1;
            reserved[n - 1 - dy][dx] = 1;
        }
    }
    draw_finder(out, 3, 3);
    draw_finder(out, n - 4, 3);
    draw_finder(out, 3, n - 4);

    /* Timing patterns (row 6 and column 6). */
    for (int i = 8; i < n - 8; i++) {
        set_func(out, i, 6, (i & 1) == 0);
        set_func(out, 6, i, (i & 1) == 0);
        reserved[6][i] = 1;
        reserved[i][6] = 1;
    }

    /* Alignment pattern (versions 2..5, bottom-right only). */
    if (sp->version >= 2) {
        int c = n - 7;
        draw_alignment(out, c, c);
        for (int dy = -2; dy <= 2; dy++)
            for (int dx = -2; dx <= 2; dx++)
                reserved[c + dy][c + dx] = 1;
    }

    /* Format information areas + dark module. */
    for (int i = 0; i <= 8; i++) {
        if (i != 6) { reserved[8][i] = 1; reserved[i][8] = 1; }
    }
    for (int i = 0; i < 8; i++) {
        reserved[8][n - 1 - i] = 1;
        reserved[n - 1 - i][8] = 1;
    }
    reserved[n - 8][8] = 1; /* dark module */

    /* Place data bits (zigzag from bottom-right), applying mask 0. */
    int bitidx = 0;
    int total_bits = total_cw * 8;
    int upward = 1;
    for (int col = n - 1; col > 0; col -= 2) {
        if (col == 6) col--; /* skip vertical timing column */
        for (int step = 0; step < n; step++) {
            int y = upward ? (n - 1 - step) : step;
            for (int k = 0; k < 2; k++) {
                int x = col - k;
                if (reserved[y][x]) continue;
                u8 bit = 0;
                if (bitidx < total_bits) {
                    bit = (u8)((cw[bitidx >> 3] >> (7 - (bitidx & 7))) & 1);
                    bitidx++;
                }
                if (((x + y) & 1) == 0) bit ^= 1; /* mask 0 */
                out->m[y][x] = bit;
            }
        }
        upward = !upward;
    }

    /* Format info (two copies) + dark module. */
    u32 fmt = format_bits_l_mask0();
    #define FBIT(i) ((u8)((fmt >> (i)) & 1))
    for (int i = 0; i <= 5; i++) set_func(out, 8, i, FBIT(i));
    set_func(out, 8, 7, FBIT(6));
    set_func(out, 8, 8, FBIT(7));
    set_func(out, 7, 8, FBIT(8));
    for (int i = 9; i < 15; i++) set_func(out, 14 - i, 8, FBIT(i));
    for (int i = 0; i < 8; i++) set_func(out, n - 1 - i, 8, FBIT(i));
    for (int i = 8; i < 15; i++) set_func(out, 8, n - 15 + i, FBIT(i));
    set_func(out, 8, n - 8, 1);
    #undef FBIT
    return true;
}

/* Expected 21x21 matrix for "YamOS" (version 1, ECC L, mask 0). Generated
 * from the ISO/IEC 18004 reference algorithm; guards against placement and
 * Reed-Solomon regressions in the kernel build. */
static const char *const g_known_rows[21] = {
    "111111100101101111111",
    "100000100111001000001",
    "101110101101101011101",
    "101110100101001011101",
    "101110100010101011101",
    "100000100000101000001",
    "111111101010101111111",
    "000000001101100000000",
    "111011111111011000100",
    "010010011110001001011",
    "011011110110100011111",
    "000000001010001000000",
    "101111111100101010000",
    "000000001001010100100",
    "111111101001011101111",
    "100000101101110110000",
    "101110101101011100111",
    "101110100000001100110",
    "101110101100100011001",
    "100000101000001010010",
    "111111101000101011111",
};

void qr_selftest(void) {
    qr_code_t q;
    bool ok = qr_encode("YamOS", &q);
    if (ok && q.size == 21) {
        for (int y = 0; y < 21 && ok; y++) {
            for (int x = 0; x < 21; x++) {
                u8 want = (u8)(g_known_rows[y][x] == '1' ? 1 : 0);
                if (q.m[y][x] != want) { ok = false; break; }
            }
        }
    } else {
        ok = false;
    }
    /* Capacity / bounds checks (including Version 5-L otpauth:// URIs). */
    qr_code_t big;
    char url[120];
    const char *u = "https://192.168.100.200/admin";
    memset(url, 0, sizeof(url));
    strncpy(url, u, sizeof(url) - 1);
    if (!qr_encode(url, &big) || big.size < 25) ok = false;
    const char *otp4 = "otpauth://totp/YamOS:root?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=YamOS";
    if (!qr_encode(otp4, &big) || big.size != 33) ok = false; /* 78 bytes -> Version 4-L */
    const char *otp5 = "otpauth://totp/YamOS:administrator?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=YamOS";
    if (!qr_encode(otp5, &big) || big.size != 37) ok = false; /* 87 bytes -> Version 5-L */
    memset(url, 'a', sizeof(url));
    url[107] = 0;
    if (qr_encode(url, &big)) ok = false; /* 107 bytes > version 5 capacity */
    if (qr_encode("", &big)) ok = false;

    kprintf_color(ok ? 0xFF00FF88 : 0xFFFF3333,
                  "[QR] encoder self-test: %s\n", ok ? "PASS" : "[ FAIL ]");
}
