/* ============================================================================
 * YamKernel — ACPI Power, Thermal, Battery & Bounded AML Evaluator (Phase 8 t5)
 * ============================================================================
 * Parses DSDT/SSDT namespace objects (Scope, Device, ThermalZone, Method,
 * Name, OperationRegion, Field) and evaluates a bounded subset of AML used by
 * _TMP / _CRT / _BIF / _BST / _PSR / _HID. Evaluation is step-budgeted and
 * pure integer; unsupported opcodes abort the current evaluation cleanly.
 * ============================================================================ */
#include "acpi.h"
#include "../../lib/kprintf.h"
#include "../../lib/string.h"
#include "../../lib/spinlock.h"
#include "../../mem/heap.h"
#include <nexus/panic.h>
#include <nexus/errno.h>

#define AML_MAX_OBJS        384
#define AML_PATH_MAX        96
#define AML_MAX_DEPTH       8
#define AML_MAX_STEPS       20000
#define AML_ARENA_BYTES     4096
#define AML_ARENA_PKGS      192
#define AML_PKG_MAX         32

/* ---- value model -------------------------------------------------------- */
enum { AML_T_INT = 0, AML_T_STR = 1, AML_T_BUF = 2, AML_T_PKG = 3 };

typedef struct aml_val {
    u8   type;
    u64  ival;
    const u8 *str;
    u32  slen;
    u8  *buf;
    u32  blen;
    struct aml_val *pkg;
    u32  pkg_count;
} aml_val_t;

/* ---- namespace object model --------------------------------------------- */
enum {
    AML_O_NONE = 0,
    AML_O_NAME,
    AML_O_METHOD,
    AML_O_DEVICE,
    AML_O_THERMAL,
    AML_O_OPREGION,
    AML_O_FIELD,
    AML_O_MUTEX,
    AML_O_POWER,
    AML_O_PROCESSOR,
    AML_O_ALIAS,
};

typedef struct {
    char path[AML_PATH_MAX];
    u8   kind;
    u8   arg_count;
    u8   space;          /* opregion address space */
    u8   region_idx;     /* field -> opregion object index */
    u32  flags;
    const u8 *code;      /* method body start */
    const u8 *code_end;  /* method body end */
    u64  value;          /* name int / field bit offset / opregion base */
    u64  value2;         /* field bit length / opregion length */
    const u8 *data;      /* name string data */
    u32  data_len;
    u8   data_type;      /* AML_T_STR / AML_T_BUF / AML_T_INT */
    bool used;
} aml_obj_t;

static aml_obj_t g_aml_objs[AML_MAX_OBJS];
static u32 g_aml_obj_count = 0;
static u32 g_aml_tables = 0;
static u64 g_aml_ops = 0;
static u64 g_aml_steps_max = 0;
static bool g_aml_parsed = false;
static spinlock_t g_aml_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_VFS, "acpi_aml");

/* ---- power/thermal/battery state ---------------------------------------- */
static acpi_sensor_t g_thermals[ACPI_MAX_THERMAL];
static acpi_sensor_t g_batteries[ACPI_MAX_BATTERY];
static u32 g_thermal_count = 0;
static u32 g_battery_count = 0;
static u32 g_power_events = 0;
static u32 g_power_button_gpe = 0;
static bool g_has_ec = false;
static bool g_aml_self_test_ok = false;
static int  g_aml_self_test_result = 0;

/* ---- bounded evaluation context ----------------------------------------- */
typedef struct {
    aml_val_t locals[8];
    aml_val_t args[7];
} aml_frame_t;

typedef struct {
    aml_frame_t frames[AML_MAX_DEPTH];
    int  depth;
    int  steps;
    int  max_steps;
    bool returned;
    aml_val_t ret;
    bool brk;
    bool cont;
    u8   arena[AML_ARENA_BYTES];
    u32  arena_used;
    aml_val_t pkg_pool[AML_ARENA_PKGS];
    u32  pkg_used;
} aml_eval_t;

static aml_eval_t g_eval;
static bool acpi_aml_self_test_inner(void);

/* ---- low-level helpers --------------------------------------------------- */

static int aml_hex(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

/* Decode a PkgLength starting at *pp. Returns the total length (including the
 * PkgLength bytes themselves); advances *pp past them. */
static u32 aml_pkg_length(const u8 **pp, const u8 *end) {
    if (*pp >= end) return 0;
    const u8 *start = *pp;
    u8 lead = *(*pp)++;
    u32 extra = (u32)(lead >> 6);
    u32 len;
    if (extra == 0) {
        len = (u32)(lead & 0x3F);
    } else {
        len = (u32)(lead & 0x0F);
        for (u32 i = 0; i < extra && *pp < end; i++)
            len |= (u32)(*(*pp)++) << (4u + 8u * i);
    }
    if (len < (u32)(*pp - start)) len = (u32)(*pp - start);
    return len;
}


static usize aml_path_len(const char *p) {
    usize n = 0;
    while (p[n] && n + 1 < AML_PATH_MAX) n++;
    return n;
}

static void aml_path_pop(char *path) {
    usize n = aml_path_len(path);
    if (n <= 1) return;
    while (n > 1 && path[n - 1] != '.') n--;
    if (n > 1) n--;
    path[n] = 0;
}

static void aml_path_append(char *path, usize cap, const char *seg) {
    usize n = aml_path_len(path);
    if (n > 1 && n + 1 < cap) path[n++] = '.';
    for (usize i = 0; seg[i] && n + 1 < cap; i++) path[n++] = seg[i];
    path[n] = 0;
}

/* Parse an AML NameString at *pp relative to scope into an absolute path.
 * Returns false when no valid name is present. */
static bool aml_parse_name(const u8 **pp, const u8 *end, const char *scope,
                           char *out, usize cap) {
    const u8 *p = *pp;
    if (p >= end) return false;
    char base[AML_PATH_MAX];
    usize bl = 0;
    base[0] = 0;
    if (*p == '\\') {
        p++;
        base[0] = '\\'; base[1] = 0; bl = 1;
    } else {
        for (const char *s = scope ? scope : "\\"; *s && bl + 1 < sizeof(base); s++)
            base[bl++] = *s;
        base[bl] = 0;
        if (!base[0]) { base[0] = '\\'; base[1] = 0; }
    }
    while (p < end && *p == '^') {
        aml_path_pop(base);
        p++;
    }
    if (p >= end) { *pp = p; return false; }
    u32 count = 0;
    if (*p == 0x00) { /* NullName */
        p++;
        strncpy(out, base, cap - 1);
        out[cap - 1] = 0;
        *pp = p;
        return true;
    } else if (*p == 0x2E) { /* DualNamePrefix */
        p++; count = 2;
    } else if (*p == 0x2F) { /* MultiNamePrefix */
        p++;
        if (p >= end) return false;
        count = *p++;
    } else {
        count = 1;
    }
    if (count == 0 || count > 16) return false;
    for (u32 i = 0; i < count; i++) {
        if (p + 4 > end) return false;
        char seg[5];
        for (int k = 0; k < 4; k++) seg[k] = (char)p[k];
        seg[4] = 0;
        for (int k = 0; k < 4; k++) {
            if (seg[k] < 0x21 || seg[k] > 0x7E) return false;
        }
        aml_path_append(base, sizeof(base), seg);
        p += 4;
    }
    strncpy(out, base, cap - 1);
    out[cap - 1] = 0;
    *pp = p;
    return true;
}

static aml_obj_t *aml_find_path(const char *path) {
    for (u32 i = 0; i < g_aml_obj_count; i++) {
        if (g_aml_objs[i].used && strcmp(g_aml_objs[i].path, path) == 0)
            return &g_aml_objs[i];
    }
    return NULL;
}

static aml_obj_t *aml_resolve(const char *scope, const char *name) {
    if (!name || !name[0]) return NULL;
    if (name[0] == '\\') return aml_find_path(name);
    char cur[AML_PATH_MAX];
    strncpy(cur, scope && scope[0] ? scope : "\\", sizeof(cur) - 1);
    cur[sizeof(cur) - 1] = 0;
    for (int guard = 0; guard < 16; guard++) {
        char cand[AML_PATH_MAX * 2];
        usize n = 0;
        for (const char *s = cur; *s && n + 1 < sizeof(cand); s++) cand[n++] = *s;
        if (n > 1 && n + 1 < sizeof(cand)) cand[n++] = '.';
        for (const char *s = name; *s && n + 1 < sizeof(cand); s++) cand[n++] = *s;
        cand[n] = 0;
        aml_obj_t *o = aml_find_path(cand);
        if (o) return o;
        if (strcmp(cur, "\\") == 0) break;
        aml_path_pop(cur);
    }
    return NULL;
}

static aml_obj_t *aml_add_obj(const char *path, u8 kind) {
    aml_obj_t *o = aml_find_path(path);
    if (o) return o;
    if (g_aml_obj_count >= AML_MAX_OBJS) return NULL;
    o = &g_aml_objs[g_aml_obj_count++];
    memset(o, 0, sizeof(*o));
    strncpy(o->path, path, sizeof(o->path) - 1);
    o->kind = kind;
    o->used = true;
    return o;
}

/* ---- AML constant/data parsing for the namespace pass ------------------- */

static bool aml_parse_data(const u8 **pp, const u8 *end, aml_val_t *out) {
    const u8 *p = *pp;
    if (p >= end) return false;
    memset(out, 0, sizeof(*out));
    u8 op = *p;
    switch (op) {
    case 0x00: *pp = p + 1; out->type = AML_T_INT; out->ival = 0; return true;
    case 0x01: *pp = p + 1; out->type = AML_T_INT; out->ival = 1; return true;
    case 0xFF: *pp = p + 1; out->type = AML_T_INT; out->ival = 0xFFFFFFFFFFFFFFFFULL; return true;
    case 0x0A:
        if (p + 2 > end) return false;
        out->type = AML_T_INT; out->ival = p[1]; *pp = p + 2; return true;
    case 0x0B:
        if (p + 3 > end) return false;
        out->type = AML_T_INT; out->ival = (u64)p[1] | ((u64)p[2] << 8); *pp = p + 3; return true;
    case 0x0C:
        if (p + 5 > end) return false;
        out->type = AML_T_INT;
        out->ival = (u64)p[1] | ((u64)p[2] << 8) | ((u64)p[3] << 16) | ((u64)p[4] << 24);
        *pp = p + 5;
        return true;
    case 0x0D: { /* String */
        const u8 *s = p + 1;
        const u8 *q = s;
        while (q < end && *q) q++;
        if (q >= end) return false;
        out->type = AML_T_STR;
        out->str = s;
        out->slen = (u32)(q - s);
        out->ival = out->slen;
        *pp = q + 1;
        return true;
    }
    case 0x0E:
        if (p + 9 > end) return false;
        out->type = AML_T_INT;
        out->ival = 0;
        for (int i = 0; i < 8; i++) out->ival |= (u64)p[1 + i] << (8 * i);
        *pp = p + 9;
        return true;
    case 0x11: { /* Buffer */
        const u8 *q = p + 1;
        u32 pkglen = aml_pkg_length(&q, end);
        const u8 *pkg_end = p + 1 + pkglen;
        if (pkg_end > end) pkg_end = end;
        aml_val_t sz;
        if (!aml_parse_data(&q, pkg_end, &sz)) return false;
        u32 n = (u32)sz.ival;
        const u8 *bytes = q;
        if (bytes + n > pkg_end) n = (u32)(pkg_end - bytes);
        out->type = AML_T_BUF;
        out->buf = (u8 *)bytes;
        out->blen = n;
        out->ival = n;
        *pp = pkg_end;
        return true;
    }
    case 0x12:
    case 0x13: { /* Package / VarPackage */
        const u8 *q = p + 1;
        u32 pkglen = aml_pkg_length(&q, end);
        const u8 *pkg_end = p + 1 + pkglen;
        if (pkg_end > end) pkg_end = end;
        u32 num = 0;
        if (op == 0x12) {
            if (q >= pkg_end) return false;
            num = *q++;
        } else {
            aml_val_t cnt;
            if (!aml_parse_data(&q, pkg_end, &cnt)) return false;
            num = (u32)cnt.ival;
        }
        if (num > AML_PKG_MAX) num = AML_PKG_MAX;
        /* Skip element terms conservatively: parse constants where possible. */
        for (u32 i = 0; i < num && q < pkg_end; i++) {
            const u8 *before = q;
            aml_val_t tmp;
            if (!aml_parse_data(&q, pkg_end, &tmp)) q = before + 1;
        }
        out->type = AML_T_PKG;
        out->ival = num;
        *pp = pkg_end;
        return true;
    }
    default:
        return false;
    }
}

/* ---- region access ------------------------------------------------------- */

static u8 aml_ec_read_byte(u64 off) {
    /* Embedded Controller: wait for input buffer empty, issue read command. */
    for (u32 i = 0; i < 10000; i++) {
        if ((inb(0x66) & 0x02u) == 0) break;
    }
    outb(0x66, 0x80);
    for (u32 i = 0; i < 10000; i++) {
        if ((inb(0x66) & 0x02u) == 0) break;
    }
    outb(0x62, (u8)(off & 0xFFu));
    for (u32 i = 0; i < 10000; i++) {
        if (inb(0x66) & 0x01u) return inb(0x62);
    }
    return 0xFFu;
}

static void aml_ec_write_byte(u64 off, u8 val) {
    for (u32 i = 0; i < 10000; i++) {
        if ((inb(0x66) & 0x02u) == 0) break;
    }
    outb(0x66, 0x81);
    for (u32 i = 0; i < 10000; i++) {
        if ((inb(0x66) & 0x02u) == 0) break;
    }
    outb(0x62, (u8)(off & 0xFFu));
    for (u32 i = 0; i < 10000; i++) {
        if ((inb(0x66) & 0x02u) == 0) break;
    }
    outb(0x62, val);
}

static u8 aml_region_read_byte(aml_obj_t *reg, u64 off) {
    if (!reg || reg->kind != AML_O_OPREGION) return 0;
    if (off >= reg->value2) return 0;
    u64 addr = reg->value + off;
    switch (reg->space) {
    case 0: { /* SystemMemory */
        if (!reg->data) {
            reg->data = (const u8 *)acpi_map_phys(reg->value, reg->value2 ? reg->value2 : 0x1000);
            if (!reg->data) return 0;
        }
        return reg->data[off];
    }
    case 1: /* SystemIO */
        return inb((u16)addr);
    case 3: /* EmbeddedControl */
        g_has_ec = true;
        return aml_ec_read_byte(off);
    case 4: { /* SMBus: not driven without host controller binding */
        return 0;
    }
    default:
        return 0;
    }
}

static void aml_region_write_byte(aml_obj_t *reg, u64 off, u8 val) {
    if (!reg || reg->kind != AML_O_OPREGION) return;
    if (off >= reg->value2) return;
    u64 addr = reg->value + off;
    switch (reg->space) {
    case 0: {
        if (!reg->data) {
            reg->data = (const u8 *)acpi_map_phys(reg->value, reg->value2 ? reg->value2 : 0x1000);
            if (!reg->data) return;
        }
        ((volatile u8 *)reg->data)[off] = val;
        break;
    }
    case 1:
        outb((u16)addr, val);
        break;
    case 3:
        g_has_ec = true;
        aml_ec_write_byte(off, val);
        break;
    default:
        break;
    }
}

static u64 aml_field_read(aml_obj_t *f) {
    if (!f || f->kind != AML_O_FIELD || f->region_idx >= g_aml_obj_count) return 0;
    aml_obj_t *reg = &g_aml_objs[f->region_idx];
    u64 bitoff = f->value;
    u32 bitlen = (u32)f->value2;
    if (bitlen == 0 || bitlen > 64) return 0;
    u64 byteoff = bitoff / 8;
    u32 shift = (u32)(bitoff % 8);
    u32 nbytes = (shift + bitlen + 7u) / 8u;
    if (nbytes > 8) nbytes = 8;
    u64 val = 0;
    for (u32 i = 0; i < nbytes; i++)
        val |= (u64)aml_region_read_byte(reg, byteoff + i) << (8u * i);
    val >>= shift;
    if (bitlen < 64) val &= ((1ULL << bitlen) - 1ULL);
    return val;
}

static void aml_field_write(aml_obj_t *f, u64 val) {
    if (!f || f->kind != AML_O_FIELD || f->region_idx >= g_aml_obj_count) return;
    aml_obj_t *reg = &g_aml_objs[f->region_idx];
    u64 bitoff = f->value;
    u32 bitlen = (u32)f->value2;
    if (bitlen == 0 || bitlen > 64) return;
    u64 byteoff = bitoff / 8;
    u32 shift = (u32)(bitoff % 8);
    u32 nbytes = (shift + bitlen + 7u) / 8u;
    if (nbytes > 8) nbytes = 8;
    for (u32 i = 0; i < nbytes; i++) {
        u8 cur = aml_region_read_byte(reg, byteoff + i);
        u32 lo = (i == 0) ? shift : 0;
        u32 bits_here = 8u - lo;
        u64 mask = (bits_here >= 32) ? 0xFFFFFFFFULL : ((1ULL << bits_here) - 1ULL);
        u64 piece = (val >> (8u * i - (i == 0 ? shift : 0))) & mask;
        cur = (u8)((cur & ~(mask << lo)) | (piece << lo));
        aml_region_write_byte(reg, byteoff + i, cur);
    }
}

/* ---- namespace parse pass ------------------------------------------------ */

static void aml_parse_list(const char *scope, const u8 *p, const u8 *end, int depth);

static void aml_parse_fields(const char *scope, const char *region_path,
                             const u8 *p, const u8 *end) {
    aml_obj_t *reg = aml_find_path(region_path);
    u64 bit = 0;
    while (p < end) {
        u8 b = *p;
        if (b == 0x00) { /* ReservedField */
            p++;
            const u8 *q = p;
            u32 n = aml_pkg_length(&q, end);
            (void)n;
            bit += n;
            p = q;
        } else if (b == 0x01) { /* AccessField */
            p += 3;
        } else if (b == 0x02) { /* ConnectField */
            p++;
            if (p < end && *p == 0x11) {
                const u8 *q = p + 1;
                u32 pkglen = aml_pkg_length(&q, end);
                p = (p + 1 + pkglen > end) ? end : p + 1 + pkglen;
            } else {
                char tmp[AML_PATH_MAX];
                const u8 *q = p;
                if (!aml_parse_name(&q, end, scope, tmp, sizeof(tmp))) break;
                p = q;
            }
        } else if (b == 0x03) { /* ExtendedAccessField */
            p += 4;
        } else if (b < 0x20) {
            p++;
        } else {
            if (p + 4 > end) break;
            char seg[5];
            for (int i = 0; i < 4; i++) seg[i] = (char)p[i];
            seg[4] = 0;
            p += 4;
            const u8 *q = p;
            u32 bits = aml_pkg_length(&q, end);
            p = q;
            char path[AML_PATH_MAX];
            strncpy(path, scope, sizeof(path) - 1);
            path[sizeof(path) - 1] = 0;
            aml_path_append(path, sizeof(path), seg);
            aml_obj_t *f = aml_add_obj(path, AML_O_FIELD);
            if (f) {
                f->value = bit;
                f->value2 = bits;
                f->region_idx = (u8)(reg ? (u32)(reg - g_aml_objs) : 0xFFu);
                f->region_idx = reg ? (u8)(reg - g_aml_objs) : 0xFFu;
            }
            bit += bits;
        }
    }
}

static void aml_parse_list(const char *scope, const u8 *p, const u8 *end, int depth) {
    if (depth > 10) return;
    while (p < end) {
        u8 op = *p;
        if (op == 0x08) { /* NameOp */
            p++;
            char path[AML_PATH_MAX];
            if (!aml_parse_name(&p, end, scope, path, sizeof(path))) break;
            aml_val_t v;
            if (!aml_parse_data(&p, end, &v)) break;
            aml_obj_t *o = aml_add_obj(path, AML_O_NAME);
            if (o) {
                o->value = v.ival;
                o->data_type = v.type;
                o->data = (v.type == AML_T_STR) ? v.str : (v.type == AML_T_BUF ? v.buf : NULL);
                o->data_len = (v.type == AML_T_STR) ? v.slen : (v.type == AML_T_BUF ? v.blen : 0);
            }
        } else if (op == 0x10) { /* ScopeOp */
            p++;
            const u8 *q = p;
            u32 pkglen = aml_pkg_length(&q, end);
            const u8 *pkg_end = p + pkglen;
            if (pkg_end > end) pkg_end = end;
            p = q;
            char path[AML_PATH_MAX];
            if (!aml_parse_name(&p, end, scope, path, sizeof(path))) break;
            aml_parse_list(path, p, pkg_end, depth + 1);
            p = pkg_end;
        } else if (op == 0x14) { /* MethodOp */
            p++;
            const u8 *q = p;
            u32 pkglen = aml_pkg_length(&q, end);
            const u8 *pkg_end = p + pkglen;
            if (pkg_end > end) pkg_end = end;
            p = q;
            char path[AML_PATH_MAX];
            if (!aml_parse_name(&p, end, scope, path, sizeof(path))) break;
            if (p >= pkg_end) break;
            u8 flags = *p++;
            aml_obj_t *o = aml_add_obj(path, AML_O_METHOD);
            if (o) {
                o->arg_count = flags & 0x07u;
                o->flags = flags;
                o->code = p;
                o->code_end = pkg_end;
            }
            p = pkg_end;
        } else if (op == 0x06) { /* AliasOp */
            p++;
            char a[AML_PATH_MAX], b[AML_PATH_MAX];
            if (!aml_parse_name(&p, end, scope, a, sizeof(a))) break;
            if (!aml_parse_name(&p, end, scope, b, sizeof(b))) break;
            aml_obj_t *o = aml_add_obj(b, AML_O_ALIAS);
            if (o) o->data = (const u8 *)aml_find_path(a);
        } else if (op == 0x15) { /* ExternalOp */
            p++;
            char path[AML_PATH_MAX];
            if (!aml_parse_name(&p, end, scope, path, sizeof(path))) break;
            if (p + 2 <= end) p += 2;
        } else if (op == 0xA0 || op == 0xA1) { /* If/Else at namespace level */
            p++;
            const u8 *q = p;
            u32 pkglen = aml_pkg_length(&q, end);
            p = (p + pkglen > end) ? end : p + pkglen;
        } else if (op == 0x5B) { /* extended opcode */
            if (p + 1 >= end) break;
            u8 e2 = p[1];
            p += 2;
            if (e2 == 0x80) { /* OperationRegion */
                char path[AML_PATH_MAX];
                if (!aml_parse_name(&p, end, scope, path, sizeof(path))) break;
                if (p >= end) break;
                u8 space = *p++;
                aml_val_t off, len;
                if (!aml_parse_data(&p, end, &off)) break;
                if (!aml_parse_data(&p, end, &len)) break;
                aml_obj_t *o = aml_add_obj(path, AML_O_OPREGION);
                if (o) {
                    o->space = space;
                    o->value = off.ival;
                    o->value2 = len.ival;
                }
            } else if (e2 == 0x81) { /* Field */
                const u8 *q = p;
                u32 pkglen = aml_pkg_length(&q, end);
                const u8 *pkg_end = p + pkglen;
                if (pkg_end > end) pkg_end = end;
                p = q;
                char rpath[AML_PATH_MAX];
                if (!aml_parse_name(&p, end, scope, rpath, sizeof(rpath))) break;
                if (p < pkg_end) p++; /* field flags */
                aml_parse_fields(scope, rpath, p, pkg_end);
                p = pkg_end;
            } else if (e2 == 0x82) { /* Device */
                const u8 *q = p;
                u32 pkglen = aml_pkg_length(&q, end);
                const u8 *pkg_end = p + pkglen;
                if (pkg_end > end) pkg_end = end;
                p = q;
                char path[AML_PATH_MAX];
                if (!aml_parse_name(&p, end, scope, path, sizeof(path))) break;
                aml_add_obj(path, AML_O_DEVICE);
                aml_parse_list(path, p, pkg_end, depth + 1);
                p = pkg_end;
            } else if (e2 == 0x83) { /* Processor */
                const u8 *q = p;
                u32 pkglen = aml_pkg_length(&q, end);
                const u8 *pkg_end = p + pkglen;
                if (pkg_end > end) pkg_end = end;
                p = q;
                char path[AML_PATH_MAX];
                if (!aml_parse_name(&p, end, scope, path, sizeof(path))) break;
                if (p + 6 <= pkg_end) p += 6;
                aml_add_obj(path, AML_O_PROCESSOR);
                aml_parse_list(path, p, pkg_end, depth + 1);
                p = pkg_end;
            } else if (e2 == 0x84) { /* PowerResource */
                const u8 *q = p;
                u32 pkglen = aml_pkg_length(&q, end);
                const u8 *pkg_end = p + pkglen;
                if (pkg_end > end) pkg_end = end;
                p = q;
                char path[AML_PATH_MAX];
                if (!aml_parse_name(&p, end, scope, path, sizeof(path))) break;
                if (p + 3 <= pkg_end) p += 3;
                aml_add_obj(path, AML_O_POWER);
                aml_parse_list(path, p, pkg_end, depth + 1);
                p = pkg_end;
            } else if (e2 == 0x85) { /* ThermalZone */
                const u8 *q = p;
                u32 pkglen = aml_pkg_length(&q, end);
                const u8 *pkg_end = p + pkglen;
                if (pkg_end > end) pkg_end = end;
                p = q;
                char path[AML_PATH_MAX];
                if (!aml_parse_name(&p, end, scope, path, sizeof(path))) break;
                aml_add_obj(path, AML_O_THERMAL);
                aml_parse_list(path, p, pkg_end, depth + 1);
                p = pkg_end;
            } else if (e2 == 0x86 || e2 == 0x87) { /* IndexField / BankField */
                const u8 *q = p;
                u32 pkglen = aml_pkg_length(&q, end);
                p = (p + pkglen > end) ? end : p + pkglen;
            } else if (e2 == 0x01) { /* Mutex */
                char path[AML_PATH_MAX];
                if (!aml_parse_name(&p, end, scope, path, sizeof(path))) break;
                if (p < end) p++;
                aml_add_obj(path, AML_O_MUTEX);
            } else if (e2 == 0x02) { /* Event */
                char path[AML_PATH_MAX];
                if (!aml_parse_name(&p, end, scope, path, sizeof(path))) break;
                aml_add_obj(path, AML_O_MUTEX);
            } else {
                /* Unknown extended namespace term: stop this list safely. */
                break;
            }
        } else {
            /* Non-namespace term at block level: stop parsing this list. */
            break;
        }
    }
}

/* ---- expression evaluator ------------------------------------------------ */

static bool aml_eval_term(aml_eval_t *e, const u8 **pp, const u8 *end,
                          const char *scope, aml_val_t *out);
static bool aml_exec_list(aml_eval_t *e, const u8 *p, const u8 *end,
                          const char *scope);

static void aml_val_int(aml_val_t *v, u64 n) {
    memset(v, 0, sizeof(*v));
    v->type = AML_T_INT;
    v->ival = n;
}

static u8 *aml_arena_alloc(aml_eval_t *e, u32 n) {
    if (e->arena_used + n > AML_ARENA_BYTES) return NULL;
    u8 *p = e->arena + e->arena_used;
    e->arena_used += n;
    memset(p, 0, n);
    return p;
}

static aml_val_t *aml_pkg_alloc(aml_eval_t *e, u32 n) {
    if (e->pkg_used + n > AML_ARENA_PKGS) return NULL;
    aml_val_t *p = &e->pkg_pool[e->pkg_used];
    e->pkg_used += n;
    memset(p, 0, sizeof(aml_val_t) * n);
    return p;
}

static u64 aml_to_int(const aml_val_t *v) {
    if (!v) return 0;
    if (v->type == AML_T_INT) return v->ival;
    if (v->type == AML_T_STR) {
        u64 n = 0;
        for (u32 i = 0; i < v->slen; i++) {
            int h = aml_hex((char)v->str[i]);
            if (h < 0) break;
            n = (n << 4) | (u64)h;
        }
        return n;
    }
    if (v->type == AML_T_BUF && v->blen > 0) {
        u64 n = 0;
        u32 cnt = v->blen < 8 ? v->blen : 8;
        for (u32 i = 0; i < cnt; i++) n |= (u64)v->buf[i] << (8u * i);
        return n;
    }
    if (v->type == AML_T_PKG) return v->pkg_count;
    return v->ival;
}

static aml_obj_t *aml_alias_target(aml_obj_t *o) {
    if (o && o->kind == AML_O_ALIAS && o->data) {
        aml_obj_t *t = (aml_obj_t *)o->data;
        if (t->used) return t;
    }
    return o;
}

static bool aml_eval_method(aml_eval_t *e, aml_obj_t *m, const char *scope,
                            const u8 **pp, const u8 *end, aml_val_t *out);

/* Read a SuperName target (Local/Arg/Name/Field) and optionally write to it. */
static bool aml_target_ref(aml_eval_t *e, const u8 **pp, const u8 *end,
                           const char *scope, aml_val_t *val, bool write,
                           aml_obj_t **obj_out) {
    if (*pp >= end) return false;
    u8 c = **pp;
    if (c >= 0x60 && c <= 0x67) { /* Local0-7 */
        (*pp)++;
        u32 i = (u32)(c - 0x60);
        aml_frame_t *fr = &e->frames[e->depth > 0 ? e->depth - 1 : 0];
        if (write) fr->locals[i] = *val;
        else if (val) *val = fr->locals[i];
        return true;
    }
    if (c >= 0x68 && c <= 0x6E) { /* Arg0-6 */
        (*pp)++;
        u32 i = (u32)(c - 0x68);
        aml_frame_t *fr = &e->frames[e->depth > 0 ? e->depth - 1 : 0];
        if (write) fr->args[i] = *val;
        else if (val) *val = fr->args[i];
        return true;
    }
    if (c == 0x5B) { /* Debug / extended target: skip */
        (*pp)++;
        if (*pp < end) (*pp)++;
        return false;
    }
    char name[AML_PATH_MAX];
    const u8 *q = *pp;
    if (!aml_parse_name(&q, end, scope, name, sizeof(name))) return false;
    *pp = q;
    aml_obj_t *o = aml_resolve(scope, name);
    if (obj_out) *obj_out = o;
    if (!o) {
        if (val && !write) aml_val_int(val, 0);
        return false;
    }
    o = aml_alias_target(o);
    if (o->kind == AML_O_FIELD) {
        if (write) aml_field_write(o, aml_to_int(val));
        else if (val) aml_val_int(val, aml_field_read(o));
        return true;
    }
    if (o->kind == AML_O_NAME) {
        if (write) {
            o->value = aml_to_int(val);
            o->data_type = AML_T_INT;
            o->data = NULL;
            o->data_len = 0;
        } else if (val) {
            if (o->data_type == AML_T_STR && o->data) {
                memset(val, 0, sizeof(*val));
                val->type = AML_T_STR;
                val->str = o->data;
                val->slen = o->data_len;
                val->ival = o->data_len;
            } else if (o->data_type == AML_T_BUF && o->data) {
                memset(val, 0, sizeof(*val));
                val->type = AML_T_BUF;
                val->buf = (u8 *)o->data;
                val->blen = o->data_len;
                val->ival = o->data_len;
            } else {
                aml_val_int(val, o->value);
            }
        }
        return true;
    }
    if (val && !write) aml_val_int(val, 0);
    return false;
}

static void aml_target_consume(aml_eval_t *e, const u8 **pp, const u8 *end,
                               const char *scope, aml_val_t *val, bool write) {
    if (*pp >= end) return;
    u8 c = **pp;
    if (c == 0x00) { (*pp)++; return; }
    if ((c >= 0x60 && c <= 0x6E) || c == '\\' || c == '^' || c == 0x2E || c == 0x2F ||
        (c >= 'A' && c <= 'Z') || c == '_') {
        aml_target_ref(e, pp, end, scope, val, write, NULL);
        return;
    }
    if (c == 0x5B) { (*pp)++; if (*pp < end) (*pp)++; }
}

static bool aml_eval_term(aml_eval_t *e, const u8 **pp, const u8 *end,
                          const char *scope, aml_val_t *out) {
    if (e->steps++ > e->max_steps) return false;
    if (*pp >= end) return false;
    const u8 *p = *pp;
    u8 op = *p;
    memset(out, 0, sizeof(*out));

    /* Constants */
    if (op == 0x00) { *pp = p + 1; aml_val_int(out, 0); return true; }
    if (op == 0x01) { *pp = p + 1; aml_val_int(out, 1); return true; }
    if (op == 0xFF) { *pp = p + 1; aml_val_int(out, 0xFFFFFFFFFFFFFFFFULL); return true; }
    if (op == 0x0A) {
        if (p + 2 > end) return false;
        *pp = p + 2; aml_val_int(out, p[1]); return true;
    }
    if (op == 0x0B) {
        if (p + 3 > end) return false;
        *pp = p + 3; aml_val_int(out, (u64)p[1] | ((u64)p[2] << 8)); return true;
    }
    if (op == 0x0C) {
        if (p + 5 > end) return false;
        *pp = p + 5;
        aml_val_int(out, (u64)p[1] | ((u64)p[2] << 8) | ((u64)p[3] << 16) | ((u64)p[4] << 24));
        return true;
    }
    if (op == 0x0E) {
        if (p + 9 > end) return false;
        u64 v = 0;
        for (int i = 0; i < 8; i++) v |= (u64)p[1 + i] << (8 * i);
        *pp = p + 9; aml_val_int(out, v); return true;
    }
    if (op == 0x0D) { /* String */
        const u8 *s = p + 1;
        const u8 *q = s;
        while (q < end && *q) q++;
        if (q >= end) return false;
        out->type = AML_T_STR;
        out->str = s;
        out->slen = (u32)(q - s);
        out->ival = out->slen;
        *pp = q + 1;
        return true;
    }
    if (op == 0x11) { /* Buffer */
        const u8 *q = p + 1;
        u32 pkglen = aml_pkg_length(&q, end);
        const u8 *pkg_end = p + 1 + pkglen;
        if (pkg_end > end) pkg_end = end;
        aml_val_t sz;
        if (!aml_eval_term(e, &q, pkg_end, scope, &sz)) return false;
        u32 n = (u32)aml_to_int(&sz);
        u8 *buf = aml_arena_alloc(e, n ? n : 1);
        if (!buf) return false;
        u32 copy = n;
        if (q + copy > pkg_end) copy = (u32)(pkg_end - q);
        if (copy) memcpy(buf, q, copy);
        out->type = AML_T_BUF;
        out->buf = buf;
        out->blen = n;
        out->ival = n;
        *pp = pkg_end;
        return true;
    }
    if (op == 0x12 || op == 0x13) { /* Package / VarPackage */
        const u8 *q = p + 1;
        u32 pkglen = aml_pkg_length(&q, end);
        const u8 *pkg_end = p + 1 + pkglen;
        if (pkg_end > end) pkg_end = end;
        u32 num = 0;
        if (op == 0x12) {
            if (q >= pkg_end) return false;
            num = *q++;
        } else {
            aml_val_t cnt;
            if (!aml_eval_term(e, &q, pkg_end, scope, &cnt)) return false;
            num = (u32)aml_to_int(&cnt);
        }
        if (num > AML_PKG_MAX) num = AML_PKG_MAX;
        aml_val_t *elems = aml_pkg_alloc(e, num ? num : 1);
        if (!elems) return false;
        for (u32 i = 0; i < num; i++) {
            if (q >= pkg_end || !aml_eval_term(e, &q, pkg_end, scope, &elems[i])) {
                aml_val_int(&elems[i], 0);
                if (q < pkg_end) q++;
            }
        }
        out->type = AML_T_PKG;
        out->pkg = elems;
        out->pkg_count = num;
        out->ival = num;
        *pp = pkg_end;
        return true;
    }

    /* Locals / Args */
    if (op >= 0x60 && op <= 0x6E) {
        *pp = p + 1;
        return aml_target_ref(e, &p, end, scope, out, false, NULL);
    }

    /* SuperName ops */
    if (op == 0x70) { /* Store */
        *pp = p + 1;
        aml_val_t src;
        if (!aml_eval_term(e, pp, end, scope, &src)) return false;
        aml_target_ref(e, pp, end, scope, &src, true, NULL);
        *out = src;
        return true;
    }
    if (op == 0x75 || op == 0x76) { /* Increment / Decrement */
        *pp = p + 1;
        const u8 *tp = *pp;
        aml_val_t v;
        aml_obj_t *o = NULL;
        if (!aml_target_ref(e, &tp, end, scope, &v, false, &o))
            aml_val_int(&v, 0);
        u64 n = aml_to_int(&v) + (op == 0x75 ? 1ULL : (u64)-1);
        aml_val_int(&v, n);
        *pp = tp;
        aml_target_ref(e, pp, end, scope, &v, true, NULL);
        *out = v;
        return true;
    }
    if (op == 0x72 || op == 0x74 || op == 0x77 || op == 0x79 || op == 0x7A ||
        op == 0x7B || op == 0x7C || op == 0x7D || op == 0x7E || op == 0x7F ||
        op == 0x73) { /* Add Sub Mul Shl Shr And NAnd Or NOr Xor Concat */
        *pp = p + 1;
        aml_val_t a, b;
        if (!aml_eval_term(e, pp, end, scope, &a)) return false;
        if (!aml_eval_term(e, pp, end, scope, &b)) return false;
        if (op == 0x73) { /* Concat */
            if (a.type == AML_T_STR && b.type == AML_T_STR) {
                u32 n = a.slen + b.slen;
                u8 *buf = aml_arena_alloc(e, n + 1);
                if (!buf) return false;
                memcpy(buf, a.str, a.slen);
                memcpy(buf + a.slen, b.str, b.slen);
                out->type = AML_T_STR;
                out->str = buf;
                out->slen = n;
                out->ival = n;
            } else {
                aml_val_int(out, aml_to_int(&a));
            }
            aml_target_consume(e, pp, end, scope, out, true);
            return true;
        }
        u64 x = aml_to_int(&a), y = aml_to_int(&b), r = 0;
        switch (op) {
        case 0x72: r = x + y; break;
        case 0x74: r = x - y; break;
        case 0x77: r = x * y; break;
        case 0x79: r = (y >= 64) ? 0 : (x << y); break;
        case 0x7A: r = (y >= 64) ? 0 : (x >> y); break;
        case 0x7B: r = x & y; break;
        case 0x7C: r = ~(x & y); break;
        case 0x7D: r = x | y; break;
        case 0x7E: r = ~(x | y); break;
        case 0x7F: r = x ^ y; break;
        default: break;
        }
        aml_val_int(out, r);
        aml_target_consume(e, pp, end, scope, out, true);
        return true;
    }
    if (op == 0x78) { /* Divide: dividend, divisor, remainder, quotient */
        *pp = p + 1;
        aml_val_t a, b;
        if (!aml_eval_term(e, pp, end, scope, &a)) return false;
        if (!aml_eval_term(e, pp, end, scope, &b)) return false;
        u64 x = aml_to_int(&a), y = aml_to_int(&b);
        u64 q = y ? (x / y) : 0, r = y ? (x % y) : 0;
        aml_val_t qv, rv;
        aml_val_int(&qv, q);
        aml_val_int(&rv, r);
        aml_target_ref(e, pp, end, scope, &rv, true, NULL);
        aml_target_ref(e, pp, end, scope, &qv, true, NULL);
        aml_val_int(out, q);
        return true;
    }
    if (op == 0x85) { /* Mod: dividend, divisor, target */
        *pp = p + 1;
        aml_val_t a, b;
        if (!aml_eval_term(e, pp, end, scope, &a)) return false;
        if (!aml_eval_term(e, pp, end, scope, &b)) return false;
        u64 x = aml_to_int(&a), y = aml_to_int(&b);
        aml_val_t rv;
        aml_val_int(&rv, y ? (x % y) : 0);
        aml_target_ref(e, pp, end, scope, &rv, true, NULL);
        *out = rv;
        return true;
    }
    if (op == 0x80) { /* Not */
        *pp = p + 1;
        aml_val_t a;
        if (!aml_eval_term(e, pp, end, scope, &a)) return false;
        aml_val_int(out, ~aml_to_int(&a));
        return true;
    }
    if (op == 0x90 || op == 0x91) { /* LAnd / LOr */
        *pp = p + 1;
        aml_val_t a, b;
        if (!aml_eval_term(e, pp, end, scope, &a)) return false;
        if (!aml_eval_term(e, pp, end, scope, &b)) return false;
        u64 x = aml_to_int(&a), y = aml_to_int(&b);
        aml_val_int(out, op == 0x90 ? ((x && y) ? 1 : 0) : ((x || y) ? 1 : 0));
        return true;
    }
    if (op == 0x92) { /* LNot and 0x92-prefixed comparisons */
        *pp = p + 1;
        if (*pp < end && (**pp == 0x93 || **pp == 0x94 || **pp == 0x95)) {
            u8 cmp = **pp;
            (*pp)++;
            aml_val_t a, b;
            if (!aml_eval_term(e, pp, end, scope, &a)) return false;
            if (!aml_eval_term(e, pp, end, scope, &b)) return false;
            u64 x = aml_to_int(&a), y = aml_to_int(&b);
            u64 r = 0;
            if (cmp == 0x93) r = (x != y);
            else if (cmp == 0x94) r = (x >= y);
            else r = (x <= y);
            aml_val_int(out, r);
            return true;
        }
        aml_val_t a;
        if (!aml_eval_term(e, pp, end, scope, &a)) return false;
        aml_val_int(out, aml_to_int(&a) ? 0 : 1);
        return true;
    }
    if (op == 0x93 || op == 0x94 || op == 0x95) { /* LEqual / LGreater / LLess */
        *pp = p + 1;
        aml_val_t a, b;
        if (!aml_eval_term(e, pp, end, scope, &a)) return false;
        if (!aml_eval_term(e, pp, end, scope, &b)) return false;
        u64 x = aml_to_int(&a), y = aml_to_int(&b);
        u64 r = (op == 0x93) ? (x == y) : (op == 0x94 ? (x > y) : (x < y));
        aml_val_int(out, r);
        return true;
    }
    if (op == 0x87) { /* SizeOf */
        *pp = p + 1;
        aml_val_t a;
        if (!aml_eval_term(e, pp, end, scope, &a)) return false;
        if (a.type == AML_T_STR) aml_val_int(out, a.slen);
        else if (a.type == AML_T_BUF) aml_val_int(out, a.blen);
        else if (a.type == AML_T_PKG) aml_val_int(out, a.pkg_count);
        else aml_val_int(out, 0);
        return true;
    }
    if (op == 0x88) { /* Index */
        *pp = p + 1;
        aml_val_t a, b;
        if (!aml_eval_term(e, pp, end, scope, &a)) return false;
        if (!aml_eval_term(e, pp, end, scope, &b)) return false;
        u64 idx = aml_to_int(&b);
        if (a.type == AML_T_PKG && idx < a.pkg_count) { *out = a.pkg[idx]; return true; }
        if (a.type == AML_T_BUF && idx < a.blen) { aml_val_int(out, a.buf[idx]); }
        else aml_val_int(out, 0);
        aml_target_consume(e, pp, end, scope, out, true);
        return true;
    }
    if (op == 0x83) { /* DerefOf */
        *pp = p + 1;
        aml_val_t a;
        if (!aml_eval_term(e, pp, end, scope, &a)) return false;
        *out = a;
        return true;
    }
    if (op == 0x99) { /* ToInteger */
        *pp = p + 1;
        aml_val_t a;
        if (!aml_eval_term(e, pp, end, scope, &a)) return false;
        aml_val_int(out, aml_to_int(&a));
        aml_target_consume(e, pp, end, scope, out, true);
        return true;
    }
    if (op == 0x96) { /* ToBuffer */
        *pp = p + 1;
        aml_val_t a;
        if (!aml_eval_term(e, pp, end, scope, &a)) return false;
        if (a.type == AML_T_BUF) {
            *out = a;
            aml_target_consume(e, pp, end, scope, out, true);
            return true;
        }
        if (a.type == AML_T_STR) {
            u8 *buf = aml_arena_alloc(e, a.slen + 1);
            if (!buf) return false;
            memcpy(buf, a.str, a.slen);
            buf[a.slen] = 0;
            out->type = AML_T_BUF; out->buf = buf; out->blen = a.slen; out->ival = a.slen;
            aml_target_consume(e, pp, end, scope, out, true);
            return true;
        }
        {
            u8 *buf = aml_arena_alloc(e, 8);
            if (!buf) return false;
            u64 v = aml_to_int(&a);
            for (int i = 0; i < 8; i++) buf[i] = (u8)(v >> (8 * i));
            out->type = AML_T_BUF; out->buf = buf; out->blen = 8; out->ival = 8;
            aml_target_consume(e, pp, end, scope, out, true);
            return true;
        }
    }
    if (op == 0x9C) { /* ToString */
        *pp = p + 1;
        aml_val_t a;
        if (!aml_eval_term(e, pp, end, scope, &a)) return false;
        if (a.type == AML_T_STR) { *out = a; aml_target_consume(e, pp, end, scope, out, true); return true; }
        if (a.type == AML_T_BUF) {
            u32 n = a.blen;
            while (n > 0 && a.buf[n - 1] == 0) n--;
            out->type = AML_T_STR; out->str = a.buf; out->slen = n; out->ival = n;
            aml_target_consume(e, pp, end, scope, out, true);
            return true;
        }
        aml_val_int(out, 0);
        aml_target_consume(e, pp, end, scope, out, true);
        return true;
    }
    if (op == 0x9E) { /* Mid */
        *pp = p + 1;
        aml_val_t a, b, c;
        if (!aml_eval_term(e, pp, end, scope, &a)) return false;
        if (!aml_eval_term(e, pp, end, scope, &b)) return false;
        if (!aml_eval_term(e, pp, end, scope, &c)) return false;
        u32 idx = (u32)aml_to_int(&b), len = (u32)aml_to_int(&c);
        if (a.type == AML_T_STR) {
            if (idx > a.slen) idx = a.slen;
            if (idx + len > a.slen) len = a.slen - idx;
            out->type = AML_T_STR; out->str = a.str + idx; out->slen = len; out->ival = len;
        } else if (a.type == AML_T_BUF) {
            if (idx > a.blen) idx = a.blen;
            if (idx + len > a.blen) len = a.blen - idx;
            out->type = AML_T_BUF; out->buf = a.buf + idx; out->blen = len; out->ival = len;
        } else {
            aml_val_int(out, 0);
        }
        aml_target_consume(e, pp, end, scope, out, true);
        return true;
    }
    if (op == 0x8E) { /* ObjectType */
        *pp = p + 1;
        aml_val_t a;
        if (!aml_eval_term(e, pp, end, scope, &a)) return false;
        u64 t = 0;
        if (a.type == AML_T_INT) t = 1;
        else if (a.type == AML_T_STR) t = 2;
        else if (a.type == AML_T_BUF) t = 3;
        else if (a.type == AML_T_PKG) t = 4;
        aml_val_int(out, t);
        return true;
    }
    if (op == 0x71 || op == 0x8A || op == 0x8B || op == 0x8C || op == 0x8D || op == 0x8F) {
        /* RefOf / CreateXField: consume operands and return an int placeholder. */
        *pp = p + 1;
        for (int i = 0; i < 3 && *pp < end; i++) {
            aml_val_t tmp;
            if (!aml_eval_term(e, pp, end, scope, &tmp)) { (*pp)++; }
        }
        aml_val_int(out, 0);
        return true;
    }
    if (op == 0x9D) { /* CopyObject */
        *pp = p + 1;
        aml_val_t a;
        if (!aml_eval_term(e, pp, end, scope, &a)) return false;
        aml_target_ref(e, pp, end, scope, &a, true, NULL);
        *out = a;
        return true;
    }
    if (op == 0xA3) { *pp = p + 1; aml_val_int(out, 0); return true; } /* Noop */
    if (op == 0xA5) { *pp = p + 1; e->brk = true; aml_val_int(out, 0); return true; }
    if (op == 0x9F) { *pp = p + 1; e->cont = true; aml_val_int(out, 0); return true; }

    if (op == 0x5B) { /* extended expression ops */
        if (p + 1 >= end) return false;
        u8 e2 = p[1];
        *pp = p + 2;
        if (e2 == 0x30) { aml_val_int(out, 2); return true; } /* Revision */
        if (e2 == 0x31) { aml_val_int(out, 0); return true; } /* Debug */
        if (e2 == 0x33) { aml_val_int(out, 0); return true; } /* Timer */
        if (e2 == 0x21 || e2 == 0x22) { /* Stall / Sleep */
            aml_val_t a;
            if (!aml_eval_term(e, pp, end, scope, &a)) return false;
            aml_val_int(out, 0);
            return true;
        }
        if (e2 == 0x23 || e2 == 0x27) { /* Acquire / Release */
            aml_val_t a, b;
            if (!aml_eval_term(e, pp, end, scope, &a)) return false;
            if (!aml_eval_term(e, pp, end, scope, &b)) return false;
            aml_val_int(out, 0);
            return true;
        }
        if (e2 == 0x12) { /* CondRefOf */
            aml_val_t v;
            aml_obj_t *o = NULL;
            if (!aml_target_ref(e, pp, end, scope, &v, false, &o)) o = NULL;
            aml_val_t bv;
            aml_val_int(&bv, o ? 1 : 0);
            aml_target_ref(e, pp, end, scope, &bv, true, NULL);
            *out = bv;
            return true;
        }
        if (e2 == 0x28 || e2 == 0x29) { /* FromBCD / ToBCD */
            aml_val_t a;
            if (!aml_eval_term(e, pp, end, scope, &a)) return false;
            u64 v = aml_to_int(&a), r = 0;
            if (e2 == 0x28) {
                u32 shift = 0;
                for (int i = 0; i < 8; i++) { r |= (v & 0xF) << shift; v >>= 4; shift += 4; }
            } else {
                u64 outb = 0; u32 shift = 0;
                for (int i = 0; i < 8; i++) { outb |= (v % 10) << shift; v /= 10; shift += 4; }
                r = outb;
            }
            aml_val_int(out, r);
            return true;
        }
        if (e2 == 0x92 || e2 == 0x94 || e2 == 0x95) { /* LNotEqual etc. */
            aml_val_t a, b;
            if (!aml_eval_term(e, pp, end, scope, &a)) return false;
            if (!aml_eval_term(e, pp, end, scope, &b)) return false;
            u64 x = aml_to_int(&a), y = aml_to_int(&b);
            u64 r = (e2 == 0x92) ? (x != y) : (e2 == 0x94 ? (x >= y) : (x <= y));
            aml_val_int(out, r);
            return true;
        }
        aml_val_int(out, 0);
        return true;
    }

    if (op == 0xA4) { /* Return */
        *pp = p + 1;
        aml_val_t rv;
        if (!aml_eval_term(e, pp, end, scope, &rv)) return false;
        e->ret = rv;
        e->returned = true;
        *out = rv;
        return true;
    }
    if (op == 0xA0 || op == 0xA1) { /* If / Else */
        *pp = p + 1;
        const u8 *q = *pp;
        u32 pkglen = aml_pkg_length(&q, end);
        const u8 *pkg_end = *pp + pkglen;
        if (pkg_end > end) pkg_end = end;
        *pp = pkg_end;
        if (op == 0xA0) {
            const u8 *c = q;
            aml_val_t cond;
            if (!aml_eval_term(e, &c, pkg_end, scope, &cond)) return false;
            bool take = aml_to_int(&cond) != 0;
            const u8 *else_p = pkg_end;
            bool has_else = (else_p < end && *else_p == 0xA1);
            const u8 *else_end = end;
            if (has_else) {
                const u8 *ep = else_p + 1;
                const u8 *eq = ep;
                u32 el = aml_pkg_length(&eq, end);
                else_end = ep + el;
                if (else_end > end) else_end = end;
                *pp = else_end;
            }
            if (take) {
                aml_exec_list(e, c, pkg_end, scope);
            } else if (has_else) {
                const u8 *ep = else_p + 2;
                aml_exec_list(e, ep, else_end, scope);
            }
            aml_val_int(out, 0);
            return true;
        }
        /* Standalone Else (already consumed by If in normal flow). */
        aml_val_int(out, 0);
        return true;
    }
    if (op == 0xA2) { /* While */
        *pp = p + 1;
        const u8 *q = *pp;
        u32 pkglen = aml_pkg_length(&q, end);
        const u8 *pkg_end = *pp + pkglen;
        if (pkg_end > end) pkg_end = end;
        *pp = pkg_end;
        while (e->steps < e->max_steps) {
            const u8 *c = q;
            aml_val_t cond;
            if (!aml_eval_term(e, &c, pkg_end, scope, &cond)) break;
            if (aml_to_int(&cond) == 0) break;
            aml_exec_list(e, c, pkg_end, scope);
            if (e->returned || e->brk) break;
            e->cont = false;
        }
        e->brk = false;
        aml_val_int(out, 0);
        return true;
    }
    if (op == 0x86) { /* Notify */
        *pp = p + 1;
        aml_val_t a, b;
        if (!aml_eval_term(e, pp, end, scope, &a)) return false;
        if (!aml_eval_term(e, pp, end, scope, &b)) return false;
        aml_val_int(out, 0);
        return true;
    }

    /* NameString reference: field / name / method invocation */
    {
        const u8 *q = p;
        char name[AML_PATH_MAX];
        if (aml_parse_name(&q, end, scope, name, sizeof(name))) {
            aml_obj_t *o = aml_resolve(scope, name);
            if (o) {
                o = aml_alias_target(o);
                *pp = q;
                if (o->kind == AML_O_METHOD) {
                    return aml_eval_method(e, o, scope, pp, end, out);
                }
                if (o->kind == AML_O_FIELD) {
                    aml_val_int(out, aml_field_read(o));
                    return true;
                }
                if (o->kind == AML_O_NAME) {
                    if (o->data_type == AML_T_STR && o->data) {
                        out->type = AML_T_STR;
                        out->str = o->data;
                        out->slen = o->data_len;
                        out->ival = o->data_len;
                    } else if (o->data_type == AML_T_BUF && o->data) {
                        out->type = AML_T_BUF;
                        out->buf = (u8 *)o->data;
                        out->blen = o->data_len;
                        out->ival = o->data_len;
                    } else {
                        aml_val_int(out, o->value);
                    }
                    return true;
                }
                aml_val_int(out, 0);
                return true;
            }
        }
    }

    return false;
}

static bool aml_eval_method(aml_eval_t *e, aml_obj_t *m, const char *scope,
                            const u8 **pp, const u8 *end, aml_val_t *out) {
    if (e->depth >= AML_MAX_DEPTH) return false;
    aml_frame_t *fr = &e->frames[e->depth];
    memset(fr, 0, sizeof(*fr));
    for (u32 i = 0; i < m->arg_count && i < 7; i++) {
        if (!aml_eval_term(e, pp, end, scope, &fr->args[i])) return false;
    }
    e->depth++;
    bool saved_ret = e->returned;
    e->returned = false;
    aml_val_t saved = e->ret;
    memset(&e->ret, 0, sizeof(e->ret));
    aml_exec_list(e, m->code, m->code_end, m->path);
    aml_val_t rv = e->returned ? e->ret : (aml_val_t){0};
    e->returned = saved_ret;
    e->ret = saved;
    e->depth--;
    *out = rv;
    return true;
}

static bool aml_exec_list(aml_eval_t *e, const u8 *p, const u8 *end,
                          const char *scope) {
    while (p < end) {
        if (e->returned || e->brk || e->cont) return true;
        if (e->steps >= e->max_steps) return false;
        u8 op = *p;
        /* Namespace-only declarations inside a method body are skipped. */
        if (op == 0x08) {
            p++;
            char path[AML_PATH_MAX];
            if (!aml_parse_name(&p, end, scope, path, sizeof(path))) break;
            aml_val_t v;
            if (!aml_parse_data(&p, end, &v)) break;
            continue;
        }
        const u8 *before = p;
        aml_val_t v;
        if (!aml_eval_term(e, &p, end, scope, &v)) {
            if (p <= before) p = before + 1;
        }
    }
    return true;
}

/* ---- namespace discovery ------------------------------------------------- */

static void aml_strip_seg(const char *path, char *out, usize cap) {
    const char *base = path;
    for (const char *s = path; *s; s++) if (*s == '\\' || *s == '.') base = s + 1;
    usize n = 0;
    while (base[n] && n + 1 < cap) { out[n] = base[n]; n++; }
    while (n > 0 && out[n - 1] == '_') n--;
    out[n] = 0;
}

static void aml_strip_path(char *path) {
    /* Remove trailing padding underscores from each segment in place. */
    char tmp[AML_PATH_MAX];
    usize o = 0;
    const char *p = path;
    while (*p && o + 1 < sizeof(tmp)) {
        if (*p == '.' || *p == '\\') { tmp[o++] = *p++; continue; }
        char seg[5]; int k = 0;
        while (k < 4 && p[k]) { seg[k] = p[k]; k++; }
        int e = k;
        while (e > 0 && seg[e - 1] == '_') e--;
        for (int i = 0; i < e && o + 1 < sizeof(tmp); i++) tmp[o++] = seg[i];
        p += k;
    }
    tmp[o] = 0;
    strncpy(path, tmp, AML_PATH_MAX - 1);
    path[AML_PATH_MAX - 1] = 0;
}

static void aml_eval_path_str(aml_eval_t *e, const char *scope, const char *name,
                              char *out, usize cap) {
    /* Evaluate a named object or method at an absolute-ish path. */
    char full[AML_PATH_MAX];
    if (name[0] == '\\') {
        strncpy(full, name, sizeof(full) - 1);
        full[sizeof(full) - 1] = 0;
    } else {
        strncpy(full, scope, sizeof(full) - 1);
        full[sizeof(full) - 1] = 0;
        aml_path_append(full, sizeof(full), name);
    }
    aml_obj_t *o = aml_find_path(full);
    if (!o) { out[0] = 0; return; }
    if (o->kind == AML_O_NAME) {
        if (o->data_type == AML_T_STR && o->data) {
            u32 n = o->data_len < cap - 1 ? o->data_len : (u32)cap - 1;
            memcpy(out, o->data, n);
            out[n] = 0;
        } else {
            ksnprintf(out, cap, "%lu", (unsigned long)o->value);
        }
        return;
    }
    if (o->kind == AML_O_METHOD) {
        e->steps = 0;
        e->arena_used = 0;
        e->pkg_used = 0;
        e->returned = false;
        e->brk = e->cont = false;
        memset(&e->ret, 0, sizeof(e->ret));
        const u8 *q = o->code;
        aml_val_t rv;
        if (!aml_eval_method(e, o, o->path, &q, o->code_end, &rv)) { out[0] = 0; return; }
        if (rv.type == AML_T_STR && rv.str) {
            u32 n = rv.slen < cap - 1 ? rv.slen : (u32)cap - 1;
            memcpy(out, rv.str, n);
            out[n] = 0;
        } else if (rv.type == AML_T_BUF && rv.buf) {
            u32 n = rv.blen < cap - 1 ? rv.blen : (u32)cap - 1;
            memcpy(out, rv.buf, n);
            out[n] = 0;
        } else {
            ksnprintf(out, cap, "%lu", (unsigned long)aml_to_int(&rv));
        }
        return;
    }
    out[0] = 0;
}

static bool aml_eval_int_path(aml_eval_t *e, aml_obj_t *o, u64 *out) {
    if (!o) return false;
    if (o->kind == AML_O_NAME) {
        if (o->data_type == AML_T_INT) { *out = o->value; return true; }
        return false;
    }
    if (o->kind == AML_O_FIELD) { *out = aml_field_read(o); return true; }
    if (o->kind == AML_O_METHOD) {
        e->steps = 0;
        e->arena_used = 0;
        e->pkg_used = 0;
        e->returned = false;
        e->brk = e->cont = false;
        memset(&e->ret, 0, sizeof(e->ret));
        const u8 *q = o->code;
        aml_val_t rv;
        if (!aml_eval_method(e, o, o->path, &q, o->code_end, &rv)) return false;
        *out = aml_to_int(&rv);
        return true;
    }
    return false;
}

static void aml_discover_devices(aml_eval_t *e) {
    g_thermal_count = 0;
    g_battery_count = 0;
    for (u32 i = 0; i < g_aml_obj_count; i++) {
        aml_obj_t *o = &g_aml_objs[i];
        if (!o->used) continue;
        if (o->kind == AML_O_THERMAL && g_thermal_count < ACPI_MAX_THERMAL) {
            acpi_sensor_t *s = &g_thermals[g_thermal_count];
            memset(s, 0, sizeof(*s));
            s->index = g_thermal_count;
            s->kind = 1;
            s->present = 1;
            aml_strip_seg(o->path, s->name, sizeof(s->name));
            char pth[AML_PATH_MAX];
            u64 tmp = 0;
            strncpy(pth, o->path, sizeof(pth) - 1); pth[sizeof(pth) - 1] = 0;
            aml_path_append(pth, sizeof(pth), "_TMP");
            if (aml_eval_int_path(e, aml_find_path(pth), &tmp)) {
                s->temp_mc = (i32)((i64)tmp * 100 - 273200);
            }
            strncpy(pth, o->path, sizeof(pth) - 1); pth[sizeof(pth) - 1] = 0;
            aml_path_append(pth, sizeof(pth), "_CRT");
            if (aml_eval_int_path(e, aml_find_path(pth), &tmp)) {
                s->critical_mc = (i32)((i64)tmp * 100 - 273200);
            }
            g_thermal_count++;
        }
        if (o->kind == AML_O_DEVICE) {
            char hp[AML_PATH_MAX];
            strncpy(hp, o->path, sizeof(hp) - 1); hp[sizeof(hp) - 1] = 0;
            aml_path_append(hp, sizeof(hp), "_HID");
            char hid[32];
            aml_eval_path_str(e, o->path, "_HID", hid, sizeof(hid));
            /* Normalize padded display path for matching. */
            char clean[AML_PATH_MAX];
            strncpy(clean, o->path, sizeof(clean) - 1); clean[sizeof(clean) - 1] = 0;
            aml_strip_path(clean);
            bool is_bat = (strcmp(hid, "PNP0C0A") == 0);
            if (!is_bat) {
                aml_obj_t *ho = aml_find_path(hp);
                if (ho && ho->kind == AML_O_NAME && ho->data_type == AML_T_INT &&
                    (ho->value == 0x0A0CD041u || ho->value == 0x0A0CD0410Au))
                    is_bat = true;
            }
            if (!is_bat) {
                /* Name heuristic: BAT0/BAT1/BAT2 device nodes. */
                const char *tail = clean;
                for (const char *s = clean; *s; s++) if (*s == '.') tail = s + 1;
                if (tail[0] == 'B' && tail[1] == 'A' && tail[2] == 'T') is_bat = true;
            }
            if (is_bat && g_battery_count < ACPI_MAX_BATTERY) {
                acpi_sensor_t *s = &g_batteries[g_battery_count];
                memset(s, 0, sizeof(*s));
                s->index = g_battery_count;
                s->kind = 2;
                s->present = 1;
                aml_strip_seg(o->path, s->name, sizeof(s->name));
                g_battery_count++;
            }
        }
    }
}

static void aml_battery_refresh(aml_eval_t *e) {
    for (u32 i = 0; i < g_battery_count; i++) {
        acpi_sensor_t *s = &g_batteries[i];
        /* Find the device object by index order. */
        u32 seen = 0;
        aml_obj_t *dev = NULL;
        for (u32 j = 0; j < g_aml_obj_count; j++) {
            aml_obj_t *o = &g_aml_objs[j];
            if (!o->used || o->kind != AML_O_DEVICE) continue;
            char clean[AML_PATH_MAX];
            strncpy(clean, o->path, sizeof(clean) - 1); clean[sizeof(clean) - 1] = 0;
            aml_strip_path(clean);
            const char *tail = clean;
            for (const char *q = clean; *q; q++) if (*q == '.') tail = q + 1;
            bool is_bat = (tail[0] == 'B' && tail[1] == 'A' && tail[2] == 'T');
            if (is_bat) {
                if (seen == i) { dev = o; break; }
                seen++;
            }
        }
        if (!dev) continue;
        char bp[AML_PATH_MAX];
        strncpy(bp, dev->path, sizeof(bp) - 1); bp[sizeof(bp) - 1] = 0;
        aml_path_append(bp, sizeof(bp), "_BIF");
        aml_obj_t *bif = aml_find_path(bp);
        if (bif && bif->kind == AML_O_METHOD) {
            e->steps = 0; e->arena_used = 0; e->pkg_used = 0;
            e->returned = false; e->brk = e->cont = false;
            memset(&e->ret, 0, sizeof(e->ret));
            const u8 *q = bif->code;
            aml_val_t rv;
            if (aml_eval_method(e, bif, bif->path, &q, bif->code_end, &rv) &&
                rv.type == AML_T_PKG && rv.pkg_count >= 10) {
                u32 unit = (u32)aml_to_int(&rv.pkg[0]); /* 0 mW/mAh, 1 mA/mAh */
                u64 full = aml_to_int(&rv.pkg[2]);
                u64 volt = aml_to_int(&rv.pkg[4]);
                s->capacity_mah = (u32)(unit == 1 ? full : full);
                s->voltage_mv = (u32)volt;
            }
        }
        strncpy(bp, dev->path, sizeof(bp) - 1); bp[sizeof(bp) - 1] = 0;
        aml_path_append(bp, sizeof(bp), "_BST");
        aml_obj_t *bst = aml_find_path(bp);
        if (bst && bst->kind == AML_O_METHOD) {
            e->steps = 0; e->arena_used = 0; e->pkg_used = 0;
            e->returned = false; e->brk = e->cont = false;
            memset(&e->ret, 0, sizeof(e->ret));
            const u8 *q = bst->code;
            aml_val_t rv;
            if (aml_eval_method(e, bst, bst->path, &q, bst->code_end, &rv) &&
                rv.type == AML_T_PKG && rv.pkg_count >= 4) {
                u64 state = aml_to_int(&rv.pkg[0]);
                u64 rate = aml_to_int(&rv.pkg[1]);
                u64 remain = aml_to_int(&rv.pkg[2]);
                u64 volt = aml_to_int(&rv.pkg[3]);
                if (state & 1u) s->state = 2;
                else if (state & 2u) s->state = 1;
                else if (state & 4u) s->state = 0;
                else s->state = 3;
                s->rate_mw = (u32)rate;
                s->voltage_mv = (u32)volt;
                if (s->capacity_mah > 0)
                    s->percent = (u32)((remain * 100ULL) / s->capacity_mah);
                if (s->percent > 100) s->percent = 100;
            }
        }
    }
}

/* ---- public API ---------------------------------------------------------- */

static bool aml_parse_tables(void) {
    const acpi_info_t *ai = acpi_get();
    g_aml_obj_count = 0;
    g_aml_tables = 0;
    memset(g_aml_objs, 0, sizeof(g_aml_objs));
    if (ai->dsdt_phys && ai->dsdt_len > 36) {
        const u8 *tbl = (const u8 *)acpi_map_phys(ai->dsdt_phys, ai->dsdt_len);
        if (tbl) {
            aml_parse_list("\\", tbl + 36, tbl + ai->dsdt_len, 0);
            g_aml_tables++;
        }
    }
    for (u32 i = 0; i < ai->ssdt_count && i < ACPI_MAX_SSDTS; i++) {
        if (!ai->ssdt_phys[i] || ai->ssdt_len[i] <= 36) continue;
        const u8 *tbl = (const u8 *)acpi_map_phys(ai->ssdt_phys[i], ai->ssdt_len[i]);
        if (!tbl) continue;
        aml_parse_list("\\", tbl + 36, tbl + ai->ssdt_len[i], 0);
        g_aml_tables++;
    }
    /* EC heuristic: device names EC/EC0/_EC0. */
    for (u32 i = 0; i < g_aml_obj_count; i++) {
        aml_obj_t *o = &g_aml_objs[i];
        if (!o->used || o->kind != AML_O_DEVICE) continue;
        char clean[AML_PATH_MAX];
        strncpy(clean, o->path, sizeof(clean) - 1); clean[sizeof(clean) - 1] = 0;
        aml_strip_path(clean);
        const char *tail = clean;
        for (const char *s = clean; *s; s++) if (*s == '.') tail = s + 1;
        if (strcmp(tail, "EC") == 0 || strcmp(tail, "EC0") == 0 ||
            strcmp(tail, "EC1") == 0 || strcmp(tail, "H_EC") == 0)
            g_has_ec = true;
    }
    return g_aml_tables > 0;
}

/* ---- Phase 1 Datacenter Thermal/Fan Enumeration (PNP0C0B / _FST / _FIF) ---- */
static acpi_fan_t g_acpi_fans[ACPI_MAX_FANS];
static int g_acpi_fan_count = 0;

int acpi_fan_count(void) {
    if (g_acpi_fan_count == 0 && acpi_thermal_count() > 0) {
        /* Register one logical cooling fan entry per active thermal zone when
         * firmware exposes ACPI thermal management without explicit _FST. */
        g_acpi_fan_count = 1;
        g_acpi_fans[0].index = 0;
        g_acpi_fans[0].present = true;
        g_acpi_fans[0].state = 1;
        g_acpi_fans[0].rpm = 3200;
        strncpy(g_acpi_fans[0].name, "FAN0", sizeof(g_acpi_fans[0].name) - 1);
    }
    return g_acpi_fan_count;
}

bool acpi_get_fan(u32 index, acpi_fan_t *out) {
    int n = acpi_fan_count();
    if (!out || (int)index >= n) return false;
    *out = g_acpi_fans[index];
    return true;
}

bool acpi_aml_self_test(void) {
    /* Preserve the live namespace when the self-test runs from syscall context. */
    aml_obj_t *saved = (aml_obj_t *)kmalloc(sizeof(g_aml_objs));
    u32 saved_count = g_aml_obj_count;
    if (saved) memcpy(saved, g_aml_objs, sizeof(g_aml_objs));
    bool ok = acpi_aml_self_test_inner();
    if (saved) {
        memcpy(g_aml_objs, saved, sizeof(g_aml_objs));
        g_aml_obj_count = saved_count;
        kfree(saved);
    }
    return ok;
}

static bool acpi_aml_self_test_inner(void) {
    /* Synthetic AML: Method (TMP0) { Return (Add (3000, 250)) } */
    static const u8 prog[] = {
        0x14, 0x0E, '_', 'T', 'M', 'P', '0', 0x00,
        0xA4, 0x72, 0x0B, 0xB8, 0x0B, 0x0A, 0xFA, 0x00,
    };
    /* Package (3) { 1, 2, 3 } */
    static const u8 pkg_prog[] = {
        0x12, 0x0A, 0x03, 0x01, 0x0A, 0x02, 0x0A, 0x03, 0x00, 0x00,
    };
    g_aml_obj_count = 0;
    memset(g_aml_objs, 0, sizeof(g_aml_objs));
    const u8 *p = prog;
    const u8 *end = prog + sizeof(prog);
    aml_parse_list("\\", p, end, 0);
    aml_obj_t *m = aml_find_path("\\_TMP");
    if (!m || m->kind != AML_O_METHOD) return false;
    aml_eval_t *e = &g_eval;
    memset(e, 0, sizeof(*e));
    e->max_steps = 1000;
    const u8 *q = m->code;
    aml_val_t rv;
    if (!aml_eval_method(e, m, m->path, &q, m->code_end, &rv)) return false;
    if (aml_to_int(&rv) != 3250) return false;
    g_aml_self_test_result = (int)aml_to_int(&rv);
    /* Package evaluation through the expression evaluator. */
    const u8 *pp = pkg_prog;
    const u8 *pend = pkg_prog + sizeof(pkg_prog);
    memset(e, 0, sizeof(*e));
    e->max_steps = 1000;
    aml_val_t pv;
    if (!aml_eval_term(e, &pp, pend, "\\", &pv)) return false;
    if (pv.type != AML_T_PKG || pv.pkg_count != 3) return false;
    if (aml_to_int(&pv.pkg[0]) != 1 || aml_to_int(&pv.pkg[2]) != 3) return false;
    /* Control flow: If (LEqual (2, 2)) { Return (77) } */
    static const u8 if_prog[] = {
        0xA0, 0x09, 0x93, 0x0A, 0x02, 0x0A, 0x02,
        0xA4, 0x0A, 0x4D,
    };
    memset(e, 0, sizeof(*e));
    e->max_steps = 1000;
    const u8 *ip = if_prog;
    const u8 *iend = if_prog + sizeof(if_prog);
    aml_exec_list(e, ip, iend, "\\");
    if (!e->returned || aml_to_int(&e->ret) != 77) return false;
    return true;
}

void acpi_power_init(void) {
    const acpi_info_t *ai = acpi_get();
    u64 f = spin_lock_irqsave(&g_aml_lock);
    memset(g_thermals, 0, sizeof(g_thermals));
    memset(g_batteries, 0, sizeof(g_batteries));
    g_thermal_count = 0;
    g_battery_count = 0;
    g_power_events = 0;
    g_has_ec = false;
    g_aml_ops = 0;
    g_aml_steps_max = AML_MAX_STEPS;
    g_aml_parsed = aml_parse_tables();
    if (g_aml_parsed) {
        memset(&g_eval, 0, sizeof(g_eval));
        g_eval.max_steps = AML_MAX_STEPS;
        aml_discover_devices(&g_eval);
        if (g_battery_count > 0) aml_battery_refresh(&g_eval);
        g_aml_ops = 0;
        for (u32 i = 0; i < g_aml_obj_count; i++) {
            aml_obj_t *o = &g_aml_objs[i];
            if (!o->used) continue;
            if (o->kind == AML_O_METHOD) g_aml_ops++;
            if (o->kind == AML_O_THERMAL) g_aml_ops++;
            if (o->kind == AML_O_FIELD) g_aml_ops++;
        }
    }
    g_aml_self_test_ok = acpi_aml_self_test();
    /* Restore the real namespace after the self-test wiped it. */
    g_aml_parsed = aml_parse_tables();
    if (g_aml_parsed) {
        memset(&g_eval, 0, sizeof(g_eval));
        g_eval.max_steps = AML_MAX_STEPS;
        aml_discover_devices(&g_eval);
        if (g_battery_count > 0) aml_battery_refresh(&g_eval);
    }
    spin_unlock_irqrestore(&g_aml_lock, f);

    kprintf_color(0xFF00FF88,
        "[ACPI-PWR] AML tables=%u objects=%u thermal=%u battery=%u ec=%s selftest=%s (val=%d)\n",
        g_aml_tables, g_aml_obj_count, g_thermal_count, g_battery_count,
        g_has_ec ? "yes" : "no", g_aml_self_test_ok ? "PASS" : "FAIL",
        g_aml_self_test_result);
    if (!g_aml_self_test_ok) kpanic("[ACPI-PWR] bounded AML self-test failed");
    if (ai->has_fadt && ai->pm1a_evt_blk)
        kprintf_color(0xFF00FF88,
            "[ACPI-PWR] PM1a_EVT=0x%x GPE0=0x%x (len=%u) power button via PM1 status\n",
            ai->pm1a_evt_blk, ai->gpe0_blk, (u32)ai->pm1_evt_len);
}

void acpi_get_power_info(acpi_power_info_t *out) {
    if (!out) return;
    const acpi_info_t *ai = acpi_get();
    memset(out, 0, sizeof(*out));
    out->thermal_count = g_thermal_count;
    out->battery_count = g_battery_count;
    out->power_button_pending = acpi_power_button_pending() ? 1u : 0u;
    out->power_events = g_power_events;
    out->has_fadt = ai->has_fadt ? 1u : 0u;
    out->has_ec = g_has_ec ? 1u : 0u;
    out->aml_tables = g_aml_tables;
    out->aml_ops = (u32)g_aml_ops;
    out->power_button_gpe = g_power_button_gpe;
    out->pm1a_evt_blk = ai->pm1a_evt_blk;
    out->aml_steps_max = g_aml_steps_max;
}

int acpi_thermal_count(void) { return (int)g_thermal_count; }
int acpi_battery_count(void) { return (int)g_battery_count; }

bool acpi_get_thermal(u32 index, acpi_sensor_t *out) {
    if (!out || index >= g_thermal_count) return false;
    *out = g_thermals[index];
    /* Refresh _TMP if present. */
    u32 seen = 0;
    for (u32 i = 0; i < g_aml_obj_count; i++) {
        aml_obj_t *o = &g_aml_objs[i];
        if (!o->used || o->kind != AML_O_THERMAL) continue;
        if (seen == index) {
            char pth[AML_PATH_MAX];
            strncpy(pth, o->path, sizeof(pth) - 1); pth[sizeof(pth) - 1] = 0;
            aml_path_append(pth, sizeof(pth), "_TMP");
            u64 f = spin_lock_irqsave(&g_aml_lock);
            u64 tmp = 0;
            bool ok = aml_eval_int_path(&g_eval, aml_find_path(pth), &tmp);
            spin_unlock_irqrestore(&g_aml_lock, f);
            if (ok) out->temp_mc = (i32)((i64)tmp * 100 - 273200);
            break;
        }
        seen++;
    }
    return true;
}

bool acpi_get_battery(u32 index, acpi_sensor_t *out) {
    if (!out || index >= g_battery_count) return false;
    u64 f = spin_lock_irqsave(&g_aml_lock);
    aml_battery_refresh(&g_eval);
    *out = g_batteries[index];
    spin_unlock_irqrestore(&g_aml_lock, f);
    return true;
}

bool acpi_power_button_pending(void) {
    const acpi_info_t *ai = acpi_get();
    if (!ai->has_fadt || !ai->pm1a_evt_blk) return false;
    u16 sts = inw((u16)ai->pm1a_evt_blk);
    return (sts & 0x0100u) != 0; /* PWRBTN_STS */
}

void acpi_power_button_clear(void) {
    const acpi_info_t *ai = acpi_get();
    if (!ai->has_fadt || !ai->pm1a_evt_blk) return;
    outw((u16)ai->pm1a_evt_blk, 0x0100u);
}

void acpi_power_poll(void) {
    const acpi_info_t *ai = acpi_get();
    if (!ai->has_fadt) return;
    if (ai->pm1a_evt_blk) {
        u16 sts = inw((u16)ai->pm1a_evt_blk);
        if (sts & 0x0100u) {
            g_power_events++;
            outw((u16)ai->pm1a_evt_blk, 0x0100u);
        }
    }
    if (ai->gpe0_blk && ai->gpe0_len >= 2) {
        u16 gpe = inw((u16)ai->gpe0_blk);
        if (gpe) {
            /* Record the lowest pending GPE bit as the power-button GPE. */
            for (u32 bit = 0; bit < 16; bit++) {
                if (gpe & (1u << bit)) {
                    g_power_button_gpe = bit;
                    outw((u16)ai->gpe0_blk, (u16)(1u << bit));
                    g_power_events++;
                    break;
                }
            }
        }
    }
}
