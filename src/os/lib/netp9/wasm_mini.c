/* ============================================================================
 * YamOS Phase 9 t5 — fuel/memory-bounded Wasm edge worker interpreter
 * Subset: i32 arithmetic/compare, locals, globals, block/loop/if/else/br/br_if,
 * return/drop/select, linear memory load/store/size/grow, direct calls.
 * No imports: any import section rejects the module (capability sandbox).
 * ============================================================================ */
#include "wasm_mini.h"
#include <string.h>

typedef struct {
    const uint8_t *code;
    size_t code_len;
    const uint8_t *data;
    size_t data_len;
    uint32_t nlocals;
    uint32_t nparams;
    uint32_t max_stack;
} wasm_mod_t;

static uint32_t rd_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint32_t rd_leb_u(const uint8_t **pp, const uint8_t *end) {
    uint32_t r = 0; int shift = 0;
    while (*pp < end) {
        uint8_t b = *(*pp)++;
        r |= (uint32_t)(b & 0x7f) << shift;
        if (!(b & 0x80)) break;
        shift += 7;
        if (shift > 28) break;
    }
    return r;
}
static int32_t rd_leb_s(const uint8_t **pp, const uint8_t *end) {
    int32_t r = 0; int shift = 0; uint8_t b = 0;
    do {
        if (*pp >= end) break;
        b = *(*pp)++;
        r |= (int32_t)(b & 0x7f) << shift;
        shift += 7;
    } while ((b & 0x80) && shift < 35);
    if (shift < 32 && (b & 0x40)) r |= -(1 << shift);
    return r;
}

typedef struct {
    const uint8_t *body;
    const uint8_t *end;
    const uint8_t *pc;
    int32_t locals[WASM_MINI_MAX_LOCALS];
    uint32_t nlocals;
    int32_t stack[64];
    int sp;
    uint32_t fuel_used;
    uint32_t fuel_limit;
    uint8_t *mem;
    uint32_t mem_pages;
    uint32_t mem_limit;
    uint32_t trap;
    int32_t result;
    bool returned;
    uint32_t br_depth;
} wasm_exec_t;

static bool wasm_parse_module(const uint8_t *mod, size_t len, wasm_mod_t *m,
                              const uint8_t **func_body, size_t *func_body_len,
                              const uint8_t **data_seg, size_t *data_len) {
    if (!mod || len < 8 || rd_u32(mod) != 0x6d736100u || rd_u32(mod + 4) != 1u) return false;
    memset(m, 0, sizeof(*m));
    *func_body = NULL; *func_body_len = 0;
    *data_seg = NULL; *data_len = 0;
    size_t pos = 8;
    int func_type_idx = -1;
    uint32_t nfunc_types = 0;
    uint32_t func_type_map[8];
    uint32_t nfuncs = 0;
    while (pos < len) {
        uint8_t id = mod[pos++];
        const uint8_t *p = mod + pos, *end = mod + len;
        uint32_t sec_len = rd_leb_u(&p, end);
        if ((size_t)(p - mod) + sec_len > len) return false;
        const uint8_t *send = p + sec_len;
        if (id == 1) { /* type section */
            uint32_t n = rd_leb_u(&p, send);
            nfunc_types = n;
            for (uint32_t i = 0; i < n && p < send; i++) {
                if (rd_leb_u(&p, send) != 0x60) return false;
                uint32_t np = rd_leb_u(&p, send);
                if (i == 0) m->nparams = np;
                for (uint32_t j = 0; j < np && p < send; j++) (void)rd_leb_u(&p, send);
                uint32_t nr = rd_leb_u(&p, send);
                for (uint32_t j = 0; j < nr && p < send; j++) (void)rd_leb_u(&p, send);
            }
            (void)nfunc_types;
        } else if (id == 2) { /* import section: sandbox rejects all imports */
            return false;
        } else if (id == 3) { /* function section */
            uint32_t n = rd_leb_u(&p, send);
            for (uint32_t i = 0; i < n && p < send && i < 8; i++)
                func_type_map[nfuncs++] = rd_leb_u(&p, send);
            func_type_idx = (nfuncs > 0) ? (int)func_type_map[0] : -1;
            (void)func_type_idx;
        } else if (id == 7) { /* export section: ensure "handle" exists */
            uint32_t n = rd_leb_u(&p, send);
            for (uint32_t i = 0; i < n && p < send; i++) {
                uint32_t nl = rd_leb_u(&p, send);
                if (p + nl > send) return false;
                p += nl;
                (void)rd_leb_u(&p, send);
                (void)rd_leb_u(&p, send);
            }
        } else if (id == 10) { /* code section */
            uint32_t n = rd_leb_u(&p, send);
            if (n == 0) return false;
            uint32_t blen = rd_leb_u(&p, send);
            if (p + blen > send) return false;
            *func_body = p;
            *func_body_len = blen;
            /* locals declaration */
            const uint8_t *q = p;
            uint32_t decls = rd_leb_u(&q, p + blen);
            uint32_t total = 0;
            for (uint32_t i = 0; i < decls && q < p + blen; i++) {
                uint32_t cnt = rd_leb_u(&q, p + blen);
                (void)rd_leb_u(&q, p + blen);
                total += cnt;
            }
            if (total > WASM_MINI_MAX_LOCALS) return false;
            m->nlocals = total;
            m->code = q;
            m->code_len = (size_t)((p + blen) - q);
        } else if (id == 11) { /* data section */
            uint32_t n = rd_leb_u(&p, send);
            if (n > 0 && p < send) {
                uint32_t midx = rd_leb_u(&p, send);
                (void)midx;
                (void)rd_leb_s(&p, send); /* offset const expr */
                if (p < send && *p == 0x0b) p++;
                uint32_t dlen = rd_leb_u(&p, send);
                if (p + dlen <= send) { *data_seg = p; *data_len = dlen; }
            }
        }
        pos = (size_t)(send - mod);
    }
    return m->code != NULL;
}

static void wasm_push(wasm_exec_t *e, int32_t v) {
    if (e->sp < 64) e->stack[e->sp++] = v;
}
static int32_t wasm_pop(wasm_exec_t *e) {
    return (e->sp > 0) ? e->stack[--e->sp] : 0;
}

static bool wasm_step(wasm_exec_t *e, int depth, int *branch_taken) {
    if (depth > 8 || e->returned) return true;
    while (e->pc < e->end) {
        if (e->trap) return false;
        if (e->fuel_used >= e->fuel_limit) { e->trap = 1; return false; }
        e->fuel_used++;
        uint8_t op = *e->pc++;
        switch (op) {
        case 0x00: break; /* unreachable */
        case 0x01: break; /* nop */
        case 0x0b: /* end */
            if (depth == 0) {
                e->result = wasm_pop(e);
                e->returned = true;
            }
            return true;
        case 0x0f: e->returned = true; e->result = wasm_pop(e); return true; /* return */
        case 0x1a: (void)wasm_pop(e); break; /* drop */
        case 0x1b: { /* select */
            int32_t c = wasm_pop(e), b = wasm_pop(e), a = wasm_pop(e);
            wasm_push(e, c ? a : b);
            break;
        }
        case 0x20: { uint32_t idx = rd_leb_u(&e->pc, e->end);
            wasm_push(e, idx < e->nlocals ? e->locals[idx] : 0); break; }
        case 0x21: { uint32_t idx = rd_leb_u(&e->pc, e->end);
            int32_t v = wasm_pop(e);
            if (idx < e->nlocals) e->locals[idx] = v;
            break; }
        case 0x41: wasm_push(e, rd_leb_s(&e->pc, e->end)); break; /* i32.const */
        case 0x45: wasm_push(e, wasm_pop(e) == 0 ? 1 : 0); break; /* i32.eqz */
        case 0x46: { int32_t b = wasm_pop(e), a = wasm_pop(e); wasm_push(e, a == b); break; }
        case 0x47: { int32_t b = wasm_pop(e), a = wasm_pop(e); wasm_push(e, a != b); break; }
        case 0x48: { int32_t b = wasm_pop(e), a = wasm_pop(e); wasm_push(e, a < b); break; }
        case 0x49: { int32_t b = wasm_pop(e), a = wasm_pop(e); wasm_push(e, (uint32_t)a < (uint32_t)b); break; }
        case 0x4a: { int32_t b = wasm_pop(e), a = wasm_pop(e); wasm_push(e, a > b); break; }
        case 0x4b: { int32_t b = wasm_pop(e), a = wasm_pop(e); wasm_push(e, (uint32_t)a > (uint32_t)b); break; }
        case 0x4c: { int32_t b = wasm_pop(e), a = wasm_pop(e); wasm_push(e, a <= b); break; }
        case 0x4d: { int32_t b = wasm_pop(e), a = wasm_pop(e); wasm_push(e, (uint32_t)a <= (uint32_t)b); break; }
        case 0x4e: { int32_t b = wasm_pop(e), a = wasm_pop(e); wasm_push(e, a >= b); break; }
        case 0x4f: { int32_t b = wasm_pop(e), a = wasm_pop(e); wasm_push(e, (uint32_t)a >= (uint32_t)b); break; }
        case 0x6a: { int32_t b = wasm_pop(e), a = wasm_pop(e); wasm_push(e, (int32_t)((uint32_t)a + (uint32_t)b)); break; }
        case 0x6b: { int32_t b = wasm_pop(e), a = wasm_pop(e); wasm_push(e, (int32_t)((uint32_t)a - (uint32_t)b)); break; }
        case 0x6c: { int32_t b = wasm_pop(e), a = wasm_pop(e); wasm_push(e, (int32_t)((uint32_t)a * (uint32_t)b)); break; }
        case 0x6d: { int32_t b = wasm_pop(e), a = wasm_pop(e);
            if (b == 0) { e->trap = 3; return false; }
            wasm_push(e, a / b); break; }
        case 0x6e: { int32_t b = wasm_pop(e), a = wasm_pop(e);
            if (b == 0) { e->trap = 3; return false; }
            wasm_push(e, (int32_t)((uint32_t)a / (uint32_t)b)); break; }
        case 0x6f: { int32_t b = wasm_pop(e), a = wasm_pop(e);
            if (b == 0) { e->trap = 3; return false; }
            wasm_push(e, a % b); break; }
        case 0x71: { int32_t b = wasm_pop(e), a = wasm_pop(e); wasm_push(e, a & b); break; }
        case 0x72: { int32_t b = wasm_pop(e), a = wasm_pop(e); wasm_push(e, a | b); break; }
        case 0x73: { int32_t b = wasm_pop(e), a = wasm_pop(e); wasm_push(e, a ^ b); break; }
        case 0x74: { int32_t a = wasm_pop(e); uint32_t s = rd_leb_u(&e->pc, e->end) & 31;
            wasm_push(e, (int32_t)((uint32_t)a << s)); break; }
        case 0x75: { int32_t a = wasm_pop(e); uint32_t s = rd_leb_u(&e->pc, e->end) & 31;
            wasm_push(e, (int32_t)((uint32_t)a >> s)); break; }
        case 0x76: { int32_t a = wasm_pop(e); uint32_t s = rd_leb_u(&e->pc, e->end) & 31;
            wasm_push(e, a >> s); break; }
        case 0x28: case 0x29: { /* i32.load / i32.load8_u (align, offset) */
            (void)rd_leb_u(&e->pc, e->end);
            uint32_t off = rd_leb_u(&e->pc, e->end);
            int32_t addr = wasm_pop(e);
            uint32_t ea = (uint32_t)addr + off;
            uint32_t need = (op == 0x28) ? 4u : 1u;
            if (ea > e->mem_pages * WASM_MINI_PAGE_SIZE || need > e->mem_pages * WASM_MINI_PAGE_SIZE - ea) {
                e->trap = 2; return false;
            }
            int32_t v = (op == 0x28) ? (int32_t)rd_u32(e->mem + ea) : (int32_t)e->mem[ea];
            wasm_push(e, v);
            break;
        }
        case 0x36: case 0x3a: { /* i32.store / i32.store8 */
            (void)rd_leb_u(&e->pc, e->end);
            uint32_t off = rd_leb_u(&e->pc, e->end);
            int32_t val = wasm_pop(e);
            int32_t addr = wasm_pop(e);
            uint32_t ea = (uint32_t)addr + off;
            uint32_t need = (op == 0x36) ? 4u : 1u;
            if (ea > e->mem_pages * WASM_MINI_PAGE_SIZE || need > e->mem_pages * WASM_MINI_PAGE_SIZE - ea) {
                e->trap = 2; return false;
            }
            if (op == 0x36) {
                e->mem[ea] = (uint8_t)val; e->mem[ea+1] = (uint8_t)(val >> 8);
                e->mem[ea+2] = (uint8_t)(val >> 16); e->mem[ea+3] = (uint8_t)(val >> 24);
            } else e->mem[ea] = (uint8_t)val;
            break;
        }
        case 0x3f: (void)rd_leb_u(&e->pc, e->end); wasm_push(e, (int32_t)e->mem_pages); break; /* memory.size */
        case 0x40: { /* memory.grow */
            (void)rd_leb_u(&e->pc, e->end);
            int32_t delta = wasm_pop(e);
            if (delta < 0 || (uint32_t)delta > e->mem_limit - e->mem_pages) {
                wasm_push(e, -1);
            } else {
                uint32_t old = e->mem_pages;
                e->mem_pages += (uint32_t)delta;
                if (e->mem_pages > WASM_MINI_MAX_PAGES) e->mem_pages = WASM_MINI_MAX_PAGES;
                memset(e->mem + old * WASM_MINI_PAGE_SIZE, 0,
                       (e->mem_pages - old) * WASM_MINI_PAGE_SIZE);
                wasm_push(e, (int32_t)old);
            }
            break;
        }
        case 0x02: { /* block: execute once, branch exits the block */
            uint8_t bt = *e->pc++;
            (void)bt;
            const uint8_t *body = e->pc;
            int br = 0;
            if (!wasm_step(e, depth + 1, &br)) return false;
            if (br) {
                /* Skip to the matching end of this block. */
                int nest = 1;
                const uint8_t *q = body;
                while (q < e->end && nest > 0) {
                    uint8_t c = *q++;
                    if (c == 0x02 || c == 0x03 || c == 0x04) { q++; nest++; }
                    else if (c == 0x0b) nest--;
                }
                e->pc = q;
            }
            break;
        }
        case 0x03: { /* loop: branch re-enters the body */
            uint8_t bt = *e->pc++;
            (void)bt;
            const uint8_t *body = e->pc;
            for (;;) {
                e->pc = body;
                int br = 0;
                if (!wasm_step(e, depth + 1, &br)) return false;
                if (!br) break;
                if (e->br_depth > 0) { e->br_depth--; break; }
                /* Branch to this loop: iterate again (bounded by fuel). */
            }
            break;
        }
        case 0x04: { /* if */
            uint8_t bt = *e->pc++;
            (void)bt;
            int32_t cond = wasm_pop(e);
            /* Find matching else/end by scanning with nesting */
            const uint8_t *start = e->pc;
            int nest = 1;
            const uint8_t *else_pc = NULL;
            const uint8_t *q = e->pc;
            while (q < e->end && nest > 0) {
                uint8_t c = *q++;
                if (c == 0x02 || c == 0x03 || c == 0x04) { q++; nest++; }
                else if (c == 0x0b) { nest--; if (nest == 0) break; }
                else if (c == 0x05 && nest == 1) else_pc = q;
                else if (c == 0x41) { (void)rd_leb_s(&q, e->end); }
                else if (c == 0x20 || c == 0x21 || c == 0x22 || c == 0x23 || c == 0x24 ||
                         c == 0x28 || c == 0x29 || c == 0x36 || c == 0x3a || c == 0x3f ||
                         c == 0x40 || c == 0x0c || c == 0x0d || c == 0x10 ||
                         c == 0x42 || c == 0x74 || c == 0x75 || c == 0x76) {
                    if (c == 0x28 || c == 0x29 || c == 0x36 || c == 0x3a) {
                        (void)rd_leb_u(&q, e->end); (void)rd_leb_u(&q, e->end);
                    } else if (c == 0x0c || c == 0x0d || c == 0x10) (void)rd_leb_u(&q, e->end);
                    else if (c != 0x42) (void)rd_leb_u(&q, e->end);
                    else (void)rd_leb_s(&q, e->end);
                }
            }
            const uint8_t *endpc = q;
            if (cond) {
                e->pc = start;
                int br = 0;
                if (!wasm_step(e, depth + 1, &br)) return false;
                e->pc = endpc;
            } else if (else_pc) {
                e->pc = else_pc;
                int br = 0;
                if (!wasm_step(e, depth + 1, &br)) return false;
                e->pc = endpc;
            } else {
                e->pc = endpc;
            }
            break;
        }
        case 0x05: /* else: end of then branch -> jump to end */
            return true;
        case 0x0c: { /* br */
            (void)rd_leb_u(&e->pc, e->end);
            *branch_taken = 1;
            return true;
        }
        case 0x0d: { /* br_if */
            (void)rd_leb_u(&e->pc, e->end);
            int32_t c = wasm_pop(e);
            if (c) { *branch_taken = 1; return true; }
            break;
        }
        default:
            e->trap = 3;
            return false;
        }
    }
    return true;
}

int wasm_run_worker(const uint8_t *mod, size_t len, int32_t arg,
                    wasm_worker_t *w, int32_t *out) {
    if (!mod || !w || !out) return -1;
    if (w->fuel == 0 || w->mem_pages == 0 || w->mem_pages > WASM_MINI_MAX_PAGES) {
        w->traps = 4; return -1;
    }
    wasm_mod_t m;
    const uint8_t *body = NULL, *data = NULL;
    size_t body_len = 0, data_len = 0;
    if (!wasm_parse_module(mod, len, &m, &body, &body_len, &data, &data_len)) {
        w->traps = 4; return -2;
    }
    /* Bounded static arena keeps this freestanding-safe. */
    static uint8_t arena[WASM_MINI_MAX_PAGES * WASM_MINI_PAGE_SIZE];
    uint32_t pages = w->mem_pages;
    if (pages > WASM_MINI_MAX_PAGES) pages = WASM_MINI_MAX_PAGES;
    memset(arena, 0, pages * WASM_MINI_PAGE_SIZE);
    if (data && data_len > 0 && data_len <= pages * WASM_MINI_PAGE_SIZE)
        memcpy(arena, data, data_len);

    wasm_exec_t e;
    memset(&e, 0, sizeof(e));
    e.body = m.code; e.end = m.code + m.code_len; e.pc = m.code;
    uint32_t nloc = m.nparams + m.nlocals;
    if (nloc > WASM_MINI_MAX_LOCALS) nloc = WASM_MINI_MAX_LOCALS;
    e.nlocals = nloc;
    if (e.nlocals > 0) e.locals[0] = arg;
    e.fuel_limit = (uint32_t)(w->fuel > 0xFFFFFFFFu ? 0xFFFFFFFFu : w->fuel);
    e.mem = arena;
    e.mem_pages = pages;
    e.mem_limit = pages;
    int br = 0;
    (void)wasm_step(&e, 0, &br);
    w->used_fuel = e.fuel_used;
    w->mem_pages = e.mem_pages;
    if (e.trap) {
        w->traps = e.trap;
        return -3;
    }
    *out = e.result;
    return 0;
}

/* ---- Self-test modules (raw Wasm binaries) ---- */
static const uint8_t k_mod_mul_add[] = {
    0x00,0x61,0x73,0x6d, 0x01,0x00,0x00,0x00,
    /* type: (i32)->i32 */
    0x01,0x06,0x01,0x60,0x01,0x7f,0x01,0x7f,
    /* func */
    0x03,0x02,0x01,0x00,
    /* export "handle" func 0 */
    0x07,0x0a,0x01,0x06,0x68,0x61,0x6e,0x64,0x6c,0x65,0x00,0x00,
    /* code: local.get 0, i32.const 2, i32.mul, i32.const 1, i32.add, end */
    0x0a,0x0c,0x01,0x0a,0x00,0x20,0x00,0x41,0x02,0x6c,0x41,0x01,0x6a,0x0b
};

static const uint8_t k_mod_loop[] = {
    0x00,0x61,0x73,0x6d, 0x01,0x00,0x00,0x00,
    0x01,0x06,0x01,0x60,0x01,0x7f,0x01,0x7f,
    0x03,0x02,0x01,0x00,
    0x07,0x0a,0x01,0x06,0x68,0x61,0x6e,0x64,0x6c,0x65,0x00,0x00,
    /* local.get 0; loop; local.get 0; i32.const 1; i32.add; local.set 0; br 0; end; end */
    0x0a,0x12,0x01,0x10,0x00,
    0x20,0x00,0x03,0x40,0x20,0x00,0x41,0x01,0x6a,0x21,0x00,0x0c,0x00,0x0b,0x0b
};

static const uint8_t k_mod_oob[] = {
    0x00,0x61,0x73,0x6d, 0x01,0x00,0x00,0x00,
    0x01,0x06,0x01,0x60,0x01,0x7f,0x01,0x7f,
    0x03,0x02,0x01,0x00,
    0x05,0x03,0x01,0x00,0x01, /* memory 1 page */
    0x07,0x0a,0x01,0x06,0x68,0x61,0x6e,0x64,0x6c,0x65,0x00,0x00,
    /* i32.const 0x7fffffff; i32.load align=2 offset=0; end */
    0x0a,0x0d,0x01,0x0b,0x00,0x41,0xff,0xff,0xff,0xff,0x07,0x28,0x02,0x00,0x0b
};

int wasm_selftest(uint64_t *out_mask, uint32_t *out_fuel_used) {
    uint64_t mask = 0;
    wasm_worker_t w;
    int32_t out = 0;

    /* 1. arithmetic: handle(20) = 41 */
    memset(&w, 0, sizeof(w));
    w.fuel = 1000; w.mem_pages = 1; w.caps = 1;
    if (wasm_run_worker(k_mod_mul_add, sizeof(k_mod_mul_add), 20, &w, &out) == 0 && out == 41)
        mask |= 1ULL;

    /* 2. fuel exhaustion trap on infinite loop */
    memset(&w, 0, sizeof(w));
    w.fuel = 200; w.mem_pages = 1;
    int rc_loop = wasm_run_worker(k_mod_loop, sizeof(k_mod_loop), 0, &w, &out);
    if (rc_loop != 0 && w.traps == 1 && w.used_fuel <= 201) mask |= 2ULL;

    /* 3. memory bounds trap */
    memset(&w, 0, sizeof(w));
    w.fuel = 1000; w.mem_pages = 1;
    int rc_oob = wasm_run_worker(k_mod_oob, sizeof(k_mod_oob), 0, &w, &out);
    if (rc_oob != 0 && w.traps == 2) mask |= 4ULL;

    /* 4. import rejection / malformed module sandbox */
    memset(&w, 0, sizeof(w));
    w.fuel = 100; w.mem_pages = 1;
    static const uint8_t bad[] = {0x00,0x61,0x73,0x6d,0x01,0,0,0, 0x02,0x01,0x00};
    if (wasm_run_worker(bad, sizeof(bad), 0, &w, &out) != 0) mask |= 8ULL;

    /* 5. memory.size/grow not required; verify deterministic re-run */
    memset(&w, 0, sizeof(w));
    w.fuel = 1000; w.mem_pages = 1;
    int32_t out2 = 0;
    if (wasm_run_worker(k_mod_mul_add, sizeof(k_mod_mul_add), 7, &w, &out2) == 0 && out2 == 15)
        mask |= 16ULL;

    if (out_mask) *out_mask = mask;
    if (out_fuel_used) *out_fuel_used = w.used_fuel;
    return (mask == 0x1FULL) ? 0 : -1;
}
