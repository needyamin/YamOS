/* ============================================================================
 * YamKernel — Freestanding UBSAN Runtime & KASAN-lite Hit Counters
 * Always compiled so /proc/sec_hardening can report ubsan_hits/kasan_hits.
 * Under `-fsanitize=undefined -DYAM_UBSAN`, GCC routes UB traps here.
 * ============================================================================ */
#include <nexus/types.h>
#include "../lib/kprintf.h"

static volatile u64 g_ubsan_hits = 0;
static volatile u64 g_kasan_hits = 0;

u64 ubsan_hit_count(void) {
    return __atomic_load_n(&g_ubsan_hits, __ATOMIC_RELAXED);
}

u64 kasan_hit_count(void) {
    return __atomic_load_n(&g_kasan_hits, __ATOMIC_RELAXED);
}

void kasan_record_violation(const char *kind, const void *ptr) {
    __atomic_fetch_add(&g_kasan_hits, 1u, __ATOMIC_RELAXED);
    kprintf_color(0xFFFF3333, "[KASAN] violation=%s ptr=%p\n",
                  kind ? kind : "unknown", ptr);
}

#ifdef YAM_UBSAN
typedef struct {
    const char *filename;
    u32 line;
    u32 column;
} ubsan_loc_t;

typedef struct {
    ubsan_loc_t loc;
} ubsan_generic_data_t;

static void ubsan_report(const char *kind, const ubsan_loc_t *loc) {
    __atomic_fetch_add(&g_ubsan_hits, 1u, __ATOMIC_RELAXED);
    if (loc && loc->filename) {
        kprintf_color(0xFFFF3333, "[UBSAN] %s at %s:%u:%u\n",
                      kind, loc->filename, loc->line, loc->column);
    } else {
        kprintf_color(0xFFFF3333, "[UBSAN] %s\n", kind);
    }
}

void __ubsan_handle_add_overflow(void *data, void *lhs, void *rhs) { (void)lhs; (void)rhs; ubsan_report("add_overflow", &((ubsan_generic_data_t *)data)->loc); }
void __ubsan_handle_sub_overflow(void *data, void *lhs, void *rhs) { (void)lhs; (void)rhs; ubsan_report("sub_overflow", &((ubsan_generic_data_t *)data)->loc); }
void __ubsan_handle_mul_overflow(void *data, void *lhs, void *rhs) { (void)lhs; (void)rhs; ubsan_report("mul_overflow", &((ubsan_generic_data_t *)data)->loc); }
void __ubsan_handle_negate_overflow(void *data, void *old) { (void)old; ubsan_report("negate_overflow", &((ubsan_generic_data_t *)data)->loc); }
void __ubsan_handle_divrem_overflow(void *data, void *lhs, void *rhs) { (void)lhs; (void)rhs; ubsan_report("divrem_overflow", &((ubsan_generic_data_t *)data)->loc); }
void __ubsan_handle_shift_out_of_bounds(void *data, void *lhs, void *rhs) { (void)lhs; (void)rhs; ubsan_report("shift_oob", &((ubsan_generic_data_t *)data)->loc); }
void __ubsan_handle_out_of_bounds(void *data, void *idx) { (void)idx; ubsan_report("out_of_bounds", &((ubsan_generic_data_t *)data)->loc); }
void __ubsan_handle_type_mismatch_v1(void *data, void *ptr) { (void)ptr; ubsan_report("type_mismatch_v1", &((ubsan_generic_data_t *)data)->loc); }
void __ubsan_handle_pointer_overflow(void *data, void *base, void *res) { (void)base; (void)res; ubsan_report("pointer_overflow", &((ubsan_generic_data_t *)data)->loc); }
void __ubsan_handle_builtin_unreachable(void *data) { ubsan_report("unreachable", &((ubsan_generic_data_t *)data)->loc); }
void __ubsan_handle_missing_return(void *data) { ubsan_report("missing_return", &((ubsan_generic_data_t *)data)->loc); }
void __ubsan_handle_vla_bound_not_positive(void *data, void *bound) { (void)bound; ubsan_report("vla_bound", &((ubsan_generic_data_t *)data)->loc); }
void __ubsan_handle_nonnull_arg(void *data) { ubsan_report("nonnull_arg", &((ubsan_generic_data_t *)data)->loc); }
void __ubsan_handle_nonnull_return_v1(void *data, void *loc_ptr) { (void)loc_ptr; ubsan_report("nonnull_return", &((ubsan_generic_data_t *)data)->loc); }
void __ubsan_handle_load_invalid_value(void *data, void *val) { (void)val; ubsan_report("load_invalid_value", &((ubsan_generic_data_t *)data)->loc); }
void __ubsan_handle_invalid_builtin(void *data) { ubsan_report("invalid_builtin", &((ubsan_generic_data_t *)data)->loc); }
void __ubsan_handle_alignment_assumption(void *data, void *ptr, void *align, void *off) { (void)ptr; (void)align; (void)off; ubsan_report("alignment", &((ubsan_generic_data_t *)data)->loc); }
/* -fno-sanitize-recover=all abort variants */
void __ubsan_handle_add_overflow_abort(void *d, void *l, void *r) { __ubsan_handle_add_overflow(d, l, r); }
void __ubsan_handle_sub_overflow_abort(void *d, void *l, void *r) { __ubsan_handle_sub_overflow(d, l, r); }
void __ubsan_handle_mul_overflow_abort(void *d, void *l, void *r) { __ubsan_handle_mul_overflow(d, l, r); }
void __ubsan_handle_negate_overflow_abort(void *d, void *o) { __ubsan_handle_negate_overflow(d, o); }
void __ubsan_handle_divrem_overflow_abort(void *d, void *l, void *r) { __ubsan_handle_divrem_overflow(d, l, r); }
void __ubsan_handle_shift_out_of_bounds_abort(void *d, void *l, void *r) { __ubsan_handle_shift_out_of_bounds(d, l, r); }
void __ubsan_handle_out_of_bounds_abort(void *d, void *i) { __ubsan_handle_out_of_bounds(d, i); }
void __ubsan_handle_type_mismatch_v1_abort(void *d, void *p) { __ubsan_handle_type_mismatch_v1(d, p); }
void __ubsan_handle_pointer_overflow_abort(void *d, void *b, void *r) { __ubsan_handle_pointer_overflow(d, b, r); }
void __ubsan_handle_builtin_unreachable_abort(void *d) { __ubsan_handle_builtin_unreachable(d); }
void __ubsan_handle_nonnull_arg_abort(void *d) { __ubsan_handle_nonnull_arg(d); }
void __ubsan_handle_load_invalid_value_abort(void *d, void *v) { __ubsan_handle_load_invalid_value(d, v); }
#endif
