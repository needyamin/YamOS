/* YamKernel — Intrusive Red-Black Tree (for O(log N) EEVDF runqueues) */
#ifndef _SCHED_RBTREE_H
#define _SCHED_RBTREE_H

#include <nexus/types.h>

typedef struct rb_node {
    u64             __rb_parent_color;
    struct rb_node *rb_right;
    struct rb_node *rb_left;
} __attribute__((aligned(8))) rb_node_t;

typedef struct {
    rb_node_t *rb_node;
} rb_root_t;

typedef struct {
    rb_root_t  rb_root;
    rb_node_t *rb_leftmost;
} rb_root_cached_t;

#define RB_ROOT_CACHED_INIT { { NULL }, NULL }

#define rb_entry(ptr, type, member) \
    ((type *)((char *)(ptr) - __builtin_offsetof(type, member)))

static inline void rb_link_node(rb_node_t *node, rb_node_t *parent, rb_node_t **rb_link) {
    node->__rb_parent_color = (u64)(uintptr_t)parent;
    node->rb_left = NULL;
    node->rb_right = NULL;
    *rb_link = node;
}

static inline rb_node_t *rb_first_cached(const rb_root_cached_t *root) {
    return root->rb_leftmost;
}

void rb_insert_color_cached(rb_node_t *node, rb_root_cached_t *root, bool leftmost);
void rb_erase_cached(rb_node_t *node, rb_root_cached_t *root);
rb_node_t *rb_next(const rb_node_t *node);

#endif /* _SCHED_RBTREE_H */
