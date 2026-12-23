/* YamKernel — Intrusive Red-Black Tree Implementation */
#include "rbtree.h"

#define RB_RED   0ULL
#define RB_BLACK 1ULL

static inline rb_node_t *rb_parent(const rb_node_t *n) {
    return (rb_node_t *)(uintptr_t)(n->__rb_parent_color & ~3ULL);
}

static inline u64 rb_color(const rb_node_t *n) {
    return n->__rb_parent_color & 1ULL;
}

static inline bool rb_is_red(const rb_node_t *n) {
    return n && rb_color(n) == RB_RED;
}

static inline bool rb_is_black(const rb_node_t *n) {
    return !n || rb_color(n) == RB_BLACK;
}

static inline void rb_set_parent(rb_node_t *n, rb_node_t *p) {
    n->__rb_parent_color = (u64)(uintptr_t)p | rb_color(n);
}

static inline void rb_set_parent_color(rb_node_t *n, rb_node_t *p, u64 color) {
    n->__rb_parent_color = (u64)(uintptr_t)p | (color & 1ULL);
}

static inline void rb_set_black(rb_node_t *n) {
    n->__rb_parent_color |= RB_BLACK;
}

static inline void rb_change_child(rb_node_t *old, rb_node_t *new_child,
                                   rb_node_t *parent, rb_root_t *root) {
    if (parent) {
        if (parent->rb_left == old) parent->rb_left = new_child;
        else parent->rb_right = new_child;
    } else {
        root->rb_node = new_child;
    }
}

static inline void rb_rotate_left(rb_node_t *node, rb_root_t *root) {
    rb_node_t *right = node->rb_right;
    rb_node_t *parent = rb_parent(node);

    node->rb_right = right->rb_left;
    if (right->rb_left) rb_set_parent(right->rb_left, node);
    right->rb_left = node;

    rb_set_parent(right, parent);
    rb_change_child(node, right, parent, root);
    rb_set_parent(node, right);
}

static inline void rb_rotate_right(rb_node_t *node, rb_root_t *root) {
    rb_node_t *left = node->rb_left;
    rb_node_t *parent = rb_parent(node);

    node->rb_left = left->rb_right;
    if (left->rb_right) rb_set_parent(left->rb_right, node);
    left->rb_right = node;

    rb_set_parent(left, parent);
    rb_change_child(node, left, parent, root);
    rb_set_parent(node, left);
}

static void rb_insert_color(rb_node_t *node, rb_root_t *root) {
    rb_node_t *parent = rb_parent(node);
    rb_node_t *gparent;

    while (parent && rb_is_red(parent)) {
        gparent = rb_parent(parent);
        if (parent == gparent->rb_left) {
            rb_node_t *uncle = gparent->rb_right;
            if (uncle && rb_is_red(uncle)) {
                rb_set_black(uncle);
                rb_set_black(parent);
                rb_set_parent_color(gparent, rb_parent(gparent), RB_RED);
                node = gparent;
                parent = rb_parent(node);
                continue;
            }
            if (parent->rb_right == node) {
                rb_node_t *tmp = parent;
                rb_rotate_left(parent, root);
                parent = node;
                node = tmp;
            }
            rb_set_black(parent);
            rb_set_parent_color(gparent, rb_parent(gparent), RB_RED);
            rb_rotate_right(gparent, root);
            break;
        } else {
            rb_node_t *uncle = gparent->rb_left;
            if (uncle && rb_is_red(uncle)) {
                rb_set_black(uncle);
                rb_set_black(parent);
                rb_set_parent_color(gparent, rb_parent(gparent), RB_RED);
                node = gparent;
                parent = rb_parent(node);
                continue;
            }
            if (parent->rb_left == node) {
                rb_node_t *tmp = parent;
                rb_rotate_right(parent, root);
                parent = node;
                node = tmp;
            }
            rb_set_black(parent);
            rb_set_parent_color(gparent, rb_parent(gparent), RB_RED);
            rb_rotate_left(gparent, root);
            break;
        }
    }
    if (root->rb_node) rb_set_black(root->rb_node);
}

void rb_insert_color_cached(rb_node_t *node, rb_root_cached_t *root, bool leftmost) {
    if (leftmost) root->rb_leftmost = node;
    rb_insert_color(node, &root->rb_root);
}

static void rb_erase_color(rb_node_t *node, rb_node_t *parent, rb_root_t *root) {
    rb_node_t *other;

    while ((!node || rb_is_black(node)) && node != root->rb_node) {
        if (parent->rb_left == node) {
            other = parent->rb_right;
            if (!other) break;
            if (rb_is_red(other)) {
                rb_set_black(other);
                rb_set_parent_color(parent, rb_parent(parent), RB_RED);
                rb_rotate_left(parent, root);
                other = parent->rb_right;
                if (!other) break;
            }
            if (rb_is_black(other->rb_left) && rb_is_black(other->rb_right)) {
                rb_set_parent_color(other, rb_parent(other), RB_RED);
                node = parent;
                parent = rb_parent(node);
            } else {
                if (rb_is_black(other->rb_right)) {
                    rb_set_black(other->rb_left);
                    rb_set_parent_color(other, rb_parent(other), RB_RED);
                    rb_rotate_right(other, root);
                    other = parent->rb_right;
                }
                rb_set_parent_color(other, rb_parent(other), rb_color(parent));
                rb_set_black(parent);
                if (other->rb_right) rb_set_black(other->rb_right);
                rb_rotate_left(parent, root);
                node = root->rb_node;
                break;
            }
        } else {
            other = parent->rb_left;
            if (!other) break;
            if (rb_is_red(other)) {
                rb_set_black(other);
                rb_set_parent_color(parent, rb_parent(parent), RB_RED);
                rb_rotate_right(parent, root);
                other = parent->rb_left;
                if (!other) break;
            }
            if (rb_is_black(other->rb_left) && rb_is_black(other->rb_right)) {
                rb_set_parent_color(other, rb_parent(other), RB_RED);
                node = parent;
                parent = rb_parent(node);
            } else {
                if (rb_is_black(other->rb_left)) {
                    rb_set_black(other->rb_right);
                    rb_set_parent_color(other, rb_parent(other), RB_RED);
                    rb_rotate_left(other, root);
                    other = parent->rb_left;
                }
                rb_set_parent_color(other, rb_parent(other), rb_color(parent));
                rb_set_black(parent);
                if (other->rb_left) rb_set_black(other->rb_left);
                rb_rotate_right(parent, root);
                node = root->rb_node;
                break;
            }
        }
    }
    if (node) rb_set_black(node);
}

static void rb_erase_raw(rb_node_t *node, rb_root_t *root) {
    rb_node_t *child, *parent;
    u64 color;

    if (!node->rb_left) {
        child = node->rb_right;
    } else if (!node->rb_right) {
        child = node->rb_left;
    } else {
        rb_node_t *old = node, *left;
        node = node->rb_right;
        while ((left = node->rb_left) != NULL) node = left;

        rb_change_child(old, node, rb_parent(old), root);
        child = node->rb_right;
        parent = rb_parent(node);
        color = rb_color(node);

        if (parent == old) {
            parent = node;
        } else {
            if (child) rb_set_parent(child, parent);
            parent->rb_left = child;
            node->rb_right = old->rb_right;
            rb_set_parent(old->rb_right, node);
        }

        node->__rb_parent_color = old->__rb_parent_color;
        node->rb_left = old->rb_left;
        rb_set_parent(old->rb_left, node);

        goto color;
    }

    parent = rb_parent(node);
    color = rb_color(node);
    if (child) rb_set_parent(child, parent);
    rb_change_child(node, child, parent, root);

color:
    if (color == RB_BLACK) rb_erase_color(child, parent, root);
}

void rb_erase_cached(rb_node_t *node, rb_root_cached_t *root) {
    if (root->rb_leftmost == node) {
        root->rb_leftmost = rb_next(node);
    }
    rb_erase_raw(node, &root->rb_root);
    node->__rb_parent_color = 0;
    node->rb_left = NULL;
    node->rb_right = NULL;
}

rb_node_t *rb_next(const rb_node_t *node) {
    rb_node_t *parent;
    if (!node) return NULL;
    if (node->rb_right) {
        node = node->rb_right;
        while (node->rb_left) node = node->rb_left;
        return (rb_node_t *)node;
    }
    while ((parent = rb_parent(node)) && node == parent->rb_right) {
        node = parent;
    }
    return parent;
}
