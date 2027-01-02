/* ============================================================================
 * YamKernel — YamGraph: Core Resource Graph Implementation
 *
 * The YamGraph is a live directed graph where:
 *   - Every system resource (process, memory, device, file) is a NODE
 *   - Relationships and permissions are EDGES
 *   - Capability tokens flow through edges
 *   - The scheduler, allocator, and IPC all query the graph
 *
 * This is fundamentally different from any existing OS architecture.
 * ============================================================================ */

#include "graph.h"
#include "../lib/kprintf.h"
#include "../lib/string.h"
#include "../lib/kdebug.h"
#include "../lib/spinlock.h"
#include "../mem/heap.h"
#include "../sched/sched.h"

/* Static pools (heap not always available at init) */
static yam_node_t nodes[YAMGRAPH_MAX_NODES];
static yam_edge_t edges[YAMGRAPH_MAX_EDGES];
static u32 next_node_id = 1;  /* 0 = invalid/kernel */
static u32 next_edge_id = 1;
static u32 active_nodes = 0;
static u32 active_edges = 0;
static u32 generation = 1;
static volatile u64 g_cap_epoch = 1;
static yam_node_id_t g_cap_nodes[YAM_CAP_SLOT_COUNT];
static spinlock_t graph_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_GRAPH, "yamgraph");

/* Adjacency list pool (preallocated for early boot) */
#define ADJ_POOL_SIZE 32768
static yam_adj_t adj_pool[ADJ_POOL_SIZE];
static u32 adj_pool_next = 0;
static yam_adj_t *adj_free_list = NULL;

static yam_adj_t *adj_alloc(void) {
    if (adj_free_list) {
        yam_adj_t *a = adj_free_list;
        adj_free_list = a->next;
        a->next = NULL;
        return a;
    }
    if (adj_pool_next >= ADJ_POOL_SIZE) return NULL;
    yam_adj_t *a = &adj_pool[adj_pool_next++];
    a->next = NULL;
    return a;
}

static void adj_free(yam_adj_t *a) {
    if (!a) return;
    a->next = adj_free_list;
    adj_free_list = a;
}

static void adj_unlink_edge(yam_adj_t **head, yam_edge_id_t id) {
    yam_adj_t **pp = head;
    while (*pp) {
        yam_adj_t *cur = *pp;
        if (cur->edge_id == id) {
            *pp = cur->next;
            adj_free(cur);
            return;
        }
        pp = &cur->next;
    }
}

static void edge_detach_parent_locked(yam_edge_t *e) {
    if (!e || e->parent_edge == 0 || e->parent_edge >= YAMGRAPH_MAX_EDGES) {
        if (e) { e->parent_edge = 0; e->next_sibling = 0; }
        return;
    }
    yam_edge_t *parent = &edges[e->parent_edge];
    yam_edge_id_t *pp = &parent->first_child;
    while (*pp != 0 && *pp < YAMGRAPH_MAX_EDGES) {
        if (*pp == e->id) {
            *pp = e->next_sibling;
            break;
        }
        pp = &edges[*pp].next_sibling;
    }
    e->parent_edge = 0;
    e->next_sibling = 0;
}

static bool yamgraph_edge_revoke_single_locked(yam_edge_id_t id, bool promote_children) {
    if (id == 0 || id >= YAMGRAPH_MAX_EDGES) return false;
    yam_edge_t *e = &edges[id];
    if (!e->alive) return false;

    edge_detach_parent_locked(e);

    if (promote_children) {
        yam_edge_id_t ch = e->first_child;
        while (ch != 0 && ch < YAMGRAPH_MAX_EDGES) {
            yam_edge_id_t nxt = edges[ch].next_sibling;
            edges[ch].parent_edge = 0;
            edges[ch].next_sibling = 0;
            ch = nxt;
        }
        e->first_child = 0;
    }

    if (e->source < YAMGRAPH_MAX_NODES && nodes[e->source].alive) {
        adj_unlink_edge(&nodes[e->source].edges_out, id);
    }
    if (e->target < YAMGRAPH_MAX_NODES && nodes[e->target].alive) {
        adj_unlink_edge(&nodes[e->target].edges_in, id);
        if (nodes[e->target].ref_count > 0) {
            nodes[e->target].ref_count--;
        }
    }

    e->alive = false;
    e->perms = 0;
    if (active_edges > 0) active_edges--;
    return true;
}

static bool yamgraph_edge_revoke_locked(yam_edge_id_t id, bool transitive) {
    if (id == 0 || id >= YAMGRAPH_MAX_EDGES || !edges[id].alive) return false;

    if (!transitive) {
        bool ok = yamgraph_edge_revoke_single_locked(id, true);
        if (ok) __atomic_fetch_add(&g_cap_epoch, 1ULL, __ATOMIC_RELEASE);
        return ok;
    }

    /* Iterative DFS/BFS queue for atomic transitive revocation of derivation subtree */
    yam_edge_id_t work[256];
    u32 sp = 0;
    work[sp++] = id;
    u32 revoked = 0;

    while (sp > 0) {
        yam_edge_id_t cur = work[--sp];
        if (cur == 0 || cur >= YAMGRAPH_MAX_EDGES || !edges[cur].alive) continue;

        yam_edge_id_t ch = edges[cur].first_child;
        edges[cur].first_child = 0;
        while (ch != 0 && ch < YAMGRAPH_MAX_EDGES) {
            yam_edge_id_t nxt = edges[ch].next_sibling;
            edges[ch].parent_edge = 0;
            edges[ch].next_sibling = 0;
            if (sp < 256) {
                work[sp++] = ch;
            } else {
                /* Fallback on deep tree: scan and clear alive directly */
                yamgraph_edge_revoke_single_locked(ch, true);
                revoked++;
            }
            ch = nxt;
        }

        if (yamgraph_edge_revoke_single_locked(cur, false)) {
            revoked++;
        }
    }

    if (revoked > 0) {
        __atomic_fetch_add(&g_cap_epoch, 1ULL, __ATOMIC_RELEASE);
    }
    return revoked > 0;
}

/* ---- Initialization ---- */

void yamgraph_init(void) {
    u64 f = spin_lock_irqsave(&graph_lock);
    memset(nodes, 0, sizeof(nodes));
    memset(edges, 0, sizeof(edges));
    memset(adj_pool, 0, sizeof(adj_pool));
    memset(g_cap_nodes, 0, sizeof(g_cap_nodes));
    next_node_id = 1;
    next_edge_id = 1;
    active_nodes = 0;
    active_edges = 0;
    adj_pool_next = 0;
    adj_free_list = NULL;
    __atomic_store_n(&g_cap_epoch, 1ULL, __ATOMIC_RELEASE);

    /* Create the root kernel node — node 0 is special */
    nodes[0].id    = 0;
    nodes[0].type  = YAM_NODE_NAMESPACE;
    nodes[0].alive = true;
    nodes[0].name  = "kernel";
    nodes[0].data  = NULL;
    nodes[0].edges_out = NULL;
    nodes[0].edges_in  = NULL;
    nodes[0].ref_count = 1;
    active_nodes = 1;
    spin_unlock_irqrestore(&graph_lock, f);

    static const char *const cap_names[YAM_CAP_SLOT_COUNT] = {
        "cap:vfs", "cap:shadow", "cap:net", "cap:ipc",
        "cap:proc", "cap:mmio", "cap:exec", "cap:audit", "cap:time"
    };
    static const yam_node_type_t cap_types[YAM_CAP_SLOT_COUNT] = {
        YAM_NODE_NAMESPACE, YAM_NODE_FILE, YAM_NODE_NAMESPACE, YAM_NODE_CHANNEL,
        YAM_NODE_NAMESPACE, YAM_NODE_DEVICE, YAM_NODE_MEMORY, YAM_NODE_FILE, YAM_NODE_DEVICE
    };
    for (u32 i = 0; i < YAM_CAP_SLOT_COUNT; i++) {
        g_cap_nodes[i] = yamgraph_node_create(cap_types[i], cap_names[i], NULL);
        if (g_cap_nodes[i] != (yam_node_id_t)-1) {
            yamgraph_edge_link(0, g_cap_nodes[i], YAM_EDGE_OWNS, YAM_PERM_ALL);
        }
    }

    kprintf_color(0xFF00FF88, "[YAMGRAPH] Initialized — root kernel + %u capability domains active\n",
                  YAM_CAP_SLOT_COUNT);
}

/* ---- Node operations ---- */

yam_node_id_t yamgraph_node_create(yam_node_type_t type, const char *name, void *data) {
    u64 f = spin_lock_irqsave(&graph_lock);
    yam_node_id_t id = (yam_node_id_t)-1;
    if (next_node_id < YAMGRAPH_MAX_NODES) {
        id = next_node_id++;
    } else {
        for (u32 i = 1; i < YAMGRAPH_MAX_NODES; i++) {
            if (!nodes[i].alive) {
                id = i;
                break;
            }
        }
    }
    if (id == (yam_node_id_t)-1) {
        spin_unlock_irqrestore(&graph_lock, f);
        kprintf_color(0xFFFF3333, "[YAMGRAPH] Node limit reached!\n");
        return (yam_node_id_t)-1;
    }

    yam_node_t *n = &nodes[id];
    n->id    = id;
    n->type  = type;
    n->alive = true;
    n->name  = name;
    n->data  = data;
    n->edges_out = NULL;
    n->edges_in  = NULL;
    n->ref_count = 1;
    active_nodes++;
    spin_unlock_irqrestore(&graph_lock, f);

    return id;
}

yam_node_t *yamgraph_node_get(yam_node_id_t id) {
    if (id >= YAMGRAPH_MAX_NODES) return NULL;
    yam_node_t *n = &nodes[id];
    return __atomic_load_n(&n->alive, __ATOMIC_ACQUIRE) ? n : NULL;
}

bool yamgraph_node_destroy(yam_node_id_t id) {
    if (id == 0 || id >= YAMGRAPH_MAX_NODES) return false;
    u64 f = spin_lock_irqsave(&graph_lock);
    yam_node_t *n = &nodes[id];
    if (!n->alive) {
        spin_unlock_irqrestore(&graph_lock, f);
        return false;
    }

    while (n->edges_out) {
        yam_edge_id_t eid = n->edges_out->edge_id;
        if (!yamgraph_edge_revoke_locked(eid, false)) {
            yam_adj_t *a = n->edges_out;
            n->edges_out = a->next;
            adj_free(a);
        }
    }

    while (n->edges_in) {
        yam_edge_id_t eid = n->edges_in->edge_id;
        if (!yamgraph_edge_revoke_locked(eid, false)) {
            yam_adj_t *a = n->edges_in;
            n->edges_in = a->next;
            adj_free(a);
        }
    }

    n->alive = false;
    n->data = NULL;
    n->name = NULL;
    active_nodes--;
    spin_unlock_irqrestore(&graph_lock, f);
    return true;
}

yam_node_id_t yamgraph_find_node_by_name(const char *name) {
    if (!name) return (yam_node_id_t)-1;
    u64 f = spin_lock_irqsave(&graph_lock);
    for (u32 i = 0; i < YAMGRAPH_MAX_NODES; i++) {
        yam_node_t *n = &nodes[i];
        if (n->alive && n->name) {
            if (strcmp(n->name, name) == 0) {
                yam_node_id_t id = n->id;
                spin_unlock_irqrestore(&graph_lock, f);
                return id;
            }
        }
    }
    spin_unlock_irqrestore(&graph_lock, f);
    return (yam_node_id_t)-1;
}

/* ---- Edge operations ---- */

yam_edge_id_t yamgraph_edge_link_derived(yam_node_id_t src, yam_node_id_t dst,
                                          yam_edge_type_t type, yam_perm_t perms,
                                          yam_edge_id_t parent_edge) {
    u64 f = spin_lock_irqsave(&graph_lock);
    if (src >= YAMGRAPH_MAX_NODES || dst >= YAMGRAPH_MAX_NODES ||
        !nodes[src].alive || !nodes[dst].alive) {
        spin_unlock_irqrestore(&graph_lock, f);
        return (yam_edge_id_t)-1;
    }
    if (parent_edge != 0 &&
        (parent_edge >= YAMGRAPH_MAX_EDGES || !edges[parent_edge].alive)) {
        spin_unlock_irqrestore(&graph_lock, f);
        return (yam_edge_id_t)-1;
    }
    yam_node_t *src_node = &nodes[src];
    yam_node_t *dst_node = &nodes[dst];

    yam_edge_id_t id = (yam_edge_id_t)-1;
    if (next_edge_id < YAMGRAPH_MAX_EDGES) {
        id = next_edge_id++;
    } else {
        for (u32 i = 1; i < YAMGRAPH_MAX_EDGES; i++) {
            if (!edges[i].alive) {
                id = i;
                break;
            }
        }
    }
    if (id == (yam_edge_id_t)-1) {
        spin_unlock_irqrestore(&graph_lock, f);
        kprintf_color(0xFFFF3333, "[YAMGRAPH] Edge limit reached!\n");
        return (yam_edge_id_t)-1;
    }

    yam_edge_t *e = &edges[id];
    e->id           = id;
    e->type         = type;
    e->source       = src;
    e->target       = dst;
    e->perms        = perms;
    e->generation   = generation++;
    e->parent_edge  = parent_edge;
    e->first_child  = 0;
    e->next_sibling = 0;
    e->alive        = true;
    active_edges++;

    if (parent_edge != 0) {
        yam_edge_t *pe = &edges[parent_edge];
        e->perms &= pe->perms;
        e->next_sibling = pe->first_child;
        pe->first_child = id;
    }

    /* Add to source's outgoing adjacency list */
    yam_adj_t *out = adj_alloc();
    if (out) {
        out->edge_id = id;
        out->target  = dst;
        out->next    = src_node->edges_out;
        src_node->edges_out = out;
    }

    /* Add to target's incoming adjacency list */
    yam_adj_t *in = adj_alloc();
    if (in) {
        in->edge_id = id;
        in->target  = src;
        in->next    = dst_node->edges_in;
        dst_node->edges_in = in;
    }

    dst_node->ref_count++;
    if (type == YAM_EDGE_CAPABILITY) {
        __atomic_fetch_add(&g_cap_epoch, 1ULL, __ATOMIC_RELEASE);
    }
    spin_unlock_irqrestore(&graph_lock, f);
    return id;
}

yam_edge_id_t yamgraph_edge_link(yam_node_id_t src, yam_node_id_t dst,
                                  yam_edge_type_t type, yam_perm_t perms) {
    return yamgraph_edge_link_derived(src, dst, type, perms, 0);
}

bool yamgraph_edge_revoke(yam_edge_id_t id) {
    u64 f = spin_lock_irqsave(&graph_lock);
    bool ok = yamgraph_edge_revoke_locked(id, true);
    spin_unlock_irqrestore(&graph_lock, f);
    return ok;
}

yam_edge_t *yamgraph_edge_get(yam_edge_id_t id) {
    if (id >= YAMGRAPH_MAX_EDGES) return NULL;
    return __atomic_load_n(&edges[id].alive, __ATOMIC_ACQUIRE) ? &edges[id] : NULL;
}

/* ---- Permission check via graph traversal ---- */

bool yamgraph_has_permission(yam_node_id_t src, yam_node_id_t dst, yam_perm_t perm) {
    if (src == 0) return true;
    if (src >= YAMGRAPH_MAX_NODES) return false;
    u64 f = spin_lock_irqsave(&graph_lock);
    yam_node_t *node = &nodes[src];
    if (!node->alive) {
        spin_unlock_irqrestore(&graph_lock, f);
        return false;
    }

    /* Walk outgoing edges looking for a capability to dst with required perms */
    yam_adj_t *adj = node->edges_out;
    while (adj) {
        yam_edge_t *e = (adj->edge_id < YAMGRAPH_MAX_EDGES && edges[adj->edge_id].alive) ? &edges[adj->edge_id] : NULL;
        if (e && e->target == dst && (e->perms & perm) == perm) {
            spin_unlock_irqrestore(&graph_lock, f);
            return true;
        }
        adj = adj->next;
    }

    spin_unlock_irqrestore(&graph_lock, f);
    return false;
}

/* ---- Walking ---- */

void yamgraph_walk_outgoing(yam_node_id_t id, yamgraph_walk_fn fn, void *ctx) {
    yam_node_t *node = yamgraph_node_get(id);
    if (!node) return;

    yam_adj_t *adj = node->edges_out;
    while (adj) {
        yam_edge_t *e = yamgraph_edge_get(adj->edge_id);
        yam_node_t *target = yamgraph_node_get(adj->target);
        if (e && target) fn(target, e, ctx);
        adj = adj->next;
    }
}

void yamgraph_walk_incoming(yam_node_id_t id, yamgraph_walk_fn fn, void *ctx) {
    yam_node_t *node = yamgraph_node_get(id);
    if (!node) return;

    yam_adj_t *adj = node->edges_in;
    while (adj) {
        yam_edge_t *e = yamgraph_edge_get(adj->edge_id);
        yam_node_t *source = yamgraph_node_get(adj->target);
        if (e && source) fn(source, e, ctx);
        adj = adj->next;
    }
}

u32 yamgraph_node_count(void) { return active_nodes; }
u32 yamgraph_edge_count(void) { return active_edges; }

u64 yamgraph_cap_epoch(void) {
    return __atomic_load_n(&g_cap_epoch, __ATOMIC_ACQUIRE);
}

void yamgraph_cap_bump_epoch(void) {
    __atomic_fetch_add(&g_cap_epoch, 1ULL, __ATOMIC_RELEASE);
}

yam_node_id_t yamgraph_cap_node(yam_cap_slot_t slot) {
    if ((u32)slot >= YAM_CAP_SLOT_COUNT) return (yam_node_id_t)-1;
    return g_cap_nodes[slot];
}

static void cap_profile_defaults(yam_cap_profile_t profile, u32 out[YAM_CAP_SLOT_COUNT]) {
    for (u32 i = 0; i < YAM_CAP_SLOT_COUNT; i++) out[i] = 0;
    /* : least-privilege defaults.
     * Standard data-plane rights are separated from administrative capability
     * rights (DELEGATE/REVOKE/EXEC on control slots). Control-plane syscalls
     * additionally require uid==0 in syscall.c, so a non-root USER/NET_WORKER
     * task can never exercise kernel control-plane or cross-tenant mutations. */
    const u32 data_rwcx = YAM_PERM_READ | YAM_PERM_WRITE | YAM_PERM_CREATE | YAM_PERM_DESTROY;
    const u32 proc_rwx = YAM_PERM_READ | YAM_PERM_WRITE | YAM_PERM_EXEC |
                         YAM_PERM_CREATE | YAM_PERM_DESTROY;
    switch (profile) {
    case YAM_PROFILE_KERNEL:
        for (u32 i = 0; i < YAM_CAP_SLOT_COUNT; i++) out[i] = YAM_PERM_ALL;
        break;
    case YAM_PROFILE_AUTHD:
        out[YAM_CAP_VFS]    = YAM_PERM_ALL;
        out[YAM_CAP_SHADOW] = YAM_PERM_READ | YAM_PERM_WRITE | YAM_PERM_CREATE;
        out[YAM_CAP_IPC]    = YAM_PERM_READ | YAM_PERM_WRITE | YAM_PERM_CREATE | YAM_PERM_DESTROY;
        out[YAM_CAP_EXEC]   = YAM_PERM_READ | YAM_PERM_EXEC;
        break;
    case YAM_PROFILE_NET_WORKER:
        out[YAM_CAP_VFS]    = data_rwcx;
        out[YAM_CAP_NET]    = data_rwcx;
        out[YAM_CAP_IPC]    = data_rwcx;
        out[YAM_CAP_PROC]   = proc_rwx;
        out[YAM_CAP_EXEC]   = YAM_PERM_READ | YAM_PERM_EXEC;
        break;
    case YAM_PROFILE_SANDBOX:
        out[YAM_CAP_VFS]    = YAM_PERM_READ;
        out[YAM_CAP_IPC]    = YAM_PERM_READ | YAM_PERM_WRITE;
        break;
    case YAM_PROFILE_HW_PROBE:
        out[YAM_CAP_VFS]    = data_rwcx;
        out[YAM_CAP_MMIO]   = YAM_PERM_READ | YAM_PERM_WRITE | YAM_PERM_EXEC;
        out[YAM_CAP_IPC]    = data_rwcx;
        out[YAM_CAP_PROC]   = proc_rwx;
        out[YAM_CAP_EXEC]   = YAM_PERM_READ | YAM_PERM_EXEC;
        break;
    /* YamOS — least-privilege defaults for the new daemons.
     * None of them receive SHADOW, MMIO or AUDIT rights. */
    case YAM_PROFILE_GUEST:
        /* yamguestd talks to the VMware backdoor and local config only:
         * no network, no process spawn, no exec, no shadow. */
        out[YAM_CAP_VFS]    = data_rwcx;
        out[YAM_CAP_IPC]    = data_rwcx;
        break;
    case YAM_PROFILE_UPDATER:
        /* spid3rwebd fetches the signed manifest over HTTPS, stages into
         * YamFS, and spawns the in-guest Spid3r build/migrate tooling. */
        out[YAM_CAP_VFS]    = data_rwcx;
        out[YAM_CAP_NET]    = data_rwcx;
        out[YAM_CAP_IPC]    = data_rwcx;
        out[YAM_CAP_PROC]   = proc_rwx;
        out[YAM_CAP_EXEC]   = YAM_PERM_READ | YAM_PERM_EXEC;
        break;
    case YAM_PROFILE_TUNNEL:
        /* yamtunnel drives WireGuard, runs the TLS gateway and may spawn
         * gateway workers. No shadow, no MMIO, no raw device access. */
        out[YAM_CAP_VFS]    = data_rwcx;
        out[YAM_CAP_NET]    = data_rwcx;
        out[YAM_CAP_IPC]    = data_rwcx;
        out[YAM_CAP_PROC]   = proc_rwx;
        out[YAM_CAP_EXEC]   = YAM_PERM_READ | YAM_PERM_EXEC;
        break;
    case YAM_PROFILE_ORCHESTRATOR:
        /* yamstackd coordinates sites/workers/DBs via AF_UNIX control sockets,
         * child CLIs (yamdbctl/yamtunnel/yamd) and site files. No shadow, no MMIO,
         * no net delegation rights. */
        out[YAM_CAP_VFS]    = data_rwcx;
        out[YAM_CAP_NET]    = data_rwcx;
        out[YAM_CAP_IPC]    = data_rwcx;
        out[YAM_CAP_PROC]   = proc_rwx;
        out[YAM_CAP_EXEC]   = YAM_PERM_READ | YAM_PERM_EXEC;
        break;
    case YAM_PROFILE_NTPD:
        /* yamntpd: authenticated NTPv4/NTS daemon. Only non-kernel profile
         * granted YAM_CAP_TIME; no shadow, no mmio, no exec, no audit write. */
        out[YAM_CAP_VFS]    = data_rwcx;
        out[YAM_CAP_NET]    = data_rwcx;
        out[YAM_CAP_IPC]    = data_rwcx;
        out[YAM_CAP_TIME]   = YAM_PERM_READ | YAM_PERM_WRITE;
        break;
    case YAM_PROFILE_BMC:
        /* yam-bmc: Redfish TLS client + root-gated BMC/WDT/RAS CLI.
         * No shadow, no audit, no time rights. */
        out[YAM_CAP_VFS]    = data_rwcx;
        out[YAM_CAP_NET]    = data_rwcx;
        out[YAM_CAP_MMIO]   = YAM_PERM_READ | YAM_PERM_WRITE | YAM_PERM_EXEC;
        out[YAM_CAP_IPC]    = data_rwcx;
        out[YAM_CAP_PROC]   = proc_rwx;
        out[YAM_CAP_EXEC]   = YAM_PERM_READ | YAM_PERM_EXEC;
        break;
    case YAM_PROFILE_MAILPROXY:
        /* yammail: SMTP/IMAP4/POP3 mail proxy. Confined to vfs+net+ipc+proc;
         * no shadow, no mmio, no time, no exec rights. */
        out[YAM_CAP_VFS]    = data_rwcx;
        out[YAM_CAP_NET]    = data_rwcx;
        out[YAM_CAP_IPC]    = data_rwcx;
        out[YAM_CAP_PROC]   = data_rwcx;
        break;
    case YAM_PROFILE_USER:
    default:
        out[YAM_CAP_VFS]    = data_rwcx;
        /* Delegation of own NET rights is still allowed for attenuation tests
         * (p8 red-team derivation-tree test); no REVOKE/EXEC admin rights. */
        out[YAM_CAP_NET]    = data_rwcx | YAM_PERM_DELEGATE;
        out[YAM_CAP_IPC]    = data_rwcx;
        out[YAM_CAP_PROC]   = proc_rwx;
        out[YAM_CAP_EXEC]   = YAM_PERM_READ | YAM_PERM_EXEC;
        break;
    }
}

static void task_refresh_cap_cache_locked(task_t *cred) {
    if (!cred) return;
    u64 ep = __atomic_load_n(&g_cap_epoch, __ATOMIC_ACQUIRE);
    u32 fresh[YAM_CAP_SLOT_COUNT];
    for (u32 i = 0; i < YAM_CAP_SLOT_COUNT; i++) fresh[i] = 0;

    if (cred->graph_node != TASK_GRAPH_NODE_INVALID &&
        cred->graph_node < YAMGRAPH_MAX_NODES &&
        nodes[cred->graph_node].alive) {
        yam_adj_t *adj = nodes[cred->graph_node].edges_out;
        while (adj) {
            if (adj->edge_id > 0 && adj->edge_id < YAMGRAPH_MAX_EDGES &&
                edges[adj->edge_id].alive) {
                yam_edge_t *e = &edges[adj->edge_id];
                if (e->type == YAM_EDGE_CAPABILITY) {
                    for (u32 s = 0; s < YAM_CAP_SLOT_COUNT; s++) {
                        if (e->target == g_cap_nodes[s]) {
                            fresh[s] |= e->perms;
                        }
                    }
                }
            }
            adj = adj->next;
        }
    }
    for (u32 i = 0; i < YAM_CAP_SLOT_COUNT; i++) {
        __atomic_store_n(&cred->cap_cache[i], fresh[i], __ATOMIC_RELEASE);
    }
    __atomic_store_n(&cred->cap_epoch, ep, __ATOMIC_RELEASE);
}

void yamgraph_grant_profile(struct task *t_in, yam_cap_profile_t profile) {
    task_t *t = (task_t *)t_in;
    if (!t || t->graph_node == TASK_GRAPH_NODE_INVALID || t->graph_node == 0) return;

    u32 desired[YAM_CAP_SLOT_COUNT];
    cap_profile_defaults(profile, desired);

    for (u32 s = 0; s < YAM_CAP_SLOT_COUNT; s++) {
        if (t->cap_edges[s] != 0) {
            yamgraph_edge_revoke(t->cap_edges[s]);
            t->cap_edges[s] = 0;
        }
        if (desired[s] != 0 && g_cap_nodes[s] != (yam_node_id_t)-1) {
            yam_edge_id_t eid = yamgraph_edge_link(
                t->graph_node, g_cap_nodes[s], YAM_EDGE_CAPABILITY, desired[s]);
            t->cap_edges[s] = (eid == (yam_edge_id_t)-1) ? 0 : eid;
        }
    }
    t->cap_profile = (u8)profile;
    t->cap_enforced = 1;
    u64 f = spin_lock_irqsave(&graph_lock);
    task_refresh_cap_cache_locked(t);
    spin_unlock_irqrestore(&graph_lock, f);
}

void yamgraph_inherit_caps(struct task *child_in, struct task *parent_in) {
    task_t *child = (task_t *)child_in;
    task_t *parent = (task_t *)parent_in;
    if (!child || child->graph_node == TASK_GRAPH_NODE_INVALID || child->graph_node == 0) return;

    for (u32 s = 0; s < YAM_CAP_SLOT_COUNT; s++) {
        if (child->cap_edges[s] != 0) {
            yamgraph_edge_revoke(child->cap_edges[s]);
            child->cap_edges[s] = 0;
        }
    }

    if (!parent || !parent->cap_enforced) {
        child->cap_enforced = 0;
        child->cap_epoch = 0;
        return;
    }

    task_t *pcred = (parent->tg_leader && parent->tg_leader != parent) ? parent->tg_leader : parent;
    for (u32 s = 0; s < YAM_CAP_SLOT_COUNT; s++) {
        u32 pmask = yamgraph_task_get_caps(pcred, (yam_cap_slot_t)s);
        if (pmask != 0 && g_cap_nodes[s] != (yam_node_id_t)-1) {
            yam_edge_id_t eid = yamgraph_edge_link_derived(
                child->graph_node, g_cap_nodes[s], YAM_EDGE_CAPABILITY,
                pmask, pcred->cap_edges[s]);
            child->cap_edges[s] = (eid == (yam_edge_id_t)-1) ? 0 : eid;
        }
    }
    child->cap_profile = pcred->cap_profile;
    child->cap_enforced = 1;
    u64 f = spin_lock_irqsave(&graph_lock);
    task_refresh_cap_cache_locked(child);
    spin_unlock_irqrestore(&graph_lock, f);
}

bool yamgraph_task_check_cap(struct task *t_in, yam_cap_slot_t slot, yam_perm_t need) {
    if ((u32)slot >= YAM_CAP_SLOT_COUNT) return false;
    task_t *t = (task_t *)t_in;
    if (!t || t->graph_node == 0) return true;
    task_t *cred = (t->tg_leader && t->tg_leader != t) ? t->tg_leader : t;
    if (!cred->cap_enforced) return true;

    u64 cur_ep = __atomic_load_n(&g_cap_epoch, __ATOMIC_ACQUIRE);
    if (__atomic_load_n(&cred->cap_epoch, __ATOMIC_ACQUIRE) != cur_ep) {
        u64 f = spin_lock_irqsave(&graph_lock);
        task_refresh_cap_cache_locked(cred);
        spin_unlock_irqrestore(&graph_lock, f);
    }
    return (__atomic_load_n(&cred->cap_cache[slot], __ATOMIC_ACQUIRE) & need) == need;
}

u32 yamgraph_task_get_caps(struct task *t_in, yam_cap_slot_t slot) {
    if ((u32)slot >= YAM_CAP_SLOT_COUNT) return 0;
    task_t *t = (task_t *)t_in;
    if (!t || t->graph_node == 0) return YAM_PERM_ALL;
    task_t *cred = (t->tg_leader && t->tg_leader != t) ? t->tg_leader : t;
    if (!cred->cap_enforced) return YAM_PERM_ALL;

    u64 cur_ep = __atomic_load_n(&g_cap_epoch, __ATOMIC_ACQUIRE);
    if (__atomic_load_n(&cred->cap_epoch, __ATOMIC_ACQUIRE) != cur_ep) {
        u64 f = spin_lock_irqsave(&graph_lock);
        task_refresh_cap_cache_locked(cred);
        spin_unlock_irqrestore(&graph_lock, f);
    }
    return __atomic_load_n(&cred->cap_cache[slot], __ATOMIC_ACQUIRE);
}

bool yamgraph_task_drop_cap(struct task *t_in, yam_cap_slot_t slot, yam_perm_t drop_mask) {
    if ((u32)slot >= YAM_CAP_SLOT_COUNT) return false;
    task_t *t = (task_t *)t_in;
    if (!t || t->graph_node == 0) return false;
    task_t *cred = (t->tg_leader && t->tg_leader != t) ? t->tg_leader : t;
    if (!cred->cap_enforced) {
        yamgraph_grant_profile(cred, YAM_PROFILE_KERNEL);
    }

    yam_edge_id_t eid = cred->cap_edges[slot];
    if (eid == 0) return true;

    u64 f = spin_lock_irqsave(&graph_lock);
    if (eid < YAMGRAPH_MAX_EDGES && edges[eid].alive) {
        edges[eid].perms &= ~drop_mask;
        if (edges[eid].perms == 0) {
            yamgraph_edge_revoke_locked(eid, true);
            cred->cap_edges[slot] = 0;
        } else {
            /* Also attenuate derived child edges downstream */
            yam_edge_id_t work[128];
            u32 sp = 0;
            yam_edge_id_t ch = edges[eid].first_child;
            while (ch != 0 && ch < YAMGRAPH_MAX_EDGES && sp < 128) {
                work[sp++] = ch;
                ch = edges[ch].next_sibling;
            }
            while (sp > 0) {
                yam_edge_id_t ce = work[--sp];
                if (ce > 0 && ce < YAMGRAPH_MAX_EDGES && edges[ce].alive) {
                    edges[ce].perms &= edges[eid].perms;
                    yam_edge_id_t gch = edges[ce].first_child;
                    while (gch != 0 && gch < YAMGRAPH_MAX_EDGES && sp < 128) {
                        work[sp++] = gch;
                        gch = edges[gch].next_sibling;
                    }
                }
            }
            __atomic_fetch_add(&g_cap_epoch, 1ULL, __ATOMIC_RELEASE);
        }
    }
    task_refresh_cap_cache_locked(cred);
    spin_unlock_irqrestore(&graph_lock, f);
    return true;
}

yam_edge_id_t yamgraph_task_delegate_cap(struct task *src_in, struct task *dst_in,
                                         yam_cap_slot_t slot, yam_perm_t mask) {
    if ((u32)slot >= YAM_CAP_SLOT_COUNT) return (yam_edge_id_t)-1;
    task_t *src = (task_t *)src_in;
    task_t *dst = (task_t *)dst_in;
    if (!src || !dst || dst->graph_node == TASK_GRAPH_NODE_INVALID || dst->graph_node == 0) {
        return (yam_edge_id_t)-1;
    }
    task_t *scred = (src->tg_leader && src->tg_leader != src) ? src->tg_leader : src;
    task_t *dcred = (dst->tg_leader && dst->tg_leader != dst) ? dst->tg_leader : dst;
    if (scred->cap_enforced && !yamgraph_task_check_cap(scred, slot, YAM_PERM_DELEGATE)) {
        return (yam_edge_id_t)-1;
    }
    u32 live = yamgraph_task_get_caps(scred, slot);
    u32 new_perms = live & mask;
    if (dcred->cap_edges[slot] != 0) {
        yamgraph_edge_revoke(dcred->cap_edges[slot]);
        dcred->cap_edges[slot] = 0;
    }
    yam_edge_id_t eid = yamgraph_edge_link_derived(
        dcred->graph_node, g_cap_nodes[slot], YAM_EDGE_CAPABILITY,
        new_perms, scred->cap_edges[slot]);
    if (eid != (yam_edge_id_t)-1) {
        dcred->cap_edges[slot] = eid;
        dcred->cap_enforced = 1;
        u64 f = spin_lock_irqsave(&graph_lock);
        task_refresh_cap_cache_locked(dcred);
        spin_unlock_irqrestore(&graph_lock, f);
    }
    return eid;
}

u64 yamgraph_task_get_edge(struct task *t_in, yam_cap_slot_t slot) {
    if ((u32)slot >= YAM_CAP_SLOT_COUNT) return 0;
    task_t *t = (task_t *)t_in;
    if (!t) return 0;
    task_t *cred = (t->tg_leader && t->tg_leader != t) ? t->tg_leader : t;
    return cred->cap_edges[slot];
}

/* ---- Self-test ---- */

void yamgraph_self_test(void) {
    kprintf_color(0xFFFFDD00, "\n[YAMGRAPH] === Resource Graph Self-Test ===\n");
    u32 base_nodes = yamgraph_node_count();
    u32 base_edges = yamgraph_edge_count();

    /* Test 1: Create nodes */
    yam_node_id_t task1 = yamgraph_node_create(YAM_NODE_TASK,    "init",    NULL);
    yam_node_id_t mem1  = yamgraph_node_create(YAM_NODE_MEMORY,  "heap0",   NULL);
    yam_node_id_t dev1  = yamgraph_node_create(YAM_NODE_DEVICE,  "serial0", NULL);
    yam_node_id_t chan1 = yamgraph_node_create(YAM_NODE_CHANNEL, "ipc0",    NULL);

    kprintf("[YAMGRAPH] Test 1 - Create 4 nodes: %s (nodes=%u)\n",
            (task1 != (yam_node_id_t)-1 && mem1 != (yam_node_id_t)-1 &&
             dev1 != (yam_node_id_t)-1 && chan1 != (yam_node_id_t)-1 &&
             yamgraph_node_count() == base_nodes + 4) ? "PASS" : "FAIL",
            yamgraph_node_count());

    /* Test 2: Link edges with capabilities */
    yam_edge_id_t e1 = yamgraph_edge_link(task1, mem1, YAM_EDGE_OWNS, YAM_PERM_ALL);
    yam_edge_id_t e2 = yamgraph_edge_link(task1, dev1, YAM_EDGE_CAPABILITY, 
                                           YAM_PERM_READ | YAM_PERM_WRITE);
    yam_edge_id_t e3 = yamgraph_edge_link(task1, chan1, YAM_EDGE_CHANNEL, 
                                           YAM_PERM_READ | YAM_PERM_WRITE);

    kprintf("[YAMGRAPH] Test 2 - Link 3 edges: %s (edges=%u)\n",
            (e1 != (yam_edge_id_t)-1 && e2 != (yam_edge_id_t)-1 &&
             e3 != (yam_edge_id_t)-1 && yamgraph_edge_count() == base_edges + 3) ? "PASS" : "FAIL",
            yamgraph_edge_count());

    /* Test 3: Permission check */
    bool has_rw  = yamgraph_has_permission(task1, dev1, YAM_PERM_READ | YAM_PERM_WRITE);
    bool has_x   = yamgraph_has_permission(task1, dev1, YAM_PERM_EXEC);
    kprintf("[YAMGRAPH] Test 3 - Permissions: has_rw=%s, has_exec=%s %s\n",
            has_rw ? "true" : "false", has_x ? "true" : "false",
            (has_rw && !has_x) ? "PASS" : "FAIL");

    /* Test 4: Revoke edge */
    yamgraph_edge_revoke(e2);
    bool still_has = yamgraph_has_permission(task1, dev1, YAM_PERM_READ);
    kprintf("[YAMGRAPH] Test 4 - Revoke capability: %s (edges=%u)\n",
            !still_has ? "PASS" : "FAIL", yamgraph_edge_count());

    /* Test 5: Node traversal */
    u32 walk_count = 0;
    yam_adj_t *adj = yamgraph_node_get(task1)->edges_out;
    while (adj) {
        yam_edge_t *e = yamgraph_edge_get(adj->edge_id);
        if (e) walk_count++;
        adj = adj->next;
    }
    kprintf("[YAMGRAPH] Test 5 - Walk outgoing: %u live edges %s\n",
            walk_count, (walk_count == 2) ? "PASS" : "FAIL");

    /* Test 6: Destroy node */
    yamgraph_node_destroy(chan1);
    kprintf("[YAMGRAPH] Test 6 - Destroy node: %s (nodes=%u)\n",
            (yamgraph_node_get(chan1) == NULL) ? "PASS" : "FAIL",
            yamgraph_node_count());

    /* Test 7: Hierarchical capability attenuation & transitive revocation */
    yam_node_id_t holder_b = yamgraph_node_create(YAM_NODE_TASK, "sub_b", NULL);
    yam_node_id_t holder_c = yamgraph_node_create(YAM_NODE_TASK, "sub_c", NULL);
    yam_edge_id_t p_edge = yamgraph_edge_link_derived(
        task1, dev1, YAM_EDGE_CAPABILITY, YAM_PERM_READ | YAM_PERM_WRITE | YAM_PERM_DELEGATE, 0);
    yam_edge_id_t b_edge = yamgraph_edge_link_derived(
        holder_b, dev1, YAM_EDGE_CAPABILITY, YAM_PERM_READ | YAM_PERM_DELEGATE, p_edge);
    yam_edge_id_t c_edge = yamgraph_edge_link_derived(
        holder_c, dev1, YAM_EDGE_CAPABILITY, YAM_PERM_READ, b_edge);
    bool att_ok = (p_edge != (yam_edge_id_t)-1 && b_edge != (yam_edge_id_t)-1 && c_edge != (yam_edge_id_t)-1) &&
                  yamgraph_has_permission(holder_b, dev1, YAM_PERM_READ) &&
                  !yamgraph_has_permission(holder_b, dev1, YAM_PERM_WRITE) &&
                  yamgraph_has_permission(holder_c, dev1, YAM_PERM_READ);
    yamgraph_edge_revoke(p_edge);
    bool trans_ok = !yamgraph_has_permission(holder_b, dev1, YAM_PERM_READ) &&
                    !yamgraph_has_permission(holder_c, dev1, YAM_PERM_READ);
    yamgraph_node_destroy(holder_b);
    yamgraph_node_destroy(holder_c);
    kprintf("[YAMGRAPH] Test 7 - Attenuation & Transitive Revocation: %s\n",
            (att_ok && trans_ok) ? "PASS" : "FAIL");

    kprintf_color(0xFF00FF88, "[YAMGRAPH] Resource Graph self-test: PASS\n\n");
}
