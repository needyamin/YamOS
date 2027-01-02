/* ============================================================================
 * YamKernel — YamGraph: Core Resource Graph
 * The novel heart of the kernel — all resources are graph nodes
 * ============================================================================ */

#ifndef _NEXUS_GRAPH_H
#define _NEXUS_GRAPH_H

#include <nexus/types.h>

/* Maximum nodes and edges in the graph */
#define YAMGRAPH_MAX_NODES 4096
#define YAMGRAPH_MAX_EDGES 16384

/* Core capability resource slots enforced by YamGraph reference monitor */
typedef enum {
    YAM_CAP_VFS    = 0,
    YAM_CAP_SHADOW = 1,
    YAM_CAP_NET    = 2,
    YAM_CAP_IPC    = 3,
    YAM_CAP_PROC   = 4,
    YAM_CAP_MMIO   = 5,
    YAM_CAP_EXEC   = 6,
    YAM_CAP_AUDIT  = 7,
    YAM_CAP_TIME   = 8,
    YAM_CAP_SLOT_COUNT = 9
} yam_cap_slot_t;

typedef enum {
    YAM_PROFILE_KERNEL     = 0,
    YAM_PROFILE_USER       = 1,
    YAM_PROFILE_AUTHD      = 2,
    YAM_PROFILE_NET_WORKER = 3,
    YAM_PROFILE_SANDBOX    = 4,
    /* Root-run hardware/driver diagnostic utilities (e.g. p8-hw-test) that
     * exercise SYS_BUS_CTL / SYS_ACPI_CTL telemetry and self-tests. */
    YAM_PROFILE_HW_PROBE   = 5,
    /* YamOS — least-privilege profiles for the new daemons.
     * Defaults live in cap_profile_defaults(); never grant SHADOW or MMIO. */
    YAM_PROFILE_GUEST      = 6, /* yamguestd: VMware backdoor guest agent, no net */
    YAM_PROFILE_UPDATER    = 7, /* spid3rwebd: verified updater, net + vfs + spawn */
    YAM_PROFILE_TUNNEL     = 8, /* yamtunnel: WireGuard + filtered gateway */
    YAM_PROFILE_ORCHESTRATOR = 9, /* yamstackd: lifecycle orchestrator, vfs+net+spawn, no shadow/mmio */
    YAM_PROFILE_NTPD         = 10, /* yamntpd: NTS/NTP time sync, vfs+net+ipc+time, no shadow/mmio/exec */
    YAM_PROFILE_BMC          = 11, /* yam-bmc: Redfish TLS + IPMI/WDT/RAS control (root-gated) */
    YAM_PROFILE_MAILPROXY    = 12  /* yammail: SMTP/IMAP/POP3 proxy, vfs+net+ipc+proc only */
} yam_cap_profile_t;

struct task;

/* Adjacency list entry */
typedef struct yam_adj {
    yam_edge_id_t  edge_id;
    yam_node_id_t  target;
    struct yam_adj *next;
} yam_adj_t;

/* Graph node */
typedef struct {
    yam_node_id_t   id;
    yam_node_type_t type;
    bool            alive;
    const char     *name;       /* Human-readable name (debug) */
    void           *data;       /* Node-specific data pointer */
    yam_adj_t      *edges_out;  /* Outgoing edges */
    yam_adj_t      *edges_in;   /* Incoming edges */
    u32             ref_count;  /* Reference count */
} yam_node_t;

/* Graph edge */
typedef struct {
    yam_edge_id_t   id;
    yam_edge_type_t type;
    yam_node_id_t   source;
    yam_node_id_t   target;
    yam_perm_t      perms;        /* Permission bitmask */
    u32             generation;   /* For revocation tracking */
    yam_edge_id_t   parent_edge;  /* Parent edge in derivation tree (0 = root) */
    yam_edge_id_t   first_child;  /* Head of delegated child edge list */
    yam_edge_id_t   next_sibling; /* Next sibling sharing parent_edge */
    bool            alive;
} yam_edge_t;

/* ---- Graph API ---- */

void          yamgraph_init(void);

/* Node operations */
yam_node_id_t yamgraph_node_create(yam_node_type_t type, const char *name, void *data);
yam_node_t   *yamgraph_node_get(yam_node_id_t id);
bool          yamgraph_node_destroy(yam_node_id_t id);
yam_node_id_t yamgraph_find_node_by_name(const char *name);

/* Edge operations */
yam_edge_id_t yamgraph_edge_link(yam_node_id_t src, yam_node_id_t dst, 
                                  yam_edge_type_t type, yam_perm_t perms);
yam_edge_id_t yamgraph_edge_link_derived(yam_node_id_t src, yam_node_id_t dst,
                                          yam_edge_type_t type, yam_perm_t perms,
                                          yam_edge_id_t parent_edge);
bool          yamgraph_edge_revoke(yam_edge_id_t id);
yam_edge_t   *yamgraph_edge_get(yam_edge_id_t id);

/* Query operations */
bool          yamgraph_has_permission(yam_node_id_t src, yam_node_id_t dst, yam_perm_t perm);
u32           yamgraph_node_count(void);
u32           yamgraph_edge_count(void);

/* Reference Monitor & O(1) Epoch Capability Cache */
u64           yamgraph_cap_epoch(void);
void          yamgraph_cap_bump_epoch(void);
yam_node_id_t yamgraph_cap_node(yam_cap_slot_t slot);
void          yamgraph_grant_profile(struct task *t, yam_cap_profile_t profile);
void          yamgraph_inherit_caps(struct task *child, struct task *parent);
bool          yamgraph_task_check_cap(struct task *t, yam_cap_slot_t slot, yam_perm_t need);
u32           yamgraph_task_get_caps(struct task *t, yam_cap_slot_t slot);
bool          yamgraph_task_drop_cap(struct task *t, yam_cap_slot_t slot, yam_perm_t drop_mask);
yam_edge_id_t yamgraph_task_delegate_cap(struct task *src, struct task *dst,
                                         yam_cap_slot_t slot, yam_perm_t mask);
u64           yamgraph_task_get_edge(struct task *t, yam_cap_slot_t slot);

/* Walk edges from a node */
typedef void (*yamgraph_walk_fn)(yam_node_t *node, yam_edge_t *edge, void *ctx);
void          yamgraph_walk_outgoing(yam_node_id_t id, yamgraph_walk_fn fn, void *ctx);
void          yamgraph_walk_incoming(yam_node_id_t id, yamgraph_walk_fn fn, void *ctx);

/* Self-test */
void          yamgraph_self_test(void);

#endif /* _NEXUS_GRAPH_H */
