# YamGraph

YamGraph (`src/nexus`) is the kernel's resource model: every interesting object
is a **node**, every relationship is a **permissioned edge**, and IPC is a
**channel** between two nodes.

`yamgraph_init()` runs during boot and the kernel immediately registers itself
as the root and links the memory subsystems:

```c
yam_node_id_t pmm_node  = yamgraph_node_create(YAM_NODE_NAMESPACE, "pmm",  NULL);
yamgraph_edge_link(0, pmm_node, YAM_EDGE_OWNS, YAM_PERM_ALL);
```

`graph` in the shell dumps the live topology, so the model is inspectable rather
than aspirational.

## Node types

| Type | Represents |
| --- | --- |
| `YAM_NODE_TASK` | Process or thread |
| `YAM_NODE_MEMORY` | A memory cell |
| `YAM_NODE_DEVICE` | A hardware device |
| `YAM_NODE_FILE` | A file or data object |
| `YAM_NODE_CHANNEL` | An IPC channel |
| `YAM_NODE_IRQ` | An interrupt handler |
| `YAM_NODE_NAMESPACE` | A resource namespace, like a directory |

## Edge types

| Type | Meaning |
| --- | --- |
| `YAM_EDGE_OWNS` | Ownership, parent → child |
| `YAM_EDGE_CAPABILITY` | A capability grant |
| `YAM_EDGE_CHANNEL` | An IPC link |
| `YAM_EDGE_MAPS` | A memory mapping |

## Permissions

A 7-bit mask, matching the `CAP_*` shape of a capability system:

| Bit | Name | Grants |
| --- | --- | --- |
| 0 | `YAM_PERM_READ` | Read the target |
| 1 | `YAM_PERM_WRITE` | Modify the target |
| 2 | `YAM_PERM_EXEC` | Execute / invoke |
| 3 | `YAM_PERM_DELEGATE` | Pass the capability on |
| 4 | `YAM_PERM_REVOKE` | Revoke downstream capabilities |
| 5 | `YAM_PERM_CREATE` | Create child nodes |
| 6 | `YAM_PERM_DESTROY` | Destroy nodes |

`YAM_PERM_ALL` is `0x7F`.

## Graph API

```c
void          yamgraph_init(void);
yam_node_id_t yamgraph_node_create(yam_node_type_t type, const char *name, void *data);
yam_node_t   *yamgraph_node_get(yam_node_id_t id);
bool          yamgraph_node_destroy(yam_node_id_t id);
yam_node_id_t yamgraph_find_node_by_name(const char *name);

yam_edge_id_t yamgraph_edge_link(yam_node_id_t src, yam_node_id_t dst, ...);
bool          yamgraph_edge_revoke(yam_edge_id_t id);
bool          yamgraph_has_permission(yam_node_id_t src, yam_node_id_t dst, yam_perm_t perm);

void          yamgraph_walk_outgoing(yam_node_id_t id, yamgraph_walk_fn fn, void *ctx);
void          yamgraph_walk_incoming(yam_node_id_t id, yamgraph_walk_fn fn, void *ctx);
```

`yamgraph_self_test()` runs as part of boot and its result shows up in the
self-test phase of `main.c`.

## Channels

A channel is a named, node-to-node message queue:

```c
yam_channel_t *channel_create(const char *name, yam_node_id_t a, yam_node_id_t b);
bool channel_send(yam_channel_t *chan, yam_node_id_t sender, ...);
bool channel_recv(yam_channel_t *chan, yam_node_id_t receiver, yam_message_t *out);
bool channel_has_message(yam_channel_t *chan, yam_node_id_t receiver);
void channel_close(yam_channel_t *chan);
```

Both endpoints must be participants: a node that is not `a` or `b` cannot send or
receive. This is the intended IPC substrate — `src/ipc/ipc.c` and `pipe.c` are
the POSIX-shaped layer built for user programs, and the two are not yet unified.

## Capabilities

```c
yam_capability_t cap_create(yam_node_id_t holder, yam_node_id_t target, yam_perm_t perms);
yam_capability_t cap_delegate(yam_capability_t *cap, yam_node_id_t new_holder, yam_perm_t mask);
bool cap_revoke(yam_capability_t *cap);
bool cap_check(yam_capability_t *cap, yam_perm_t perm);
```

Delegation can only narrow: `cap_delegate` masks the new capability by the
parent's permissions, so a holder cannot grant more than it has.

## Honest status

Since Phase 8 (`P8-1` / `P8-2`), YamGraph is both the live resource topology **and** the mandatory Ring-0 syscall reference monitor (`src/nexus/graph.c`, `src/nexus/capability.c`, `src/cpu/syscall.c`):

- **Syscall enforcement (`YAM_CAP_*`)**: security-sensitive syscalls (`open` on protected paths such as `/etc/yamos/shadow` and `/var/log/audit.yamlog`, `socket`/`bind`, `mmap(PROT_EXEC)`, `kill`, `SYS_CHANNEL_SEND`, `SYS_AUDIT_LOG`, `SYS_CAP_CTL`, `SYS_SETUID`) verify live `YAM_EDGE_CAPABILITY` grants via an O(1) epoch-cached task bitmask and fail with `-EPERM` when stripped.
- **Hierarchical delegation & transitive revocation**: `cap_delegate()`, `cap_attenuate()`, and `cap_revoke()` narrow masks and increment the global revocation generation atomically so downstream delegated capabilities invalidate immediately without restarting host services.

## Files

| File | Role |
| --- | --- |
| `src/nexus/graph.c` / `graph.h` | Nodes, edges, permissions, walks, self-test |
| `src/nexus/channel.c` / `channel.h` | Node-to-node message channels |
| `src/nexus/capability.c` / `capability.h` | Capability creation, delegation, revocation |
| `src/include/nexus/types.h` | `yam_node_type_t`, `yam_edge_type_t`, `YAM_PERM_*` |
