/* ============================================================================
 * YamKernel — Kernel Namespaces for YamPods (PID, Mount, Net, IPC, UTS, User)
 * ============================================================================ */
#include "ns.h"
#include <nexus/errno.h>
#include "../sched/sched.h"
#include "../lib/spinlock.h"
#include "../lib/string.h"
#include "../lib/kprintf.h"
#include "../fs/vfs.h"
#include "../net/net.h"
#include "../os/services/config/yamos_config.h"

typedef struct {
    bool active;
    u32  id;
    u32  flags;
    u32  pid_ns_id;
    u32  net_ns_id;
    u32  ipc_ns_id;
    u32  uts_ns_id;
    u32  user_ns_id;
    u32  uid_base;
    u32  gid_base;
    u64  next_vpid;
    char root_dir[256];
    char hostname[64];
} yam_ns_slot_t;

static spinlock_t g_ns_lock = SPINLOCK_INIT;
static yam_ns_slot_t g_ns_slots[YAM_MAX_NAMESPACES];
static u32 g_next_ns_id = 1;
static u32 g_next_sub_id = 1;
static u32 g_pod_br_id = 0;

void yam_ns_init(void) {
    u64 f = spin_lock_irqsave(&g_ns_lock);
    memset(g_ns_slots, 0, sizeof(g_ns_slots));
    g_ns_slots[0].active = true;
    g_ns_slots[0].id = 0;
    strncpy(g_ns_slots[0].root_dir, "/", sizeof(g_ns_slots[0].root_dir) - 1);
    strncpy(g_ns_slots[0].hostname, "yamkernel", sizeof(g_ns_slots[0].hostname) - 1);
    spin_unlock_irqrestore(&g_ns_lock, f);
}

static yam_ns_slot_t *ns_find_locked(u32 id) {
    for (int i = 0; i < YAM_MAX_NAMESPACES; i++) {
        if (g_ns_slots[i].active && g_ns_slots[i].id == id) return &g_ns_slots[i];
    }
    return NULL;
}

u64 yam_ns_alloc_vpid(u32 pid_ns_id) {
    if (pid_ns_id == 0) return 0;
    u64 f = spin_lock_irqsave(&g_ns_lock);
    u64 vp = 1;
    for (int i = 0; i < YAM_MAX_NAMESPACES; i++) {
        if (g_ns_slots[i].active && g_ns_slots[i].pid_ns_id == pid_ns_id) {
            vp = __atomic_fetch_add(&g_ns_slots[i].next_vpid, 1ULL, __ATOMIC_RELAXED);
            break;
        }
    }
    spin_unlock_irqrestore(&g_ns_lock, f);
    return vp;
}

void yam_ns_get_uts_hostname(u32 uts_ns_id, char *out, usize cap) {
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (uts_ns_id == 0) {
        if (!yam_hostname_get(out, cap) || !out[0]) strncpy(out, "yamkernel", cap - 1);
        out[cap - 1] = '\0';
        return;
    }
    u64 f = spin_lock_irqsave(&g_ns_lock);
    for (int i = 0; i < YAM_MAX_NAMESPACES; i++) {
        if (g_ns_slots[i].active && g_ns_slots[i].uts_ns_id == uts_ns_id) {
            strncpy(out, g_ns_slots[i].hostname, cap - 1);
            out[cap - 1] = '\0';
            spin_unlock_irqrestore(&g_ns_lock, f);
            return;
        }
    }
    spin_unlock_irqrestore(&g_ns_lock, f);
    strncpy(out, "yampod", cap - 1);
    out[cap - 1] = '\0';
}

void yam_ns_set_uts_hostname(u32 uts_ns_id, const char *name) {
    if (!name || !name[0]) return;
    if (uts_ns_id == 0) {
        (void)yam_hostname_set(name);
        return;
    }
    u64 f = spin_lock_irqsave(&g_ns_lock);
    for (int i = 0; i < YAM_MAX_NAMESPACES; i++) {
        if (g_ns_slots[i].active && g_ns_slots[i].uts_ns_id == uts_ns_id) {
            strncpy(g_ns_slots[i].hostname, name, sizeof(g_ns_slots[i].hostname) - 1);
            g_ns_slots[i].hostname[sizeof(g_ns_slots[i].hostname) - 1] = '\0';
            break;
        }
    }
    spin_unlock_irqrestore(&g_ns_lock, f);
}

static void ns_setup_pod_net(yam_ns_slot_t *slot, yam_ns_arg_t *arg) {
    if (!arg->ipv4) return;
    u32 gw = arg->gateway ? arg->gateway : ((arg->ipv4 & 0xFFFFFF00u) | 1u);
    u8 pfx = arg->prefix ? arg->prefix : 24u;
    if (g_pod_br_id == 0) {
        int br = net_bridge_create("podbr0", 0, gw, pfx);
        if (br > 0) g_pod_br_id = (u32)br;
    }
    char hname[16], pname[16];
    ksnprintf(hname, sizeof(hname), "vethp%u", slot->net_ns_id);
    ksnprintf(pname, sizeof(pname), "eth0");
    if (arg->net_if_name[0]) {
        strncpy(pname, arg->net_if_name, sizeof(pname) - 1);
        pname[sizeof(pname) - 1] = '\0';
    }
    if (net_veth_create_pair(hname, 0, 0, pfx, pname, slot->net_ns_id, arg->ipv4, pfx) >= 0) {
        net_if_t *hif = net_if_by_name(hname);
        if (hif && g_pod_br_id > 0) (void)net_bridge_add_port(g_pod_br_id, hif->id);
        net_if_t *pif = net_if_by_ip(slot->net_ns_id, arg->ipv4);
        if (pif) (void)net_route_add(slot->net_ns_id, 0, 0, gw, pif->id, 10);
    }
}

static void ns_apply_to_task(task_t *t, const yam_ns_slot_t *s) {
    if (!t || !s) return;
    if (s->pid_ns_id) {
        t->pid_ns_id = s->pid_ns_id;
        t->vpid = yam_ns_alloc_vpid(s->pid_ns_id);
    }
    if (s->net_ns_id) t->net_ns_id = s->net_ns_id;
    if (s->ipc_ns_id) t->ipc_ns_id = s->ipc_ns_id;
    if (s->uts_ns_id) t->uts_ns_id = s->uts_ns_id;
    if (s->user_ns_id) {
        t->user_ns_id = s->user_ns_id;
        if (s->uid_base) t->uid = s->uid_base;
        if (s->gid_base) t->gid = s->gid_base;
    }
    if (s->root_dir[0] && strcmp(s->root_dir, "/") != 0) {
        strncpy(t->root_dir, s->root_dir, sizeof(t->root_dir) - 1);
        t->root_dir[sizeof(t->root_dir) - 1] = '\0';
        strncpy(t->cwd, "/", sizeof(t->cwd) - 1);
    }
}

i64 yam_ns_ctl(u32 op, yam_ns_arg_t *arg) {
    task_t *cur = sched_current();
    if (!cur || !arg) return -1;

    if (op == YAM_NS_OP_INFO) {
        arg->pid_ns_id  = cur->pid_ns_id;
        arg->net_ns_id  = cur->net_ns_id;
        arg->ipc_ns_id  = cur->ipc_ns_id;
        arg->uts_ns_id  = cur->uts_ns_id;
        arg->user_ns_id = cur->user_ns_id;
        arg->vpid       = cur->pid_ns_id ? cur->vpid : cur->id;
        arg->real_pid   = cur->id;
        arg->uid_base   = cur->uid;
        arg->gid_base   = cur->gid;
        strncpy(arg->root_dir, cur->root_dir[0] ? cur->root_dir : "/", sizeof(arg->root_dir) - 1);
        yam_ns_get_uts_hostname(cur->uts_ns_id, arg->hostname, sizeof(arg->hostname));
        return 0;
    }

    if (op == YAM_NS_OP_GETHOSTNAME) {
        yam_ns_get_uts_hostname(cur->uts_ns_id, arg->hostname, sizeof(arg->hostname));
        return 0;
    }

    if (op == YAM_NS_OP_SETHOSTNAME) {
        yam_ns_set_uts_hostname(cur->uts_ns_id, arg->hostname);
        return 0;
    }

    if (op == YAM_NS_OP_CHROOT) {
        if (!arg->root_dir[0]) return -1;
        yam_stat_t st;
        if (sys_stat(arg->root_dir, &st) != 0 || (st.mode & YAM_S_IFMT) != YAM_S_IFDIR) return -1;
        strncpy(cur->root_dir, arg->root_dir, sizeof(cur->root_dir) - 1);
        cur->root_dir[sizeof(cur->root_dir) - 1] = '\0';
        strncpy(cur->cwd, "/", sizeof(cur->cwd) - 1);
        return 0;
    }

    if (op == YAM_NS_OP_UNSHARE) {
        u64 f = spin_lock_irqsave(&g_ns_lock);
        int idx = -1;
        for (int i = 1; i < YAM_MAX_NAMESPACES; i++) {
            if (!g_ns_slots[i].active) { idx = i; break; }
        }
        if (idx < 0) { spin_unlock_irqrestore(&g_ns_lock, f); return -12; }
        yam_ns_slot_t *s = &g_ns_slots[idx];
        memset(s, 0, sizeof(*s));
        s->active = true;
        s->id = g_next_ns_id++;
        s->flags = arg->flags;
        s->next_vpid = 1;
        if (arg->flags & YAM_NS_CLONE_PID)  s->pid_ns_id  = g_next_sub_id++;
        if (arg->flags & YAM_NS_CLONE_NET)  s->net_ns_id  = (g_next_sub_id++) % NET_MAX_NETNS;
        if ((arg->flags & YAM_NS_CLONE_NET) && s->net_ns_id == 0) s->net_ns_id = 1;
        if (arg->flags & YAM_NS_CLONE_IPC)  s->ipc_ns_id  = g_next_sub_id++;
        if (arg->flags & YAM_NS_CLONE_UTS)  s->uts_ns_id  = g_next_sub_id++;
        if (arg->flags & YAM_NS_CLONE_USER) {
            s->user_ns_id = g_next_sub_id++;
            s->uid_base = arg->uid_base;
            s->gid_base = arg->gid_base;
        }
        if ((arg->flags & YAM_NS_CLONE_MNT) && arg->root_dir[0]) {
            strncpy(s->root_dir, arg->root_dir, sizeof(s->root_dir) - 1);
        } else {
            strncpy(s->root_dir, "/", sizeof(s->root_dir) - 1);
        }
        strncpy(s->hostname, arg->hostname[0] ? arg->hostname : "yampod", sizeof(s->hostname) - 1);

        yam_ns_slot_t snap = *s;
        u32 new_id = s->id;
        spin_unlock_irqrestore(&g_ns_lock, f);

        if (snap.net_ns_id && arg->ipv4) ns_setup_pod_net(&snap, arg);
        ns_apply_to_task(cur, &snap);

        arg->ns_id      = new_id;
        arg->pid_ns_id  = cur->pid_ns_id;
        arg->net_ns_id  = cur->net_ns_id;
        arg->ipc_ns_id  = cur->ipc_ns_id;
        arg->uts_ns_id  = cur->uts_ns_id;
        arg->user_ns_id = cur->user_ns_id;
        arg->vpid       = cur->vpid;
        arg->real_pid   = cur->id;
        return (i64)new_id;
    }

    if (op == YAM_NS_OP_ENTER) {
        u64 f = spin_lock_irqsave(&g_ns_lock);
        yam_ns_slot_t *s = ns_find_locked(arg->ns_id);
        if (!s) { spin_unlock_irqrestore(&g_ns_lock, f); return -2; }
        yam_ns_slot_t snap = *s;
        spin_unlock_irqrestore(&g_ns_lock, f);
        ns_apply_to_task(cur, &snap);
        arg->vpid = cur->vpid;
        arg->real_pid = cur->id;
        return 0;
    }

    return -EOPNOTSUPP;
}
