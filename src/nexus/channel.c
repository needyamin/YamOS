/* ============================================================================
 * YamKernel — IPC Channel Implementation
 * Channels are first-class graph edges with ring-buffered messages
 * ============================================================================ */

#include "channel.h"
#include "../lib/kprintf.h"
#include "../lib/string.h"
#include "../lib/kdebug.h"
#include "../lib/spinlock.h"

/* Channel pool */
#define MAX_CHANNELS 256
#define CHANNEL_ENDPOINT_ANY ((yam_node_id_t)0xFFFFFFFFULL)
static yam_channel_t channels[MAX_CHANNELS];
static u32 channel_count = 0;
static spinlock_t g_chan_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_CHANNEL, "channel");

yam_channel_t *channel_create(const char *name, yam_node_id_t a, yam_node_id_t b) {
    u64 fl = spin_lock_irqsave(&g_chan_lock);
    yam_channel_t *chan = NULL;
    if (channel_count < MAX_CHANNELS) {
        chan = &channels[channel_count++];
    } else {
        for (u32 i = 0; i < MAX_CHANNELS; i++) {
            if (!channels[i].active) {
                chan = &channels[i];
                break;
            }
        }
    }
    if (!chan) {
        spin_unlock_irqrestore(&g_chan_lock, fl);
        kprintf_color(0xFFFF3333, "[CHANNEL] Channel limit reached!\n");
        return NULL;
    }

    memset(chan, 0, sizeof(yam_channel_t));

    /* Create a channel node in the YamGraph */
    chan->node_id = yamgraph_node_create(YAM_NODE_CHANNEL, name, chan);
    if (chan->node_id == (yam_node_id_t)-1) {
        spin_unlock_irqrestore(&g_chan_lock, fl);
        return NULL;
    }
    chan->endpoint_a = a;
    chan->endpoint_b = b;
    chan->a_to_b.head = chan->a_to_b.tail = chan->a_to_b.count = 0;
    chan->b_to_a.head = chan->b_to_a.tail = chan->b_to_a.count = 0;
    chan->active = true;

    /* Link endpoints to the channel via graph edges */
    yamgraph_edge_link(a, chan->node_id, YAM_EDGE_CHANNEL,
                       YAM_PERM_READ | YAM_PERM_WRITE);
    if (b != CHANNEL_ENDPOINT_ANY) {
        yamgraph_edge_link(b, chan->node_id, YAM_EDGE_CHANNEL,
                           YAM_PERM_READ | YAM_PERM_WRITE);
    }
    spin_unlock_irqrestore(&g_chan_lock, fl);
    KINFO("CHANNEL", "Created '%s' id=%lu (%lu <-> %lu)", name, (u64)chan->node_id, (u64)a, (u64)b);

    return chan;
}

yam_channel_t *channel_get(yam_node_id_t node_id) {
    u64 fl = spin_lock_irqsave(&g_chan_lock);
    for (u32 i = 0; i < channel_count; i++) {
        if (channels[i].active && channels[i].node_id == node_id) {
            yam_channel_t *c = &channels[i];
            spin_unlock_irqrestore(&g_chan_lock, fl);
            return c;
        }
    }
    spin_unlock_irqrestore(&g_chan_lock, fl);
    return NULL;
}

bool channel_send(yam_channel_t *chan, yam_node_id_t sender,
                  u32 msg_type, const void *data, u32 length) {
    if (!chan || length > CHANNEL_MSG_MAX_SIZE) return false;

    u64 fl = spin_lock_irqsave(&g_chan_lock);
    if (!chan->active) {
        spin_unlock_irqrestore(&g_chan_lock, fl);
        return false;
    }

    bool service_inbox = (chan->endpoint_b == CHANNEL_ENDPOINT_ANY && sender != chan->endpoint_a);
    if (!service_inbox && sender != chan->endpoint_a && sender != chan->endpoint_b) {
        spin_unlock_irqrestore(&g_chan_lock, fl);
        kprintf_color(0xFFFF3333, "[CHANNEL] Unauthorized sender!\n");
        return false;
    }

    if (!service_inbox && !yamgraph_has_permission(sender, chan->node_id, YAM_PERM_WRITE)) {
        spin_unlock_irqrestore(&g_chan_lock, fl);
        kprintf_color(0xFFFF3333, "[CHANNEL] Permission denied!\n");
        return false;
    }

    if (sender == chan->endpoint_a && !service_inbox) {
        if (chan->a_to_b.count >= CHANNEL_RING_SIZE) {
            spin_unlock_irqrestore(&g_chan_lock, fl);
            return false;
        }
        yam_message_t *msg = &chan->a_to_b.ring[chan->a_to_b.tail];
        msg->sender = sender;
        msg->msg_type = msg_type;
        msg->length = length;
        if (data && length > 0) memcpy(msg->data, data, length);
        chan->a_to_b.tail = (chan->a_to_b.tail + 1) % CHANNEL_RING_SIZE;
        chan->a_to_b.count++;
    } else {
        if (chan->b_to_a.count >= CHANNEL_RING_SIZE) {
            spin_unlock_irqrestore(&g_chan_lock, fl);
            return false;
        }
        yam_message_t *msg = &chan->b_to_a.ring[chan->b_to_a.tail];
        msg->sender = sender;
        msg->msg_type = msg_type;
        msg->length = length;
        if (data && length > 0) memcpy(msg->data, data, length);
        chan->b_to_a.tail = (chan->b_to_a.tail + 1) % CHANNEL_RING_SIZE;
        chan->b_to_a.count++;
    }
    spin_unlock_irqrestore(&g_chan_lock, fl);
    return true;
}

bool channel_recv(yam_channel_t *chan, yam_node_id_t receiver, yam_message_t *out) {
    if (!chan || !out) return false;

    u64 fl = spin_lock_irqsave(&g_chan_lock);
    if (!chan->active) {
        spin_unlock_irqrestore(&g_chan_lock, fl);
        return false;
    }

    if (!yamgraph_has_permission(receiver, chan->node_id, YAM_PERM_READ)) {
        spin_unlock_irqrestore(&g_chan_lock, fl);
        kprintf_color(0xFFFF3333, "[CHANNEL] Read permission denied!\n");
        return false;
    }

    bool ok = false;
    if (receiver == chan->endpoint_b) {
        if (chan->a_to_b.count > 0) {
            memcpy(out, &chan->a_to_b.ring[chan->a_to_b.head], sizeof(yam_message_t));
            chan->a_to_b.head = (chan->a_to_b.head + 1) % CHANNEL_RING_SIZE;
            chan->a_to_b.count--;
            ok = true;
        }
    } else if (receiver == chan->endpoint_a) {
        if (chan->b_to_a.count > 0) {
            memcpy(out, &chan->b_to_a.ring[chan->b_to_a.head], sizeof(yam_message_t));
            chan->b_to_a.head = (chan->b_to_a.head + 1) % CHANNEL_RING_SIZE;
            chan->b_to_a.count--;
            ok = true;
        }
    }
    spin_unlock_irqrestore(&g_chan_lock, fl);
    return ok;
}

void channel_close(yam_channel_t *chan) {
    if (!chan) return;
    u64 fl = spin_lock_irqsave(&g_chan_lock);
    chan->active = false;
    yam_node_id_t nid = chan->node_id;
    spin_unlock_irqrestore(&g_chan_lock, fl);
    yamgraph_node_destroy(nid);
}

bool channel_has_message(yam_channel_t *chan, yam_node_id_t receiver) {
    if (!chan) return false;
    u64 fl = spin_lock_irqsave(&g_chan_lock);
    bool has = false;
    if (chan->active) {
        if (receiver == chan->endpoint_b) has = chan->a_to_b.count > 0;
        else if (receiver == chan->endpoint_a) has = chan->b_to_a.count > 0;
    }
    spin_unlock_irqrestore(&g_chan_lock, fl);
    return has;
}
