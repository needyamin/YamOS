/* ============================================================================
 * YamKernel — Intel e1000 Gigabit Ethernet Driver
 * ============================================================================ */
#ifndef _DRIVERS_E1000_H
#define _DRIVERS_E1000_H

#include <nexus/types.h>

#define E1000_REG_CTRL     0x00000
#define E1000_REG_STATUS   0x00008
#define E1000_REG_EEPROM   0x00014
#define E1000_REG_CTRL_EXT 0x00018
#define E1000_REG_IMASK    0x000D0
#define E1000_REG_RCTRL    0x00100
#define E1000_REG_RXDESCLO 0x02800
#define E1000_REG_RXDESCHI 0x02804
#define E1000_REG_RXDESCLEN 0x02808
#define E1000_REG_RXDESCHEAD 0x02810
#define E1000_REG_RXDESCTAIL 0x02818

#define E1000_REG_TCTRL    0x00400
#define E1000_REG_TXDESCLO 0x03800
#define E1000_REG_TXDESCHI 0x03804
#define E1000_REG_TXDESCLEN 0x03808
#define E1000_REG_TXDESCHEAD 0x03810
#define E1000_REG_TXDESCTAIL 0x03818

#define E1000_REG_MTA      0x05200
#define E1000_REG_RAL      0x05400
#define E1000_REG_RAH      0x05404
#define E1000_REG_RDTR     0x02820
#define E1000_REG_TIPG     0x00410

#define E1000_CTRL_SLU     (1u << 6)
#define E1000_STATUS_LU    (1u << 1)

#define E1000_RX_STATUS_DD 0x01

#define E1000_TX_CMD_EOP   0x01
#define E1000_TX_CMD_IFCS  0x02
#define E1000_TX_CMD_RS    0x08
#define E1000_TX_STATUS_DD 0x01

/* Direct Memory Access Rings */
typedef struct {
    u64 addr;
    u16 length;
    u16 checksum;
    u8 status;
    u8 errors;
    u16 special;
} PACKED e1000_rx_desc_t;

typedef struct {
    u64 addr;
    u16 length;
    u8 cso;
    u8 cmd;
    u8 status;
    u8 css;
    u16 special;
} PACKED e1000_tx_desc_t;

typedef struct {
    u64 tx_attempts;
    u64 tx_ok;
    u64 tx_ring_full_drop;
    u64 tx_oversize_drop;
    u64 tx_not_ready_drop;
    u64 tx_timeouts;
    u64 rx_packets;
    u64 rx_bytes;
    u64 rx_drops;
} e1000_stats_t;

/* Returns true when the NIC was found and bound into g_net_iface. */
bool e1000_init(void);
void e1000_poll(void);
void e1000_get_stats(e1000_stats_t *out);

/* Introspection for the console: real link state from STATUS.LU, not a guess. */
bool e1000_is_ready(void);
bool e1000_tx_is_enabled(void);
bool e1000_link_up(void);
u32  e1000_status_reg(void);

#endif
