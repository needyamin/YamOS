/* ============================================================================
 * YamKernel — VMware vmxnet3 Paravirtual NIC Driver (Phase 2, p2-1)
 *
 * Polled single-queue driver behind the net_interface_t seam. No interrupts:
 * all 25 interrupt lines are masked and the rings are drained from poll().
 * ============================================================================ */
#ifndef _DRIVERS_VMXNET3_H
#define _DRIVERS_VMXNET3_H

#include <nexus/types.h>

#define VMXNET3_VENDOR_ID   0x15AD
#define VMXNET3_DEVICE_ID   0x07B0

/* BAR1 (VD) register offsets — all 32-bit wide. */
#define VMX3_REG_VRRS       0x00
#define VMX3_REG_UVRS       0x08
#define VMX3_REG_DSAL       0x10
#define VMX3_REG_DSAH       0x18
#define VMX3_REG_CMD        0x20
#define VMX3_REG_MACL       0x28
#define VMX3_REG_MACH       0x30
#define VMX3_REG_ICR        0x38
#define VMX3_REG_ECR        0x40

/* BAR0 (PT) register offsets — multireg stride is 8 bytes. */
#define VMX3_REG_IMR        0x000
#define VMX3_REG_TXPROD     0x600
#define VMX3_REG_RXPROD     0x800
#define VMX3_REG_RXPROD2    0xA00

#define VMX3_CMD_FIRST_SET      0xCAFE0000u
#define VMX3_CMD_ACTIVATE_DEV   (VMX3_CMD_FIRST_SET + 0)
#define VMX3_CMD_QUIESCE_DEV    (VMX3_CMD_FIRST_SET + 1)
#define VMX3_CMD_RESET_DEV      (VMX3_CMD_FIRST_SET + 2)
#define VMX3_CMD_UPDATE_RX_MODE (VMX3_CMD_FIRST_SET + 3)

#define VMX3_CMD_FIRST_GET      0xF00D0000u
#define VMX3_CMD_GET_LINK       (VMX3_CMD_FIRST_GET + 2)

#define VMX3_REV1_MAGIC         0xbabefee1u
#define VMX3_INIT_GEN           1u
#define VMX3_IC_DISABLE_ALL     0x1u
#define VMX3_MAX_INTRS          25u

#define VMX3_RXM_UCAST          0x01u
#define VMX3_RXM_MCAST          0x02u
#define VMX3_RXM_BCAST          0x04u
#define VMX3_RXM_ALL_MULTI      0x08u
#define VMX3_RXM_PROMISC        0x10u

#define VMX3_GOS_BITS_64        2u
#define VMX3_GOS_TYPE_LINUX     1u

/* Driver shared / queue descriptor table layout (little-endian x86_64). */
typedef struct __attribute__((packed)) {
    u32 version;
    u32 gos;            /* gosBits:2 | gosType:4<<2 | gosVer:16<<6 | gosMisc:10<<22 */
    u32 vmxnet3RevSpt;
    u32 uptVerSpt;
} vmx3_driver_info_t;

typedef struct __attribute__((packed)) {
    vmx3_driver_info_t driverInfo;
    u64 uptFeatures;
    u64 ddPA;
    u64 queueDescPA;
    u32 ddLen;
    u32 queueDescLen;
    u32 mtu;
    u16 maxNumRxSG;
    u8  numTxQueues;
    u8  numRxQueues;
    u32 reserved[4];
} vmx3_misc_conf_t;

typedef struct __attribute__((packed)) {
    u8  autoMask;
    u8  numIntrs;
    u8  eventIntrIdx;
    u8  modLevels[VMX3_MAX_INTRS];
    u32 intrCtrl;
    u32 reserved[2];
} vmx3_intr_conf_t;

typedef struct __attribute__((packed)) {
    u32 rxMode;
    u16 mfTableLen;
    u16 pad1;
    u64 mfTablePA;
    u32 vfTable[128];
} vmx3_rx_filter_conf_t;

typedef struct __attribute__((packed)) {
    u32 confVer;
    u32 confLen;
    u64 confPA;
} vmx3_varlen_conf_t;

typedef struct __attribute__((packed)) {
    vmx3_misc_conf_t      misc;
    vmx3_intr_conf_t      intrConf;
    vmx3_rx_filter_conf_t rxFilterConf;
    vmx3_varlen_conf_t    rssConfDesc;
    vmx3_varlen_conf_t    pmConfDesc;
    vmx3_varlen_conf_t    pluginConfDesc;
} vmx3_dev_read_t;

typedef struct __attribute__((packed)) {
    u32 magic;
    u32 pad;
    vmx3_dev_read_t devRead;
    u32 ecr;
    u32 reserved[5];
} vmx3_driver_shared_t;

typedef struct __attribute__((packed)) {
    u64 txRingBasePA;
    u64 dataRingBasePA;
    u64 compRingBasePA;
    u64 ddPA;
    u64 reserved;
    u32 txRingSize;
    u32 dataRingSize;
    u32 compRingSize;
    u32 ddLen;
    u8  intrIdx;
    u8  pad[7];
} vmx3_tx_queue_conf_t;

typedef struct __attribute__((packed)) {
    u64 rxRingBasePA[2];
    u64 compRingBasePA;
    u64 ddPA;
    u64 reserved;
    u32 rxRingSize[2];
    u32 compRingSize;
    u32 ddLen;
    u8  intrIdx;
    u8  pad[7];
} vmx3_rx_queue_conf_t;

typedef struct __attribute__((packed)) {
    u32 txNumDeferred;
    u32 txThreshold;
    u64 reserved0;
    vmx3_tx_queue_conf_t conf;
    u8  rest[176];
} vmx3_tx_queue_desc_t;

typedef struct __attribute__((packed)) {
    u8  updateRxProd;
    u8  pad0[7];
    u64 reserved0;
    vmx3_rx_queue_conf_t conf;
    u8  rest[176];
} vmx3_rx_queue_desc_t;

typedef struct __attribute__((packed)) {
    u64 addr;
    u32 val1;   /* len:14 | gen:1<<14 | rsvd:1 | dtype:1<<16 | ext1:1<<17 | msscof:14<<18 */
    u32 val2;   /* hlen:10 | om:2<<10 | eop:1<<12 | cq:1<<13 | ext2:1<<14 | ti:1<<15 | tci:16<<16 */
} vmx3_tx_desc_t;

typedef struct __attribute__((packed)) {
    u64 addr;
    u32 val1;   /* len:14 | btype:1<<14 | dtype:1<<15 | rsvd:15 | gen:1<<31 */
    u32 ext1;
} vmx3_rx_desc_t;

typedef struct __attribute__((packed)) {
    u32 dword[4];
} vmx3_comp_desc_t;

_Static_assert(sizeof(vmx3_misc_conf_t) == 72, "vmx3 misc conf size");
_Static_assert(sizeof(vmx3_intr_conf_t) == 40, "vmx3 intr conf size");
_Static_assert(sizeof(vmx3_rx_filter_conf_t) == 528, "vmx3 rx filter size");
_Static_assert(sizeof(vmx3_driver_shared_t) == 720, "vmx3 driver shared size");
_Static_assert(sizeof(vmx3_tx_queue_conf_t) == 64, "vmx3 txq conf size");
_Static_assert(sizeof(vmx3_rx_queue_conf_t) == 64, "vmx3 rxq conf size");
_Static_assert(sizeof(vmx3_tx_queue_desc_t) == 256, "vmx3 txq desc size");
_Static_assert(sizeof(vmx3_rx_queue_desc_t) == 256, "vmx3 rxq desc size");
_Static_assert(sizeof(vmx3_tx_desc_t) == 16, "vmx3 tx desc size");
_Static_assert(sizeof(vmx3_rx_desc_t) == 16, "vmx3 rx desc size");
_Static_assert(sizeof(vmx3_comp_desc_t) == 16, "vmx3 comp desc size");

bool vmxnet3_init(void);
void vmxnet3_poll(void);
bool vmxnet3_is_ready(void);
bool vmxnet3_link_up(void);

#endif
