/* ============================================================================
 * YamKernel — VMware Backdoor Transport (Phase 2, p2-2)
 *
 * Bounded, kernel-only access to the VMware backdoor I/O port 0x5658 with
 * magic 0x564D5868. Only the commands the guest agent needs are implemented:
 *
 *   - GETVERSION (10)                 — hypervisor presence + version
 *   - GETTIMEFULL (46)                — host wall clock (seconds + usec)
 *   - MESSAGE (30) + GuestRPC/RPCI    — info-get / info-set guestinfo keys
 *
 * There is NO arbitrary command execution path, no arbitrary port I/O, and
 * the RPCI key/value surface is allow-listed here in the kernel so a
 * compromised Ring-3 daemon cannot publish secrets or read arbitrary keys.
 * ============================================================================ */
#ifndef _DRIVERS_VMWARE_BACKDOOR_H
#define _DRIVERS_VMWARE_BACKDOOR_H

#include <nexus/types.h>

#define VMWARE_BDOOR_PORT       0x5658u
#define VMWARE_BDOOR_MAGIC      0x564D5868u

/* Low-bandwidth backdoor commands (bounded subset). */
#define VMWARE_CMD_GETVERSION   10u
#define VMWARE_CMD_GETTIMEFULL  46u
#define VMWARE_CMD_MESSAGE      30u

/* GuestRPC message channel (open-vm-tools guest_msg_def.h). */
#define VMWARE_MSG_OPEN         0u
#define VMWARE_MSG_SENDSIZE     1u
#define VMWARE_MSG_SENDPAYLOAD  2u
#define VMWARE_MSG_RECVSIZE     3u
#define VMWARE_MSG_RECVPAYLOAD  4u
#define VMWARE_MSG_RECVSTATUS   5u
#define VMWARE_MSG_CLOSE        6u
#define VMWARE_MSG_STATUS_OK    0x0001u
#define VMWARE_MSG_STATUS_RECV  0x0002u
#define VMWARE_MSG_FLAG_COOKIE  0x80000000u
#define VMWARE_RPCI_PROTOCOL    0x49435052u /* 'RPCI' */

/* Bounds for the guestinfo bridge. */
#define VMWARE_INFO_KEY_MAX     48u
#define VMWARE_INFO_VAL_MAX     192u
#define VMWARE_RPC_MAX          256u

/* Probe result (cached after the first GETVERSION). */
typedef struct {
    bool present;
    bool mock;          /* test harness active (verify-vmware only) */
    u32  version;       /* raw EAX from GETVERSION */
    u32  vmx_type;      /* raw ECX from GETVERSION (host product type) */
} vmware_backdoor_info_t;

/* Presence / identity. A cached port probe; safe on non-VMware hardware. */
bool vmware_backdoor_present(void);
u32  vmware_backdoor_version(void);
void vmware_backdoor_info(vmware_backdoor_info_t *out);

/* guestinfo bridge. Keys are validated against an allow-list:
 *   get: any "guestinfo.<safe>" key (length <= 47, [A-Za-z0-9._-])
 *   set: guestinfo.ip, guestinfo.hostname, guestinfo.os,
 *        guestinfo.yamos.version, guestinfo.yamos.tools
 * Values are printable ASCII only (no control characters, <= 191 bytes).
 * Returns 0 on success, negative errno otherwise. */
int vmware_backdoor_info_get(const char *key, char *out, usize cap);
int vmware_backdoor_info_set(const char *key, const char *value);

/* Host wall clock via GETTIMEFULL. Returns 0 on success. */
int vmware_backdoor_host_time(u64 *sec, u32 *usec);

/* ---- verify-vmware mock host (test harness, never enabled in production) ----
 * QEMU's vmport implements GETVERSION but not MESSAGE/RPCI, so the gate
 * exercises the guestinfo/shutdown path against this in-kernel mock. It is
 * enabled only through a privileged syscall op (root + YAM_CAP_PROC) that the
 * confined yamguestd profile does not hold. */
void vmware_backdoor_mock_allow_boot(bool allow);
bool vmware_backdoor_mock_allowed(void);
void vmware_backdoor_mock_reset(void);
void vmware_backdoor_mock_enable(bool on);
bool vmware_backdoor_mock_enabled(void);
int  vmware_backdoor_mock_set_info(const char *key, const char *value);
void vmware_backdoor_mock_set_time(u64 epoch_sec);
/* Serialize the host-side guestinfo table as "key=value\n" lines. */
int  vmware_backdoor_mock_dump(char *out, usize cap);

/* Kernel self-test (no side effects; logs [VMWARE] ... PASS/FAIL). */
void vmware_backdoor_selftest(void);

#endif /* _DRIVERS_VMWARE_BACKDOOR_H */
