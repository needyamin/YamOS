/* ============================================================================
 * YamKernel — IPMI KCS BMC Driver (ISA 0xCA2/0xCA3 & PCI class 0C:07:01)
 * ============================================================================ */
#ifndef YAM_DRIVERS_BMC_IPMI_H
#define YAM_DRIVERS_BMC_IPMI_H

#include <nexus/types.h>

typedef struct {
    bool present;
    u16  io_base;
    u8   device_id;
    u8   device_rev;
    u8   fw_major;
    u8   fw_minor;
    u8   ipmi_ver;
    u8   self_test_result;
    u8   self_test_param;
    bool wdt_active;
} ipmi_info_t;

void ipmi_init(void);
bool ipmi_is_ready(void);
void ipmi_get_info(ipmi_info_t *out);
int  ipmi_kcs_cmd(u8 netfn, u8 cmd, const u8 *req, usize req_len,
                  u8 *rsp, usize rsp_cap, usize *rsp_len);
int  ipmi_wdt_set(u16 deciseconds, u8 action);
int  ipmi_wdt_reset(void);
int  ipmi_wdt_stop(void);

#endif /* YAM_DRIVERS_BMC_IPMI_H */
