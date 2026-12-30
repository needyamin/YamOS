/* YamKernel — Modern CPU security features */
#ifndef _CPU_SECURITY_H
#define _CPU_SECURITY_H

#include <nexus/types.h>

typedef struct {
    bool nx;
    bool wp;
    bool smep;
    bool smap;
    bool umip;
    bool pcid;
    bool ssp;
    bool smep_fault_caught;
    bool smap_fault_caught;
    u64  kaslr_slide;
    /* Phase 4 hardware control-flow & side-channel hardening */
    bool cet_ibt_supported;
    bool cet_ibt_enabled;
    bool cet_ss_supported;
    bool cet_ss_enabled;
    bool ibrs;
    bool stibp;
    bool ibpb;
    bool ssbd;
    bool md_clear;
    bool cfi_endbr;
    u64  rwx_kernel_pages;
    u64  rwx_user_pages;
} security_status_t;

void security_init(void);   /* Enable NX, SMEP, SMAP, UMIP, PGE, PCID, WP, CET, SPEC_CTRL */
bool security_pcid_enabled(void);
bool security_invpcid_enabled(void);
void security_issue_ibpb(void);
void security_clear_mds_buffers(void);
void security_exploit_self_test(void);
void security_get_status(security_status_t *out);
usize security_format_proc(char *buf, usize cap);

#endif
