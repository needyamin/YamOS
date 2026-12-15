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
} security_status_t;

void security_init(void);   /* Enable NX, SMEP, SMAP, UMIP, PGE, PCID, WP */
bool security_pcid_enabled(void);
bool security_invpcid_enabled(void);
void security_exploit_self_test(void);
void security_get_status(security_status_t *out);

#endif
