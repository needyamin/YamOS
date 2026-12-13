/* YamKernel — Modern CPU security features */
#ifndef _CPU_SECURITY_H
#define _CPU_SECURITY_H

#include <nexus/types.h>

void security_init(void);   /* Enable NX, SMEP, SMAP, UMIP, PGE, PCID, WP */
bool security_pcid_enabled(void);
bool security_invpcid_enabled(void);

#endif
