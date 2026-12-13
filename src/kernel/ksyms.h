/* ============================================================================
 * YamKernel — Embedded ELF64 Symbol Resolver (.symtab / .strtab)
 * ============================================================================ */
#ifndef _KERNEL_KSYMS_H
#define _KERNEL_KSYMS_H

#include <nexus/types.h>

void ksyms_init(const void *elf_data, usize elf_size);
const char *ksyms_resolve(u64 addr, u64 *offset_out);
void ksyms_self_test(void);

#endif /* _KERNEL_KSYMS_H */
