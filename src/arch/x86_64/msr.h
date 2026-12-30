/* YamKernel — MSR / CR helpers */
#ifndef _CPU_MSR_H
#define _CPU_MSR_H

#include <nexus/types.h>

#define MSR_APIC_BASE       0x1B
#define MSR_EFER            0xC0000080
#define MSR_STAR            0xC0000081
#define MSR_LSTAR           0xC0000082
#define MSR_CSTAR           0xC0000083
#define MSR_SFMASK          0xC0000084
#define MSR_FS_BASE         0xC0000100
#define MSR_GS_BASE         0xC0000101
#define MSR_KERNEL_GS_BASE  0xC0000102

#define EFER_SCE  (1ULL << 0)
#define EFER_LME  (1ULL << 8)
#define EFER_LMA  (1ULL << 10)
#define EFER_NXE  (1ULL << 11)

#define CR4_PSE   (1ULL << 4)
#define CR4_PAE   (1ULL << 5)
#define CR4_MCE   (1ULL << 6)
#define CR4_PGE   (1ULL << 7)
#define MSR_IA32_BIOS_UPDT_TRIG 0x79u
#define MSR_IA32_BIOS_SIGN_ID   0x8Bu
#define MSR_IA32_MCG_CAP        0x179u
#define MSR_IA32_MCG_STATUS     0x17Au
#define MSR_IA32_MCG_CTL        0x17Bu
#define MSR_IA32_MC0_CTL        0x400u
#define MSR_IA32_MC0_STATUS     0x401u
#define MSR_IA32_MC0_ADDR       0x402u
#define MSR_IA32_MC0_MISC       0x403u
#define MSR_AMD64_PATCH_LOADER  0xC0010020u
#define CR4_OSFXSR     (1ULL << 9)
#define CR4_OSXMMEXCPT (1ULL << 10)
#define CR4_UMIP  (1ULL << 11)
#define CR4_FSGSBASE   (1ULL << 16)
#define CR4_PCIDE      (1ULL << 17)
#define CR4_OSXSAVE    (1ULL << 18)
#define CR4_SMEP  (1ULL << 20)
#define CR4_SMAP  (1ULL << 21)
#define CR4_CET   (1ULL << 23)

#define MSR_IA32_SPEC_CTRL         0x48u
#define MSR_IA32_PRED_CMD          0x49u
#define MSR_IA32_ARCH_CAPABILITIES 0x10Au
#define MSR_IA32_U_CET             0x6A0u
#define MSR_IA32_S_CET             0x6A2u
#define MSR_IA32_PL0_SSP           0x6A4u

#define SPEC_CTRL_IBRS             (1ULL << 0)
#define SPEC_CTRL_STIBP            (1ULL << 1)
#define SPEC_CTRL_SSBD             (1ULL << 2)
#define PRED_CMD_IBPB              (1ULL << 0)
#define CET_SH_STK_EN              (1ULL << 0)
#define CET_ENDBR_EN               (1ULL << 2)

#define CR3_NOFLUSH    (1ULL << 63)

ALWAYS_INLINE u64 rdmsr(u32 msr) {
    u32 lo, hi;
    __asm__ volatile ("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
    return ((u64)hi << 32) | lo;
}

ALWAYS_INLINE void wrmsr(u32 msr, u64 val) {
    u32 lo = (u32)val, hi = (u32)(val >> 32);
    __asm__ volatile ("wrmsr" :: "a"(lo), "d"(hi), "c"(msr));
}

ALWAYS_INLINE u64 read_cr0(void) { u64 v; __asm__ volatile("mov %%cr0,%0":"=r"(v)); return v; }
ALWAYS_INLINE u64 read_cr3(void) { u64 v; __asm__ volatile("mov %%cr3,%0":"=r"(v)); return v; }
ALWAYS_INLINE u64 read_cr4(void) { u64 v; __asm__ volatile("mov %%cr4,%0":"=r"(v)); return v; }
ALWAYS_INLINE void write_cr0(u64 v) { __asm__ volatile("mov %0,%%cr0"::"r"(v)); }
ALWAYS_INLINE void write_cr3(u64 v) { __asm__ volatile("mov %0,%%cr3"::"r"(v)); }
ALWAYS_INLINE void write_cr4(u64 v) { __asm__ volatile("mov %0,%%cr4"::"r"(v)); }

ALWAYS_INLINE void cpuid_raw(u32 leaf, u32 sub, u32 *a, u32 *b, u32 *c, u32 *d) {
    __asm__ volatile ("cpuid" : "=a"(*a), "=b"(*b), "=c"(*c), "=d"(*d)
                              : "a"(leaf), "c"(sub));
}

#endif
