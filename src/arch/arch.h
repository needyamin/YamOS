/* ============================================================================
 * YamOS Architecture HAL
 *
 * Every architecture implements one `arch_hal_t` vtable describing the
 * platform-specific CPU, MMU, TLB/ASID, SMP, context switch, usercopy,
 * interrupt-controller, timer, cache, security, and console primitives the
 * portable kernel core depends on:
 *
 *   src/arch/x86_64/arch_x86_64.c   - x86_64 (GDT/IDT, LAPIC/IOAPIC, TSC/HPET)
 *   src/arch/aarch64/arch_aarch64.c - AArch64 (PSCI SMP, GICv3+ITS, 4-level MMU,
 *                                     PAN/PXN/BTI/PAC, EL0/SVC, PL011)
 *   src/arch/riscv64/arch_riscv64.c - RISC-V 64 (OpenSBI HSM SMP, PLIC/IMSIC,
 *                                     Sv39/Sv48, PMP/SUM, U-mode/ecall)
 *
 * Portable code selects the active vtable through `arch_hal()` and uses the
 * inline barrier/relax/IRQ helpers below instead of raw ISA inline assembly.
 * ============================================================================ */
#ifndef YAM_ARCH_H
#define YAM_ARCH_H

#if defined(YAM_KERNEL)
#include <nexus/types.h>
#else
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#ifndef YAM_PORTABLE_TYPES_DEFINED
#define YAM_PORTABLE_TYPES_DEFINED
typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t  i64;
typedef size_t   usize;
#endif
#endif

/* ---- Architecture security feature flags -------------------------------- */
#define ARCH_SEC_NX             (1u << 0)  /* Non-executable data pages (NX/UXN/!X) */
#define ARCH_SEC_PAN_SMAP_SUM   (1u << 1)  /* Kernel user-access guard (SMAP/PAN/!SUM) */
#define ARCH_SEC_SMEP_PXN       (1u << 2)  /* Kernel exec guard (SMEP/PXN/!X-U) */
#define ARCH_SEC_ASID_PCID      (1u << 3)  /* Hardware TLB address-space tagging */
#define ARCH_SEC_BTI            (1u << 4)  /* Branch Target Identification */
#define ARCH_SEC_PAC            (1u << 5)  /* Pointer Authentication */
#define ARCH_SEC_PMP            (1u << 6)  /* Physical Memory Protection */

/* ---- Portable trap / syscall frame -------------------------------------- */
typedef struct arch_trap_frame {
    u64 ip;
    u64 sp;
    u64 flags;
    u64 cause;
    u64 fault_addr;
    u64 syscall_nr;
    u64 args[6];
    i64 ret;
    u8  is_user;
    u8  _pad[7];
} arch_trap_frame_t;

/* ---- Per-architecture callee-saved thread context ----------------------- */
typedef struct arch_context {
#if defined(__x86_64__)
    u64 r15, r14, r13, r12, rbp, rbx, rip, rsp, rflags, fs_base;
#elif defined(__aarch64__)
    u64 x19, x20, x21, x22, x23, x24, x25, x26, x27, x28;
    u64 fp, lr, sp, tpidr_el0, ttbr0_el1;
#elif defined(__riscv)
    u64 s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11;
    u64 ra, sp, tp, satp;
#else
    u64 opaque[16];
#endif
} arch_context_t;

/* ---- Portable inline CPU primitives (zero ISA leakage in shared code) --- */
static inline void arch_cpu_relax(void) {
#if defined(__x86_64__)
    __asm__ volatile("pause");
#elif defined(__aarch64__)
    __asm__ volatile("yield");
#elif defined(__riscv)
    __asm__ volatile(".insn i 0x0f, 0, x0, x0, 0x010"); /* pause hint */
#endif
}

static inline void arch_mb(void) {
#if defined(__x86_64__)
    __asm__ volatile("mfence" ::: "memory");
#elif defined(__aarch64__)
    __asm__ volatile("dmb ish" ::: "memory");
#elif defined(__riscv)
    __asm__ volatile("fence rw, rw" ::: "memory");
#else
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
#endif
}

static inline void arch_rmb(void) {
#if defined(__x86_64__)
    __asm__ volatile("lfence" ::: "memory");
#elif defined(__aarch64__)
    __asm__ volatile("dmb ishld" ::: "memory");
#elif defined(__riscv)
    __asm__ volatile("fence r, r" ::: "memory");
#else
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
#endif
}

static inline void arch_wmb(void) {
#if defined(__x86_64__)
    __asm__ volatile("sfence" ::: "memory");
#elif defined(__aarch64__)
    __asm__ volatile("dmb ishst" ::: "memory");
#elif defined(__riscv)
    __asm__ volatile("fence w, w" ::: "memory");
#else
    __atomic_thread_fence(__ATOMIC_RELEASE);
#endif
}

static inline u64 arch_irq_save_flags(void) {
    u64 flags = 0;
#if defined(__x86_64__)
    __asm__ volatile("pushfq; pop %0; cli" : "=r"(flags) :: "memory");
#elif defined(__aarch64__)
    __asm__ volatile("mrs %0, daif; msr daifset, #2" : "=r"(flags) :: "memory");
#elif defined(__riscv)
    __asm__ volatile("csrrci %0, sstatus, 2" : "=r"(flags) :: "memory");
#endif
    return flags;
}

static inline void arch_irq_restore_flags(u64 flags) {
#if defined(__x86_64__)
    if (flags & 0x200ULL) __asm__ volatile("sti" ::: "memory");
#elif defined(__aarch64__)
    __asm__ volatile("msr daif, %0" :: "r"(flags) : "memory");
#elif defined(__riscv)
    if (flags & 0x2ULL) __asm__ volatile("csrsi sstatus, 2" ::: "memory");
#endif
}

/* ---- Architecture HAL vtable -------------------------------------------- */
typedef struct arch_hal {
    const char *name;          /* "x86_64", "aarch64", "riscv64"          */
    u32         page_size;     /* base MMU page size in bytes             */
    u32         page_shift;    /* log2(page_size)                         */
    u32         phys_bits;     /* physical address width                  */
    u32         virt_bits;     /* virtual address width                   */

    /* Boot / CPU bring-up */
    bool (*early_init)(void);  /* console + trap vectors                  */
    void (*cpu_init)(void);    /* per-CPU state, interrupt controller     */
    void (*smp_init)(void);    /* secondary CPU bring-up (PSCI / HSM)     */
    void (*mmu_init)(void);    /* identity/kernel page tables             */
    void (*irq_init)(void);    /* GIC / PLIC / IOAPIC routing             */
    void (*timer_init)(u32 hz);/* periodic tick at `hz`                   */
    u64  (*timer_ticks)(void); /* monotonic tick counter                  */
    void (*irq_enable)(void);
    void (*irq_disable)(void);
    bool (*irq_save)(void);    /* returns previous IRQ state              */
    void (*irq_restore)(bool state);
    void (*halt)(void);        /* idle until next interrupt               */
    void (*poweroff)(void);    /* platform power off (may return)         */
    void (*reboot)(void);      /* platform reset (may return)             */
    void (*serial_putc)(char c);
    u32  (*cpu_id)(void);
    u32  (*cpu_count)(void);

    /* TLB / ASID management */
    void (*tlb_flush_page)(u64 virt);
    void (*tlb_flush_asid)(u16 asid);
    void (*tlb_flush_all)(void);
    void (*tlb_shootdown)(u64 start, u64 end, bool flush_all);
    u16  (*asid_alloc)(void);

    /* Context switch / Ring-3 / TLS */
    void (*context_switch)(arch_context_t *prev, const arch_context_t *next);
    void (*enter_usermode)(u64 entry, u64 user_sp, u64 tls_base);
    void (*set_tls_base)(u64 tls_base);
    u64  (*get_tls_base)(void);

    /* Cache maintenance & guarded usercopy (SMAP / PAN / SUM) */
    void (*icache_sync)(u64 addr, usize len);
    void (*dcache_clean_inv)(u64 addr, usize len);
    void (*user_access_begin)(void);
    void (*user_access_end)(void);
    i64  (*copy_from_user)(void *dst, const void *user_src, usize len);
    i64  (*copy_to_user)(void *user_dst, const void *src, usize len);

    /* Per-CPU scratch, IPI & CPU security capability flags */
    void *(*percpu_get)(u32 cpu_id);
    void  (*percpu_set)(void *ptr);
    void  (*send_ipi)(u32 target_cpu, u32 vector);
    u32   (*security_features)(void);
} arch_hal_t;

#if defined(__x86_64__)
const arch_hal_t *arch_x86_64_hal(void);
#define YAM_ARCH_HAL arch_x86_64_hal()
#define YAM_ARCH_NAME "x86_64"
#elif defined(__aarch64__)
const arch_hal_t *arch_aarch64_hal(void);
#define YAM_ARCH_HAL arch_aarch64_hal()
#define YAM_ARCH_NAME "aarch64"
#elif defined(__riscv)
const arch_hal_t *arch_riscv64_hal(void);
#define YAM_ARCH_HAL arch_riscv64_hal()
#define YAM_ARCH_NAME "riscv64"
#else
#error "YamOS: unsupported architecture (need x86_64, aarch64 or riscv64)"
#endif

static inline const arch_hal_t *arch_hal(void) { return YAM_ARCH_HAL; }

#endif /* YAM_ARCH_H */
