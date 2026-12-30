/* ============================================================================
 * YamOS Architecture HAL - x86_64 implementation
 *
 * Wraps the x86_64-specific CPU/MMU/TLB/IRQ/SMAP/TLS/IPI code that lives in
 * this directory behind the portable `arch_hal_t` interface in ../arch.h.
 * ============================================================================ */
#include "../arch.h"
#include "gdt.h"
#include "idt.h"
#include "apic.h"
#include "msr.h"
#include "tsc.h"
#include "percpu.h"
#include "smp.h"
#include "power.h"
#include "security.h"
#include "../../drivers/serial/serial.h"
#include "../../lib/kprintf.h"
#include "../../mem/vmm.h"

#define X86_USER_CANON_LIMIT 0x0000800000000000ULL

static u16 g_x86_asid_next = 1;

static bool x86_early_init(void) {
    return true;
}

static void x86_cpu_init(void) {
    /* Per-CPU LAPIC setup is performed by main.c once ACPI has been parsed. */
}

static void x86_smp_init(void) {
    /* Limine SMP bring-up is invoked from main.c via smp_init(smp_resp). */
}

static void x86_mmu_init(void) {
    /* x86_64 uses Limine's page tables plus src/mem/vmm.c. */
}

static void x86_irq_init(void) {
    /* IOAPIC/LAPIC routing is initialized by main.c. */
}

static void x86_timer_init(u32 hz) {
    if (hz) apic_timer_start(hz);
}

static u64 x86_timer_ticks(void) {
    return clock_is_calibrated() ? clock_monotonic_ns() : tsc_read();
}

static void x86_irq_enable(void) {
    __asm__ volatile("sti" ::: "memory");
}

static void x86_irq_disable(void) {
    __asm__ volatile("cli" ::: "memory");
}

static bool x86_irq_save(void) {
    return (arch_irq_save_flags() & (1ULL << 9)) != 0; /* IF */
}

static void x86_irq_restore(bool state) {
    arch_irq_restore_flags(state ? (1ULL << 9) : 0ULL);
}

static void x86_halt(void) {
    __asm__ volatile("hlt" ::: "memory");
}

static void x86_poweroff(void) {
    (void)power_acpi_s5();
}

static void x86_reboot(void) {
    power_clean_reset();
}

static void x86_serial_putc(char c) {
    serial_putchar(c);
}

static u32 x86_cpu_id(void) {
    return percpu_is_ready() ? percpu_current_id() : 0u;
}

static u32 x86_cpu_count(void) {
    u32 n = smp_cpu_count();
    return n ? n : 1u;
}

static void x86_tlb_flush_page(u64 virt) {
    vmm_flush_tlb_page(virt);
}

static void x86_tlb_flush_asid(u16 asid) {
    if (security_invpcid_enabled() && asid != 0) {
        struct { u64 pcid; u64 addr; } desc = { (u64)asid, 0 };
        u64 type = 1; /* INVPCID single-context */
        __asm__ volatile("invpcid %1, %0" :: "r"(type), "m"(desc) : "memory");
    } else {
        vmm_flush_tlb_all();
    }
}

static void x86_tlb_flush_all(void) {
    vmm_flush_tlb_all();
}

static void x86_tlb_shootdown(u64 start, u64 end, bool flush_all) {
    vmm_shootdown_mm_range(NULL, start, end, flush_all);
}

static u16 x86_asid_alloc(void) {
    u16 id = __atomic_fetch_add(&g_x86_asid_next, 1u, __ATOMIC_RELAXED);
    id &= 0x0FFFu;
    return id ? id : 1u;
}

static void x86_context_switch(arch_context_t *prev, const arch_context_t *next) {
    (void)prev;
    (void)next;
    /* Native x86_64 task switching runs via sched/switch.asm. */
}

static void x86_enter_usermode(u64 entry, u64 user_sp, u64 tls_base) {
    wrmsr(MSR_FS_BASE, tls_base);
    __asm__ volatile(
        "cli\n"
        "pushq $0x1B\n"
        "pushq %1\n"
        "pushfq\n"
        "popq %%rax\n"
        "orq $0x200, %%rax\n"
        "pushq %%rax\n"
        "pushq $0x23\n"
        "pushq %0\n"
        "iretq\n"
        :: "r"(entry), "r"(user_sp) : "rax", "memory"
    );
}

static void x86_set_tls_base(u64 tls_base) {
    wrmsr(MSR_FS_BASE, tls_base);
}

static u64 x86_get_tls_base(void) {
    return rdmsr(MSR_FS_BASE);
}

static void x86_icache_sync(u64 addr, usize len) {
    /* x86_64 hardware maintains coherent I-cache/D-cache. */
    (void)addr;
    (void)len;
}

static void x86_dcache_clean_inv(u64 addr, usize len) {
    (void)addr;
    (void)len;
    arch_mb();
}

static void x86_user_access_begin(void) {
    security_status_t st;
    security_get_status(&st);
    if (st.smap) __asm__ volatile("stac" ::: "memory");
}

static void x86_user_access_end(void) {
    security_status_t st;
    security_get_status(&st);
    if (st.smap) __asm__ volatile("clac" ::: "memory");
}

static i64 x86_copy_from_user(void *dst, const void *user_src, usize len) {
    u64 addr = (u64)(uintptr_t)user_src;
    if (!dst || (!user_src && len > 0) || addr >= X86_USER_CANON_LIMIT ||
        addr + len < addr || addr + len > X86_USER_CANON_LIMIT) {
        return -14; /* -EFAULT */
    }
    x86_user_access_begin();
    const u8 *s = (const u8 *)user_src;
    u8 *d = (u8 *)dst;
    for (usize i = 0; i < len; i++) d[i] = s[i];
    x86_user_access_end();
    return (i64)len;
}

static i64 x86_copy_to_user(void *user_dst, const void *src, usize len) {
    u64 addr = (u64)(uintptr_t)user_dst;
    if (!src || (!user_dst && len > 0) || addr >= X86_USER_CANON_LIMIT ||
        addr + len < addr || addr + len > X86_USER_CANON_LIMIT) {
        return -14; /* -EFAULT */
    }
    x86_user_access_begin();
    const u8 *s = (const u8 *)src;
    u8 *d = (u8 *)user_dst;
    for (usize i = 0; i < len; i++) d[i] = s[i];
    x86_user_access_end();
    return (i64)len;
}

static void *x86_percpu_get(u32 cpu_id) {
    return (void *)percpu_get(cpu_id);
}

static void x86_percpu_set(void *ptr) {
    wrmsr(MSR_GS_BASE, (u64)(uintptr_t)ptr);
}

static void x86_send_ipi(u32 target_cpu, u32 vector) {
    percpu_t *p = percpu_get(target_cpu);
    u32 apic_id = p ? p->apic_id : target_cpu;
    apic_send_ipi(apic_id, (u8)vector);
}

static u32 x86_security_features(void) {
    security_status_t st;
    security_get_status(&st);
    u32 f = 0;
    if (st.nx)   f |= ARCH_SEC_NX;
    if (st.smap) f |= ARCH_SEC_PAN_SMAP_SUM;
    if (st.smep) f |= ARCH_SEC_SMEP_PXN;
    if (st.pcid) f |= ARCH_SEC_ASID_PCID;
    return f;
}

static const arch_hal_t g_x86_64_hal = {
    .name              = "x86_64",
    .page_size         = 4096,
    .page_shift        = 12,
    .phys_bits         = 52,
    .virt_bits         = 48,
    .early_init        = x86_early_init,
    .cpu_init          = x86_cpu_init,
    .smp_init          = x86_smp_init,
    .mmu_init          = x86_mmu_init,
    .irq_init          = x86_irq_init,
    .timer_init        = x86_timer_init,
    .timer_ticks       = x86_timer_ticks,
    .irq_enable        = x86_irq_enable,
    .irq_disable       = x86_irq_disable,
    .irq_save          = x86_irq_save,
    .irq_restore       = x86_irq_restore,
    .halt              = x86_halt,
    .poweroff          = x86_poweroff,
    .reboot            = x86_reboot,
    .serial_putc       = x86_serial_putc,
    .cpu_id            = x86_cpu_id,
    .cpu_count         = x86_cpu_count,
    .tlb_flush_page    = x86_tlb_flush_page,
    .tlb_flush_asid    = x86_tlb_flush_asid,
    .tlb_flush_all     = x86_tlb_flush_all,
    .tlb_shootdown     = x86_tlb_shootdown,
    .asid_alloc        = x86_asid_alloc,
    .context_switch    = x86_context_switch,
    .enter_usermode    = x86_enter_usermode,
    .set_tls_base      = x86_set_tls_base,
    .get_tls_base      = x86_get_tls_base,
    .icache_sync       = x86_icache_sync,
    .dcache_clean_inv  = x86_dcache_clean_inv,
    .user_access_begin = x86_user_access_begin,
    .user_access_end   = x86_user_access_end,
    .copy_from_user    = x86_copy_from_user,
    .copy_to_user      = x86_copy_to_user,
    .percpu_get        = x86_percpu_get,
    .percpu_set        = x86_percpu_set,
    .send_ipi          = x86_send_ipi,
    .security_features = x86_security_features,
};

const arch_hal_t *arch_x86_64_hal(void) {
    return &g_x86_64_hal;
}
