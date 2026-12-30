/* ============================================================================
 * YamKernel — Global Descriptor Table Implementation
 * Sets up kernel/user code & data segments + TSS for x86_64
 * ============================================================================ */

#include "gdt.h"
#include "../../lib/string.h"
#include "../../lib/kprintf.h"
#include "../../mem/pmm.h"
#include "../../mem/vmm.h"

/* GDT entries:
 * 0: Null descriptor
 * 1: Kernel Code (0x08)
 * 2: Kernel Data (0x10)
 * 3: User Data   (0x18) -- for userspace
 * 4: User Code   (0x20) -- for userspace
 * 5-6: TSS (takes 2 entries in 64-bit mode)
 */
#define GDT_ENTRIES 7
#define MAX_CPUS    1024
#define CPU_STACK_BYTES 16384

static gdt_entry_t gdt[MAX_CPUS][GDT_ENTRIES] ALIGNED(16);
static tss_t tss[MAX_CPUS] ALIGNED(16);
static gdt_ptr_t gdt_ptr[MAX_CPUS];

/* Static boot stacks for BSP (CPU 0); AP stacks are allocated on demand */
static u8 bsp_kernel_stack[CPU_STACK_BYTES] ALIGNED(16);
static u8 bsp_ist_stack[CPU_STACK_BYTES] ALIGNED(16);
static u64 cpu_kernel_stack_top[MAX_CPUS];
static u64 cpu_ist_stack_top[MAX_CPUS];

static u64 gdt_alloc_cpu_stack(u32 cpu_id, bool ist) {
    if (cpu_id == 0) {
        return (u64)(ist ? &bsp_ist_stack[CPU_STACK_BYTES] : &bsp_kernel_stack[CPU_STACK_BYTES]);
    }
    u64 phys = pmm_alloc_pages(CPU_STACK_BYTES / PAGE_SIZE);
    if (!phys) return 0;
    void *va = vmm_phys_to_virt(phys);
    memset(va, 0, CPU_STACK_BYTES);
    return (u64)va + CPU_STACK_BYTES;
}

static void gdt_set_entry(u32 cpu, int idx, u16 limit, u16 base_low, u8 base_mid,
                           u8 access, u8 granularity, u8 base_high) {
    gdt[cpu][idx].limit_low   = limit;
    gdt[cpu][idx].base_low    = base_low;
    gdt[cpu][idx].base_mid    = base_mid;
    gdt[cpu][idx].access      = access;
    gdt[cpu][idx].granularity = granularity;
    gdt[cpu][idx].base_high   = base_high;
}

/* External assembly function to load GDT and reload segments */
extern void gdt_flush(u64 gdt_ptr_addr);

void gdt_prepare_ap(u32 cpu_id) {
    if (cpu_id == 0 || cpu_id >= MAX_CPUS) return;
    if (!cpu_kernel_stack_top[cpu_id]) cpu_kernel_stack_top[cpu_id] = gdt_alloc_cpu_stack(cpu_id, false);
    if (!cpu_ist_stack_top[cpu_id])    cpu_ist_stack_top[cpu_id]    = gdt_alloc_cpu_stack(cpu_id, true);
}

void gdt_init(u32 cpu_id) {
    if (cpu_id >= MAX_CPUS) return;

    /* Zero everything for this CPU */
    memset(&gdt[cpu_id], 0, sizeof(gdt[0]));
    memset(&tss[cpu_id], 0, sizeof(tss[0]));

    /* 0: Null descriptor */
    gdt_set_entry(cpu_id, 0, 0, 0, 0, 0, 0, 0);

    /* 1: Kernel Code Segment (0x08) — 64-bit, ring 0 */
    gdt_set_entry(cpu_id, 1, 0xFFFF, 0, 0, 0x9A, 0xAF, 0);

    /* 2: Kernel Data Segment (0x10) — ring 0 */
    gdt_set_entry(cpu_id, 2, 0xFFFF, 0, 0, 0x92, 0xCF, 0);

    /* 3: User Data (0x18) — ring 3. */
    gdt_set_entry(cpu_id, 3, 0xFFFF, 0, 0, 0xF2, 0xCF, 0);

    /* 4: User Code Segment (0x20) — 64-bit, ring 3 */
    gdt_set_entry(cpu_id, 4, 0xFFFF, 0, 0, 0xFA, 0xAF, 0);

    /* 5-6: TSS — 16-byte entry in 64-bit mode */
    u64 tss_addr = (u64)&tss[cpu_id];
    u32 tss_limit = sizeof(tss_t) - 1;

    /* TSS low entry */
    gdt[cpu_id][5].limit_low   = (u16)(tss_limit & 0xFFFF);
    gdt[cpu_id][5].base_low    = (u16)(tss_addr & 0xFFFF);
    gdt[cpu_id][5].base_mid    = (u8)((tss_addr >> 16) & 0xFF);
    gdt[cpu_id][5].access      = 0x89;  /* Present, TSS (Available) */
    gdt[cpu_id][5].granularity = (u8)((tss_limit >> 16) & 0x0F);
    gdt[cpu_id][5].base_high   = (u8)((tss_addr >> 24) & 0xFF);

    /* TSS high entry (upper 32 bits of base address) */
    u32 *tss_high = (u32 *)&gdt[cpu_id][6];
    tss_high[0] = (u32)(tss_addr >> 32);
    tss_high[1] = 0;

    /* Setup TSS */
    if (!cpu_kernel_stack_top[cpu_id]) cpu_kernel_stack_top[cpu_id] = gdt_alloc_cpu_stack(cpu_id, false);
    if (!cpu_ist_stack_top[cpu_id])    cpu_ist_stack_top[cpu_id]    = gdt_alloc_cpu_stack(cpu_id, true);
    tss[cpu_id].rsp0 = cpu_kernel_stack_top[cpu_id];
    tss[cpu_id].ist1 = cpu_ist_stack_top[cpu_id];
    tss[cpu_id].iopb_offset = sizeof(tss_t);

    /* Load GDT */
    gdt_ptr[cpu_id].limit = sizeof(gdt[0]) - 1;
    gdt_ptr[cpu_id].base  = (u64)&gdt[cpu_id];
    gdt_flush((u64)&gdt_ptr[cpu_id]);

    /* Load TSS (selector 0x28 = entry 5) */
    __asm__ volatile (
        "mov $0x28, %%ax\n\t"
        "ltr %%ax"
        ::: "ax"
    );

    kprintf_color(0xFF00FF88, "[GDT] Loaded: CPU %u\n", cpu_id);
}

void gdt_set_kernel_stack(u32 cpu_id, u64 stack) {
    if (cpu_id < MAX_CPUS) tss[cpu_id].rsp0 = stack;
}

u64 gdt_get_kernel_stack(u32 cpu_id) {
    if (cpu_id < MAX_CPUS && cpu_kernel_stack_top[cpu_id]) return cpu_kernel_stack_top[cpu_id];
    return (u64)&bsp_kernel_stack[CPU_STACK_BYTES];
}
