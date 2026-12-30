/* ============================================================================
 * YamKernel — Virtual Memory Manager
 * v0.3.0: CoW, huge pages, mprotect, brk, VMA merge/split
 * ============================================================================ */

#ifndef _MEM_VMM_H
#define _MEM_VMM_H

#include <nexus/types.h>
#include "../lib/spinlock.h"

/* Page table flags */
#define VMM_FLAG_PRESENT    (1ULL << 0)
#define VMM_FLAG_WRITE      (1ULL << 1)
#define VMM_FLAG_USER       (1ULL << 2)
#define VMM_FLAG_PWT        (1ULL << 3)
#define VMM_FLAG_NOCACHE    (1ULL << 4)
#define VMM_FLAG_ACCESSED   (1ULL << 5)
#define VMM_FLAG_DIRTY      (1ULL << 6)
#define VMM_FLAG_HUGE       (1ULL << 7)   /* PS bit — 2MB page at PDE level */
#define VMM_FLAG_GLOBAL     (1ULL << 8)
#define VMM_FLAG_COW        (1ULL << 9)   /* Bit 9: OS-defined — Copy-on-Write */
#define VMM_FLAG_DONT_FREE  (1ULL << 10)  /* Bit 10: OS-specific, don't free phys */
#define VMM_FLAG_MADV_FREE  (1ULL << 11)  /* Bit 11: OS-specific — MADV_FREE lazy reclaimable */
/* Phase 8 t1: non-present swap PTE encoding.
 * bit 0 = 0, bit 1 = backend type (0 zram0, 1 disk), bit 12 = swap marker,
 * bits 13..51 = swap slot index. */
#define VMM_FLAG_SWAP       (1ULL << 12)
#define VMM_SWAP_SHIFT      13
#define VMM_FLAG_NX         (1ULL << 63)

static inline u64 vmm_make_swap_pte(u64 slot, bool disk) {
    return (slot << VMM_SWAP_SHIFT) | VMM_FLAG_SWAP | (disk ? VMM_FLAG_WRITE : 0ULL);
}
static inline bool vmm_pte_is_swap(u64 pte) {
    return ((pte & VMM_FLAG_PRESENT) == 0) && ((pte & VMM_FLAG_SWAP) != 0);
}
static inline u64 vmm_swap_slot(u64 pte) {
    return (pte >> VMM_SWAP_SHIFT) & ((1ULL << 39) - 1ULL);
}
static inline bool vmm_swap_is_disk(u64 pte) {
    return (pte & VMM_FLAG_WRITE) != 0;
}

/* Huge page size */
#define HUGE_PAGE_SIZE      (2 * 1024 * 1024)  /* 2 MB */
#define HUGE_PAGE_SHIFT     21

/* mmap flags */
#define PROT_NONE       0x0
#define PROT_READ       0x1
#define PROT_WRITE      0x2
#define PROT_EXEC       0x4
#define MAP_SHARED      0x01
#define MAP_PRIVATE     0x02
#define MAP_FIXED       0x10
#define MAP_ANONYMOUS   0x20
#define MAP_GROWSDOWN   0x100   /* Stack-like: grows downward */
#define MAP_STACK       0x20000
#define MAP_HUGETLB     0x40000 /* Explicit 2 MiB huge pages */
#define MAP_FAILED      ((void *)-1)

#ifndef YAM_MADV_OPS_DEFINED
#define YAM_MADV_OPS_DEFINED
#define MADV_NORMAL         0
#define MADV_RANDOM         1
#define MADV_SEQUENTIAL     2
#define MADV_WILLNEED       3
#define MADV_DONTNEED       4
#define MADV_FREE           8
#define MADV_HUGEPAGE       14
#define MADV_NOHUGEPAGE     15
#endif

#define VMM_MAX_VMAS_PER_MM 65536u

/* VMA flags */
#define VMA_FLAG_READ       0x01
#define VMA_FLAG_WRITE      0x02
#define VMA_FLAG_EXEC       0x04
#define VMA_FLAG_SHARED     0x08
#define VMA_FLAG_GROWSDOWN  0x10
#define VMA_FLAG_COW        0x20   /* Created by fork — CoW semantics */
#define VMA_FLAG_HUGEPAGE   0x40   /* Use 2MB huge pages */

#define VMM_SIGTRAMP_VADDR  0x00007FFFFFFFE000ULL

struct file;
struct task;
struct cgroup;
struct address_space;

typedef struct vma {
    u64                   start;
    u64                   end;
    u32                   flags;
    u32                   prot;
    struct file          *file;        /* If file-backed */
    struct address_space *mapping;     /* Unified page-cache address_space */
    usize                 pgoff;       /* Offset into file (in pages) */
    u64                   stack_limit; /* Min address for MAP_GROWSDOWN */
    struct vma           *next;
} vma_t;

typedef struct mm_struct {
    u64            *pml4;
    u64             pml4_phys;
    vma_t          *vma_head;
    u64             brk_start;
    u64             brk_current;
    u64             mmap_next;
    u64             tls_template_vaddr;
    usize           tls_template_filesz;
    usize           tls_template_memsz;
    usize           tls_template_align;
    volatile u32    mm_users;
    volatile u32    mm_count;
    u16             pcid;
    u32             vma_count;
    u64             pt_pages;
    u64             rss_pages;
    struct cgroup  *owner_cg;
    /* Per-mm soft/hard limits: [0]=AS, [1]=DATA, [2]=NPROC (0 cur = unlimited) */
    u64             rlimit_cur[4];
    u64             rlimit_max[4];
    u64             active_cpus[4];
    u64             loaded_cpus[4];
    u64             interp_text_start;
    u64             interp_text_end;
    struct mm_struct *list_next;
    spinlock_t      lock;
} mm_struct_t;

/* Initialize VMM with the HHDM offset from Limine */
void vmm_init(u64 hhdm_offset);
void vmm_prealloc_kernel_pdpts(void);
u64  vmm_kaslr_slide(void);
u64  vmm_get_iomap_base(void);
u64  vmm_get_kstack_base(void);

/* Map a virtual page to physical page */
bool vmm_map_page(u64 *pml4, u64 virt, u64 phys, u64 flags);
bool vmm_map_page_noshot(u64 *pml4, u64 virt, u64 phys, u64 flags);

/* Map a 2MB huge page */
bool vmm_map_huge_page(u64 *pml4, u64 virt, u64 phys, u64 flags);

/* Unmap a virtual page */
void vmm_unmap_page(u64 *pml4, u64 virt);
void vmm_unmap_page_noshot(u64 *pml4, u64 virt);

/* Get physical address for a virtual address */
u64  vmm_virt_to_phys(u64 *pml4, u64 virt);

/* Get PTE flags for a virtual address */
u64  vmm_get_pte_flags(u64 *pml4, u64 virt);

/* Update PTE flags without changing physical mapping */
bool vmm_update_flags(u64 *pml4, u64 virt, u64 new_flags);

/* Get the current PML4 */
u64 *vmm_get_kernel_pml4(void);

/* Convert physical address to virtual (using HHDM) */
void *vmm_phys_to_virt(u64 phys);

/* Map a physical MMIO / PCIe ECAM region as uncacheable kernel VA */
volatile void *vmm_iomap(u64 phys, usize bytes);

/* Convert virtual HHDM address back to physical */
u64   vmm_virt_hhdm_to_phys(void *virt);

/* mmap / munmap / mprotect / brk syscalls */
void *vmm_mm_mmap(mm_struct_t *mm, void *addr, usize length, u32 prot, u32 flags);
void *vmm_mm_mmap_fd(mm_struct_t *mm, void *addr, usize length, u32 prot, u32 flags, int fd, usize offset);
void  vmm_set_jit_cap_node(yam_node_id_t node_id);
yam_node_id_t vmm_jit_cap_node(void);
void *sys_mmap(void *addr, usize length, u32 prot, u32 flags, int fd, usize offset);
int   sys_munmap(void *addr, usize length);
int   sys_mprotect(void *addr, usize length, u32 prot);
int   sys_madvise(void *addr, usize length, u32 advice);
int   sys_msync(void *addr, usize length, int flags);
u64   sys_brk(u64 new_brk);
void  vmm_destroy_task_vmas(struct task *t);
void  vmm_get_stats(u64 *zero_faults, u64 *cow_faults, u64 *huge_faults,
                    u64 *stack_grows, u64 *demand_faults);
void  vmm_get_madv_stats(u64 *madv_free_pages, u64 *madv_free_reclaimed);
u64   vmm_reclaim_madv_free(u64 target_pages);
u64   vmm_reclaim_swap(u64 target_pages);
void  vmm_get_swap_stats(u64 *swap_out, u64 *swap_in);
void  vmm_mm_reap_pages(mm_struct_t *mm);

/* Demand paging: called from #PF handler to lazily allocate pages */
bool vmm_handle_page_fault(u64 fault_addr, u64 error_code);

/* Copy-on-Write: handle write fault on CoW page */
bool vmm_handle_cow_fault(u64 *pml4, u64 fault_addr);

/* Clone address space for fork (marks writable pages as CoW) */
u64 *vmm_fork_address_space(u64 *src_pml4);

/* User address space setup */
u64 *vmm_create_user_pml4(void);
void vmm_destroy_user_pml4(u64 *pml4);

/* Refcounted address space (mm_struct) lifecycle */
mm_struct_t *vmm_mm_create(void);
mm_struct_t *vmm_mm_get(mm_struct_t *mm);
void         vmm_mm_put(mm_struct_t *mm);
mm_struct_t *vmm_mm_fork(mm_struct_t *src_mm);
void         vmm_switch_mm(mm_struct_t *old_mm, mm_struct_t *new_mm);
void         vmm_mm_lock(mm_struct_t *mm);
void         vmm_mm_unlock(mm_struct_t *mm);
void         vmm_destroy_vma_list(vma_t **head);

/* Per-task RLIMIT (AS/DATA/NPROC) stored in the address space */
bool         vmm_mm_get_rlimit(mm_struct_t *mm, int resource, u64 *cur, u64 *max);
bool         vmm_mm_set_rlimit(mm_struct_t *mm, int resource, u64 cur, u64 max);
u64          vmm_mm_rlimit_nproc(mm_struct_t *mm);

/* Page-fault allocation failure injection (Phase 3 t5) */
void         vmm_fail_inject_set(u32 count);
void         vmm_fail_inject_get(u64 *fired, u32 *remaining);

/* TLB management */
void vmm_flush_tlb_page(u64 virt);
void vmm_flush_tlb_all(void);
void vmm_shootdown_page(u64 virt);
void vmm_shootdown_all(void);
void vmm_shootdown_mm_page(mm_struct_t *mm, u64 virt);
void vmm_shootdown_mm_range(mm_struct_t *mm, u64 start, u64 end, bool flush_all);
void vmm_shootdown_mm_all(mm_struct_t *mm);
void vmm_service_tlb_shootdown_ipi(void);

/* Kernel stacks with unmapped guard pages on both ends */
void *vmm_alloc_kernel_stack(usize usable_size);
void  vmm_free_kernel_stack(void *stack, usize usable_size);
bool  vmm_clone_task_vmas(struct task *dst, const struct task *src);
u64   vmm_map_shared_phys(mm_struct_t *mm, u64 phys_base, usize pages);
u64   vmm_map_shm_pages(mm_struct_t *mm, const u64 *phys_list, usize chunk_count, bool hugepage, u32 prot);

/* Phase 4: Kernel W^X hardening & zero-RWX audit */
void  vmm_harden_kernel_wx(void);
void  vmm_audit_zero_rwx(u64 *out_kern_rwx, u64 *out_user_rwx);

#endif /* _MEM_VMM_H */
