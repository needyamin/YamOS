/* ============================================================================
 * YamKernel — ELF64 Binary Loader
 * Parses ELF headers, creates an isolated user-space address space,
 * maps PT_LOAD segments, allocates a user stack, and spawns a Ring 3 task.
 * ============================================================================ */
#include "elf.h"
#include "../mem/vmm.h"
#include "../mem/pmm.h"
#include "../mem/heap.h"
#include "../sched/sched.h"
#include "../nexus/graph.h"
#include "../security/feature_policy.h"
#include "vfs.h"
#include "../cpu/msr.h"
#include "../lib/kprintf.h"
#include "../lib/string.h"

extern void enter_user_mode(u64 rip, u64 rsp, u64 argc, u64 argv, u64 envp) NORETURN;
extern void enter_user_mode_ldso(u64 rip, u64 rsp) NORETURN;

#define ELF_INTERP_GAP_BYTES (2u * 1024u * 1024u)

/* Randomized user stack & PIE ASLR (P8-5) */
#define USER_STACK_PAGES 256  /* 1 MB user stack for larger real-world ELF apps. */
#define USER_STACK_SIZE  (USER_STACK_PAGES * PAGE_SIZE)
#define USER_ELF_DYN_BASE     0x0000000100000000ULL

static u64 elf_rand64(void) {
    static u64 seq = 0x9E3779B97F4A7C15ULL;
    u64 c = __atomic_fetch_add(&seq, 0x9E3779B97F4A7C15ULL, __ATOMIC_RELAXED);
    u32 eax = 1, ebx = 0, ecx = 0, edx = 0;
    __asm__ volatile ("cpuid" : "+a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx));
    if (ecx & (1u << 30)) {
        u64 r = 0;
        unsigned char ok = 0;
        __asm__ volatile ("rdrand %0; setc %1" : "=r"(r), "=qm"(ok) : : "cc");
        if (ok) return r ^ c;
    }
    u32 lo = 0, hi = 0;
    __asm__ volatile ("rdtsc" : "=a"(lo), "=d"(hi));
    u64 x = (((u64)hi << 32) | lo) ^ c;
    x ^= x >> 30; x *= 0xBF58476D1CE4E5B9ULL;
    x ^= x >> 27; x *= 0x94D049BB133111EBULL;
    x ^= x >> 31;
    return x;
}

static u64 elf_pick_stack_base(void) {
    /* Randomize across 16,384 page slots safely below 0x7FFF00000000 */
    u64 slide_pages = (elf_rand64() & 0x3FFULL) + 1ULL;
    return 0x00007FFF00000000ULL - (slide_pages * PAGE_SIZE) - USER_STACK_SIZE;
}

static u64 elf_pick_dyn_bias(void) {
    u64 slot = (elf_rand64() & 0xFFFFULL);
    return USER_ELF_DYN_BASE + (slot << 16);
}

static yam_cap_profile_t elf_profile_for_name(const char *name) {
    if (!name) return YAM_PROFILE_USER;
    if (strcmp(name, "authd") == 0 || strcmp(name, "/bin/authd") == 0) {
        return YAM_PROFILE_AUTHD;
    }
    if (strcmp(name, "tls-worker") == 0 || strcmp(name, "/bin/tls-worker") == 0 ||
        strcmp(name, "yamssh") == 0 || strcmp(name, "/bin/yamssh") == 0 ||
        strcmp(name, "mtls-admin") == 0 || strcmp(name, "/bin/mtls-admin") == 0) {
        return YAM_PROFILE_NET_WORKER;
    }
    if (strcmp(name, "test-hw-storage") == 0 || strcmp(name, "/bin/test-hw-storage") == 0) {
        return YAM_PROFILE_HW_PROBE;
    }
    /* Least-privilege seccomp/capability profiles for OS daemons. */
    if (strcmp(name, "yamguestd") == 0 || strcmp(name, "/bin/yamguestd") == 0) {
        return YAM_PROFILE_GUEST;
    }
    if (strcmp(name, "spid3rwebd") == 0 || strcmp(name, "/bin/spid3rwebd") == 0) {
        return YAM_PROFILE_UPDATER;
    }
    if (strcmp(name, "yamtunnel") == 0 || strcmp(name, "/bin/yamtunnel") == 0) {
        return YAM_PROFILE_TUNNEL;
    }
    if (strcmp(name, "yamstackd") == 0 || strcmp(name, "/bin/yamstackd") == 0) {
        return YAM_PROFILE_ORCHESTRATOR;
    }
    if (strcmp(name, "yamntpd") == 0 || strcmp(name, "/bin/yamntpd") == 0) {
        return YAM_PROFILE_NTPD;
    }
    if (strcmp(name, "yam-bmc") == 0 || strcmp(name, "/bin/yam-bmc") == 0) {
        return YAM_PROFILE_BMC;
    }
    if (strcmp(name, "yammail") == 0 || strcmp(name, "/bin/yammail") == 0) {
        return YAM_PROFILE_MAILPROXY;
    }
    return YAM_PROFILE_USER;
}

/* Per-process bootstrap: switch to its page table and jump to user mode */
typedef struct {
    u64 entry;
    mm_struct_t *mm;
    u64 stack_top;
    u64 argc;
    u64 argv;
    u64 envp;
    u64 tls_base;
    yam_cap_profile_t cap_profile;
    bool parent_enforced;
    u32 parent_caps[YAM_CAP_SLOT_COUNT];
    u64 parent_edges[YAM_CAP_SLOT_COUNT];
    char stdio_out_path[64];
} elf_bootstrap_arg_t;

typedef struct {
    u64 entry;
    mm_struct_t *mm;
    u64 stack_top;
    yam_cap_profile_t cap_profile;
    bool parent_enforced;
    u32 parent_caps[YAM_CAP_SLOT_COUNT];
    u64 parent_edges[YAM_CAP_SLOT_COUNT];
    char stdio_out_path[64];
} elf_ldso_bootstrap_arg_t;

static void elf_apply_child_caps(task_t *self, yam_cap_profile_t profile,
                                 bool parent_enforced, const u32 parent_caps[YAM_CAP_SLOT_COUNT],
                                 const u64 parent_edges[YAM_CAP_SLOT_COUNT]) {
    yamgraph_grant_profile(self, profile);
    if (parent_enforced) {
        /* Attenuation invariant: child spawned by enforced parent never exceeds parent's caps */
        for (u32 s = 0; s < YAM_CAP_SLOT_COUNT; s++) {
            u32 drop = ~parent_caps[s] & YAM_PERM_ALL;
            if (drop) {
                yamgraph_task_drop_cap(self, (yam_cap_slot_t)s, drop);
            }
            (void)parent_edges;
        }
    }
}

static void elf_user_entry(void *arg) {
    elf_bootstrap_arg_t *ba = (elf_bootstrap_arg_t *)arg;
    u64 entry = ba->entry;
    mm_struct_t *mm = ba->mm;
    u64 stack_top = ba->stack_top;
    u64 argc = ba->argc;
    u64 argv = ba->argv;
    u64 envp = ba->envp;
    u64 tls_base = ba->tls_base;
    yam_cap_profile_t cap_profile = ba->cap_profile;
    bool parent_enforced = ba->parent_enforced;
    u32 parent_caps[YAM_CAP_SLOT_COUNT];
    u64 parent_edges[YAM_CAP_SLOT_COUNT];
    char out_path[64];
    memcpy(parent_caps, ba->parent_caps, sizeof(parent_caps));
    memcpy(parent_edges, ba->parent_edges, sizeof(parent_edges));
    memcpy(out_path, ba->stdio_out_path, sizeof(out_path));
    out_path[sizeof(out_path) - 1] = 0;

    static u32 elf_entry_logs = 0;
    if (__atomic_fetch_add(&elf_entry_logs, 1, __ATOMIC_RELAXED) < 16) {
        kprintf_bg("[ELF] Transitioning to user mode: entry=0x%lx, pml4=0x%lx\n",
                   entry, (u64)(mm ? mm->pml4 : NULL));
    }

    task_t *self = sched_current();
    elf_apply_child_caps(self, cap_profile, parent_enforced, parent_caps, parent_edges);
    mm_struct_t *old_mm = self->mm;
    self->mm = mm;
    self->tls_base = tls_base;
    wrmsr(MSR_FS_BASE, tls_base);
    vmm_switch_mm(old_mm, mm);

    kfree(ba);
    if (out_path[0]) {
        int ofd = sys_open(out_path, 1u | 0x0040u | 0x0200u); /* O_WRONLY|O_CREAT|O_TRUNC */
        if (ofd >= 0) {
            sys_dup2(ofd, 1);
            sys_dup2(ofd, 2);
            if (ofd > 2) sys_close(ofd);
        }
    }
    enter_user_mode(entry, stack_top, argc, argv, envp);
}

static void elf_user_entry_ldso(void *arg) {
    elf_ldso_bootstrap_arg_t *ba = (elf_ldso_bootstrap_arg_t *)arg;
    u64 entry = ba->entry;
    mm_struct_t *mm = ba->mm;
    u64 stack_top = ba->stack_top;
    yam_cap_profile_t cap_profile = ba->cap_profile;
    bool parent_enforced = ba->parent_enforced;
    u32 parent_caps[YAM_CAP_SLOT_COUNT];
    u64 parent_edges[YAM_CAP_SLOT_COUNT];
    char out_path[64];
    memcpy(parent_caps, ba->parent_caps, sizeof(parent_caps));
    memcpy(parent_edges, ba->parent_edges, sizeof(parent_edges));
    memcpy(out_path, ba->stdio_out_path, sizeof(out_path));
    out_path[sizeof(out_path) - 1] = 0;

    static u32 elf_ldso_logs = 0;
    if (__atomic_fetch_add(&elf_ldso_logs, 1, __ATOMIC_RELAXED) < 16) {
        kprintf_bg("[ELF] Transitioning to ld.so: entry=0x%lx, pml4=0x%lx\n",
                   entry, (u64)(mm ? mm->pml4 : NULL));
    }

    task_t *self = sched_current();
    elf_apply_child_caps(self, cap_profile, parent_enforced, parent_caps, parent_edges);
    mm_struct_t *old_mm = self->mm;
    self->mm = mm;
    self->tls_base = 0;
    wrmsr(MSR_FS_BASE, 0);
    vmm_switch_mm(old_mm, mm);

    kfree(ba);
    if (out_path[0]) {
        int ofd = sys_open(out_path, 1u | 0x0040u | 0x0200u); /* O_WRONLY|O_CREAT|O_TRUNC */
        if (ofd >= 0) {
            sys_dup2(ofd, 1);
            sys_dup2(ofd, 2);
            if (ofd > 2) sys_close(ofd);
        }
    }
    enter_user_mode_ldso(entry, stack_top);
}

static bool copy_to_user_mapping(u64 *pml4, u64 dst, const void *src, usize len) {
    const u8 *s = (const u8 *)src;
    while (len > 0) {
        u64 phys = vmm_virt_to_phys(pml4, dst);
        if (!phys) return false;
        usize page_off = dst & (PAGE_SIZE - 1);
        usize chunk = PAGE_SIZE - page_off;
        if (chunk > len) chunk = len;
        memcpy((u8 *)vmm_phys_to_virt(phys & ~0xFFFULL) + page_off, s, chunk);
        dst += chunk;
        s += chunk;
        len -= chunk;
    }
    return true;
}

static int count_string_vector(const char *const items[], int max_items) {
    int count = 0;
    if (!items) return 0;
    while (count < max_items && items[count]) count++;
    return count;
}

static bool copy_string_vector(u64 *pml4, u64 *sp, int count,
                               const char *const items[], u64 ptrs[]) {
    if (!pml4 || !sp || !ptrs || count < 0) return false;
    for (int i = count - 1; i >= 0; i--) {
        const char *arg = items[i] ? items[i] : "";
        usize len = strlen(arg) + 1;
        if (len > 255) len = 255;
        *sp -= len;
        char tmp[256];
        memset(tmp, 0, sizeof(tmp));
        memcpy(tmp, arg, len - 1);
        if (!copy_to_user_mapping(pml4, *sp, tmp, len)) return false;
        ptrs[i] = *sp;
    }
    return true;
}

static bool copy_pointer_vector(u64 *pml4, u64 base, int count,
                                const u64 ptrs[]) {
  if (!pml4 || !ptrs || count < 0) return false;
  for (int i = 0; i < count; i++) {
    if (!copy_to_user_mapping(pml4, base + (u64)i * sizeof(u64),
                              &ptrs[i], sizeof(u64))) {
      return false;
    }
  }
  u64 null_ptr = 0;
  return copy_to_user_mapping(pml4, base + (u64)count * sizeof(u64),
                              &null_ptr, sizeof(null_ptr));
}

static const elf64_phdr_t *elf_phdr_at(const elf64_ehdr_t *ehdr, const u8 *base,
                                       u16 idx) {
  if (idx >= ehdr->e_phnum) return NULL;
  return (const elf64_phdr_t *)(base + ehdr->e_phoff +
                                (usize)idx * ehdr->e_phentsize);
}

static const elf64_phdr_t *elf_find_phdr(const elf64_ehdr_t *ehdr, const u8 *base,
                                         u32 kind) {
  for (u16 i = 0; i < ehdr->e_phnum; i++) {
    const elf64_phdr_t *ph = elf_phdr_at(ehdr, base, i);
    if (ph->p_type == kind) return ph;
  }
  return NULL;
}

/* detect standard Linux x86_64 binaries via ELFOSABI_LINUX (3) or a
 * PT_NOTE .note.ABI-tag (NT_GNU_ABI_TAG, name "GNU\0", os == 0 ELF_OSABI_LINUX).
 * YamOS native binaries carry e_osabi == 0 and no GNU ABI tag, so they stay on
 * the native personality. */
#define ELFOSABI_LINUX 3
#define PT_NOTE_KIND 4
#define NT_GNU_ABI_TAG 1

static bool elf_detect_linux_abi(const elf64_ehdr_t *ehdr, const u8 *base,
                                 usize file_size) {
  if (!ehdr || !base) return false;
  if (ehdr->e_osabi == ELFOSABI_LINUX) return true;
  if (ehdr->e_phentsize != sizeof(elf64_phdr_t)) return false;
  for (u16 i = 0; i < ehdr->e_phnum; i++) {
    const elf64_phdr_t *ph = elf_phdr_at(ehdr, base, i);
    if (ph->p_type != PT_NOTE_KIND) continue;
    if (ph->p_offset > file_size || ph->p_filesz > file_size - ph->p_offset)
      continue;
    const u8 *note = base + ph->p_offset;
    usize off = 0;
    usize end = (usize)ph->p_filesz;
    while (off + 12 <= end) {
      u32 namesz, descsz, ntype;
      memcpy(&namesz, note + off, 4);
      memcpy(&descsz, note + off + 4, 4);
      memcpy(&ntype, note + off + 8, 4);
      usize name_off = off + 12;
      usize desc_off = name_off + (((usize)namesz + 3u) & ~(usize)3u);
      usize next = desc_off + (((usize)descsz + 3u) & ~(usize)3u);
      if (desc_off > end || next > end || next <= off) break;
      if (ntype == NT_GNU_ABI_TAG && namesz == 4 &&
          memcmp(note + name_off, "GNU\0", 4) == 0 && descsz >= 16) {
        u32 os = 0;
        memcpy(&os, note + desc_off, 4);
        if (os == 0) return true; /* ELF_OSABI_LINUX */
      }
      off = next;
    }
  }
  return false;
}

static bool elf_va_to_file_off(const elf64_ehdr_t *ehdr, const u8 *base, u64 va,
                               u64 *off_out) {
  for (u16 i = 0; i < ehdr->e_phnum; i++) {
    const elf64_phdr_t *ph = elf_phdr_at(ehdr, base, i);
    if (ph->p_type != PT_LOAD || ph->p_memsz == 0) continue;
    if (va >= ph->p_vaddr && va < ph->p_vaddr + ph->p_memsz) {
      u64 delta = va - ph->p_vaddr;
      if (delta >= ph->p_filesz)
        return false;
      *off_out = ph->p_offset + delta;
      return true;
    }
  }
  return false;
}

static u64 elf_min_load_vaddr(const elf64_ehdr_t *ehdr, const u8 *base) {
  u64 min_v = ~(u64)0;
  for (u16 i = 0; i < ehdr->e_phnum; i++) {
    const elf64_phdr_t *ph = elf_phdr_at(ehdr, base, i);
    if (ph->p_type != PT_LOAD || ph->p_memsz == 0) continue;
    if (ph->p_vaddr < min_v) min_v = ph->p_vaddr;
  }
  return min_v == ~(u64)0 ? 0 : min_v;
}

static u64 elf_align_up(u64 x, u64 align) {
  if (align == 0) return x;
  return (x + align - 1) & ~(align - 1);
}

static u64 elf_max_load_end(const elf64_ehdr_t *ehdr, const u8 *base,
                            u64 load_bias) {
  u64 mx = 0;
  for (u16 i = 0; i < ehdr->e_phnum; i++) {
    const elf64_phdr_t *ph = elf_phdr_at(ehdr, base, i);
    if (ph->p_type != PT_LOAD || ph->p_memsz == 0) continue;
    u64 e = load_bias + ph->p_vaddr + ph->p_memsz;
    if (e > mx) mx = e;
  }
  return mx;
}

static bool elf_phdr_runtime_addr(const elf64_ehdr_t *ehdr, const u8 *base,
                                  u64 load_bias, u64 *out) {
  u64 phoff = ehdr->e_phoff;
  for (u16 i = 0; i < ehdr->e_phnum; i++) {
    const elf64_phdr_t *ph = elf_phdr_at(ehdr, base, i);
    if (ph->p_type != PT_LOAD || ph->p_memsz == 0) continue;
    if (phoff >= ph->p_offset && phoff < ph->p_offset + ph->p_filesz) {
      u64 delta = phoff - ph->p_offset;
      *out = load_bias + ph->p_vaddr + delta;
      return true;
    }
  }
  return false;
}

static bool elf_map_pt_loads(u64 *pml4, const elf64_ehdr_t *ehdr, const u8 *base,
                             u64 load_bias) {
  for (u16 i = 0; i < ehdr->e_phnum; i++) {
    const elf64_phdr_t *phdr = elf_phdr_at(ehdr, base, i);

    if (phdr->p_type != PT_LOAD) continue;
    if (phdr->p_memsz == 0) continue;

    /* Strict W^X: reject any writable + executable PT_LOAD segment */
    if ((phdr->p_flags & (PF_W | PF_X)) == (PF_W | PF_X)) {
      kprintf_color(0xFFFF3333, "[SEC-AUDIT] W^X ELF PT_LOAD denied (PF_W|PF_X)\n");
      return false;
    }

    u64 pflags = VMM_FLAG_PRESENT | VMM_FLAG_USER;
    if (phdr->p_flags & PF_W) pflags |= VMM_FLAG_WRITE;
    if (!(phdr->p_flags & PF_X)) pflags |= VMM_FLAG_NX;

    u64 seg_base = phdr->p_vaddr + load_bias;
    u64 seg_start = seg_base & ~0xFFFULL;
    u64 seg_end = (seg_base + phdr->p_memsz + 0xFFF) & ~0xFFFULL;

    for (u64 va = seg_start; va < seg_end; va += PAGE_SIZE) {
      u64 phys = pmm_alloc_page();
      if (!phys) {
        kprintf_color(0xFFFF3333, "[ELF] OOM mapping segment\n");
        return false;
      }

      void *kva = vmm_phys_to_virt(phys);
      memset(kva, 0, PAGE_SIZE);

      u64 file_seg_start = seg_base;
      u64 file_seg_end = seg_base + phdr->p_filesz;

      if (va + PAGE_SIZE > file_seg_start && va < file_seg_end) {
        u64 copy_start = (va > file_seg_start) ? va : file_seg_start;
        u64 copy_end =
            (va + PAGE_SIZE < file_seg_end) ? va + PAGE_SIZE : file_seg_end;
        u64 dst_offset = copy_start - va;
        u64 src_offset = copy_start - seg_base;
        memcpy((u8 *)kva + dst_offset, base + phdr->p_offset + src_offset,
               copy_end - copy_start);
      }

      vmm_map_page(pml4, va, phys, pflags);
    }
  }
  return true;
}

static u8 *elf_read_whole_file(const char *path, usize *out_size) {
  int fd = sys_open(path, 0);
  if (fd < 0) {
    kprintf_color(0xFFFF3333, "[ELF] open '%s' failed\n", path ? path : "(null)");
    return NULL;
  }

  usize cap = 65536;
  yam_stat_t st;
  if (sys_fstat(fd, &st) == 0 && st.size > 0) {
    usize exact = (usize)st.size;
    if (exact > 32u * 1024u * 1024u) {
      kprintf_color(0xFFFF3333, "[ELF] file '%s' too large (%lu bytes)\n", path, exact);
      sys_close(fd);
      return NULL;
    }
    cap = exact + 64u;
  }
  usize size = 0;
  u8 *buf = (u8 *)kmalloc(cap);
  if (!buf) {
    sys_close(fd);
    return NULL;
  }

  for (;;) {
    if (size == cap) {
      usize new_cap = cap * 2;
      if (new_cap > 32 * 1024 * 1024) {
        kprintf_color(0xFFFF3333, "[ELF] file '%s' too large\n", path);
        kfree(buf);
        sys_close(fd);
        return NULL;
      }
      u8 *next = (u8 *)kmalloc(new_cap);
      if (!next) {
        kfree(buf);
        sys_close(fd);
        return NULL;
      }
      memcpy(next, buf, size);
      kfree(buf);
      buf = next;
      cap = new_cap;
    }

    isize n = sys_read(fd, buf + size, cap - size);
    if (n < 0) {
      kprintf_color(0xFFFF3333, "[ELF] read '%s' failed\n", path);
      kfree(buf);
      sys_close(fd);
      return NULL;
    }
    if (n == 0) break;
    size += (usize)n;
  }
  sys_close(fd);
  *out_size = size;
  return buf;
}

static bool elf_write_u64_user(u64 *pml4, u64 va, u64 val) {
  if ((va & 7u) != 0) return false;
  u64 phys = vmm_virt_to_phys(pml4, va);
  if (!phys) return false;
  *(volatile u64 *)(vmm_phys_to_virt(phys)) = val;
  return true;
}

static bool elf_apply_relocations(u64 *pml4, const elf64_ehdr_t *ehdr,
                                  const u8 *base, usize file_size, u64 load_base,
                                  u64 va_bias) {
  const elf64_phdr_t *dyn_ph = elf_find_phdr(ehdr, base, PT_DYNAMIC);
  if (!dyn_ph || dyn_ph->p_memsz == 0) return true;

  if (dyn_ph->p_offset + dyn_ph->p_filesz > file_size) {
    kprintf_color(0xFFFF3333, "[ELF] PT_DYNAMIC outside file\n");
    return false;
  }

  const elf64_dyn_t *dstart =
      (const elf64_dyn_t *)(base + dyn_ph->p_offset);
  const u8 *dend = base + dyn_ph->p_offset + dyn_ph->p_filesz;

  u64 rela_va = 0, relasz = 0, relaent = sizeof(elf64_rela_t);

  for (const elf64_dyn_t *cur = dstart;
       (const u8 *)cur + sizeof(elf64_dyn_t) <= dend; cur++) {
    if (cur->d_tag == DT_NULL) break;
    if (cur->d_tag == DT_RELA) rela_va = cur->d_un;
    else if (cur->d_tag == DT_RELASZ) relasz = cur->d_un;
    else if (cur->d_tag == DT_RELAENT && cur->d_un != 0) relaent = cur->d_un;
  }

  if (relasz == 0) return true;
  if (rela_va == 0 || relaent < sizeof(elf64_rela_t)) {
    kprintf_color(0xFFFF3333,
                  "[ELF] PT_DYNAMIC but invalid DT_RELA / DT_RELASZ / DT_RELAENT\n");
    return false;
  }

  u64 rela_file_off = 0;
  if (!elf_va_to_file_off(ehdr, base, rela_va, &rela_file_off)) {
    kprintf_color(0xFFFF3333, "[ELF] DT_RELA vaddr 0x%lx not covered by PT_LOAD\n",
                  (unsigned long)rela_va);
    return false;
  }

  if (rela_file_off + relasz > file_size) {
    kprintf_color(0xFFFF3333, "[ELF] RELA table extends past file\n");
    return false;
  }

  for (u64 off = 0; off + sizeof(elf64_rela_t) <= relasz; off += relaent) {
    const elf64_rela_t *rr =
        (const elf64_rela_t *)(base + rela_file_off + off);
    u32 type = ELF64_R_TYPE(rr->r_info);
    u64 loc = va_bias + rr->r_offset;

    if (type == R_X86_64_RELATIVE) {
      u64 val = load_base + (u64)rr->r_addend;
      if (!elf_write_u64_user(pml4, loc, val)) {
        kprintf_color(0xFFFF3333,
                      "[ELF] R_X86_64_RELATIVE failed at loc=0x%lx\n",
                      (unsigned long)loc);
        return false;
      }
    } else if (type == R_X86_64_NONE) {
      continue;
    } else {
      kprintf_color(0xFFFF3333,
                    "[ELF] unsupported Rela type %u at 0x%lx (need full B1)\n",
                    type, (unsigned long)loc);
      return false;
    }
  }
  kprintf_color(0xFF88DDFF, "[ELF] applied RELA relocations (%lu bytes)\n",
                (unsigned long)relasz);
  return true;
}

static u64 build_initial_stack(u64 *pml4, u64 stack_top, const char *name, int argc,
                               const char *const argv[],
                               const char *const envp[],
                               u64 *argv_user_out, u64 *envp_user_out) {
    const char *fallback[1];
    u64 arg_ptrs[33];
    u64 env_ptrs[17];
    u64 sp = stack_top - 8;
    if (!name || !*name) name = "app";
    if (argc <= 0 || !argv) {
        fallback[0] = name;
        argv = fallback;
        argc = 1;
    }
    if (argc > 32) argc = 32;
    int envc = count_string_vector(envp, 16);

    if (!copy_string_vector(pml4, &sp, envc, envp, env_ptrs)) return 0;
    if (!copy_string_vector(pml4, &sp, argc, argv, arg_ptrs)) return 0;

    sp &= ~0xFULL;
    sp -= (u64)(envc + 1) * sizeof(u64);
    u64 envp_user = sp;
    if (!copy_pointer_vector(pml4, envp_user, envc, env_ptrs)) return 0;

    sp -= (u64)(argc + 1) * sizeof(u64);
    u64 argv_user = sp;
    if (!copy_pointer_vector(pml4, argv_user, argc, arg_ptrs)) return 0;

    if ((sp & 0xFULL) != 8) sp -= 8;
    if (argv_user_out) *argv_user_out = argv_user;
    if (envp_user_out) *envp_user_out = envp_user;
    return sp;
}

/*
 * Linux/musl dynamic linker startup: stack holds argc, argv, envp, auxv (pairs),
 * ending with AT_NULL. User %rsp points at argc; ld.so _dl_start(void *sp) receives
 * that pointer in %rdi.
 */
static u64 build_initial_stack_ldso(u64 *pml4, u64 stack_top, const char *name, int argc,
                                    const char *const argv[],
                                    const char *const envp[],
                                    const char *execfn, u64 at_phdr,
                                    u16 phent, u16 phnum, u64 at_entry,
                                    u64 at_base) {
  const char *fallback[1];
  u64 arg_ptrs[33];
  u64 env_ptrs[17];
  u64 sp = stack_top - 8;
  if (!name || !*name) name = "app";
  if (argc <= 0 || !argv) {
    fallback[0] = name;
    argv = fallback;
    argc = 1;
  }
  if (argc > 32) argc = 32;
  int envc = count_string_vector(envp, 16);

  if (!copy_string_vector(pml4, &sp, envc, envp, env_ptrs)) return 0;
  if (!copy_string_vector(pml4, &sp, argc, argv, arg_ptrs)) return 0;

  u64 execfn_user = 0;
  if (execfn && execfn[0]) {
    usize elen = strlen(execfn) + 1;
    if (elen > 255) elen = 255;
    sp -= elen;
    char tmp[256];
    memset(tmp, 0, sizeof(tmp));
    memcpy(tmp, execfn, elen - 1);
    if (!copy_to_user_mapping(pml4, sp, tmp, elen)) return 0;
    execfn_user = sp;
  }

  sp -= 16;
  u64 random_slot = sp;
  {
    u64 r[2] = { elf_rand64(), elf_rand64() };
    if (!copy_to_user_mapping(pml4, random_slot, r, sizeof(r))) return 0;
  }

  sp &= ~0xFULL;

  u64 aux[40];
  int aw = 0;
  aux[aw++] = AT_PHDR;
  aux[aw++] = at_phdr;
  aux[aw++] = AT_PHENT;
  aux[aw++] = phent;
  aux[aw++] = AT_PHNUM;
  aux[aw++] = phnum;
  aux[aw++] = AT_PAGESZ;
  aux[aw++] = PAGE_SIZE;
  aux[aw++] = AT_BASE;
  aux[aw++] = at_base;
  aux[aw++] = AT_FLAGS;
  aux[aw++] = 0;
  aux[aw++] = AT_ENTRY;
  aux[aw++] = at_entry;
  aux[aw++] = AT_RANDOM;
  aux[aw++] = random_slot;
  if (execfn_user) {
    aux[aw++] = AT_EXECFN;
    aux[aw++] = execfn_user;
  }
  aux[aw++] = AT_NULL;
  aux[aw++] = 0;

  u64 argc_slot_val = (argc <= 0) ? 1 : (u64)argc;
  u64 ptr_slots = 1ULL + argc_slot_val + 1ULL + (u64)envc + 1ULL;
  if ((ptr_slots & 1ULL) != 0) sp -= 8;

  usize aux_bytes = (usize)aw * sizeof(u64);
  sp -= aux_bytes;
  if (!copy_to_user_mapping(pml4, sp, aux, aux_bytes)) return 0;

  sp -= (u64)(envc + 1) * sizeof(u64);
  u64 envp_user = sp;
  if (!copy_pointer_vector(pml4, envp_user, envc, env_ptrs)) return 0;

  sp -= (u64)(argc + 1) * sizeof(u64);
  u64 argv_user = sp;
  if (!copy_pointer_vector(pml4, argv_user, argc, arg_ptrs)) return 0;

  sp -= sizeof(u64);
  if (!elf_write_u64_user(pml4, sp, argc_slot_val)) return 0;

  return sp;
}

static bool allocate_user_stack(u64 *user_pml4, u64 *stack_base_out, u64 *stack_top_out) {
  u64 sbase = elf_pick_stack_base();
  u64 stop = sbase + USER_STACK_SIZE;
  for (u32 i = 0; i < USER_STACK_PAGES; i++) {
    u64 va = sbase + i * PAGE_SIZE;
    u64 phys = pmm_alloc_page();
    if (!phys) {
      kprintf_color(0xFFFF3333, "[ELF] OOM allocating user stack\n");
      return false;
    }
    memset(vmm_phys_to_virt(phys), 0, PAGE_SIZE);
    vmm_map_page(user_pml4, va, phys,
                 VMM_FLAG_PRESENT | VMM_FLAG_USER | VMM_FLAG_WRITE |
                     VMM_FLAG_NX);
  }
  kprintf_bg("[ELF] user stack guards low=0x%lx high=0x%lx\n",
             sbase - PAGE_SIZE, stop);
  if (stack_base_out) *stack_base_out = sbase;
  if (stack_top_out) *stack_top_out = stop;
  return true;
}

typedef struct {
  mm_struct_t *mm;
  u64 entry;
  u64 rsp;
  u64 argc;
  u64 argv;
  u64 envp;
  u64 brk_start;
  u64 tls_base;
  bool ldso_entry;
} elf_exec_image_t;

static bool elf_setup_static_tls(mm_struct_t *mm, const elf64_ehdr_t *ehdr,
                                 const u8 *base, usize file_size, u64 load_bias,
                                 u64 *tls_base_out) {
  *tls_base_out = 0;
  const elf64_phdr_t *tls_ph = elf_find_phdr(ehdr, base, PT_TLS);
  usize static_sz = 0;
  usize align = 16;

  if (tls_ph && tls_ph->p_memsz > 0) {
    if (tls_ph->p_offset + tls_ph->p_filesz > file_size ||
        tls_ph->p_filesz > tls_ph->p_memsz) {
      return false;
    }
    align = (usize)tls_ph->p_align;
    if (align < 16) align = 16;
    static_sz = ((usize)tls_ph->p_memsz + align - 1) & ~(align - 1);
    mm->tls_template_vaddr = load_bias + tls_ph->p_vaddr;
    mm->tls_template_filesz = (usize)tls_ph->p_filesz;
    mm->tls_template_memsz = (usize)tls_ph->p_memsz;
    mm->tls_template_align = align;
  }

  /* Always provide a valid self-referential Variant II TCB at FS_BASE so %fs:0
   * and pthread/libc TLS helpers work even for ELFs without PT_TLS. */
  usize tcb_sz = 4096;
  usize map_sz = (static_sz + tcb_sz + PAGE_SIZE - 1) & ~(usize)(PAGE_SIZE - 1);

  void *region = vmm_mm_mmap(mm, NULL, map_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE);
  if (region == MAP_FAILED) return false;

  u64 base_va = (u64)region;
  u64 tcb = base_va + static_sz;

  if (tls_ph && tls_ph->p_filesz > 0) {
    u64 tdata_va = tcb - (u64)static_sz;
    if (!copy_to_user_mapping(mm->pml4, tdata_va, base + tls_ph->p_offset,
                              (usize)tls_ph->p_filesz)) {
      return false;
    }
  }
  if (!elf_write_u64_user(mm->pml4, tcb, tcb)) return false;

  *tls_base_out = tcb;
  return true;
}

static i64 elf_prepare_static_image(const void *file_data, usize file_size,
                                    const char *name, int argc,
                                    const char *const argv[],
                                    const char *const envp[],
                                    elf_exec_image_t *out) {
  if (!out) return -1;
  memset(out, 0, sizeof(*out));

  if (!file_data || file_size < sizeof(elf64_ehdr_t)) {
    kprintf_color(0xFFFF3333, "[ELF] exec: file too small\n");
    return -1;
  }

  const elf64_ehdr_t *ehdr = (const elf64_ehdr_t *)file_data;
  const u8 *base = (const u8 *)file_data;

  if (ehdr->e_magic != ELF_MAGIC || ehdr->e_class != 2 ||
      ehdr->e_machine != 0x3E) {
    kprintf_color(0xFFFF3333, "[ELF] exec: invalid x86_64 ELF\n");
    return -1;
  }
  if (ehdr->e_type != ET_EXEC && ehdr->e_type != ET_DYN) {
    kprintf_color(0xFFFF3333, "[ELF] exec: unsupported e_type=%u\n",
                  ehdr->e_type);
    return -1;
  }
  if (ehdr->e_phentsize != sizeof(elf64_phdr_t) ||
      ehdr->e_phoff + (u64)ehdr->e_phnum * ehdr->e_phentsize > file_size) {
    kprintf_color(0xFFFF3333, "[ELF] exec: program headers outside file\n");
    return -1;
  }

  mm_struct_t *mm = vmm_mm_create();
  if (!mm) {
    kprintf_color(0xFFFF3333, "[ELF] exec: failed to create user mm\n");
    return -1;
  }
  u64 *user_pml4 = mm->pml4;

  u64 load_bias = (ehdr->e_type == ET_DYN) ? elf_pick_dyn_bias() : 0;
  if (!elf_map_pt_loads(user_pml4, ehdr, base, load_bias)) {
    vmm_mm_put(mm);
    return -1;
  }

  u64 load_base = load_bias + elf_min_load_vaddr(ehdr, base);
  if (!elf_apply_relocations(user_pml4, ehdr, base, file_size, load_base,
                             load_bias)) {
    vmm_mm_put(mm);
    return -1;
  }

  u64 tls_base = 0;
  if (!elf_setup_static_tls(mm, ehdr, base, file_size, load_bias, &tls_base)) {
    vmm_mm_put(mm);
    return -1;
  }

  u64 sbase = 0, stop = 0;
  if (!allocate_user_stack(user_pml4, &sbase, &stop)) {
    vmm_mm_put(mm);
    return -1;
  }

  u64 argv_user = 0;
  u64 envp_user = 0;
  u64 user_rsp = build_initial_stack(user_pml4, stop, name, argc, argv, envp,
                                     &argv_user, &envp_user);
  if (!user_rsp) {
    vmm_mm_put(mm);
    return -1;
  }

  mm->brk_start = elf_align_up(elf_max_load_end(ehdr, base, load_bias),
                               PAGE_SIZE) + PAGE_SIZE;
  mm->brk_current = mm->brk_start;
  out->mm = mm;
  out->entry = load_bias + ehdr->e_entry;
  out->rsp = user_rsp;
  out->argc = (argc <= 0) ? 1 : (argc > 32 ? 32 : (u64)argc);
  out->argv = argv_user;
  out->envp = envp_user;
  out->brk_start = mm->brk_start;
  out->tls_base = tls_base;
  out->ldso_entry = false;
  return 0;
}

static i64 elf_prepare_dynamic_image(const void *file_data, usize file_size,
                                     const char *name, int argc,
                                     const char *const argv[],
                                     const char *const envp[],
                                     const char *execfn,
                                     elf_exec_image_t *out) {
  if (!out) return -1;
  memset(out, 0, sizeof(*out));

  if (!file_data || file_size < sizeof(elf64_ehdr_t)) return -1;

  const elf64_ehdr_t *ehdr = (const elf64_ehdr_t *)file_data;
  const u8 *base = (const u8 *)file_data;
  if (ehdr->e_magic != ELF_MAGIC || ehdr->e_class != 2 ||
      ehdr->e_machine != 0x3E ||
      (ehdr->e_type != ET_EXEC && ehdr->e_type != ET_DYN)) {
    return -1;
  }
  if (ehdr->e_phentsize != sizeof(elf64_phdr_t) ||
      ehdr->e_phoff + (u64)ehdr->e_phnum * ehdr->e_phentsize > file_size)
    return -1;

  char interp_path[256];
  interp_path[0] = 0;
  const elf64_phdr_t *interp_ph = elf_find_phdr(ehdr, base, PT_INTERP);
  if (!interp_ph || interp_ph->p_filesz == 0 ||
      interp_ph->p_offset + interp_ph->p_filesz > file_size) {
    return -1;
  }

  usize il = (usize)interp_ph->p_filesz;
  if (il >= sizeof(interp_path)) il = sizeof(interp_path) - 1;
  memcpy(interp_path, base + interp_ph->p_offset, il);
  interp_path[il] = 0;
  for (usize j = 0; j < il && interp_path[j]; j++) {
    if (interp_path[j] == '\n' || interp_path[j] == '\r')
      interp_path[j] = 0;
  }
  if (!interp_path[0]) return -1;

  usize interp_sz = 0;
  u8 *interp_buf = elf_read_whole_file(interp_path, &interp_sz);
  if (!interp_buf || interp_sz < sizeof(elf64_ehdr_t)) {
    kprintf_color(0xFFFF3333, "[ELF] exec: could not read interpreter '%s'\n",
                  interp_path);
    kfree(interp_buf);
    return -1;
  }

  const elf64_ehdr_t *ieh = (const elf64_ehdr_t *)(void *)interp_buf;
  if (ieh->e_magic != ELF_MAGIC || ieh->e_class != 2 ||
      ieh->e_machine != 0x3E || ieh->e_type != ET_DYN ||
      ieh->e_phentsize != sizeof(elf64_phdr_t) ||
      ieh->e_phoff + (u64)ieh->e_phnum * ieh->e_phentsize > interp_sz) {
    kprintf_color(0xFFFF3333,
                  "[ELF] exec: interpreter '%s' is not valid ET_DYN ELF\n",
                  interp_path);
    kfree(interp_buf);
    return -1;
  }

  mm_struct_t *mm = vmm_mm_create();
  if (!mm) {
    kfree(interp_buf);
    return -1;
  }
  u64 *user_pml4 = mm->pml4;

  u64 main_bias = (ehdr->e_type == ET_DYN) ? elf_pick_dyn_bias() : 0;
  if (!elf_map_pt_loads(user_pml4, ehdr, base, main_bias)) {
    vmm_mm_put(mm);
    kfree(interp_buf);
    return -1;
  }

  /* Leave main ELF relocations (GLOB_DAT, JUMP_SLOT, TLS, etc.) for ld-yamos.so. */
  u64 max_main = elf_max_load_end(ehdr, base, main_bias);
  u64 interp_bias = elf_align_up(max_main + ELF_INTERP_GAP_BYTES, PAGE_SIZE);

  if (!elf_map_pt_loads(user_pml4, ieh, interp_buf, interp_bias)) {
    vmm_mm_put(mm);
    kfree(interp_buf);
    return -1;
  }

  u64 interp_min = elf_min_load_vaddr(ieh, interp_buf);
  u64 interp_load_base = interp_bias + interp_min;
  if (!elf_apply_relocations(user_pml4, ieh, interp_buf, interp_sz,
                             interp_load_base, interp_bias)) {
    vmm_mm_put(mm);
    kfree(interp_buf);
    return -1;
  }

  u64 at_phdr = 0;
  if (!elf_phdr_runtime_addr(ehdr, base, main_bias, &at_phdr)) {
    vmm_mm_put(mm);
    kfree(interp_buf);
    return -1;
  }

  u64 sbase = 0, stop = 0;
  if (!allocate_user_stack(user_pml4, &sbase, &stop)) {
    vmm_mm_put(mm);
    kfree(interp_buf);
    return -1;
  }

  u64 user_rsp = build_initial_stack_ldso(
      user_pml4, stop, name, argc, argv, envp, execfn ? execfn : name, at_phdr,
      ehdr->e_phentsize, ehdr->e_phnum, main_bias + ehdr->e_entry,
      interp_load_base);
  if (!user_rsp) {
    vmm_mm_put(mm);
    kfree(interp_buf);
    return -1;
  }

  mm->brk_start = elf_align_up(max_main, PAGE_SIZE) + PAGE_SIZE;
  mm->brk_current = mm->brk_start;
  mm->interp_text_start = interp_load_base;
  mm->interp_text_end = elf_align_up(elf_max_load_end(ieh, interp_buf, interp_bias), PAGE_SIZE);
  out->mm = mm;
  out->entry = interp_bias + ieh->e_entry;
  out->rsp = user_rsp;
  out->argc = (argc <= 0) ? 1 : (argc > 32 ? 32 : (u64)argc);
  out->argv = 0;
  out->envp = 0;
  out->brk_start = mm->brk_start;
  out->ldso_entry = true;

  kprintf_color(0xFF88DDFF,
                "[ELF] exec PT_INTERP '%s' bias=0x%lx entry=0x%lx\n",
                interp_path, interp_bias, out->entry);
  kfree(interp_buf);
  return 0;
}

/* Copy the parent's working directory into a freshly spawned task (N6 console cwd). */
static void elf_inherit_cwd(task_t *t) {
    if (!t) return;
    task_t *par = sched_current();
    if (par && par->cwd[0]) {
        strncpy(t->cwd, par->cwd, sizeof(t->cwd) - 1);
        t->cwd[sizeof(t->cwd) - 1] = 0;
    }
}

static i64 elf_spawn_argv_envp_ex(const void *file_data, usize file_size, const char *name,
                                  int argc, const char *const argv[],
                                  const char *const envp[],
                                  const char *stdio_out_path) {
    const elf64_ehdr_t *ehdr = (const elf64_ehdr_t *)file_data;

    /* ---- Validate ELF header ---- */
    if (!file_data || file_size < sizeof(elf64_ehdr_t)) {
        kprintf_color(0xFFFF3333, "[ELF] File too small\n");
        return -1;
    }
    if (ehdr->e_magic != ELF_MAGIC) {
        kprintf_color(0xFFFF3333, "[ELF] Bad magic: 0x%08x\n", ehdr->e_magic);
        return -1;
    }
    if (ehdr->e_class != 2) {
        kprintf_color(0xFFFF3333, "[ELF] Not 64-bit (class=%u)\n", ehdr->e_class);
        return -1;
    }
    if (ehdr->e_machine != 0x3E) {
      kprintf_color(0xFFFF3333, "[ELF] Not x86_64 (machine=0x%x)\n", ehdr->e_machine);
      return -1;
    }
    if (ehdr->e_type != ET_EXEC && ehdr->e_type != ET_DYN) {
      kprintf_color(0xFFFF3333, "[ELF] unsupported e_type=%u (need ET_EXEC or ET_DYN)\n",
                    ehdr->e_type);
      return -1;
    }
    if (ehdr->e_phoff + (u64)ehdr->e_phnum * ehdr->e_phentsize > file_size) {
        kprintf_color(0xFFFF3333, "[ELF] Program headers outside file\n");
        return -1;
    }

    const u8 *base = (const u8 *)file_data;
    const u32 elf_pers = elf_detect_linux_abi(ehdr, base, (usize)file_size)
                             ? TASK_PERS_LINUX
                             : TASK_PERS_NATIVE;

    static u32 elf_spawn_logs = 0;
    bool log_this = (__atomic_fetch_add(&elf_spawn_logs, 1, __ATOMIC_RELAXED) < 16);
    if (log_this) {
        kprintf_bg_color(0xFF00DDFF, "[ELF] Loading '%s': entry=0x%lx, %u program headers\n",
                         name, ehdr->e_entry, ehdr->e_phnum);
    }

    char interp_path[256];
    interp_path[0] = 0;
    const elf64_phdr_t *interp_ph = elf_find_phdr(ehdr, base, PT_INTERP);
    if (interp_ph && interp_ph->p_filesz > 0 &&
        interp_ph->p_offset + interp_ph->p_filesz <= file_size) {
      usize il = (usize)interp_ph->p_filesz;
      if (il >= sizeof(interp_path)) il = sizeof(interp_path) - 1;
      memcpy(interp_path, base + interp_ph->p_offset, il);
      interp_path[il] = 0;
      for (usize j = 0; j < il && interp_path[j]; j++) {
        if (interp_path[j] == '\n' || interp_path[j] == '\r')
          interp_path[j] = 0;
      }
    }

    if (interp_path[0]) {
      usize interp_sz = 0;
      u8 *interp_buf = elf_read_whole_file(interp_path, &interp_sz);
      if (!interp_buf || interp_sz < sizeof(elf64_ehdr_t)) {
        kprintf_color(0xFFFF3333, "[ELF] could not read interpreter '%s'\n",
                      interp_path);
        kfree(interp_buf);
        return -1;
      }
      const elf64_ehdr_t *ieh = (const elf64_ehdr_t *)(void *)interp_buf;
      if (ieh->e_magic != ELF_MAGIC || ieh->e_class != 2 ||
          ieh->e_machine != 0x3E || ieh->e_type != ET_DYN) {
        kprintf_color(0xFFFF3333,
                      "[ELF] interpreter '%s' is not ET_DYN x86-64 ELF\n",
                      interp_path);
        kfree(interp_buf);
        return -1;
      }
      if (ieh->e_phoff + (u64)ieh->e_phnum * ieh->e_phentsize > interp_sz) {
        kprintf_color(0xFFFF3333, "[ELF] interpreter program headers invalid\n");
        kfree(interp_buf);
        return -1;
      }

      mm_struct_t *mm = vmm_mm_create();
      if (!mm) {
        kfree(interp_buf);
        return -1;
      }
      u64 *user_pml4 = mm->pml4;

      u64 main_bias = (ehdr->e_type == ET_DYN) ? elf_pick_dyn_bias() : 0;
      if (!elf_map_pt_loads(user_pml4, ehdr, base, main_bias)) {
        vmm_mm_put(mm);
        kfree(interp_buf);
        return -1;
      }

      u64 max_main = elf_max_load_end(ehdr, base, main_bias);
      u64 interp_bias =
          elf_align_up(max_main + ELF_INTERP_GAP_BYTES, PAGE_SIZE);

      if (!elf_map_pt_loads(user_pml4, ieh, interp_buf, interp_bias)) {
        vmm_mm_put(mm);
        kfree(interp_buf);
        return -1;
      }

      u64 interp_min = elf_min_load_vaddr(ieh, interp_buf);
      u64 interp_load_base = interp_bias + interp_min;

      if (!elf_apply_relocations(user_pml4, ieh, interp_buf, interp_sz,
                                 interp_load_base, interp_bias)) {
        kprintf_color(0xFFFF3333, "[ELF] interpreter relocation failed\n");
        vmm_mm_put(mm);
        kfree(interp_buf);
        return -1;
      }

      u64 interp_entry = interp_bias + ieh->e_entry;

      u64 at_phdr = 0;
      if (!elf_phdr_runtime_addr(ehdr, base, main_bias, &at_phdr)) {
        kprintf_color(0xFFFF3333, "[ELF] AT_PHDR: program headers not in PT_LOAD\n");
        vmm_mm_put(mm);
        kfree(interp_buf);
        return -1;
      }

      if (log_this) {
        kprintf_bg_color(0xFF88DDFF,
                         "[ELF] PT_INTERP '%s' mapped at bias 0x%lx entry=0x%lx\n",
                         interp_path, interp_bias, interp_entry);
      }

      u64 sbase = elf_pick_stack_base();
      u64 stop = sbase + USER_STACK_SIZE;
      for (u32 i = 0; i < USER_STACK_PAGES; i++) {
        u64 va = sbase + i * PAGE_SIZE;
        u64 phys = pmm_alloc_page();
        if (!phys) {
          kprintf_color(0xFFFF3333, "[ELF] OOM allocating user stack\n");
          vmm_mm_put(mm);
          kfree(interp_buf);
          return -1;
        }
        memset(vmm_phys_to_virt(phys), 0, PAGE_SIZE);
        vmm_map_page(user_pml4, va, phys,
                     VMM_FLAG_PRESENT | VMM_FLAG_USER | VMM_FLAG_WRITE |
                         VMM_FLAG_NX);
      }
      if (log_this) {
        kprintf_bg("[ELF] user stack guards low=0x%lx high=0x%lx\n",
                   sbase - PAGE_SIZE, stop);
      }

      u64 user_rsp = build_initial_stack_ldso(
          user_pml4, stop, name, argc, argv, envp, name, at_phdr, ehdr->e_phentsize,
          ehdr->e_phnum, main_bias + ehdr->e_entry, interp_load_base);
      if (!user_rsp) {
        kprintf_color(0xFFFF3333, "[ELF] Failed to build ld.so initial stack\n");
        vmm_mm_put(mm);
        kfree(interp_buf);
        return -1;
      }

      elf_ldso_bootstrap_arg_t *ba =
          (elf_ldso_bootstrap_arg_t *)kmalloc(sizeof(*ba));
      if (!ba) {
        vmm_mm_put(mm);
        kfree(interp_buf);
        return -1;
      }
      ba->entry = interp_entry;
      ba->mm = mm;
      ba->stack_top = user_rsp;
      ba->cap_profile = elf_profile_for_name(name);
      ba->stdio_out_path[0] = 0;
      if (stdio_out_path && stdio_out_path[0]) {
        strncpy(ba->stdio_out_path, stdio_out_path, sizeof(ba->stdio_out_path) - 1);
        ba->stdio_out_path[sizeof(ba->stdio_out_path) - 1] = 0;
      }
      {
        task_t *p = sched_current();
        ba->parent_enforced = (p && p->cap_enforced) ? true : false;
        for (u32 s = 0; s < YAM_CAP_SLOT_COUNT; s++) {
          ba->parent_caps[s] = p ? yamgraph_task_get_caps(p, (yam_cap_slot_t)s) : 0;
          ba->parent_edges[s] = p ? yamgraph_task_get_edge(p, (yam_cap_slot_t)s) : 0;
        }
      }

      mm->brk_start = elf_align_up(max_main, PAGE_SIZE) + PAGE_SIZE;
      mm->brk_current = mm->brk_start;
      mm->interp_text_start = interp_load_base;
      mm->interp_text_end = elf_align_up(elf_max_load_end(ieh, interp_buf, interp_bias), PAGE_SIZE);

      task_t *t = sched_spawn(name, elf_user_entry_ldso, ba, 2);
      if (!t) {
        kfree(ba);
        vmm_mm_put(mm);
        kfree(interp_buf);
        return -1;
      }

      t->personality = elf_pers;
    elf_inherit_cwd(t);
      if (log_this) {
        kprintf_color(0xFF00FF88,
                      "[ELF] User process '%s' spawned via ld.so (id=%lu "
                      "interp_entry=0x%lx)\n",
                      name, t->id, interp_entry);
      }
      kfree(interp_buf);
      return (i64)t->id;
    }

    /* ---- Create isolated user address space ---- */
    mm_struct_t *mm = vmm_mm_create();
    if (!mm) {
        kprintf_color(0xFFFF3333, "[ELF] Failed to create user mm\n");
        return -1;
    }
    u64 *user_pml4 = mm->pml4;

    u64 load_bias = (ehdr->e_type == ET_DYN) ? elf_pick_dyn_bias() : 0;
    /* ---- Load PT_LOAD segments ---- */
    if (!elf_map_pt_loads(user_pml4, ehdr, base, load_bias)) {
        kprintf_color(0xFFFF3333, "[ELF] Failed to map ELF segments\n");
        vmm_mm_put(mm);
        return -1;
    }

    u64 load_base = load_bias + elf_min_load_vaddr(ehdr, base);
    if (!elf_apply_relocations(user_pml4, ehdr, base, file_size, load_base, load_bias)) {
      kprintf_color(0xFFFF3333, "[ELF] relocation failed\n");
      vmm_mm_put(mm);
      return -1;
    }

    u64 tls_base = 0;
    if (!elf_setup_static_tls(mm, ehdr, base, file_size, load_bias, &tls_base)) {
        kprintf_color(0xFFFF3333, "[ELF] static PT_TLS setup failed\n");
        vmm_mm_put(mm);
        return -1;
    }

    /* ---- Allocate user stack; adjacent pages stay unmapped as guards ---- */
    u64 sbase = elf_pick_stack_base();
    u64 stop = sbase + USER_STACK_SIZE;
    for (u32 i = 0; i < USER_STACK_PAGES; i++) {
        u64 va = sbase + i * PAGE_SIZE;
        u64 phys = pmm_alloc_page();
        if (!phys) {
            kprintf_color(0xFFFF3333, "[ELF] OOM allocating user stack\n");
            vmm_mm_put(mm);
            return -1;
        }
        memset(vmm_phys_to_virt(phys), 0, PAGE_SIZE);
        vmm_map_page(user_pml4, va, phys, VMM_FLAG_PRESENT | VMM_FLAG_USER | VMM_FLAG_WRITE | VMM_FLAG_NX);
    }
    if (log_this) {
        kprintf_bg("[ELF] user stack guards low=0x%lx high=0x%lx\n",
                   sbase - PAGE_SIZE, stop);
    }

    u64 argv_user = 0;
    u64 envp_user = 0;
    u64 user_rsp = build_initial_stack(user_pml4, stop, name, argc, argv, envp,
                                       &argv_user, &envp_user);
    if (!user_rsp) {
        kprintf_color(0xFFFF3333, "[ELF] Failed to build initial user stack\n");
        vmm_mm_put(mm);
        return -1;
    }

    /* ---- Spawn the user task ---- */
    elf_bootstrap_arg_t *ba = (elf_bootstrap_arg_t *)kmalloc(sizeof(elf_bootstrap_arg_t));
    if (!ba) {
        vmm_mm_put(mm);
        return -1;
    }
    ba->entry = load_bias + ehdr->e_entry;
    ba->mm    = mm;
    ba->stack_top = user_rsp;
    ba->argc = (argc <= 0) ? 1 : (argc > 32 ? 32 : (u64)argc);
    ba->argv = argv_user;
    ba->envp = envp_user;
    ba->tls_base = tls_base;
    ba->cap_profile = elf_profile_for_name(name);
    ba->stdio_out_path[0] = 0;
    if (stdio_out_path && stdio_out_path[0]) {
        strncpy(ba->stdio_out_path, stdio_out_path, sizeof(ba->stdio_out_path) - 1);
        ba->stdio_out_path[sizeof(ba->stdio_out_path) - 1] = 0;
    }
    {
        task_t *p = sched_current();
        ba->parent_enforced = (p && p->cap_enforced) ? true : false;
        for (u32 s = 0; s < YAM_CAP_SLOT_COUNT; s++) {
            ba->parent_caps[s] = p ? yamgraph_task_get_caps(p, (yam_cap_slot_t)s) : 0;
            ba->parent_edges[s] = p ? yamgraph_task_get_edge(p, (yam_cap_slot_t)s) : 0;
        }
    }
    if (log_this) {
        kprintf_bg("[ELF] handoff argc=%lu argv=0x%lx envp=0x%lx rsp=0x%lx\n",
                   ba->argc, ba->argv, ba->envp, ba->stack_top);
    }

    mm->brk_start = elf_align_up(elf_max_load_end(ehdr, base, load_bias), PAGE_SIZE) +
                    PAGE_SIZE;
    mm->brk_current = mm->brk_start;

    task_t *t = sched_spawn(name, elf_user_entry, ba, 2);
    if (!t) {
        kfree(ba);
        vmm_mm_put(mm);
        return -1;
    }
    t->personality = elf_pers;
    elf_inherit_cwd(t);

    if (log_this) {
        kprintf_bg_color(0xFF00FF88, "[ELF] User process '%s' spawned (id=%lu entry=0x%lx)\n",
                         name, t->id, ehdr->e_entry);
    }
    return (i64)t->id;
}

i64 elf_spawn_argv_envp(const void *file_data, usize file_size, const char *name,
                        int argc, const char *const argv[],
                        const char *const envp[]) {
    return elf_spawn_argv_envp_ex(file_data, file_size, name, argc, argv, envp, NULL);
}

i64 elf_spawn_argv(const void *file_data, usize file_size, const char *name,
                   int argc, const char *const argv[]) {
    return elf_spawn_argv_envp(file_data, file_size, name, argc, argv, NULL);
}

i64 elf_spawn(const void *file_data, usize file_size, const char *name) {
    return elf_spawn_argv(file_data, file_size, name, 0, NULL);
}

bool elf_load(const void *file_data, usize file_size, const char *name) {
    return elf_spawn(file_data, file_size, name) >= 0;
}

static const char *elf_basename(const char *path) {
    const char *base = path;
    if (!path) return "app";
    for (const char *p = path; *p; p++) {
        if (*p == '/' && p[1]) base = p + 1;
    }
    return base;
}

static bool path_has_slash(const char *path) {
    if (!path) return false;
    for (const char *p = path; *p; p++) {
        if (*p == '/') return true;
    }
    return false;
}

#define BINFMT_MAX_ARGS  32
#define BINFMT_MAX_DEPTH 4

static bool binfmt_magic_is_matrixc(const u8 *buf, usize len) {
    return buf && len >= 6 &&
           buf[0] == 'S' && buf[1] == 'P' && buf[2] == 'I' &&
           buf[3] == 'D' && buf[4] == '3' && buf[5] == 'R';
}

static bool binfmt_magic_is_shebang(const u8 *buf, usize len) {
    return buf && len >= 3 && buf[0] == '#' && buf[1] == '!';
}

static bool elf_path_has_magic(const char *path) {
    u8 magic[6];
    int fd = sys_open(path, 0);
    if (fd < 0) return false;
    isize n = sys_read(fd, magic, sizeof(magic));
    sys_close(fd);
    if (n < 3) return false;
    if (binfmt_magic_is_shebang(magic, (usize)n)) return true;
    if (n >= 6 && binfmt_magic_is_matrixc(magic, (usize)n)) return true;
    if (n >= 4) {
        u32 value = (u32)magic[0] |
                    ((u32)magic[1] << 8) |
                    ((u32)magic[2] << 16) |
                    ((u32)magic[3] << 24);
        if (value == ELF_MAGIC) return true;
    }
    return false;
}

static bool elf_resolve_executable(const char *name, char *out, usize out_cap);

static bool binfmt_resolve_spvm(char *out, usize out_cap) {
    static const char *cands[] = {
        "/usr/bin/spvm",
        "/mnt/vd0/usr/bin/spvm",
        "/usr/bin/spid3r",
        "/mnt/vd0/usr/bin/spid3r",
        "/bin/spvm",
        "/bin/spid3r",
    };
    for (u32 i = 0; i < sizeof(cands) / sizeof(cands[0]); i++) {
        if (elf_resolve_executable(cands[i], out, out_cap)) return true;
    }
    return false;
}

/* Parse a `#!<interp>[ <opt_arg>]\n` or `SPID3R` (.matrixc) header into new argv[].
 * Returns 1 if rewritten cleanly (interp_out populated), 0 if plain ELF/other, -1 on error. */
static int binfmt_try_rewrite(const char *script_path, const u8 *buf, usize size,
                              int argc, const char *const argv[],
                              char *interp_out, usize interp_cap,
                              char *arg1_out, usize arg1_cap,
                              const char *out_argv[BINFMT_MAX_ARGS + 1],
                              int *out_argc) {
    if (!script_path || !buf || size == 0) return 0;
    if (binfmt_magic_is_matrixc(buf, size)) {
        char spvm_path[256];
        if (!binfmt_resolve_spvm(spvm_path, sizeof(spvm_path))) {
            kprintf_color(0xFFFF3333, "[BINFMT] .matrixc handler (/usr/bin/spvm) not found for '%s'\n", script_path);
            return -1;
        }
        strncpy(interp_out, spvm_path, interp_cap - 1);
        interp_out[interp_cap - 1] = 0;
        strncpy(arg1_out, "exec", arg1_cap - 1);
        arg1_out[arg1_cap - 1] = 0;

        int n = 0;
        out_argv[n++] = interp_out;
        out_argv[n++] = arg1_out;
        out_argv[n++] = script_path;
        if (argc > 1 && n < BINFMT_MAX_ARGS) {
            out_argv[n++] = "--";
        }
        for (int i = 1; i < argc && n < BINFMT_MAX_ARGS; i++) {
            out_argv[n++] = argv[i];
        }
        out_argv[n] = NULL;
        *out_argc = n;
        kprintf_color(0xFF88DDFF, "[BINFMT] dispatch .matrixc '%s' -> %s exec\n", script_path, interp_out);
        return 1;
    }

    if (binfmt_magic_is_shebang(buf, size)) {
        usize pos = 2;
        while (pos < size && pos < 256 && (buf[pos] == ' ' || buf[pos] == '\t')) pos++;
        usize start = pos;
        while (pos < size && pos < 256 && buf[pos] != ' ' && buf[pos] != '\t' &&
               buf[pos] != '\r' && buf[pos] != '\n' && buf[pos] != '\0') {
            pos++;
        }
        usize ilen = pos - start;
        if (ilen == 0 || ilen >= interp_cap) return -1;
        memcpy(interp_out, buf + start, ilen);
        interp_out[ilen] = 0;

        while (pos < size && pos < 256 && (buf[pos] == ' ' || buf[pos] == '\t')) pos++;
        arg1_out[0] = 0;
        if (pos < size && pos < 256 && buf[pos] != '\r' && buf[pos] != '\n' && buf[pos] != '\0') {
            usize astart = pos;
            while (pos < size && pos < 256 && buf[pos] != '\r' && buf[pos] != '\n' && buf[pos] != '\0') {
                pos++;
            }
            while (pos > astart && (buf[pos - 1] == ' ' || buf[pos - 1] == '\t')) pos--;
            usize alen = pos - astart;
            if (alen > 0) {
                if (alen >= arg1_cap) alen = arg1_cap - 1;
                memcpy(arg1_out, buf + astart, alen);
                arg1_out[alen] = 0;
            }
        }

        char resolved_interp[256];
        if (!elf_resolve_executable(interp_out, resolved_interp, sizeof(resolved_interp))) {
            /* Fallback: map /usr/bin/<name> onto /mnt/vd0/usr/bin/<name> if mounted there */
            const char *base = elf_basename(interp_out);
            char alt[256];
            ksnprintf(alt, sizeof(alt), "/mnt/vd0/usr/bin/%s", base);
            if (!elf_resolve_executable(alt, resolved_interp, sizeof(resolved_interp))) {
                kprintf_color(0xFFFF3333, "[BINFMT] shebang interpreter '%s' not found\n", interp_out);
                return -1;
            }
        }
        strncpy(interp_out, resolved_interp, interp_cap - 1);
        interp_out[interp_cap - 1] = 0;

        int n = 0;
        out_argv[n++] = interp_out;
        if (arg1_out[0] && n < BINFMT_MAX_ARGS) out_argv[n++] = arg1_out;
        if (n < BINFMT_MAX_ARGS) out_argv[n++] = script_path;
        for (int i = 1; i < argc && n < BINFMT_MAX_ARGS; i++) {
            out_argv[n++] = argv[i];
        }
        out_argv[n] = NULL;
        *out_argc = n;
        kprintf_color(0xFF88DDFF, "[BINFMT] dispatch #! '%s' -> %s\n", script_path, interp_out);
        return 1;
    }
    return 0;
}

/*
 * YamOS native executables use the standard ELF64 LE header (\x7FELF). The optional `.yam`
 * suffix is convention only — same bytes as `.elf`; spawn probes magic, not the extension.
 */
static bool name_already_yam_suffixed(const char *name) {
    usize n = strlen(name);
    return n > 4 && strcmp(name + n - 4, ".yam") == 0;
}

static bool try_elf_candidate_path(const char *path, char *out, usize out_cap) {
    if (!elf_path_has_magic(path)) return false;
    strncpy(out, path, out_cap - 1);
    out[out_cap - 1] = 0;
    return true;
}

static bool elf_resolve_executable(const char *name, char *out, usize out_cap) {
    static const char *search_dirs[] = {
        "/bin",
        "/usr/bin",
        "/mnt/vd0/usr/bin",
        "/usr/local/bin",
        "/opt/yamos/apps",
        "/opt/yamos/packages",
        "/home/root/bin",
    };
    if (!name || !*name || !out || out_cap == 0) return false;
    out[0] = 0;

    if (path_has_slash(name)) {
        if (try_elf_candidate_path(name, out, out_cap)) return true;
        if (strncmp(name, "/usr/bin/", 9) == 0) {
            char alt[256];
            ksnprintf(alt, sizeof(alt), "/mnt/vd0%s", name);
            if (try_elf_candidate_path(alt, out, out_cap)) return true;
        }
        return false;
    }

    for (u32 i = 0; i < sizeof(search_dirs) / sizeof(search_dirs[0]); i++) {
        char candidate[256];
        ksnprintf(candidate, sizeof(candidate), "%s/%s", search_dirs[i], name);
        if (try_elf_candidate_path(candidate, out, out_cap))
            return true;

        if (!name_already_yam_suffixed(name)) {
            ksnprintf(candidate, sizeof(candidate), "%s/%s.yam", search_dirs[i], name);
            if (try_elf_candidate_path(candidate, out, out_cap))
                return true;
        }
    }
    return false;
}

static i64 elf_spawn_path_argv_envp_ex(const char *path, int argc,
                                       const char *const argv[],
                                       const char *const envp[],
                                       const char *stdio_out_path) {
    if (!path || !*path) return -1;

    char cur_path[256];
    strncpy(cur_path, path, sizeof(cur_path) - 1);
    cur_path[sizeof(cur_path) - 1] = 0;

    const char *fallback[1];
    if (argc <= 0 || !argv) {
        fallback[0] = path;
        argv = fallback;
        argc = 1;
    }

    for (int depth = 0; depth < BINFMT_MAX_DEPTH; depth++) {
        int xrc = sys_exec_check(cur_path);
        if (xrc < 0) return xrc;
        task_t *fp_cur = this_cpu()->current;
        if (!feature_policy_check_elf_path(cur_path, fp_cur ? fp_cur->id : 0, fp_cur ? fp_cur->uid : 0)) {
            kprintf("[POLICY] blocked '%s' (enable in /admin/features)\n", cur_path);
            return -13; /* -EACCES */
        }
        usize size = 0;
        u8 *buf = elf_read_whole_file(cur_path, &size);
        if (!buf) return -1;

        char interp_buf[256];
        char arg1_buf[128];
        const char *next_argv[BINFMT_MAX_ARGS + 1];
        int next_argc = 0;
        int rw = binfmt_try_rewrite(cur_path, buf, size, argc, argv,
                                    interp_buf, sizeof(interp_buf),
                                    arg1_buf, sizeof(arg1_buf),
                                    next_argv, &next_argc);
        if (rw < 0) {
            kfree(buf);
            return -1;
        }
        if (rw > 0) {
            kfree(buf);
            int irc = sys_exec_check(interp_buf);
            if (irc < 0) return irc;
            /* Copy rewritten script/interp argv across one final direct step */
            usize interp_sz = 0;
            u8 *ibuf = elf_read_whole_file(interp_buf, &interp_sz);
            if (!ibuf) return -1;
            i64 pid = elf_spawn_argv_envp_ex(ibuf, interp_sz, elf_basename(interp_buf),
                                             next_argc, next_argv, envp, stdio_out_path);
            kfree(ibuf);
            if (pid >= 0) {
                kprintf_bg("[ELF] spawn path='%s' (via %s) -> pid=%ld bytes=%lu\n",
                           cur_path, interp_buf, pid, interp_sz);
            }
            return pid;
        }

        i64 pid = elf_spawn_argv_envp_ex(buf, size, elf_basename(cur_path),
                                         argc, argv, envp, stdio_out_path);
        kfree(buf);
        if (pid >= 0) {
            kprintf_bg("[ELF] spawn path='%s' -> pid=%ld bytes=%lu\n", cur_path, pid, size);
        }
        return pid;
    }
    return -1;
}

i64 elf_spawn_path_argv_envp(const char *path, int argc,
                             const char *const argv[],
                             const char *const envp[]) {
    return elf_spawn_path_argv_envp_ex(path, argc, argv, envp, NULL);
}

typedef struct {
    const char *alias;
    const char *target;
    const char *subcmd;
} elf_cli_alias_t;

static const elf_cli_alias_t k_cli_aliases[] = {
    { "git",        "/bin/yamgit",    NULL       },
    { "ssh",        "/bin/yamssh-cli", NULL      },
    { "ssh-keygen", "/bin/yamssh-cli", "keygen"  },
    { "sftp",       "/bin/yamssh-cli", "sftp"    },
    { "scp",        "/bin/yamssh-cli", "scp"     },
    { "curl",       "/bin/yamcurl",   NULL       },
    { "tar",        "/bin/yamtar",    "tar"      },
    { "gzip",       "/bin/yamtar",    "gzip"     },
    { "gunzip",     "/bin/yamtar",    "gunzip"   },
    { "edit",       "/bin/yamedit",   NULL       },
    { "nano",       "/bin/yamedit",   NULL       },
    { "grep",       "/bin/yamutils",  "grep"     },
    { "find",       "/bin/yamutils",  "find"     },
    { "diff",       "/bin/yamutils",  "diff"     },
    { "head",       "/bin/yamutils",  "head"     },
    { "tail",       "/bin/yamutils",  "tail"     },
    { "wc",         "/bin/yamutils",  "wc"       },
    { "sort",       "/bin/yamutils",  "sort"     },
    { "uniq",       "/bin/yamutils",  "uniq"     },
    { "dig",        "/bin/yamutils",  "dig"      },
    { "nslookup",   "/bin/yamutils",  "nslookup" },
    { "sha256sum",  "/bin/yamutils",  "sha256sum"},
    { "sha1sum",    "/bin/yamutils",  "sha1sum"  },
    { "cp",         "/bin/yamutils",  "cp"       },
    { "mv",         "/bin/yamutils",  "mv"       },
    { "rm",         "/bin/yamutils",  "rm"       },
    { "mkdir",      "/bin/yamutils",  "mkdir"    },
    { "chmod",      "/bin/yamutils",  "chmod"    },
    { "env",        "/bin/yamutils",  "env"      },
    { "mailproxy",  "/bin/yammailctl", NULL      },
    { NULL,         NULL,             NULL       },
};

static bool elf_resolve_with_alias(const char *name, int argc,
                                   const char *const argv[],
                                   char *resolved, usize resolved_cap,
                                   const char *out_argv[BINFMT_MAX_ARGS + 1],
                                   int *out_argc) {
    if (!name || !*name || !resolved || resolved_cap == 0 || !out_argv || !out_argc)
        return false;

    const char *subcmd = NULL;
    if (!elf_resolve_executable(name, resolved, resolved_cap)) {
        const char *base = NULL;
        if (!path_has_slash(name)) {
            base = name;
        } else if (strncmp(name, "/bin/", 5) == 0 && !path_has_slash(name + 5)) {
            base = name + 5;
        }
        if (!base || !*base) return false;

        const elf_cli_alias_t *hit = NULL;
        for (usize i = 0; k_cli_aliases[i].alias != NULL; i++) {
            if (strcmp(base, k_cli_aliases[i].alias) == 0) {
                hit = &k_cli_aliases[i];
                break;
            }
        }
        if (!hit) return false;
        if (!elf_resolve_executable(hit->target, resolved, resolved_cap)) return false;
        subcmd = hit->subcmd;
    }

    int n = 0;
    out_argv[n++] = resolved;
    if (subcmd && n < BINFMT_MAX_ARGS) out_argv[n++] = subcmd;
    if (argc > 1 && argv) {
        for (int i = 1; i < argc && n < BINFMT_MAX_ARGS; i++) {
            out_argv[n++] = argv[i];
        }
    }
    out_argv[n] = NULL;
    *out_argc = n;
    return true;
}

i64 elf_spawn_resolved_capture(const char *name, int argc,
                               const char *const argv[],
                               const char *out_path) {
    char resolved[256];
    const char *fallback[BINFMT_MAX_ARGS + 1];
    int out_argc = 0;
    if (!elf_resolve_with_alias(name, argc, argv, resolved, sizeof(resolved),
                                fallback, &out_argc)) {
        kprintf_bg("[ELF] resolve executable '%s' failed\n", name ? name : "(null)");
        return -1;
    }
    return elf_spawn_path_argv_envp_ex(resolved, out_argc, fallback, NULL, out_path);
}

i64 elf_spawn_resolved_capture_envp(const char *name, int argc,
                                   const char *const argv[],
                                   const char *const envp[],
                                   const char *out_path) {
    char resolved[256];
    const char *fallback[BINFMT_MAX_ARGS + 1];
    int out_argc = 0;
    if (!elf_resolve_with_alias(name, argc, argv, resolved, sizeof(resolved),
                                fallback, &out_argc)) {
        return -1;
    }
    return elf_spawn_path_argv_envp_ex(resolved, out_argc, fallback, envp, out_path);
}

i64 elf_spawn_resolved_argv_envp(const char *name, int argc,
                                 const char *const argv[],
                                 const char *const envp[]) {
    char resolved[256];
    const char *fallback[BINFMT_MAX_ARGS + 1];
    int out_argc = 0;
    if (!elf_resolve_with_alias(name, argc, argv, resolved, sizeof(resolved),
                                fallback, &out_argc)) {
        kprintf_bg("[ELF] resolve executable '%s' failed\n", name ? name : "(null)");
        return -1;
    }
    return elf_spawn_path_argv_envp(resolved, out_argc, fallback, envp);
}

i64 elf_exec_resolved_argv_envp(const char *name, int argc,
                                const char *const argv[],
                                const char *const envp[]) {
    char resolved[256];
    const char *exec_argv[BINFMT_MAX_ARGS + 1];
    int exec_argc = 0;
    if (!elf_resolve_with_alias(name, argc, argv, resolved, sizeof(resolved),
                                exec_argv, &exec_argc)) {
        kprintf_bg("[ELF] exec resolve executable '%s' failed\n",
                   name ? name : "(null)");
        return -1;
    }
    argc = exec_argc;
    int xrc = sys_exec_check(resolved);
    if (xrc < 0) {
        kprintf("[ELF] exec denied '%s' rc=%ld\n", resolved, (long)xrc);
        return xrc;
    }
    task_t *fp_cur = this_cpu()->current;
    if (!feature_policy_check_elf_path(resolved, fp_cur ? fp_cur->id : 0, fp_cur ? fp_cur->uid : 0)) {
        kprintf("[POLICY] exec blocked '%s' (enable in /admin/features)\n", resolved);
        return -13; /* -EACCES */
    }

    usize size = 0;
    u8 *buf = elf_read_whole_file(resolved, &size);
    if (!buf) return -1;

    char script_copy[256];
    strncpy(script_copy, resolved, sizeof(script_copy) - 1);
    script_copy[sizeof(script_copy) - 1] = 0;

    char interp_buf2[256];
    char arg1_buf[128];
    const char *rewritten_argv[BINFMT_MAX_ARGS + 1];
    int rewritten_argc = 0;
    const char *const *final_argv = exec_argv;
    int final_argc = argc;
    int rw = binfmt_try_rewrite(script_copy, buf, size, argc, exec_argv,
                                interp_buf2, sizeof(interp_buf2),
                                arg1_buf, sizeof(arg1_buf),
                                rewritten_argv, &rewritten_argc);
    if (rw < 0) {
        kfree(buf);
        return -1;
    }
    if (rw > 0) {
        kfree(buf);
        strncpy(resolved, interp_buf2, sizeof(resolved) - 1);
        resolved[sizeof(resolved) - 1] = 0;
        int irc = sys_exec_check(resolved);
        if (irc < 0) return irc;
        buf = elf_read_whole_file(resolved, &size);
        if (!buf) return -1;
        final_argv = rewritten_argv;
        final_argc = rewritten_argc;
    }

    const elf64_ehdr_t *ehdr = (const elf64_ehdr_t *)(void *)buf;
    const u32 exec_pers =
        (size >= sizeof(*ehdr) && ehdr->e_magic == ELF_MAGIC)
            ? (elf_detect_linux_abi(ehdr, buf, size) ? TASK_PERS_LINUX
                                                     : TASK_PERS_NATIVE)
            : TASK_PERS_NATIVE;
    const bool has_interp =
        size >= sizeof(*ehdr) && ehdr->e_magic == ELF_MAGIC &&
        ehdr->e_class == 2 && ehdr->e_phentsize == sizeof(elf64_phdr_t) &&
        ehdr->e_phoff + (u64)ehdr->e_phnum * ehdr->e_phentsize <= size &&
        elf_find_phdr(ehdr, buf, PT_INTERP) != NULL;

    elf_exec_image_t img;
    i64 rc = has_interp
                 ? elf_prepare_dynamic_image(buf, size, elf_basename(resolved),
                                             final_argc, final_argv, envp, resolved,
                                             &img)
                 : elf_prepare_static_image(buf, size, elf_basename(resolved),
                                            final_argc, final_argv, envp, &img);
    if (rc < 0) {
        kfree(buf);
        return rc;
    }

    task_t *cur = sched_current();
    if (!cur) {
        vmm_mm_put(img.mm);
        kfree(buf);
        return -1;
    }

    if (cur->thread_group && cur->thread_group != cur->id) {
        kprintf_color(0xFFFFAA33,
                      "[ELF] exec blocked from non-leader thread pid=%lu tgid=%lu\n",
                      cur->id, cur->thread_group);
        vmm_mm_put(img.mm);
        kfree(buf);
        return -38;
    }

    mm_struct_t *old_mm = cur->mm;
    cur->mm = img.mm;
    cur->personality = exec_pers;
    cur->signal_pending = 0;
    cur->sig_mask = 0;
    cur->pending_kill = 0;
    cur->robust_list_head = 0;
    cur->robust_list_len = 0;
    cur->sigaltstack_sp = 0;
    cur->sigaltstack_size = 0;
    cur->sigaltstack_flags = 2; /* SS_DISABLE */
    cur->on_sigaltstack = 0;
    for (u32 i = 0; i < 32; i++) {
        cur->sig_handlers[i] = NULL;
        memset(&cur->sig_actions[i], 0, sizeof(cur->sig_actions[i]));
    }
    vfs_task_close_cloexec_fds(cur);
    cur->tls_base = img.tls_base;
    cur->thread_group = 0;
    memset(cur->name, 0, sizeof(cur->name));
    strncpy(cur->name, elf_basename(resolved), sizeof(cur->name) - 1);

    /* Never allow execve to escalate capabilities past parent's current live set */
    if (!cur->cap_enforced) {
        yamgraph_grant_profile(cur, elf_profile_for_name(cur->name));
    } else {
        yam_cap_profile_t target_prof = elf_profile_for_name(cur->name);
        if (target_prof == YAM_PROFILE_AUTHD) {
            yamgraph_task_drop_cap(cur, YAM_CAP_SHADOW, YAM_PERM_ALL);
        }
    }

    vmm_switch_mm(old_mm, cur->mm);
    wrmsr(MSR_FS_BASE, cur->tls_base);
    if (old_mm && old_mm != cur->mm) {
        vmm_mm_put(old_mm);
    }

    static u32 elf_exec_logs = 0;
    if (__atomic_fetch_add(&elf_exec_logs, 1, __ATOMIC_RELAXED) < 16) {
        kprintf_bg_color(0xFF00FF88,
                         "[ELF] execve '%s' pid=%lu entry=0x%lx rsp=0x%lx argc=%lu\n",
                         resolved, cur->id, img.entry, img.rsp, img.argc);
    }
    kfree(buf);
    if (img.ldso_entry)
        enter_user_mode_ldso(img.entry, img.rsp);
    enter_user_mode(img.entry, img.rsp, img.argc, img.argv, img.envp);
}

i64 elf_spawn_path_argv(const char *path, int argc, const char *const argv[]) {
    return elf_spawn_path_argv_envp(path, argc, argv, NULL);
}

i64 elf_spawn_path(const char *path) {
    return elf_spawn_path_argv(path, 0, NULL);
}
