/* ============================================================================
 * YamOS Multi-Arch Portable Ring-3 Runtime (Initramfs, YamGraph Caps,
 * Seccomp-Lite Filter, ELF64 Loader + PT_INTERP, SysV Stack, Syscall ABI)
 * Shared by AArch64 (EL0/svc #0) and RISC-V 64 (U-mode/ecall).
 * ============================================================================ */
#ifndef YAM_ARCH_COMMON_ARCH_USER_H
#define YAM_ARCH_COMMON_ARCH_USER_H

#include "mini_arch.h"
#include "arch_pmm.h"

/* ---- YamOS Syscall numbers (must match src/kernel/api/syscall.h) -------- */
#define ASYS_EXIT           0u
#define ASYS_WRITE          1u
#define ASYS_GETPID         3u
#define ASYS_YIELD          4u
#define ASYS_OPEN           6u
#define ASYS_CLOSE          7u
#define ASYS_READ           8u
#define ASYS_MMAP           10u
#define ASYS_MUNMAP         11u
#define ASYS_MPROTECT       17u
#define ASYS_BRK            18u
#define ASYS_LSEEK          24u
#define ASYS_CLOCK_GETTIME  47u
#define ASYS_EXIT_GROUP     95u
#define ASYS_ARCH_PRCTL     100u
#define ASYS_SECCOMP        114u

#define AYAM_ARCH_SET_FS    0x1002u
#define APROT_READ          0x1u
#define APROT_WRITE         0x2u
#define APROT_EXEC          0x4u

/* ---- YamGraph capability bits ------------------------------------------- */
#define ACAP_VFS            (1u << 0)
#define ACAP_NET            (1u << 1)
#define ACAP_EXEC           (1u << 2)
#define ACAP_PROC           (1u << 3)
#define ACAP_MMIO           (1u << 4)
#define ACAP_TIME           (1u << 5)

/* ---- ELF64 definitions -------------------------------------------------- */
#define AELF_MAGIC          0x464C457Fu
#define AET_EXEC            2u
#define AET_DYN             3u
#define APT_LOAD            1u
#define APT_INTERP          3u
#define APT_PHDR            6u
#define APF_X               1u
#define APF_W               2u
#define APF_R               4u

#define AAT_NULL            0u
#define AAT_PHDR            3u
#define AAT_PHENT           4u
#define AAT_PHNUM           5u
#define AAT_PAGESZ          6u
#define AAT_BASE            7u
#define AAT_ENTRY           9u

typedef struct __attribute__((packed)) {
    u32 e_magic;
    u8  e_class, e_data, e_version, e_osabi, e_abiversion, e_pad[7];
    u16 e_type, e_machine;
    u32 e_version2;
    u64 e_entry, e_phoff, e_shoff;
    u32 e_flags;
    u16 e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx;
} aelf64_ehdr_t;

typedef struct __attribute__((packed)) {
    u32 p_type, p_flags;
    u64 p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align;
} aelf64_phdr_t;

/* ---- Embedded initramfs file table -------------------------------------- */
typedef struct {
    const char *path;
    const u8   *data;
    usize       size;
} arch_initrd_file_t;

/* ---- Per-process Ring-3 descriptor -------------------------------------- */
#define AUSER_MAX_FDS       16u
#define AUSER_MAX_MAPPINGS  64u

typedef struct {
    bool open;
    const u8 *data;
    usize size;
    usize pos;
} auser_fd_t;

typedef struct {
    bool used;
    u64  va;
    u64  pa;
    u64  len;
} auser_map_t;

typedef struct {
    u64  pid;
    u64  caps;
    u64  seccomp_deny[3]; /* 192 syscall deny bits */
    u32  seccomp_denied_count;
    bool exited;
    i64  exit_code;
    u64  tls_base;
    u64  mmap_next;
    u64  brk_cur;
    auser_fd_t fds[AUSER_MAX_FDS];
    auser_map_t maps[AUSER_MAX_MAPPINGS];
} auser_proc_t;

/* Architecture callbacks injected by AArch64 / RISC-V 64 kernel */
typedef struct {
    u16  em_machine;
    void (*putc)(char c);
    u64  (*monotonic_ns)(void);
    bool (*map_page)(u64 va, u64 pa, u32 prot); /* W^X enforced by caller + arch */
    void (*unmap_page)(u64 va);
    void (*set_tls)(u64 tls_base);
    void (*icache_sync)(u64 va, usize len);
} auser_arch_ops_t;

static auser_proc_t g_aproc;
static const arch_initrd_file_t *g_ainitrd;
static usize g_ainitrd_count;
static const auser_arch_ops_t *g_aops;

static inline const arch_initrd_file_t *auser_find_file(const char *path) {
    if (!path) return MINI_NULL;
    for (usize i = 0; i < g_ainitrd_count; i++) {
        if (mini_strcmp(g_ainitrd[i].path, path) == 0) return &g_ainitrd[i];
    }
    return MINI_NULL;
}

static inline void auser_proc_init(u64 pid, const arch_initrd_file_t *files, usize nfiles,
                                   const auser_arch_ops_t *ops) {
    mini_memset(&g_aproc, 0, sizeof(g_aproc));
    g_aproc.pid = pid;
    g_aproc.caps = ACAP_VFS | ACAP_EXEC | ACAP_PROC | ACAP_TIME;
    g_aproc.mmap_next = 0x120000000ULL;
    g_aproc.brk_cur   = 0x130000000ULL;
    g_aproc.fds[0].open = true;
    g_aproc.fds[1].open = true;
    g_aproc.fds[2].open = true;
    g_ainitrd = files;
    g_ainitrd_count = nfiles;
    g_aops = ops;
}

static inline void auser_track_map(u64 va, u64 pa, u64 len) {
    for (u32 i = 0; i < AUSER_MAX_MAPPINGS; i++) {
        if (!g_aproc.maps[i].used) {
            g_aproc.maps[i].used = true;
            g_aproc.maps[i].va = va;
            g_aproc.maps[i].pa = pa;
            g_aproc.maps[i].len = len;
            return;
        }
    }
}

static inline bool auser_load_elf(const u8 *buf, usize len, u64 bias,
                                  u64 *out_entry, u64 *out_phdr, u16 *out_phnum,
                                  char *out_interp, usize interp_cap) {
    if (!buf || len < sizeof(aelf64_ehdr_t)) return false;
    const aelf64_ehdr_t *eh = (const aelf64_ehdr_t *)buf;
    if (eh->e_magic != AELF_MAGIC || eh->e_class != 2 ||
        eh->e_machine != g_aops->em_machine ||
        (eh->e_type != AET_EXEC && eh->e_type != AET_DYN) ||
        eh->e_phnum == 0 || eh->e_phentsize != sizeof(aelf64_phdr_t)) {
        return false;
    }
    if (eh->e_phoff + (u64)eh->e_phnum * sizeof(aelf64_phdr_t) > len) return false;
    const aelf64_phdr_t *phs = (const aelf64_phdr_t *)(buf + eh->e_phoff);
    u64 phdr_va = 0;
    if (out_interp && interp_cap > 0) out_interp[0] = 0;

    for (u16 i = 0; i < eh->e_phnum; i++) {
        const aelf64_phdr_t *ph = &phs[i];
        if (ph->p_type == APT_INTERP && out_interp && interp_cap > 0 && ph->p_filesz > 0) {
            if (ph->p_offset + ph->p_filesz <= len) {
                usize n = ph->p_filesz < interp_cap - 1 ? (usize)ph->p_filesz : interp_cap - 1;
                mini_memcpy(out_interp, buf + ph->p_offset, n);
                out_interp[n] = 0;
            }
            continue;
        }
        if (ph->p_type == APT_PHDR) {
            phdr_va = bias + ph->p_vaddr;
            continue;
        }
        if (ph->p_type != APT_LOAD || ph->p_memsz == 0) continue;
        /* Strict W^X check on ELF PT_LOAD segments */
        u32 prot = 0;
        if (ph->p_flags & APF_R) prot |= APROT_READ;
        if (ph->p_flags & APF_W) prot |= APROT_WRITE;
        if (ph->p_flags & APF_X) prot |= APROT_EXEC;
        if ((prot & (APROT_WRITE | APROT_EXEC)) == (APROT_WRITE | APROT_EXEC)) {
            return false;
        }
        u64 seg_lo = (bias + ph->p_vaddr) & ~(APMM_PAGE_SIZE - 1ULL);
        u64 seg_hi = (bias + ph->p_vaddr + ph->p_memsz + APMM_PAGE_SIZE - 1ULL) & ~(APMM_PAGE_SIZE - 1ULL);
        for (u64 va = seg_lo; va < seg_hi; va += APMM_PAGE_SIZE) {
            u64 pa = apmm_alloc_page();
            if (!pa) return false;
            /* Overlap with file bytes */
            u64 file_start = bias + ph->p_vaddr;
            u64 file_end   = file_start + ph->p_filesz;
            u64 ov_lo = va > file_start ? va : file_start;
            u64 ov_hi = (va + APMM_PAGE_SIZE) < file_end ? (va + APMM_PAGE_SIZE) : file_end;
            if (ov_hi > ov_lo && (ov_lo - file_start) + ph->p_offset + (ov_hi - ov_lo) <= len) {
                mini_memcpy((void *)(uintptr_t)(pa + (ov_lo - va)),
                            buf + ph->p_offset + (ov_lo - file_start),
                            (usize)(ov_hi - ov_lo));
            }
            if (!g_aops->map_page(va, pa, prot)) return false;
            auser_track_map(va, pa, APMM_PAGE_SIZE);
            if ((prot & APROT_EXEC) && g_aops->icache_sync) {
                g_aops->icache_sync(pa, APMM_PAGE_SIZE);
            }
        }
    }
    if (phdr_va == 0) phdr_va = bias + eh->e_phoff;
    *out_entry = bias + eh->e_entry;
    *out_phdr  = phdr_va;
    *out_phnum = eh->e_phnum;
    return true;
}

/* Build initial user stack (16B aligned) with argc, argv, envp, auxv */
static inline u64 auser_build_stack(const char *argv0, u64 at_phdr, u16 at_phnum,
                                    u64 at_base, u64 at_entry) {
    u64 stack_top = 0x140000000ULL;
    u64 stack_pages = 8u; /* 32 KiB */
    u64 sp_pa_top = 0;
    for (u64 i = 0; i < stack_pages; i++) {
        u64 va = stack_top - (stack_pages - i) * APMM_PAGE_SIZE;
        u64 pa = apmm_alloc_page();
        if (!pa) return 0;
        if (!g_aops->map_page(va, pa, APROT_READ | APROT_WRITE)) return 0;
        auser_track_map(va, pa, APMM_PAGE_SIZE);
        if (i == stack_pages - 1u) sp_pa_top = pa;
    }
    /* Place argv0 string inside top page (offset 4096 - 128) */
    usize alen = mini_strlen(argv0);
    if (alen > 100) alen = 100;
    u64 str_off = APMM_PAGE_SIZE - 128ULL;
    mini_memcpy((void *)(uintptr_t)(sp_pa_top + str_off), argv0, alen + 1);
    u64 argv0_va = (stack_top - APMM_PAGE_SIZE) + str_off;

    /* Frame layout: [argc, argv[0], NULL, envp NULL, auxv pairs...] = 18 u64s (144B) */
    u64 frame_words = 18u;
    u64 frame_bytes = frame_words * 8u;
    u64 sp_off = (str_off - frame_bytes) & ~15ULL;
    u64 *fr = (u64 *)(uintptr_t)(sp_pa_top + sp_off);
    u64 idx = 0;
    fr[idx++] = 1u;          /* argc */
    fr[idx++] = argv0_va;    /* argv[0] */
    fr[idx++] = 0u;          /* argv[1] = NULL */
    fr[idx++] = 0u;          /* envp[0] = NULL */
    fr[idx++] = AAT_PHDR;   fr[idx++] = at_phdr;
    fr[idx++] = AAT_PHENT;  fr[idx++] = sizeof(aelf64_phdr_t);
    fr[idx++] = AAT_PHNUM;  fr[idx++] = at_phnum;
    fr[idx++] = AAT_PAGESZ; fr[idx++] = APMM_PAGE_SIZE;
    fr[idx++] = AAT_BASE;   fr[idx++] = at_base;
    fr[idx++] = AAT_ENTRY;  fr[idx++] = at_entry;
    fr[idx++] = AAT_NULL;   fr[idx++] = 0u;

    return (stack_top - APMM_PAGE_SIZE) + sp_off;
}

static inline bool auser_seccomp_blocked(u64 nr) {
    if (nr >= 192u) return false;
    return (g_aproc.seccomp_deny[nr >> 6] & (1ULL << (nr & 63u))) != 0;
}

/* Unified YamOS Ring-3 syscall handler called from AArch64 svc #0 / RISC-V ecall */
static inline i64 auser_dispatch_syscall(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5) {
    (void)a3; (void)a4; (void)a5;
    if (auser_seccomp_blocked(nr)) {
        g_aproc.seccomp_denied_count++;
        return -1; /* -EPERM */
    }
    switch (nr) {
    case ASYS_EXIT:
    case ASYS_EXIT_GROUP:
        g_aproc.exited = true;
        g_aproc.exit_code = (i64)a0;
        return 0;
    case ASYS_GETPID:
        return (i64)g_aproc.pid;
    case ASYS_YIELD:
        return 0;
    case ASYS_WRITE: {
        if (a0 == 1u || a0 == 2u) {
            const char *s = (const char *)(uintptr_t)a1;
            if (!s) return -14;
            for (u64 i = 0; i < a2; i++) g_aops->putc(s[i]);
            return (i64)a2;
        }
        return -9; /* -EBADF */
    }
    case ASYS_OPEN: {
        if (!(g_aproc.caps & ACAP_VFS)) return -1;
        const char *path = (const char *)(uintptr_t)a0;
        const arch_initrd_file_t *f = auser_find_file(path);
        if (!f) return -2; /* -ENOENT */
        for (u32 i = 3; i < AUSER_MAX_FDS; i++) {
            if (!g_aproc.fds[i].open) {
                g_aproc.fds[i].open = true;
                g_aproc.fds[i].data = f->data;
                g_aproc.fds[i].size = f->size;
                g_aproc.fds[i].pos  = 0;
                return (i64)i;
            }
        }
        return -24; /* -EMFILE */
    }
    case ASYS_CLOSE:
        if (a0 >= 3u && a0 < AUSER_MAX_FDS && g_aproc.fds[a0].open) {
            mini_memset(&g_aproc.fds[a0], 0, sizeof(auser_fd_t));
            return 0;
        }
        return -9;
    case ASYS_READ: {
        if (a0 < 3u || a0 >= AUSER_MAX_FDS || !g_aproc.fds[a0].open) return -9;
        auser_fd_t *fd = &g_aproc.fds[a0];
        if (!a1 || fd->pos >= fd->size) return 0;
        usize rem = fd->size - fd->pos;
        usize take = (usize)a2 < rem ? (usize)a2 : rem;
        mini_memcpy((void *)(uintptr_t)a1, fd->data + fd->pos, take);
        fd->pos += take;
        return (i64)take;
    }
    case ASYS_LSEEK: {
        if (a0 < 3u || a0 >= AUSER_MAX_FDS || !g_aproc.fds[a0].open) return -9;
        auser_fd_t *fd = &g_aproc.fds[a0];
        i64 np = (i64)fd->pos;
        if (a2 == 0) np = (i64)a1;
        else if (a2 == 1) np += (i64)a1;
        else if (a2 == 2) np = (i64)fd->size + (i64)a1;
        if (np < 0 || (usize)np > fd->size) return -22;
        fd->pos = (usize)np;
        return np;
    }
    case ASYS_MMAP: {
        u64 len = (a1 + APMM_PAGE_SIZE - 1ULL) & ~(APMM_PAGE_SIZE - 1ULL);
        u32 prot = (u32)a2;
        if (len == 0 || len > 16ULL * 1024 * 1024) return -22;
        /* Strict W^X enforcement */
        if ((prot & (APROT_WRITE | APROT_EXEC)) == (APROT_WRITE | APROT_EXEC)) return -1;
        u64 base = (a0 != 0) ? (a0 & ~(APMM_PAGE_SIZE - 1ULL)) : g_aproc.mmap_next;
        if (a0 == 0) g_aproc.mmap_next += len;
        for (u64 off = 0; off < len; off += APMM_PAGE_SIZE) {
            u64 pa = apmm_alloc_page();
            if (!pa) return -12;
            if (!g_aops->map_page(base + off, pa, prot ? prot : (APROT_READ | APROT_WRITE))) return -12;
            auser_track_map(base + off, pa, APMM_PAGE_SIZE);
        }
        return (i64)base;
    }
    case ASYS_MUNMAP: {
        u64 lo = a0 & ~(APMM_PAGE_SIZE - 1ULL);
        u64 hi = lo + ((a1 + APMM_PAGE_SIZE - 1ULL) & ~(APMM_PAGE_SIZE - 1ULL));
        for (u32 i = 0; i < AUSER_MAX_MAPPINGS; i++) {
            if (g_aproc.maps[i].used && g_aproc.maps[i].va >= lo && g_aproc.maps[i].va < hi) {
                if (g_aops->unmap_page) g_aops->unmap_page(g_aproc.maps[i].va);
                apmm_free_page(g_aproc.maps[i].pa);
                g_aproc.maps[i].used = false;
            }
        }
        return 0;
    }
    case ASYS_MPROTECT: {
        u32 prot = (u32)a2;
        if ((prot & (APROT_WRITE | APROT_EXEC)) == (APROT_WRITE | APROT_EXEC)) return -1;
        u64 lo = a0 & ~(APMM_PAGE_SIZE - 1ULL);
        u64 hi = lo + ((a1 + APMM_PAGE_SIZE - 1ULL) & ~(APMM_PAGE_SIZE - 1ULL));
        for (u32 i = 0; i < AUSER_MAX_MAPPINGS; i++) {
            if (g_aproc.maps[i].used && g_aproc.maps[i].va >= lo && g_aproc.maps[i].va < hi) {
                (void)g_aops->map_page(g_aproc.maps[i].va, g_aproc.maps[i].pa, prot);
                if ((prot & APROT_EXEC) && g_aops->icache_sync) {
                    g_aops->icache_sync(g_aproc.maps[i].pa, APMM_PAGE_SIZE);
                }
            }
        }
        return 0;
    }
    case ASYS_BRK:
        if (a0 == 0) return (i64)g_aproc.brk_cur;
        g_aproc.brk_cur = a0;
        return (i64)g_aproc.brk_cur;
    case ASYS_CLOCK_GETTIME: {
        u64 *ts = (u64 *)(uintptr_t)a1;
        if (!ts) return -14;
        u64 ns = g_aops->monotonic_ns ? g_aops->monotonic_ns() : 0;
        ts[0] = ns / 1000000000ULL;
        ts[1] = ns % 1000000000ULL;
        return 0;
    }
    case ASYS_ARCH_PRCTL:
        if (a0 == AYAM_ARCH_SET_FS) {
            g_aproc.tls_base = a1;
            if (g_aops->set_tls) g_aops->set_tls(a1);
            return 0;
        }
        return -22;
    case ASYS_SECCOMP:
        if (a0 == 1u && a1 < 192u) { /* DENY_NR */
            g_aproc.seccomp_deny[a1 >> 6] |= (1ULL << (a1 & 63u));
            return 0;
        }
        return -22;
    default:
        return -38; /* -ENOSYS */
    }
}

static inline void auser_cleanup_maps(void) {
    for (u32 i = 0; i < AUSER_MAX_MAPPINGS; i++) {
        if (g_aproc.maps[i].used) {
            if (g_aops && g_aops->unmap_page) g_aops->unmap_page(g_aproc.maps[i].va);
            apmm_free_page(g_aproc.maps[i].pa);
            g_aproc.maps[i].used = false;
        }
    }
}

#endif /* YAM_ARCH_COMMON_ARCH_USER_H */
