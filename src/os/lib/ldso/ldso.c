/* ============================================================================
 * YamOS Dynamic Linker (/lib/ld-yamos.so)
 * Supports PT_INTERP, PT_DYNAMIC, DT_NEEDED, DT_HASH/DT_GNU_HASH,
 * .init_array/.fini_array, PT_TLS Variant II (TPOFF64/DTPMOD64/DTPOFF64 +
 * __tls_get_addr), RELATIVE/GLOB_DAT/JUMP_SLOT/64/COPY, and dlopen/dlsym/dlclose.
 * ============================================================================ */
#include <stdint.h>
#include <stddef.h>

typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t  i64;
typedef size_t   usize;

/* Syscall numbers (must match kernel/api/syscall.h) */
#define SYS_WRITE       1
#define SYS_OPEN        6
#define SYS_CLOSE       7
#define SYS_READ        8
#define SYS_MMAP        10
#define SYS_MUNMAP      11
#define SYS_MPROTECT    17
#define SYS_LSEEK       24
#define SYS_EXIT_GROUP  95
#define SYS_ARCH_PRCTL  100

#define YAM_ARCH_SET_FS 0x1002
#define SEEK_SET        0
#define PROT_READ       0x1
#define PROT_WRITE      0x2
#define PROT_EXEC       0x4
#define MAP_PRIVATE     0x02
#define PAGE_SIZE       4096ULL

/* ELF64 structures & constants */
#define ELF_MAGIC       0x464C457FU
#define ET_EXEC         2
#define ET_DYN          3

#define PT_LOAD         1
#define PT_DYNAMIC      2
#define PT_PHDR         6
#define PT_TLS          7

#define PF_X            1
#define PF_W            2
#define PF_R            4

#define DT_NULL         0
#define DT_NEEDED       1
#define DT_PLTRELSZ     2
#define DT_HASH         4
#define DT_STRTAB       5
#define DT_SYMTAB       6
#define DT_RELA         7
#define DT_RELASZ       8
#define DT_RELAENT      9
#define DT_STRSZ        10
#define DT_SYMENT       11
#define DT_INIT         12
#define DT_FINI         13
#define DT_SONAME       14
#define DT_JMPREL       23
#define DT_INIT_ARRAY   25
#define DT_FINI_ARRAY   26
#define DT_INIT_ARRAYSZ 27
#define DT_FINI_ARRAYSZ 28
#define DT_GNU_HASH     0x6ffffef5U

#define AT_NULL         0
#define AT_PHDR         3
#define AT_PHENT        4
#define AT_PHNUM        5
#define AT_PAGESZ       6
#define AT_BASE         7
#define AT_ENTRY        9

#define SHN_UNDEF       0
#define STB_LOCAL       0
#define STB_GLOBAL      1
#define STB_WEAK        2
#define ELF64_ST_BIND(i) (((u8)(i)) >> 4)

#define ELF64_R_SYM(i)  ((u32)((i) >> 32))
#define ELF64_R_TYPE(i) ((u32)(i))

#if defined(__x86_64__)
#define LDSO_EM_MACHINE     0x3Eu
#define R_LDSO_NONE         0
#define R_LDSO_ABS64        1
#define R_LDSO_COPY         5
#define R_LDSO_GLOB_DAT     6
#define R_LDSO_JUMP_SLOT    7
#define R_LDSO_RELATIVE     8
#define R_LDSO_DTPMOD64     16
#define R_LDSO_DTPOFF64     17
#define R_LDSO_TPOFF64      18
#elif defined(__aarch64__)
#define LDSO_EM_MACHINE     0xB7u
#define R_LDSO_NONE         0
#define R_LDSO_ABS64        257
#define R_LDSO_COPY         1024
#define R_LDSO_GLOB_DAT     1025
#define R_LDSO_JUMP_SLOT    1026
#define R_LDSO_RELATIVE     1027
#define R_LDSO_DTPMOD64     1028
#define R_LDSO_DTPOFF64     1029
#define R_LDSO_TPOFF64      1030
#elif defined(__riscv)
#define LDSO_EM_MACHINE     0xF3u
#define R_LDSO_NONE         0
#define R_LDSO_ABS64        2
#define R_LDSO_RELATIVE     3
#define R_LDSO_COPY         4
#define R_LDSO_JUMP_SLOT    5
#define R_LDSO_GLOB_DAT     0xFFFFFFFFu /* RISC-V uses R_RISCV_64 */
#define R_LDSO_DTPMOD64     7
#define R_LDSO_DTPOFF64     9
#define R_LDSO_TPOFF64      11
#else
#error "Unsupported architecture in ldso.c"
#endif

#define RTLD_GLOBAL         0x100
#define RTLD_DEFAULT        ((void *)0)

typedef struct {
    u32 e_magic;
    u8  e_class;
    u8  e_data;
    u8  e_version;
    u8  e_osabi;
    u8  e_abiversion;
    u8  e_pad[7];
    u16 e_type;
    u16 e_machine;
    u32 e_version2;
    u64 e_entry;
    u64 e_phoff;
    u64 e_shoff;
    u32 e_flags;
    u16 e_ehsize;
    u16 e_phentsize;
    u16 e_phnum;
    u16 e_shentsize;
    u16 e_shnum;
    u16 e_shstrndx;
} __attribute__((packed)) elf64_ehdr_t;

typedef struct {
    u32 p_type;
    u32 p_flags;
    u64 p_offset;
    u64 p_vaddr;
    u64 p_paddr;
    u64 p_filesz;
    u64 p_memsz;
    u64 p_align;
} __attribute__((packed)) elf64_phdr_t;

typedef struct {
    i64 d_tag;
    u64 d_un;
} elf64_dyn_t;

typedef struct {
    u32 st_name;
    u8  st_info;
    u8  st_other;
    u16 st_shndx;
    u64 st_value;
    u64 st_size;
} __attribute__((packed)) elf64_sym_t;

typedef struct {
    u64 r_offset;
    u64 r_info;
    i64 r_addend;
} elf64_rela_t;

typedef struct {
    u64 ti_module;
    u64 ti_offset;
} tls_index_t;

/* ---- Raw inline syscalls (freestanding, zero libc dependency) ---- */

#if defined(__x86_64__)
static inline i64 raw_sys1(u64 nr, u64 a1) {
    i64 ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a1) : "rcx", "r11", "memory");
    return ret;
}

static inline i64 raw_sys2(u64 nr, u64 a1, u64 a2) {
    i64 ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a1), "S"(a2) : "rcx", "r11", "memory");
    return ret;
}

static inline i64 raw_sys3(u64 nr, u64 a1, u64 a2, u64 a3) {
    i64 ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a1), "S"(a2), "d"(a3) : "rcx", "r11", "memory");
    return ret;
}

static inline i64 raw_sys6(u64 nr, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5, u64 a6) {
    i64 ret;
    register u64 r10 __asm__("r10") = a4;
    register u64 r8  __asm__("r8")  = a5;
    register u64 r9  __asm__("r9")  = a6;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}
#elif defined(__aarch64__)
static inline i64 raw_sys6(u64 nr, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5, u64 a6) {
    register u64 x8 __asm__("x8") = nr;
    register u64 x0 __asm__("x0") = a1;
    register u64 x1 __asm__("x1") = a2;
    register u64 x2 __asm__("x2") = a3;
    register u64 x3 __asm__("x3") = a4;
    register u64 x4 __asm__("x4") = a5;
    register u64 x5 __asm__("x5") = a6;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory");
    return (i64)x0;
}
static inline i64 raw_sys1(u64 nr, u64 a1) { return raw_sys6(nr, a1, 0, 0, 0, 0, 0); }
static inline i64 raw_sys2(u64 nr, u64 a1, u64 a2) { return raw_sys6(nr, a1, a2, 0, 0, 0, 0); }
static inline i64 raw_sys3(u64 nr, u64 a1, u64 a2, u64 a3) { return raw_sys6(nr, a1, a2, a3, 0, 0, 0); }
#elif defined(__riscv)
static inline i64 raw_sys6(u64 nr, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5, u64 a6) {
    register u64 ra7 __asm__("a7") = nr;
    register u64 ra0 __asm__("a0") = a1;
    register u64 ra1 __asm__("a1") = a2;
    register u64 ra2 __asm__("a2") = a3;
    register u64 ra3 __asm__("a3") = a4;
    register u64 ra4 __asm__("a4") = a5;
    register u64 ra5 __asm__("a5") = a6;
    __asm__ volatile("ecall"
                     : "+r"(ra0)
                     : "r"(ra7), "r"(ra1), "r"(ra2), "r"(ra3), "r"(ra4), "r"(ra5)
                     : "memory");
    return (i64)ra0;
}
static inline i64 raw_sys1(u64 nr, u64 a1) { return raw_sys6(nr, a1, 0, 0, 0, 0, 0); }
static inline i64 raw_sys2(u64 nr, u64 a1, u64 a2) { return raw_sys6(nr, a1, a2, 0, 0, 0, 0); }
static inline i64 raw_sys3(u64 nr, u64 a1, u64 a2, u64 a3) { return raw_sys6(nr, a1, a2, a3, 0, 0, 0); }
#endif

static void ld_memset(void *dst, u8 val, usize n) {
    u8 *p = (u8 *)dst;
    for (usize i = 0; i < n; i++) p[i] = val;
}

static void ld_memcpy(void *dst, const void *src, usize n) {
    u8 *d = (u8 *)dst;
    const u8 *s = (const u8 *)src;
    for (usize i = 0; i < n; i++) d[i] = s[i];
}

static usize ld_strlen(const char *s) {
    usize n = 0;
    while (s && s[n]) n++;
    return n;
}

static int ld_streq(const char *a, const char *b) {
    while (*a && *b) {
        if (*a != *b) return 0;
        a++;
        b++;
    }
    return *a == *b;
}

static void ld_strlcpy(char *dst, const char *src, usize max) {
    if (!max) return;
    usize i = 0;
    while (src && src[i] && i + 1 < max) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

static const char *ld_basename(const char *p) {
    const char *base = p;
    for (const char *c = p; c && *c; c++) {
        if (*c == '/') base = c + 1;
    }
    return base;
}

static void ld_puts(const char *s) {
    raw_sys3(SYS_WRITE, 1, (u64)s, ld_strlen(s));
}

static inline void ldso_cpu_relax(void) {
#if defined(__x86_64__)
    __asm__ volatile("pause");
#elif defined(__aarch64__)
    __asm__ volatile("yield");
#elif defined(__riscv)
    __asm__ volatile(".insn i 0x0f, 0, x0, x0, 0x010");
#endif
}

static void ld_die(const char *msg) {
    ld_puts("[ld-yamos.so] FATAL: ");
    ld_puts(msg);
    ld_puts("\n");
    raw_sys1(SYS_EXIT_GROUP, 127);
    for (;;) ldso_cpu_relax();
}

static u64 align_up(u64 v, u64 a) {
    if (a <= 1) return v;
    return (v + a - 1ULL) & ~(a - 1ULL);
}

static u64 align_down(u64 v, u64 a) {
    return v & ~(a - 1ULL);
}

static void *ld_mmap_anon_eager(usize size) {
    /* MAP_PRIVATE without MAP_ANONYMOUS allocates zeroed RWX pages eagerly in YamOS VMM. */
    i64 p = raw_sys6(SYS_MMAP, 0, (u64)size, PROT_READ | PROT_WRITE, MAP_PRIVATE, (u64)-1, 0);
    if (p == -1 || p == 0) return NULL;
    return (void *)(uintptr_t)p;
}

/* ---- Dynamic module table & TLS/DTV layout ---- */
#define LDSO_MAX_OBJS   32
#define LDSO_MAX_PHDRS  16
#define LDSO_MAX_DEPS   16
#define LDSO_DTV_SLOTS  128  /* Slots 1..127 for module TLS pointers, 128..255 for tls_gen */
#if defined(__x86_64__)
#define LDSO_TCB_RESERVE 2048ULL
#else
/* Variant I ABI (AArch64 / RISC-V 64): TCB header is exactly 16 bytes (dtv + pad). */
#define LDSO_TCB_RESERVE 16ULL
#endif

typedef struct so_obj {
    int                 in_use;
    int                 startup_pinned;
    u64                 modid;          /* 1..127 */
    u64                 tls_gen;
    char                name[128];
    char                soname[128];
    u64                 bias;
    u64                 map_base;
    usize               map_size;
    elf64_phdr_t        phdrs[LDSO_MAX_PHDRS];
    u16                 phnum;
    const elf64_dyn_t  *dyn;
    const char         *strtab;
    usize               strsz;
    const elf64_sym_t  *symtab;
    const u32          *hash;
    const u32          *gnu_hash;
    const elf64_rela_t *rela;
    usize               relasz;
    usize               relaent;
    const elf64_rela_t *jmprel;
    usize               pltrelsz;
    void              (*init_fn)(void);
    void              (*fini_fn)(void);
    void             (**init_array)(void);
    usize               init_arraysz;
    void             (**fini_array)(void);
    usize               fini_arraysz;
    int                 init_done;
    int                 fini_done;
    int                 reloc_done;
    int                 refcount;
    int                 global;
    struct so_obj      *deps[LDSO_MAX_DEPS];
    int                 dep_count;
    u64                 tls_initimage;
    usize               tls_filesz;
    usize               tls_memsz;
    usize               tls_align;
    i64                 tls_offset;     /* Negative Variant II offset from FS_BASE when static */
} so_obj_t;

typedef struct {
    usize alloc_size;
    usize pad;
} dyn_tls_hdr_t;

static so_obj_t g_objs[LDSO_MAX_OBJS];
static int      g_obj_count = 0;
static usize    g_static_tls_size = 0;
static usize    g_static_tls_align = 16;
static u64      g_next_tls_gen = 1;
static volatile int g_ldso_lock = 0;
static char     g_dlerror_buf[160];
static int      g_dlerror_pending = 0;

static void ldso_lock(void) {
    while (__atomic_test_and_set(&g_ldso_lock, __ATOMIC_ACQUIRE)) {
        ldso_cpu_relax();
    }
}

static void ldso_unlock(void) {
    __atomic_clear(&g_ldso_lock, __ATOMIC_RELEASE);
}

static void set_dlerror(const char *msg) {
    ld_strlcpy(g_dlerror_buf, msg, sizeof(g_dlerror_buf));
    g_dlerror_pending = 1;
}

/* ---- ELF symbol hash functions ---- */

static u32 elf_sysv_hash(const char *name) {
    u32 h = 0, g;
    while (*name) {
        h = (h << 4) + (u8)*name++;
        g = h & 0xF0000000U;
        if (g) h ^= g >> 24;
        h &= ~g;
    }
    return h;
}

static u32 elf_gnu_hash_fn(const char *name) {
    u32 h = 5381U;
    for (const u8 *s = (const u8 *)name; *s; s++) {
        h = (h << 5) + h + *s;
    }
    return h;
}

static const elf64_sym_t *obj_lookup_local_sym(const so_obj_t *obj, const char *name) {
    if (!obj->symtab || !obj->strtab) return NULL;

    if (obj->hash) {
        u32 nbucket = obj->hash[0];
        if (nbucket > 0) {
            const u32 *buckets = obj->hash + 2;
            const u32 *chains = buckets + nbucket;
            u32 idx = buckets[elf_sysv_hash(name) % nbucket];
            while (idx != 0) {
                const elf64_sym_t *sym = &obj->symtab[idx];
                if (sym->st_shndx != SHN_UNDEF && ld_streq(obj->strtab + sym->st_name, name)) {
                    return sym;
                }
                idx = chains[idx];
            }
        }
        return NULL;
    }

    if (obj->gnu_hash) {
        u32 nbuckets  = obj->gnu_hash[0];
        u32 symoffset = obj->gnu_hash[1];
        u32 bloom_sz  = obj->gnu_hash[2];
        const u64 *bloom = (const u64 *)(obj->gnu_hash + 4);
        const u32 *buckets = (const u32 *)(bloom + bloom_sz);
        const u32 *chains = buckets + nbuckets;
        if (nbuckets == 0) return NULL;
        u32 h = elf_gnu_hash_fn(name);
        u32 idx = buckets[h % nbuckets];
        if (idx < symoffset) return NULL;
        for (;;) {
            u32 ch = chains[idx - symoffset];
            if ((ch & ~1U) == (h & ~1U)) {
                const elf64_sym_t *sym = &obj->symtab[idx];
                if (sym->st_shndx != SHN_UNDEF && ld_streq(obj->strtab + sym->st_name, name)) {
                    return sym;
                }
            }
            if (ch & 1U) break;
            idx++;
        }
    }
    return NULL;
}

typedef struct {
    const char *dli_fname;
    void       *dli_fbase;
    const char *dli_sname;
    void       *dli_saddr;
} ld_dl_info_t;

/* ---- Forward declarations of runtime exports ---- */
void *dlopen(const char *file, int mode);
int   dlclose(void *handle);
void *dlsym(void *handle, const char *name);
char *dlerror(void);
int   dladdr(const void *addr, ld_dl_info_t *info);
int   dladdr1(const void *addr, ld_dl_info_t *info, void **extra_info, int flags);
void *__tls_get_addr(tls_index_t *ti);
void *__yam_ldso_alloc_thread_tls(usize tcb_size, void **out_alloc, usize *out_alloc_sz);
void  __yam_ldso_free_thread_tls(void *alloc, usize alloc_sz);
void  __yam_ldso_run_fini(void);

static u64 ldso_builtin_export(const char *name) {
    if (ld_streq(name, "dlopen"))                       return (u64)dlopen;
    if (ld_streq(name, "dlclose"))                      return (u64)dlclose;
    if (ld_streq(name, "dlsym"))                        return (u64)dlsym;
    if (ld_streq(name, "dlerror"))                      return (u64)dlerror;
    if (ld_streq(name, "dladdr"))                       return (u64)dladdr;
    if (ld_streq(name, "dladdr1"))                      return (u64)dladdr1;
    if (ld_streq(name, "__tls_get_addr"))               return (u64)__tls_get_addr;
    if (ld_streq(name, "__yam_ldso_alloc_thread_tls"))  return (u64)__yam_ldso_alloc_thread_tls;
    if (ld_streq(name, "__yam_ldso_free_thread_tls"))   return (u64)__yam_ldso_free_thread_tls;
    if (ld_streq(name, "__yam_ldso_run_fini"))          return (u64)__yam_ldso_run_fini;
    return 0;
}

static int resolve_symbol_global(const char *name, const so_obj_t *skip_obj,
                                 const so_obj_t *extra_scope,
                                 const elf64_sym_t **out_sym,
                                 const so_obj_t **out_obj,
                                 u64 *out_addr) {
    if (!skip_obj) {
        u64 builtin = ldso_builtin_export(name);
        if (builtin) {
            *out_sym = NULL;
            *out_obj = NULL;
            *out_addr = builtin;
            return 1;
        }
    }

    const elf64_sym_t *weak_sym = NULL;
    const so_obj_t    *weak_obj = NULL;

    for (int i = 0; i < LDSO_MAX_OBJS; i++) {
        const so_obj_t *o = &g_objs[i];
        if (!o->in_use) continue;
        if (o == skip_obj) continue;
        if (!o->global && o != extra_scope) continue;
        const elf64_sym_t *s = obj_lookup_local_sym(o, name);
        if (!s) continue;
        if (ELF64_ST_BIND(s->st_info) == STB_WEAK) {
            if (!weak_sym) {
                weak_sym = s;
                weak_obj = o;
            }
            continue;
        }
        *out_sym = s;
        *out_obj = o;
        *out_addr = o->bias + s->st_value;
        return 1;
    }

    if (extra_scope && extra_scope != skip_obj) {
        for (int d = 0; d < extra_scope->dep_count; d++) {
            const so_obj_t *o = extra_scope->deps[d];
            if (!o || !o->in_use || o == skip_obj || o->global) continue;
            const elf64_sym_t *s = obj_lookup_local_sym(o, name);
            if (!s) continue;
            if (ELF64_ST_BIND(s->st_info) == STB_WEAK) {
                if (!weak_sym) {
                    weak_sym = s;
                    weak_obj = o;
                }
                continue;
            }
            *out_sym = s;
            *out_obj = o;
            *out_addr = o->bias + s->st_value;
            return 1;
        }
    }

    if (weak_sym) {
        *out_sym = weak_sym;
        *out_obj = weak_obj;
        *out_addr = weak_obj->bias + weak_sym->st_value;
        return 1;
    }
    return 0;
}

/* ---- Dynamic metadata parser ---- */

static void obj_parse_dynamic(so_obj_t *obj, const elf64_dyn_t *dyn) {
    obj->dyn = dyn;
    obj->relaent = sizeof(elf64_rela_t);
    u64 soname_off = (u64)-1;

    for (const elf64_dyn_t *d = dyn; d && d->d_tag != DT_NULL; d++) {
        switch (d->d_tag) {
        case DT_STRTAB:       obj->strtab = (const char *)(obj->bias + d->d_un); break;
        case DT_STRSZ:        obj->strsz = (usize)d->d_un; break;
        case DT_SYMTAB:       obj->symtab = (const elf64_sym_t *)(obj->bias + d->d_un); break;
        case DT_HASH:         obj->hash = (const u32 *)(obj->bias + d->d_un); break;
        case DT_GNU_HASH:     obj->gnu_hash = (const u32 *)(obj->bias + d->d_un); break;
        case DT_RELA:         obj->rela = (const elf64_rela_t *)(obj->bias + d->d_un); break;
        case DT_RELASZ:       obj->relasz = (usize)d->d_un; break;
        case DT_RELAENT:      if (d->d_un) obj->relaent = (usize)d->d_un; break;
        case DT_JMPREL:       obj->jmprel = (const elf64_rela_t *)(obj->bias + d->d_un); break;
        case DT_PLTRELSZ:     obj->pltrelsz = (usize)d->d_un; break;
        case DT_INIT:         if (d->d_un) obj->init_fn = (void (*)(void))(obj->bias + d->d_un); break;
        case DT_FINI:         if (d->d_un) obj->fini_fn = (void (*)(void))(obj->bias + d->d_un); break;
        case DT_INIT_ARRAY:   if (d->d_un) obj->init_array = (void (**)(void))(obj->bias + d->d_un); break;
        case DT_INIT_ARRAYSZ: obj->init_arraysz = (usize)d->d_un; break;
        case DT_FINI_ARRAY:   if (d->d_un) obj->fini_array = (void (**)(void))(obj->bias + d->d_un); break;
        case DT_FINI_ARRAYSZ: obj->fini_arraysz = (usize)d->d_un; break;
        case DT_SONAME:       soname_off = d->d_un; break;
        default: break;
        }
    }
    if (obj->strtab && soname_off != (u64)-1) {
        ld_strlcpy(obj->soname, obj->strtab + soname_off, sizeof(obj->soname));
    }
}

static so_obj_t *find_loaded_obj(const char *path) {
    const char *b = ld_basename(path);
    for (int i = 0; i < LDSO_MAX_OBJS; i++) {
        if (!g_objs[i].in_use) continue;
        if (ld_streq(g_objs[i].name, path) || ld_streq(ld_basename(g_objs[i].name), b)) {
            return &g_objs[i];
        }
        if (g_objs[i].soname[0] && ld_streq(g_objs[i].soname, b)) {
            return &g_objs[i];
        }
    }
    return NULL;
}

static int open_so_file(const char *req, char *resolved_out, usize max_out) {
    char cand[256];
    if (req[0] == '/') {
        i64 fd = raw_sys3(SYS_OPEN, (u64)req, 0, 0);
        if (fd >= 0) {
            ld_strlcpy(resolved_out, req, max_out);
            return (int)fd;
        }
        return -1;
    }

    const char *prefixes[3] = { "/lib/", "/usr/lib/", "" };
    for (int p = 0; p < 3; p++) {
        usize pl = ld_strlen(prefixes[p]);
        usize rl = ld_strlen(req);
        if (pl + rl + 1 >= sizeof(cand)) continue;
        ld_memcpy(cand, prefixes[p], pl);
        ld_memcpy(cand + pl, req, rl + 1);
        i64 fd = raw_sys3(SYS_OPEN, (u64)cand, 0, 0);
        if (fd >= 0) {
            ld_strlcpy(resolved_out, cand, max_out);
            return (int)fd;
        }
    }
    return -1;
}

static so_obj_t *alloc_so_slot(void) {
    for (int i = 0; i < LDSO_MAX_OBJS; i++) {
        if (!g_objs[i].in_use) {
            ld_memset(&g_objs[i], 0, sizeof(so_obj_t));
            g_objs[i].in_use = 1;
            g_objs[i].modid = (u64)(i + 1);
            g_objs[i].tls_gen = __atomic_fetch_add(&g_next_tls_gen, 1, __ATOMIC_RELAXED);
            if (i >= g_obj_count) g_obj_count = i + 1;
            return &g_objs[i];
        }
    }
    return NULL;
}

static int read_exact_at(int fd, u64 off, void *buf, usize len) {
    if (raw_sys3(SYS_LSEEK, (u64)fd, off, SEEK_SET) < 0) return -1;
    u8 *p = (u8 *)buf;
    usize rem = len;
    while (rem > 0) {
        i64 r = raw_sys3(SYS_READ, (u64)fd, (u64)p, rem);
        if (r <= 0) return -1;
        p += (usize)r;
        rem -= (usize)r;
    }
    return 0;
}

static so_obj_t *map_so_object(const char *path, int global, int startup_pinned) {
    so_obj_t *existing = find_loaded_obj(path);
    if (existing) {
        existing->refcount++;
        if (global) existing->global = 1;
        return existing;
    }

    char resolved[128];
    int fd = open_so_file(path, resolved, sizeof(resolved));
    if (fd < 0) {
        set_dlerror("cannot open shared object file");
        return NULL;
    }

    elf64_ehdr_t eh;
    if (read_exact_at(fd, 0, &eh, sizeof(eh)) < 0 || eh.e_magic != ELF_MAGIC ||
        eh.e_class != 2 || eh.e_machine != LDSO_EM_MACHINE || eh.e_type != ET_DYN ||
        eh.e_phnum == 0 || eh.e_phnum > LDSO_MAX_PHDRS ||
        eh.e_phentsize != sizeof(elf64_phdr_t)) {
        raw_sys1(SYS_CLOSE, (u64)fd);
        set_dlerror("invalid ELF64 shared object");
        return NULL;
    }

    elf64_phdr_t phs[LDSO_MAX_PHDRS];
    if (read_exact_at(fd, eh.e_phoff, phs, (usize)eh.e_phnum * sizeof(elf64_phdr_t)) < 0) {
        raw_sys1(SYS_CLOSE, (u64)fd);
        set_dlerror("failed to read program headers");
        return NULL;
    }

    u64 min_va = (u64)-1;
    u64 max_va = 0;
    for (u16 i = 0; i < eh.e_phnum; i++) {
        if (phs[i].p_type != PT_LOAD) continue;
        u64 lo = align_down(phs[i].p_vaddr, PAGE_SIZE);
        u64 hi = align_up(phs[i].p_vaddr + phs[i].p_memsz, PAGE_SIZE);
        if (lo < min_va) min_va = lo;
        if (hi > max_va) max_va = hi;
    }
    if (min_va >= max_va) {
        raw_sys1(SYS_CLOSE, (u64)fd);
        set_dlerror("no PT_LOAD segments in shared object");
        return NULL;
    }

    usize map_span = (usize)(max_va - min_va);
    i64 mapped = raw_sys6(SYS_MMAP, 0, (u64)map_span,
                          PROT_READ | PROT_WRITE, MAP_PRIVATE, (u64)-1, 0);
    if (mapped == -1 || mapped == 0) {
        raw_sys1(SYS_CLOSE, (u64)fd);
        set_dlerror("mmap failed mapping shared object");
        return NULL;
    }

    u64 bias = (u64)mapped - min_va;
    for (u16 i = 0; i < eh.e_phnum; i++) {
        if (phs[i].p_type != PT_LOAD) continue;
        if (phs[i].p_filesz > 0) {
            if (read_exact_at(fd, phs[i].p_offset,
                              (void *)(bias + phs[i].p_vaddr),
                              (usize)phs[i].p_filesz) < 0) {
                raw_sys2(SYS_MUNMAP, (u64)mapped, (u64)map_span);
                raw_sys1(SYS_CLOSE, (u64)fd);
                set_dlerror("failed reading PT_LOAD segment");
                return NULL;
            }
        }
    }
    raw_sys1(SYS_CLOSE, (u64)fd);

    so_obj_t *obj = alloc_so_slot();
    if (!obj) {
        raw_sys2(SYS_MUNMAP, (u64)mapped, (u64)map_span);
        set_dlerror("maximum shared object limit exceeded");
        return NULL;
    }

    ld_strlcpy(obj->name, resolved, sizeof(obj->name));
    obj->bias = bias;
    obj->map_base = (u64)mapped;
    obj->map_size = map_span;
    obj->phnum = eh.e_phnum;
    obj->refcount = 1;
    obj->global = global;
    obj->startup_pinned = startup_pinned;
    ld_memcpy(obj->phdrs, phs, (usize)eh.e_phnum * sizeof(elf64_phdr_t));

    const elf64_dyn_t *dyn = NULL;
    for (u16 i = 0; i < eh.e_phnum; i++) {
        if (phs[i].p_type == PT_DYNAMIC) {
            dyn = (const elf64_dyn_t *)(bias + phs[i].p_vaddr);
        } else if (phs[i].p_type == PT_TLS && phs[i].p_memsz > 0) {
            obj->tls_initimage = bias + phs[i].p_vaddr;
            obj->tls_filesz = (usize)phs[i].p_filesz;
            obj->tls_memsz = (usize)phs[i].p_memsz;
            obj->tls_align = (phs[i].p_align > 16) ? (usize)phs[i].p_align : 16;
        }
    }
    if (dyn) obj_parse_dynamic(obj, dyn);

    return obj;
}

static int load_needed_recursive(so_obj_t *parent, int global, int startup_pinned) {
    if (!parent->dyn || !parent->strtab) return 0;
    for (const elf64_dyn_t *d = parent->dyn; d->d_tag != DT_NULL; d++) {
        if (d->d_tag != DT_NEEDED) continue;
        const char *need = parent->strtab + d->d_un;
        so_obj_t *child = map_so_object(need, global, startup_pinned);
        if (!child) return -1;
        if (parent->dep_count < LDSO_MAX_DEPS) {
            parent->deps[parent->dep_count++] = child;
        }
        if (child->refcount == 1) {
            if (load_needed_recursive(child, global, startup_pinned) < 0) return -1;
        }
    }
    return 0;
}

static int apply_rela_table(so_obj_t *obj, const elf64_rela_t *tbl, usize bytes) {
    if (!tbl || bytes == 0) return 0;
    usize ent = obj->relaent ? obj->relaent : sizeof(elf64_rela_t);
    for (usize off = 0; off + sizeof(elf64_rela_t) <= bytes; off += ent) {
        const elf64_rela_t *r = (const elf64_rela_t *)((const u8 *)tbl + off);
        u32 type = ELF64_R_TYPE(r->r_info);
        u32 sym_idx = ELF64_R_SYM(r->r_info);
        u64 loc = obj->bias + r->r_offset;

        if (type == R_LDSO_NONE) continue;
        if (type == R_LDSO_RELATIVE) {
            *(u64 *)loc = obj->bias + (u64)r->r_addend;
            continue;
        }

        const elf64_sym_t *rsym = (sym_idx && obj->symtab) ? &obj->symtab[sym_idx] : NULL;
        const char *sname = (rsym && obj->strtab) ? (obj->strtab + rsym->st_name) : "";

        const elf64_sym_t *def_sym = NULL;
        const so_obj_t    *def_obj = obj;
        u64 sym_addr = 0;

        if (sym_idx != 0) {
            if (rsym && ELF64_ST_BIND(rsym->st_info) == STB_LOCAL && rsym->st_shndx != SHN_UNDEF) {
                def_sym = rsym;
                def_obj = obj;
                sym_addr = obj->bias + rsym->st_value;
            } else {
                const so_obj_t *skip = (type == R_LDSO_COPY) ? obj : NULL;
                if (!resolve_symbol_global(sname, skip, obj, &def_sym, &def_obj, &sym_addr)) {
                    if (rsym && ELF64_ST_BIND(rsym->st_info) == STB_WEAK) {
                        sym_addr = 0;
                        def_sym = NULL;
                        def_obj = obj;
                    } else {
                        set_dlerror("undefined dynamic symbol");
                        return -1;
                    }
                }
            }
        }

        if (type == R_LDSO_ABS64) {
            *(u64 *)loc = sym_addr + (u64)r->r_addend;
        } else if (type == R_LDSO_GLOB_DAT || type == R_LDSO_JUMP_SLOT) {
            *(u64 *)loc = sym_addr;
        } else if (type == R_LDSO_COPY) {
            if (def_sym && sym_addr && def_sym->st_size > 0) {
                ld_memcpy((void *)loc, (const void *)sym_addr, (usize)def_sym->st_size);
            }
        } else if (type == R_LDSO_TPOFF64) {
            *(i64 *)loc = (def_obj ? def_obj->tls_offset : 0) +
                          (i64)(def_sym ? def_sym->st_value : 0) + r->r_addend;
        } else if (type == R_LDSO_DTPMOD64) {
            *(u64 *)loc = def_obj ? def_obj->modid : obj->modid;
        } else if (type == R_LDSO_DTPOFF64) {
            *(u64 *)loc = (def_sym ? def_sym->st_value : 0) + (u64)r->r_addend;
        } else {
            set_dlerror("unsupported ELF relocation type");
            return -1;
        }
    }
    return 0;
}

static void obj_protect_segments(const so_obj_t *obj) {
    if (!obj->map_base) return;
    for (u16 i = 0; i < obj->phnum; i++) {
        if (obj->phdrs[i].p_type != PT_LOAD) continue;
        u64 start = align_down(obj->bias + obj->phdrs[i].p_vaddr, PAGE_SIZE);
        u64 end = align_up(obj->bias + obj->phdrs[i].p_vaddr + obj->phdrs[i].p_memsz, PAGE_SIZE);
        if (end <= start) continue;
        u32 prot = 0;
        if (obj->phdrs[i].p_flags & PF_R) prot |= PROT_READ;
        if (obj->phdrs[i].p_flags & PF_W) prot |= PROT_WRITE;
        if (obj->phdrs[i].p_flags & PF_X) prot |= PROT_EXEC;
        raw_sys3(SYS_MPROTECT, start, end - start, prot);
    }
}

static int relocate_object(so_obj_t *obj) {
    if (obj->reloc_done) return 0;
    if (apply_rela_table(obj, obj->rela, obj->relasz) < 0) return -1;
    if (apply_rela_table(obj, obj->jmprel, obj->pltrelsz) < 0) return -1;
    obj_protect_segments(obj);
    obj->reloc_done = 1;
    return 0;
}

static void run_obj_init(so_obj_t *obj) {
    if (!obj || obj->init_done) return;
    obj->init_done = 1;
    for (int d = 0; d < obj->dep_count; d++) {
        run_obj_init(obj->deps[d]);
    }
    if (obj->init_fn) obj->init_fn();
    if (obj->init_array && obj->init_arraysz >= sizeof(void *)) {
        usize n = obj->init_arraysz / sizeof(void (*)(void));
        for (usize i = 0; i < n; i++) {
            if (obj->init_array[i]) obj->init_array[i]();
        }
    }
}

static void run_obj_fini(so_obj_t *obj) {
    if (!obj || obj->fini_done) return;
    obj->fini_done = 1;
    if (obj->fini_array && obj->fini_arraysz >= sizeof(void *)) {
        usize n = obj->fini_arraysz / sizeof(void (*)(void));
        for (usize i = n; i > 0; i--) {
            if (obj->fini_array[i - 1]) obj->fini_array[i - 1]();
        }
    }
    if (obj->fini_fn) obj->fini_fn();
}

/* ---- TLS + DTV management (Variant II on x86_64, Variant I on AArch64/RISC-V) ---- */

static void init_thread_tls_region(u8 *mem, usize static_sz, usize tcb_sz,
                                   void **out_tcb, void ***out_dtv) {
#if defined(__x86_64__)
    u8 *tcb = mem + static_sz;
    void **dtv = (void **)(tcb + tcb_sz);
    dtv[0] = (void *)(uintptr_t)LDSO_DTV_SLOTS;

    for (int i = 0; i < g_obj_count; i++) {
        so_obj_t *o = &g_objs[i];
        if (!o->in_use || o->tls_offset >= 0 || o->tls_memsz == 0) continue;
        u8 *block = tcb + o->tls_offset;
        if (o->tls_filesz > 0 && o->tls_initimage) {
            ld_memcpy(block, (const void *)o->tls_initimage, o->tls_filesz);
        }
        dtv[o->modid] = block;
        dtv[LDSO_DTV_SLOTS + o->modid] = (void *)o->tls_gen;
    }

    *(u64 *)(tcb + 0) = (u64)tcb;
    *(u64 *)(tcb + 8) = (u64)dtv;
    *out_tcb = tcb;
    *out_dtv = dtv;
#else
    /* Variant I: TCB sits immediately before positive-offset static TLS blocks.
     * On AArch64: TPIDR_EL0 = tcb (blocks at tcb + 16 + ...).
     * On RISC-V 64: tp = tcb + tcb_sz (blocks at tp + 0 + ..., DTV at tp - tcb_sz). */
    u8 *tcb = mem;
    u8 *tls_base = mem + tcb_sz;
    void **dtv = (void **)(tls_base + static_sz);
    dtv[0] = (void *)(uintptr_t)LDSO_DTV_SLOTS;

    for (int i = 0; i < g_obj_count; i++) {
        so_obj_t *o = &g_objs[i];
        if (!o->in_use || o->tls_memsz == 0) continue;
#if defined(__riscv)
        if (o->tls_offset < 0) continue;
        u8 *block = tls_base + o->tls_offset;
#else
        if (o->tls_offset <= 0) continue;
        u8 *block = tcb + o->tls_offset;
#endif
        if (o->tls_filesz > 0 && o->tls_initimage) {
            ld_memcpy(block, (const void *)o->tls_initimage, o->tls_filesz);
        }
        dtv[o->modid] = block;
        dtv[LDSO_DTV_SLOTS + o->modid] = (void *)o->tls_gen;
    }

    *(u64 *)(tcb + 0) = (u64)dtv;
    *(u64 *)(tcb + 8) = (u64)0;
#if defined(__riscv)
    *out_tcb = tls_base;
#else
    *out_tcb = tcb;
#endif
    *out_dtv = dtv;
#endif
}

void *__yam_ldso_alloc_thread_tls(usize tcb_size, void **out_alloc, usize *out_alloc_sz) {
    if (tcb_size < 16) tcb_size = 16;
    usize static_sz = (usize)align_up(g_static_tls_size, g_static_tls_align);
    usize dtv_bytes = (size_t)(LDSO_DTV_SLOTS * 2) * sizeof(void *);
    usize total = (usize)align_up(static_sz + tcb_size + dtv_bytes, PAGE_SIZE);
    u8 *mem = (u8 *)ld_mmap_anon_eager(total);
    if (!mem) return NULL;

    void *tcb = NULL;
    void **dtv = NULL;
    init_thread_tls_region(mem, static_sz, tcb_size, &tcb, &dtv);
    if (out_alloc) *out_alloc = mem;
    if (out_alloc_sz) *out_alloc_sz = total;
    return tcb;
}

void __yam_ldso_free_thread_tls(void *alloc, usize alloc_sz) {
    if (!alloc || !alloc_sz) return;
    u64 lo = (u64)alloc;
    u64 hi = lo + alloc_sz;
#if defined(__x86_64__)
    usize static_sz = (usize)align_up(g_static_tls_size, g_static_tls_align);
    u8 *tcb = (u8 *)alloc + static_sz;
    void **dtv = *(void ***)(tcb + 8);
#else
    u8 *tcb = (u8 *)alloc;
    void **dtv = *(void ***)(tcb + 0);
#endif
    if (dtv) {
        for (usize m = 1; m < LDSO_DTV_SLOTS; m++) {
            u64 p = (u64)dtv[m];
            if (p && (p < lo || p >= hi)) {
                dyn_tls_hdr_t *hdr = (dyn_tls_hdr_t *)(p - sizeof(dyn_tls_hdr_t));
                raw_sys2(SYS_MUNMAP, (u64)hdr, (u64)hdr->alloc_size);
            }
        }
    }
    raw_sys2(SYS_MUNMAP, lo, (u64)alloc_sz);
}

void *__tls_get_addr(tls_index_t *ti) {
#if defined(__x86_64__)
    u8 *tcb;
    __asm__ volatile("movq %%fs:0, %0" : "=r"(tcb));
    void **dtv = *(void ***)(tcb + 8);
#elif defined(__aarch64__)
    u8 *tcb;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(tcb));
    void **dtv = *(void ***)(tcb + 0);
#elif defined(__riscv)
    u8 *tp;
    __asm__ volatile("mv %0, tp" : "=r"(tp));
    void **dtv = *(void ***)(tp - 16);
#endif
    u64 modid = ti->ti_module;
    if (modid == 0 || modid >= LDSO_DTV_SLOTS) return NULL;

    ldso_lock();
    so_obj_t *obj = &g_objs[modid - 1];
    if (!obj->in_use) {
        ldso_unlock();
        return NULL;
    }
    void *cur = dtv[modid];
    u64 cur_gen = (u64)dtv[LDSO_DTV_SLOTS + modid];
    if (cur && cur_gen == obj->tls_gen) {
        ldso_unlock();
        return (u8 *)cur + ti->ti_offset;
    }

    /* Release stale non-static dynamic TLS block if module was reloaded in slot. */
    if (cur && obj->tls_offset == 0) {
        dyn_tls_hdr_t *old_hdr = (dyn_tls_hdr_t *)((u8 *)cur - sizeof(dyn_tls_hdr_t));
        raw_sys2(SYS_MUNMAP, (u64)old_hdr, (u64)old_hdr->alloc_size);
        dtv[modid] = NULL;
    }

    usize memsz = obj->tls_memsz ? obj->tls_memsz : 16;
    usize map_sz = (usize)align_up(sizeof(dyn_tls_hdr_t) + memsz, PAGE_SIZE);
    u8 *blk = (u8 *)ld_mmap_anon_eager(map_sz);
    if (!blk) {
        ldso_unlock();
        return NULL;
    }
    dyn_tls_hdr_t *hdr = (dyn_tls_hdr_t *)blk;
    hdr->alloc_size = map_sz;
    u8 *payload = blk + sizeof(dyn_tls_hdr_t);
    if (obj->tls_filesz > 0 && obj->tls_initimage) {
        ld_memcpy(payload, (const void *)obj->tls_initimage, obj->tls_filesz);
    }
    dtv[modid] = payload;
    dtv[LDSO_DTV_SLOTS + modid] = (void *)obj->tls_gen;
    ldso_unlock();
    return payload + ti->ti_offset;
}

void __yam_ldso_run_fini(void) {
    for (int i = 0; i < g_obj_count; i++) {
        if (g_objs[i].in_use && !g_objs[i].fini_done) {
            run_obj_fini(&g_objs[i]);
        }
    }
}

/* ---- Runtime dlopen / dlsym / dlclose / dlerror ---- */

void *dlopen(const char *file, int mode) {
    ldso_lock();
    if (!file) {
        g_objs[0].refcount++;
        ldso_unlock();
        return &g_objs[0];
    }

    int is_global = (mode & RTLD_GLOBAL) ? 1 : 0;
    so_obj_t *existing = find_loaded_obj(file);
    if (existing) {
        existing->refcount++;
        if (is_global) existing->global = 1;
        ldso_unlock();
        return existing;
    }

    so_obj_t *root = map_so_object(file, is_global, 0);
    if (!root) {
        ldso_unlock();
        return NULL;
    }
    if (load_needed_recursive(root, is_global, 0) < 0) {
        ldso_unlock();
        return NULL;
    }

    /* Relocate newly opened objects in reverse index order (deps before root). */
    for (int i = g_obj_count - 1; i >= 0; i--) {
        if (g_objs[i].in_use && !g_objs[i].reloc_done) {
            if (relocate_object(&g_objs[i]) < 0) {
                ldso_unlock();
                return NULL;
            }
        }
    }

    run_obj_init(root);
    ldso_unlock();
    return root;
}

void *dlsym(void *handle, const char *name) {
    if (!name) {
        set_dlerror("dlsym called with NULL symbol name");
        return NULL;
    }
    ldso_lock();
    if (handle == RTLD_DEFAULT) {
        const elf64_sym_t *sym = NULL;
        const so_obj_t *obj = NULL;
        u64 addr = 0;
        if (resolve_symbol_global(name, NULL, NULL, &sym, &obj, &addr)) {
            ldso_unlock();
            return (void *)addr;
        }
        set_dlerror("symbol not found in global scope");
        ldso_unlock();
        return NULL;
    }

    so_obj_t *obj = (so_obj_t *)handle;
    if (!obj->in_use) {
        set_dlerror("invalid closed dlopen handle");
        ldso_unlock();
        return NULL;
    }
    const elf64_sym_t *s = obj_lookup_local_sym(obj, name);
    if (s) {
        void *addr = (void *)(obj->bias + s->st_value);
        ldso_unlock();
        return addr;
    }
    for (int d = 0; d < obj->dep_count; d++) {
        so_obj_t *dep = obj->deps[d];
        if (!dep || !dep->in_use) continue;
        s = obj_lookup_local_sym(dep, name);
        if (s) {
            void *addr = (void *)(dep->bias + s->st_value);
            ldso_unlock();
            return addr;
        }
    }
    set_dlerror("symbol not found in handle");
    ldso_unlock();
    return NULL;
}

int dlclose(void *handle) {
    if (!handle) {
        set_dlerror("dlclose(NULL)");
        return -1;
    }
    ldso_lock();
    so_obj_t *obj = (so_obj_t *)handle;
    if (!obj->in_use) {
        ldso_unlock();
        return -1;
    }
    if (obj->refcount > 0) obj->refcount--;
    if (obj->refcount == 0 && !obj->startup_pinned && obj->map_base) {
        run_obj_fini(obj);
        raw_sys2(SYS_MUNMAP, obj->map_base, (u64)obj->map_size);
        obj->in_use = 0;
    }
    ldso_unlock();
    return 0;
}

char *dlerror(void) {
    if (!g_dlerror_pending) return NULL;
    g_dlerror_pending = 0;
    return g_dlerror_buf;
}

static int ldso_obj_contains(const so_obj_t *obj, u64 pc, u64 *fbase_out) {
    u64 min_va = (u64)-1;
    int hit = 0;
    for (u16 i = 0; i < obj->phnum; i++) {
        const elf64_phdr_t *ph = &obj->phdrs[i];
        if (ph->p_type != PT_LOAD) continue;
        if (ph->p_vaddr < min_va) min_va = ph->p_vaddr;
        u64 lo = obj->bias + ph->p_vaddr;
        u64 hi = lo + ph->p_memsz;
        if (pc >= lo && pc < hi) hit = 1;
    }
    if (hit && fbase_out) {
        *fbase_out = (min_va == (u64)-1) ? obj->map_base : (obj->bias + min_va);
    }
    return hit;
}

static u32 ldso_obj_sym_count(const so_obj_t *obj) {
    if (obj->hash && obj->hash[1] > 0) return obj->hash[1];
    if (obj->gnu_hash && obj->gnu_hash[0] > 0) {
        u32 nbuckets  = obj->gnu_hash[0];
        u32 symoffset = obj->gnu_hash[1];
        u32 bloom_sz  = obj->gnu_hash[2];
        const u64 *bloom   = (const u64 *)(obj->gnu_hash + 4);
        const u32 *buckets = (const u32 *)(bloom + bloom_sz);
        const u32 *chains  = buckets + nbuckets;
        u32 max_idx = 0;
        for (u32 b = 0; b < nbuckets; b++) {
            if (buckets[b] > max_idx) max_idx = buckets[b];
        }
        if (max_idx < symoffset) return symoffset;
        u32 idx = max_idx;
        while ((chains[idx - symoffset] & 1U) == 0U) idx++;
        return idx + 1U;
    }
    return 0;
}

int dladdr1(const void *addr, ld_dl_info_t *info, void **extra_info, int flags) {
    (void)flags;
    if (extra_info) *extra_info = NULL;
    if (!addr || !info) return 0;

    u64 pc = (u64)(uintptr_t)addr;
    ldso_lock();
    const so_obj_t *match_obj = NULL;
    u64 match_fbase = 0;
    for (int i = 0; i < LDSO_MAX_OBJS; i++) {
        if (!g_objs[i].in_use) continue;
        if (ldso_obj_contains(&g_objs[i], pc, &match_fbase)) {
            match_obj = &g_objs[i];
            break;
        }
    }
    if (!match_obj) {
        ldso_unlock();
        return 0;
    }

    const elf64_sym_t *best_sym = NULL;
    u64 best_saddr = 0;
    u32 nsyms = ldso_obj_sym_count(match_obj);
    if (match_obj->symtab && match_obj->strtab && nsyms > 1) {
        for (u32 s = 1; s < nsyms; s++) {
            const elf64_sym_t *sym = &match_obj->symtab[s];
            if (sym->st_shndx == SHN_UNDEF || sym->st_value == 0) continue;
            u64 saddr = match_obj->bias + sym->st_value;
            if (saddr <= pc && saddr >= best_saddr) {
                best_saddr = saddr;
                best_sym = sym;
            }
        }
    }

    info->dli_fname = match_obj->name;
    info->dli_fbase = (void *)(uintptr_t)match_fbase;
    if (best_sym && (!match_obj->strsz || best_sym->st_name < match_obj->strsz)) {
        info->dli_sname = match_obj->strtab + best_sym->st_name;
        info->dli_saddr = (void *)(uintptr_t)best_saddr;
    } else {
        info->dli_sname = NULL;
        info->dli_saddr = NULL;
    }
    if (extra_info && flags == 2 /* RTLD_DL_SYMENT */) {
        *extra_info = (void *)(uintptr_t)best_sym;
    }
    ldso_unlock();
    return 1;
}

int dladdr(const void *addr, ld_dl_info_t *info) {
    return dladdr1(addr, info, NULL, 0);
}

/* ---- Dynamic linker entry called from _dl_start_asm ---- */

u64 _dl_start(u64 *sp) {
    u64 argc = sp[0];
    u64 *p = sp + 1 + argc + 1;
    while (*p != 0) p++;
    p++; /* Now pointing at auxv */

    u64 at_phdr = 0, at_phnum = 0, at_base = 0, at_entry = 0;
    for (; p[0] != AT_NULL; p += 2) {
        if (p[0] == AT_PHDR)  at_phdr = p[1];
        else if (p[0] == AT_PHNUM) at_phnum = p[1];
        else if (p[0] == AT_BASE)  at_base = p[1];
        else if (p[0] == AT_ENTRY) at_entry = p[1];
    }

    /* Self-relocate ld-yamos.so R_X86_64_RELATIVE entries using locals only. */
    if (at_base) {
        const elf64_ehdr_t *leh = (const elf64_ehdr_t *)at_base;
        const elf64_phdr_t *lphs = (const elf64_phdr_t *)(at_base + leh->e_phoff);
        u64 l_min_va = (u64)-1;
        const elf64_phdr_t *ldyn_ph = NULL;
        for (u16 i = 0; i < leh->e_phnum; i++) {
            if (lphs[i].p_type == PT_LOAD && lphs[i].p_vaddr < l_min_va) {
                l_min_va = lphs[i].p_vaddr;
            } else if (lphs[i].p_type == PT_DYNAMIC) {
                ldyn_ph = &lphs[i];
            }
        }
        u64 lbias = at_base - ((l_min_va == (u64)-1) ? 0 : l_min_va);
        if (ldyn_ph) {
            const elf64_dyn_t *ldyn = (const elf64_dyn_t *)(lbias + ldyn_ph->p_vaddr);
            const elf64_rela_t *lrela = NULL;
            usize lrelasz = 0;
            usize lrelaent = sizeof(elf64_rela_t);
            for (const elf64_dyn_t *d = ldyn; d->d_tag != DT_NULL; d++) {
                if (d->d_tag == DT_RELA) lrela = (const elf64_rela_t *)(lbias + d->d_un);
                else if (d->d_tag == DT_RELASZ) lrelasz = (usize)d->d_un;
                else if (d->d_tag == DT_RELAENT && d->d_un) lrelaent = (usize)d->d_un;
            }
            if (lrela) {
                for (usize off = 0; off + sizeof(elf64_rela_t) <= lrelasz; off += lrelaent) {
                    const elf64_rela_t *r = (const elf64_rela_t *)((const u8 *)lrela + off);
                    if (ELF64_R_TYPE(r->r_info) == R_LDSO_RELATIVE) {
                        *(u64 *)(lbias + r->r_offset) = lbias + (u64)r->r_addend;
                    }
                }
            }
        }
    }

    if (!at_phdr || !at_phnum || !at_entry) {
        ld_die("missing required auxiliary vector entries");
    }

    /* Register main executable as g_objs[0]. */
    so_obj_t *main_obj = alloc_so_slot();
    ld_strlcpy(main_obj->name, argc > 0 ? (const char *)sp[1] : "<main>", sizeof(main_obj->name));
    main_obj->refcount = 1;
    main_obj->global = 1;
    main_obj->startup_pinned = 1;
    main_obj->phnum = (u16)(at_phnum > LDSO_MAX_PHDRS ? LDSO_MAX_PHDRS : at_phnum);

    const elf64_phdr_t *mphs = (const elf64_phdr_t *)at_phdr;
    ld_memcpy(main_obj->phdrs, mphs, (usize)main_obj->phnum * sizeof(elf64_phdr_t));

    u64 main_bias = 0;
    for (u16 i = 0; i < main_obj->phnum; i++) {
        if (mphs[i].p_type == PT_PHDR) {
            main_bias = at_phdr - mphs[i].p_vaddr;
            break;
        }
    }
    main_obj->bias = main_bias;

    const elf64_dyn_t *main_dyn = NULL;
    for (u16 i = 0; i < main_obj->phnum; i++) {
        if (mphs[i].p_type == PT_DYNAMIC) {
            main_dyn = (const elf64_dyn_t *)(main_bias + mphs[i].p_vaddr);
        } else if (mphs[i].p_type == PT_TLS && mphs[i].p_memsz > 0) {
            main_obj->tls_initimage = main_bias + mphs[i].p_vaddr;
            main_obj->tls_filesz = (usize)mphs[i].p_filesz;
            main_obj->tls_memsz = (usize)mphs[i].p_memsz;
            main_obj->tls_align = (mphs[i].p_align > 16) ? (usize)mphs[i].p_align : 16;
        }
    }
    if (main_dyn) obj_parse_dynamic(main_obj, main_dyn);

    /* Recursively load DT_NEEDED shared libraries into global scope. */
    if (load_needed_recursive(main_obj, 1, 1) < 0) {
        ld_die(g_dlerror_pending ? g_dlerror_buf : "failed loading DT_NEEDED dependency");
    }

    /* Assign static TLS offsets: Variant II (negative from FS) on x86_64,
     * Variant I (positive from TCB/TP) on AArch64 and RISC-V 64. */
    g_static_tls_size = 0;
    g_static_tls_align = 16;
    for (int i = 0; i < g_obj_count; i++) {
        so_obj_t *o = &g_objs[i];
        if (!o->in_use || o->tls_memsz == 0) continue;
        usize al = o->tls_align < 16 ? 16 : o->tls_align;
        if (al > g_static_tls_align) g_static_tls_align = al;
#if defined(__x86_64__)
        usize end_off = (usize)align_up(g_static_tls_size + o->tls_memsz, al);
        o->tls_offset = -(i64)end_off;
        g_static_tls_size = end_off;
#elif defined(__aarch64__)
        usize start_off = (usize)align_up(g_static_tls_size, al);
        o->tls_offset = (i64)(LDSO_TCB_RESERVE + start_off);
        g_static_tls_size = start_off + o->tls_memsz;
#elif defined(__riscv)
        usize start_off = (usize)align_up(g_static_tls_size, al);
        /* On RISC-V 64, tp = tcb + LDSO_TCB_RESERVE; tls_offset stores offset
         * from tcb for init_thread_tls_region, while TPOFF64 uses offset from tp. */
        o->tls_offset = (i64)start_off;
        g_static_tls_size = start_off + o->tls_memsz;
#endif
    }

    /* Relocate dependencies first, then main executable. */
    for (int i = g_obj_count - 1; i >= 0; i--) {
        if (g_objs[i].in_use) {
            if (relocate_object(&g_objs[i]) < 0) {
                ld_die(g_dlerror_pending ? g_dlerror_buf : "relocation failed");
            }
        }
    }

    /* Allocate main thread TLS + TCB and install thread pointer. */
    void *main_alloc = NULL;
    usize main_alloc_sz = 0;
    void *main_tcb = __yam_ldso_alloc_thread_tls(LDSO_TCB_RESERVE, &main_alloc, &main_alloc_sz);
    if (!main_tcb) ld_die("failed to allocate main thread TLS/TCB");
#if defined(__riscv)
    __asm__ volatile("mv tp, %0" :: "r"(main_tcb) : "memory");
#endif
    if (raw_sys2(SYS_ARCH_PRCTL, YAM_ARCH_SET_FS, (u64)main_tcb) < 0) {
        ld_die("arch_prctl(YAM_ARCH_SET_FS) failed");
    }

    /* Run constructors bottom-up (dependencies before main executable). */
    run_obj_init(main_obj);

    return at_entry;
}
