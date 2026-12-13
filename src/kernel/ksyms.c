/* ============================================================================
 * YamKernel — Embedded ELF64 Symbol Resolver (.symtab / .strtab)
 * Parses the bootloader-provided kernel ELF image to resolve kernel addresses
 * to symbol names + offsets during panics and diagnostics.
 * ============================================================================ */
#include "ksyms.h"
#include "../fs/elf.h"
#include "../lib/kprintf.h"
#include "../lib/string.h"

#define SHT_SYMTAB 2u
#define SHT_STRTAB 3u
#define STT_FUNC   2u

typedef struct {
    u32 sh_name;
    u32 sh_type;
    u64 sh_flags;
    u64 sh_addr;
    u64 sh_offset;
    u64 sh_size;
    u32 sh_link;
    u32 sh_info;
    u64 sh_addralign;
    u64 sh_entsize;
} __attribute__((packed)) ksym_shdr_t;

typedef struct {
    u32 st_name;
    u8  st_info;
    u8  st_other;
    u16 st_shndx;
    u64 st_value;
    u64 st_size;
} __attribute__((packed)) ksym_sym_t;

static const ksym_sym_t *g_syms = NULL;
static usize g_sym_count = 0;
static const char *g_strtab = NULL;
static usize g_strtab_size = 0;

void ksyms_init(const void *elf_data, usize elf_size) {
    g_syms = NULL;
    g_sym_count = 0;
    g_strtab = NULL;
    g_strtab_size = 0;

    if (!elf_data || elf_size < sizeof(elf64_ehdr_t)) {
        kprintf_color(0xFFFFAA33, "[KSYMS] kernel ELF unavailable (no symbols)\n");
        return;
    }

    const elf64_ehdr_t *eh = (const elf64_ehdr_t *)elf_data;
    if (eh->e_magic != ELF_MAGIC || eh->e_class != 2 ||
        eh->e_shentsize < sizeof(ksym_shdr_t) || eh->e_shnum == 0) {
        kprintf_color(0xFFFFAA33, "[KSYMS] invalid kernel ELF header\n");
        return;
    }

    u64 sh_end = eh->e_shoff + (u64)eh->e_shnum * eh->e_shentsize;
    if (eh->e_shoff >= elf_size || sh_end > elf_size) {
        kprintf_color(0xFFFFAA33, "[KSYMS] section header table truncated\n");
        return;
    }

    const u8 *base = (const u8 *)elf_data;
    for (u16 i = 0; i < eh->e_shnum; i++) {
        const ksym_shdr_t *sh = (const ksym_shdr_t *)(base + eh->e_shoff + (usize)i * eh->e_shentsize);
        if (sh->sh_type != SHT_SYMTAB) continue;
        if (sh->sh_offset >= elf_size || sh->sh_offset + sh->sh_size > elf_size) continue;
        if (sh->sh_entsize < sizeof(ksym_sym_t)) continue;
        if (sh->sh_link >= eh->e_shnum) continue;

        const ksym_shdr_t *str_sh =
            (const ksym_shdr_t *)(base + eh->e_shoff + (usize)sh->sh_link * eh->e_shentsize);
        if (str_sh->sh_type != SHT_STRTAB) continue;
        if (str_sh->sh_offset >= elf_size || str_sh->sh_offset + str_sh->sh_size > elf_size) continue;

        g_syms = (const ksym_sym_t *)(base + sh->sh_offset);
        g_sym_count = (usize)(sh->sh_size / sh->sh_entsize);
        g_strtab = (const char *)(base + str_sh->sh_offset);
        g_strtab_size = (usize)str_sh->sh_size;
        break;
    }

    if (g_syms && g_strtab) {
        kprintf_color(0xFF00FF88, "[KSYMS] Loaded %lu ELF symbols from .symtab\n",
                      (unsigned long)g_sym_count);
    } else {
        kprintf_color(0xFFFFAA33, "[KSYMS] No .symtab section found in kernel ELF\n");
    }
}

const char *ksyms_resolve(u64 addr, u64 *offset_out) {
    if (!g_syms || !g_strtab || addr < 0xFFFFFFFF80000000ULL) return NULL;

    const char *best_name = NULL;
    u64 best_val = 0;
    u8 best_type = 0;

    for (usize i = 0; i < g_sym_count; i++) {
        const ksym_sym_t *s = &g_syms[i];
        if (s->st_shndx == 0 || s->st_value == 0) continue;
        if (s->st_name == 0 || s->st_name >= g_strtab_size) continue;
        if (s->st_value > addr) continue;

        u64 diff = addr - s->st_value;
        if (s->st_size > 0) {
            if (diff >= s->st_size) continue;
        } else if (diff >= 0x10000ULL) {
            continue;
        }

        u8 stype = (u8)(s->st_info & 0x0Fu);
        if (!best_name ||
            s->st_value > best_val ||
            (s->st_value == best_val && stype == STT_FUNC && best_type != STT_FUNC)) {
            best_name = g_strtab + s->st_name;
            best_val = s->st_value;
            best_type = stype;
        }
    }

    if (best_name && offset_out) {
        *offset_out = addr - best_val;
    }
    return best_name;
}

extern void kernel_main(void);

void ksyms_self_test(void) {
    u64 off1 = 1, off2 = 1;
    const char *n1 = ksyms_resolve((u64)(uintptr_t)&kernel_main, &off1);
    const char *n2 = ksyms_resolve((u64)(uintptr_t)&ksyms_resolve, &off2);
    bool ok = (n1 != NULL && strcmp(n1, "kernel_main") == 0 && off1 == 0 &&
               n2 != NULL && strcmp(n2, "ksyms_resolve") == 0 && off2 == 0);
    kprintf_color(ok ? 0xFF00FF88 : 0xFFFF3333,
                  "[KSYMS] Symbol resolution self-test: %s (%s+0x%lx, %s+0x%lx)\n",
                  ok ? "PASS" : "[ FAIL ]",
                  n1 ? n1 : "?", (unsigned long)off1,
                  n2 ? n2 : "?", (unsigned long)off2);
}
