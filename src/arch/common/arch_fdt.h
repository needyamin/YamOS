/* ============================================================================
 * YamOS Multi-Arch Extended FDT (Flattened Device Tree) Parser
 * Extracts memory, SMP CPU MPIDR/hart IDs, timebase, stdout-path, bootargs,
 * VirtIO-MMIO slots & IRQs, PCIe ECAM, GICv3/ITS, PLIC/IMSIC, and TPM 2.0.
 * ============================================================================ */
#ifndef YAM_ARCH_COMMON_ARCH_FDT_H
#define YAM_ARCH_COMMON_ARCH_FDT_H

#include "mini_arch.h"

#define ARCH_FDT_MAX_CPUS       64u
#define ARCH_FDT_MAX_VIRTIO     32u

typedef struct {
    u64  mem_base;
    u64  mem_size;
    u32  cpu_count;
    u64  cpu_ids[ARCH_FDT_MAX_CPUS];
    u32  timebase_hz;
    bool has_stdout_path;
    char stdout_path[64];
    bool has_bootargs;
    char bootargs[128];
    u32  version;
    u32  total_size;

    /* VirtIO-MMIO transports */
    u32  virtio_count;
    u64  virtio_base[ARCH_FDT_MAX_VIRTIO];
    u32  virtio_irq[ARCH_FDT_MAX_VIRTIO];

    /* PCIe ECAM */
    u64  pcie_ecam_base;
    u64  pcie_ecam_size;

    /* Interrupt controllers */
    u64  gicd_base;
    u64  gicr_base;
    u64  gits_base;
    u64  plic_base;
    bool imsic_present;

    /* TPM 2.0 */
    u64  tpm_base;
} arch_fdt_info_t;

static inline bool arch_fdt_contains(const char *hay, u32 hlen, const char *needle) {
    u32 nlen = (u32)mini_strlen(needle);
    if (nlen == 0 || nlen > hlen) return false;
    for (u32 i = 0; i + nlen <= hlen; i++) {
        u32 j = 0;
        while (j < nlen && hay[i + j] == needle[j]) j++;
        if (j == nlen) return true;
    }
    return false;
}

static inline bool arch_fdt_parse(const void *dtb, arch_fdt_info_t *out) {
    if (!dtb || !out) return false;
    mini_memset(out, 0, sizeof(*out));
    const u8 *b = (const u8 *)dtb;
    if (fdt_be32(b) != 0xd00dfeedu) return false;
    out->total_size = fdt_be32(b + 4);
    u32 off_struct  = fdt_be32(b + 8);
    u32 off_strings = fdt_be32(b + 12);
    out->version    = fdt_be32(b + 20);
    if (out->total_size < 40u || off_struct >= out->total_size ||
        off_strings >= out->total_size)
        return false;

    const u8 *p = b + off_struct;
    const u8 *end = b + out->total_size;
    const u8 *strs = b + off_strings;

    int depth = 0;
    bool in_memory = false, in_chosen = false, in_cpus = false, in_cpu_node = false;
    bool in_virtio = false, in_pcie = false, in_gic = false, in_its = false;
    bool in_plic = false, in_tpm = false;
    u64  cur_reg_base = 0, cur_reg_size = 0;
    bool cur_has_reg = false;
    u32  cur_irq = 0;
    bool cur_is_virtio = false, cur_is_pcie = false, cur_is_gic = false, cur_is_its = false;
    bool cur_is_plic = false, cur_is_imsic = false, cur_is_tpm = false;
    u64  cur_cpu_reg = 0;
    bool cur_cpu_has_reg = false;

    while (p + 4 <= end) {
        u32 tok = fdt_be32(p);
        p += 4;
        if (tok == 1u) { /* FDT_BEGIN_NODE */
            const char *name = (const char *)p;
            u32 len = (u32)mini_strlen(name);
            p += fdt_align4(len + 1u);
            depth++;
            if (depth == 2) {
                in_memory = mini_strncmp(name, "memory", 6) == 0;
                in_chosen = mini_strcmp(name, "chosen") == 0;
                in_cpus   = mini_strcmp(name, "cpus") == 0;
                in_virtio = mini_strncmp(name, "virtio_mmio@", 12) == 0;
                in_pcie   = mini_strncmp(name, "pcie@", 5) == 0 || mini_strncmp(name, "pci@", 4) == 0;
                in_gic    = mini_strncmp(name, "intc@", 5) == 0;
                in_its    = mini_strncmp(name, "its@", 4) == 0;
                in_plic   = mini_strncmp(name, "plic@", 5) == 0;
                in_tpm    = mini_strncmp(name, "tpm", 3) == 0;
                cur_has_reg = false; cur_reg_base = 0; cur_reg_size = 0; cur_irq = 0;
                cur_is_virtio = in_virtio; cur_is_pcie = in_pcie; cur_is_gic = in_gic;
                cur_is_its = in_its; cur_is_plic = in_plic; cur_is_imsic = false;
                cur_is_tpm = in_tpm;
            } else if (depth == 3) {
                if (in_cpus && mini_strncmp(name, "cpu@", 4) == 0) {
                    in_cpu_node = true;
                    cur_cpu_has_reg = false;
                    cur_cpu_reg = 0;
                } else if (mini_strncmp(name, "virtio_mmio@", 12) == 0) {
                    in_virtio = true; cur_is_virtio = true;
                    cur_has_reg = false; cur_reg_base = 0; cur_reg_size = 0; cur_irq = 0;
                } else if (mini_strncmp(name, "pci@", 4) == 0 || mini_strncmp(name, "pcie@", 5) == 0) {
                    in_pcie = true; cur_is_pcie = true;
                    cur_has_reg = false; cur_reg_base = 0; cur_reg_size = 0;
                } else if (mini_strncmp(name, "plic@", 5) == 0 || mini_strncmp(name, "interrupt-controller@", 21) == 0) {
                    in_plic = true;
                    cur_has_reg = false; cur_reg_base = 0; cur_reg_size = 0;
                    cur_is_plic = false; cur_is_imsic = false;
                } else if (mini_strncmp(name, "its@", 4) == 0) {
                    in_its = true; cur_is_its = true;
                    cur_has_reg = false; cur_reg_base = 0; cur_reg_size = 0;
                } else if (mini_strncmp(name, "tpm", 3) == 0) {
                    in_tpm = true; cur_is_tpm = true;
                    cur_has_reg = false; cur_reg_base = 0; cur_reg_size = 0;
                }
            }
        } else if (tok == 2u) { /* FDT_END_NODE */
            if (depth == 3 && in_cpu_node) {
                if (out->cpu_count < ARCH_FDT_MAX_CPUS) {
                    out->cpu_ids[out->cpu_count] = cur_cpu_has_reg ? cur_cpu_reg : out->cpu_count;
                }
                out->cpu_count++;
                in_cpu_node = false;
            }
            if ((depth == 2 || depth == 3) && cur_has_reg) {
                if (cur_is_virtio && out->virtio_count < ARCH_FDT_MAX_VIRTIO) {
                    out->virtio_base[out->virtio_count] = cur_reg_base;
                    out->virtio_irq[out->virtio_count] = cur_irq;
                    out->virtio_count++;
                } else if (cur_is_pcie && out->pcie_ecam_base == 0 && cur_reg_size >= 0x100000ULL) {
                    out->pcie_ecam_base = cur_reg_base;
                    out->pcie_ecam_size = cur_reg_size;
                } else if (cur_is_its && out->gits_base == 0) {
                    out->gits_base = cur_reg_base;
                } else if (cur_is_plic && out->plic_base == 0) {
                    out->plic_base = cur_reg_base;
                } else if (cur_is_tpm && out->tpm_base == 0) {
                    out->tpm_base = cur_reg_base;
                }
                if (cur_is_imsic) out->imsic_present = true;
            }
            if (depth == 3) {
                in_virtio = false; in_pcie = false; in_its = false;
                in_plic = false; in_tpm = false;
                cur_is_virtio = cur_is_pcie = cur_is_its = cur_is_plic = cur_is_imsic = cur_is_tpm = false;
                cur_has_reg = false;
            } else if (depth == 2) {
                in_memory = in_chosen = in_cpus = false;
                in_virtio = in_pcie = in_gic = in_its = in_plic = in_tpm = false;
                cur_is_virtio = cur_is_pcie = cur_is_gic = cur_is_its = cur_is_plic = cur_is_imsic = cur_is_tpm = false;
                cur_has_reg = false;
            }
            if (depth > 0) depth--;
        } else if (tok == 3u) { /* FDT_PROP */
            if (p + 8 > end) break;
            u32 plen = fdt_be32(p);
            u32 nameoff = fdt_be32(p + 4);
            p += 8;
            if (p + plen > end) break;
            const char *pname = (const char *)(strs + nameoff);
            if (in_memory && depth == 2 && mini_strcmp(pname, "reg") == 0 && plen >= 16) {
                out->mem_base = fdt_be64(p);
                out->mem_size = fdt_be64(p + 8);
            } else if (in_chosen && depth == 2 && mini_strcmp(pname, "stdout-path") == 0) {
                fdt_copy_str(out->stdout_path, sizeof(out->stdout_path), p, plen);
                out->has_stdout_path = true;
            } else if (in_chosen && depth == 2 && mini_strcmp(pname, "bootargs") == 0) {
                fdt_copy_str(out->bootargs, sizeof(out->bootargs), p, plen);
                out->has_bootargs = true;
            } else if (in_cpus && depth == 2 && mini_strcmp(pname, "timebase-frequency") == 0 && plen >= 4) {
                out->timebase_hz = fdt_be32(p);
            } else if (in_cpu_node && depth == 3 && mini_strcmp(pname, "reg") == 0) {
                cur_cpu_has_reg = true;
                cur_cpu_reg = (plen >= 8) ? fdt_be64(p) : (u64)fdt_be32(p);
            } else if ((in_virtio || in_pcie || in_gic || in_its || in_plic || in_tpm) &&
                       mini_strcmp(pname, "compatible") == 0) {
                const char *s = (const char *)p;
                if (arch_fdt_contains(s, plen, "virtio,mmio")) cur_is_virtio = true;
                if (arch_fdt_contains(s, plen, "pci-host-ecam-generic")) cur_is_pcie = true;
                if (arch_fdt_contains(s, plen, "arm,gic-v3")) cur_is_gic = true;
                if (arch_fdt_contains(s, plen, "arm,gic-v3-its")) cur_is_its = true;
                if (arch_fdt_contains(s, plen, "sifive,plic-1.0.0") ||
                    arch_fdt_contains(s, plen, "riscv,plic0")) cur_is_plic = true;
                if (arch_fdt_contains(s, plen, "riscv,imsics")) cur_is_imsic = true;
                if (arch_fdt_contains(s, plen, "tcg,tpm")) cur_is_tpm = true;
            } else if ((in_virtio || in_pcie || in_gic || in_its || in_plic || in_tpm) &&
                       mini_strcmp(pname, "reg") == 0 && plen >= 16) {
                cur_reg_base = fdt_be64(p);
                cur_reg_size = fdt_be64(p + 8);
                cur_has_reg = true;
                if (cur_is_gic && plen >= 32) {
                    out->gicd_base = fdt_be64(p);
                    out->gicr_base = fdt_be64(p + 16);
                }
            } else if (in_virtio && mini_strcmp(pname, "interrupts") == 0 && plen >= 4) {
                cur_irq = (plen >= 12) ? fdt_be32(p + 4) : fdt_be32(p);
            }
            p += fdt_align4(plen);
        } else if (tok == 4u) {
            continue;
        } else if (tok == 9u) {
            break;
        } else {
            break;
        }
    }
    if (out->mem_base == 0 && out->mem_size == 0) {
        out->mem_base = 0x40000000ULL;
        out->mem_size = 256ULL * 1024 * 1024;
    }
    if (out->cpu_count == 0) {
        out->cpu_count = 1;
        out->cpu_ids[0] = 0;
    }
    return true;
}

#endif /* YAM_ARCH_COMMON_ARCH_FDT_H */
