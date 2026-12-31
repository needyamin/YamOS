/* ============================================================================
 * YamKernel — Main Entry Point
 * 
 * This is where everything begins after the Limine bootloader hands off
 * control to the kernel in 64-bit long mode.
 *
 * YamKernel — A Graph-Based Adaptive Operating System
 * Copyright (C) 2026  
 * ============================================================================ */

#include "metrics.h"
#include "kdump.h"
#include "nexus/mac.h"
#include <nexus/types.h>
#include <nexus/panic.h>
#include <limine.h>
#include <yamos_version.h>

#include "cpu/gdt.h"
#include "arch/arch.h"
#include "cpu/idt.h"
#include "cpu/cpuid.h"
#include "cpu/security.h"
#include "cpu/acpi.h"
#include "cpu/apic.h"
#include "cpu/percpu.h"
#include "cpu/smp.h"
#include "cpu/tsc.h"
#include "kernel/api/syscall.h"
#include "sched/sched.h"
#include "mem/pmm.h"
#include "mem/vmm.h"
#include "mem/heap.h"
#include "mem/reclaim.h"
#include "mem/swap.h"
#include "drivers/serial/serial.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/splash.h"
#include "lib/qr.h"
#include "drivers/timer/pit.h"
#include "drivers/timer/hpet.h"
#include "drivers/timer/rtc.h"
#include "net/net.h"
#include "net/yamfilter/yamfilter.h"
#include "ipc/ipc.h"
#include "ipc/yamring.h"
#include "fs/vfs.h"
#include "fs/poll.h"
#include "fs/bcache.h"
#include "fs/elf.h"
#include "lib/kprintf.h"
#include "lib/string.h"
#include "lib/kdebug.h"
#include "nexus/graph.h"
#include "nexus/capability.h"
#include "nexus/channel.h"
#include "nexus/ns.h"
#include "drivers/bus/pci.h"
#include "drivers/bus/i2c.h"
#include "drivers/bus/spi.h"
#include "drivers/bus/gpio.h"
#include "fs/ext4/ext4.h"
#include "drivers/core/driver_manager.h"
#include "drivers/block/block.h"
#include "drivers/block/virtio_blk.h"
#include "drivers/block/virtio_scsi.h"
#include "drivers/block/nvme.h"
#include "drivers/block/megaraid_sas.h"
#include "drivers/block/mpt3sas.h"
#include "drivers/block/nvme_tcp.h"
#include "drivers/bmc/ipmi.h"
#include "drivers/watchdog/wdt.h"
#include "drivers/net/ice.h"
#include "arch/x86_64/ras.h"
#include "arch/x86_64/ucode.h"
#include "drivers/block/ahci.h"
#include "drivers/vmware/backdoor.h"
#include "drivers/usb/xhci.h"
#include "drivers/crypto/virtio_rng.h"
#include "drivers/input/keyboard.h"
#include "drivers/input/evdev.h"
#include "sched/wait.h"
#include "sched/cgroup.h"
#include "kernel/shell.h"
#include "kernel/ksyms.h"
#include "boot/yamboot.h"
#include "mem/oom.h"
#include "cpu/power.h"
#include "os/services/installer/installer.h"
#include "os/services/app_registry/app_registry.h"
#include "drivers/iommu/iommu.h"
#include "security/audit.h"
#include "security/keyring.h"
#include "security/seccomp.h"
#include "crypto/chacha20poly1305.h"
#include "drivers/crypto/tpm2.h"
#include "fs/yamfs/yamfs.h"
#include "os/services/ypkg/ypkg.h"

extern void ssp_init(void);

#define YAM_DEMO_TASKS 0
#define YAM_PREEMPTIVE 1

/* ============================================================================
 * Limine Requests — the bootloader fills these in before calling us
 * ============================================================================ */

LIMINE_BASE_REVISION(0)

__attribute__((used, section(".limine_requests")))
static volatile struct limine_framebuffer_request fb_request = {
    .id = LIMINE_FRAMEBUFFER_REQUEST,
    .revision = 0
};

__attribute__((used, section(".limine_requests")))
static volatile struct limine_smp_request smp_request = {
    .id = LIMINE_SMP_REQUEST,
    .revision = 0,
    .flags = 0  /* 0 = default (x2APIC enabled if available) */
};

__attribute__((used, section(".limine_requests")))
static volatile struct limine_memmap_request memmap_request = {
    .id = LIMINE_MEMMAP_REQUEST,
    .revision = 0
};

__attribute__((used, section(".limine_requests")))
static volatile struct limine_hhdm_request hhdm_request = {
    .id = LIMINE_HHDM_REQUEST,
    .revision = 0
};

__attribute__((used, section(".limine_requests")))
static volatile struct limine_kernel_address_request kaddr_request = {
    .id = LIMINE_KERNEL_ADDRESS_REQUEST,
    .revision = 0
};

__attribute__((used, section(".limine_requests")))
static volatile struct limine_kernel_file_request kfile_request = {
    .id = LIMINE_KERNEL_FILE_REQUEST,
    .revision = 0
};

__attribute__((used, section(".limine_requests")))
static volatile struct limine_rsdp_request rsdp_request = {
    .id = LIMINE_RSDP_REQUEST,
    .revision = 0
};

__attribute__((used, section(".limine_requests")))
static volatile struct limine_module_request module_request = {
    .id = LIMINE_MODULE_REQUEST,
    .revision = 0
};

__attribute__((used, section(".limine_requests")))
static volatile struct limine_efi_system_table_request efi_st_request = {
    .id = LIMINE_EFI_SYSTEM_TABLE_REQUEST,
    .revision = 0
};

bool g_boot_installer_mode = false;

bool kernel_is_uefi_boot(void) {
    return (efi_st_request.response != NULL &&
            efi_st_request.response->address != 0);
}

/* ============================================================================
 * Global module pointers
 * ============================================================================ */
void *g_authd_module = NULL;  usize g_authd_module_size = 0;
void *g_hello_module = NULL;  usize g_hello_module_size = 0;
void *g_exec_test_module = NULL; usize g_exec_test_module_size = 0;
void *g_orphan_test_module = NULL; usize g_orphan_test_module_size = 0;
void *g_rename_test_module = NULL; usize g_rename_test_module_size = 0;
void *g_clock_test_module = NULL; usize g_clock_test_module_size = 0;

typedef struct {
    char  initrd_path[128];
    void *addr;
    usize size;
} boot_initrd_mod_t;

#define MAX_EXTRA_BOOT_MODS 128
boot_initrd_mod_t g_extra_boot_mods[MAX_EXTRA_BOOT_MODS];
usize g_extra_boot_mod_count = 0;

static void register_extra_boot_module(const char *path, void *addr, usize size) {
    if (!path || !addr || !size || g_extra_boot_mod_count >= MAX_EXTRA_BOOT_MODS) return;
    const char *base = path;
    for (const char *p = path; *p; p++) {
        if (*p == '/') base = p + 1;
    }
    usize blen = strlen(base);
    boot_initrd_mod_t *m = &g_extra_boot_mods[g_extra_boot_mod_count];
    memset(m, 0, sizeof(*m));
    /* Install media payload. The installer copies these to the
     * target ESP; they are not pinned by modules.manifest (only .elf/.so
     * modules are verified there). */
    const char *special = NULL;
    if (strcmp(base, "yamkernel.elf") == 0) special = "/boot/yamkernel.elf";
    else if (strcmp(base, "limine.conf") == 0) special = "/boot/limine/limine.conf";
    else if (strcmp(base, "limine-bios.sys") == 0) special = "/boot/limine/limine-bios.sys";
    else if (strcmp(base, "BOOTX64.EFI") == 0) special = "/boot/limine/BOOTX64.EFI";
    else if (strcmp(base, "modules.manifest") == 0) special = "/boot/modules.manifest";
    if (special) {
        usize sl = strlen(special);
        if (sl + 1 > sizeof(m->initrd_path)) return;
        memcpy(m->initrd_path, special, sl + 1);
        m->addr = addr;
        m->size = size;
        g_extra_boot_mod_count++;
        KINFO("MODULE", "    -> queued %s @ %p", m->initrd_path, addr);
        return;
    }
    if (blen < 4) return;
    if (blen > 3 && strcmp(base + blen - 3, ".so") == 0) {
        if (5 + blen >= sizeof(m->initrd_path)) return;
        memcpy(m->initrd_path, "/lib/", 5);
        memcpy(m->initrd_path + 5, base, blen + 1);
    } else if (blen > 4 && strcmp(base + blen - 4, ".elf") == 0) {
        if (strcmp(base, "yamd.elf") == 0) {
            memcpy(m->initrd_path, "/sbin/yamd", 11);
        } else {
            usize stem = blen - 4;
            if (5 + stem >= sizeof(m->initrd_path)) return;
            memcpy(m->initrd_path, "/bin/", 5);
            memcpy(m->initrd_path + 5, base, stem);
            m->initrd_path[5 + stem] = '\0';
        }
    } else {
        return;
    }
    m->addr = addr;
    m->size = size;
    g_extra_boot_mod_count++;
    KINFO("MODULE", "    -> queued %s @ %p", m->initrd_path, addr);
}

/* ============================================================================
 * Boot Banner
 * ============================================================================ */

static void print_banner(void) {
    kprintf_color(0xFF00DDFF,
        "\n"
        "  ██╗   ██╗ █████╗ ███╗   ███╗\n"
        "  ╚██╗ ██╔╝██╔══██╗████╗ ████║\n"
        "   ╚████╔╝ ███████║██╔████╔██║\n"
        "    ╚██╔╝  ██╔══██║██║╚██╔╝██║\n"
        "     ██║   ██║  ██║██║ ╚═╝ ██║\n"
        "     ╚═╝   ╚═╝  ╚═╝╚═╝     ╚═╝\n"
    );
    kprintf_color(0xFFFFDD00,
        "  ╦╔═╔═╗╦═╗╔╗╔╔═╗╦  \n"
        "  ╠╩╗║╣ ╠╦╝║║║║╣ ║  \n"
        "  ╩ ╩╚═╝╩╚═╝╚╝╚═╝╩═╝\n"
    );
    kprintf_color(0xFF00FF88,
        "\n  " YAMOS_VERSION_LINE " — " YAMOS_ARCH " server kernel\n");
#ifndef YAMOS_BUILD_STAMP
#define YAMOS_BUILD_STAMP __DATE__ " " __TIME__
#endif
    kprintf_color(0xFF888888,
        "  Model: " YAMOS_MODEL " | Console: VTTY 0 mirrored to COM1\n"
        "  Built: " YAMOS_BUILD_STAMP "\n\n");
}

/* ============================================================================
 * Kernel Main
 * ============================================================================ */

static const void *g_boot_manifest = NULL;
static usize g_boot_manifest_len = 0;

static int sb_hex_nib(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool sb_verify_boot_modules(struct limine_module_response *resp) {
    if (!resp || resp->module_count == 0) return false;
    struct limine_file *mf = NULL;
    for (u64 i = 0; i < resp->module_count; i++) {
        struct limine_file *m = resp->modules[i];
        if (m->path && strstr(m->path, "/modules.manifest")) {
            mf = m;
            break;
        }
    }
    if (!mf || !mf->address || mf->size < 32 || mf->size > 32768) {
        KERR("SEC-BOOT", "/boot/modules.manifest missing or invalid size");
        return false;
    }
    g_boot_manifest = mf->address;
    g_boot_manifest_len = (usize)mf->size;

    static char mtxt[32769];
    memcpy(mtxt, mf->address, mf->size);
    mtxt[mf->size] = '\0';
    if (strncmp(mtxt, "YAMMOD1\n", 8) != 0) return false;
    char *end_pos = strstr(mtxt, "\nEND\n");
    if (!end_pos) return false;
    usize body_len = (usize)(end_pos + 5 - mtxt);
    char *sig_line = end_pos + 5;
    if (strncmp(sig_line, "sig|", 4) != 0) return false;
    sig_line += 4;
    u8 sig[ED25519_SIG_BYTES];
    for (usize i = 0; i < ED25519_SIG_BYTES; i++) {
        int hi = sb_hex_nib(sig_line[i * 2]);
        int lo = sb_hex_nib(sig_line[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        sig[i] = (u8)((hi << 4) | lo);
    }
    if (!keyring_verify_ed25519((const u8 *)mtxt, body_len, sig, NULL, YAM_KEYRING_FLAG_PINNED)) {
        KERR("SEC-BOOT", "modules.manifest Ed25519 signature verification FAILED!");
        return false;
    }

    u32 checked = 0;
    for (u64 i = 0; i < resp->module_count; i++) {
        struct limine_file *m = resp->modules[i];
        if (!m->path || m == mf) continue;
        const char *base = m->path;
        for (const char *p = m->path; *p; p++) {
            if (*p == '/') base = p + 1;
        }
        usize blen = strlen(base);
        /* The install media exposes a copy of the running kernel
         * as a module so the installer can deploy it to the target ESP. The
         * kernel image is the root of trust here (it is what verifies this
         * manifest), so it is not pinned inside the manifest itself. */
        if (strcmp(base, "yamkernel.elf") == 0) continue;
        if (!((blen > 4 && strcmp(base + blen - 4, ".elf") == 0) ||
              (blen > 3 && strcmp(base + blen - 3, ".so") == 0))) {
            continue;
        }

        u8 dig[32];
        yam_sha256(m->address, m->size, dig);
        static const char xd[] = "0123456789abcdef";
        char hex[65];
        for (int b = 0; b < 32; b++) {
            hex[b * 2] = xd[(dig[b] >> 4) & 0xF];
            hex[b * 2 + 1] = xd[dig[b] & 0xF];
        }
        hex[64] = '\0';

        char pat[192];
        ksnprintf(pat, sizeof(pat), "\nmod|%s|%s|%lu\n", base, hex, (unsigned long)m->size);
        if (!strstr(mtxt, pat)) {
            KERR("SEC-BOOT", "Untrusted or tampered boot module '%s' (sha256=%s)", base, hex);
            return false;
        }
        checked++;
    }
    kprintf_color(0xFF00FF88,
                  "[SEC-BOOT] Ed25519-signed modules.manifest verified (%u modules pinned)\n",
                  checked);
    KINFO("SEC-BOOT", "Ed25519-signed modules.manifest verified (%u modules pinned)", checked);
    return true;
}

/* Entry point — called by Limine bootloader */
__attribute__((no_stack_protector))
void kernel_main(void) {
    ssp_init();
    /* ---- Stage 1: Early console (serial only) ---- */
    serial_init();
    KINFO("BOOT", "=== YamOS Boot Start ===");
    KINFO("BOOT", "Serial console initialized");

    /* ---- Stage 2: Validate bootloader response ---- */
    if (limine_base_revision[2] != 0) {
        KERR("BOOT", "Limine base revision mismatch! Halting.");
        for (;;) hlt();
    }
    KINFO("BOOT", "Limine base revision OK");

    /* ---- Stage 3: Framebuffer ---- */
    if (fb_request.response && fb_request.response->framebuffer_count > 0) {
        struct limine_framebuffer *fb = fb_request.response->framebuffers[0];
        fb_init(fb);
        KINFO("FB", "Framebuffer: %lux%lu @ %u bpp, addr=%p, pitch=%lu",
              fb->width, fb->height, fb->bpp, fb->address, fb->pitch);
    } else {
        KWARN("FB", "No framebuffer available!");
    }

    /* ---- YamBoot: custom boot menu (polled, no IDT yet) ---- */
    KINFO("BOOT", "Showing YamBoot menu...");
    yamboot_choice_t choice = yamboot_show();
    if (choice == YAMBOOT_REBOOT) {
        KINFO("BOOT", "User chose REBOOT");
        outb(0x64, 0xFE);
        for (;;) __asm__ volatile ("cli; hlt");
    }
    if (choice == YAMBOOT_INSTALLER || g_yamboot_installer) {
        g_boot_installer_mode = true;
    }
    if (kfile_request.response && kfile_request.response->kernel_file &&
        kfile_request.response->kernel_file->cmdline &&
        strstr(kfile_request.response->kernel_file->cmdline, "yamos.installer=1")) {
        g_boot_installer_mode = true;
    }
    KINFO("BOOT", "User chose boot mode %d (safe=%d installer=%d uefi=%d)",
          (int)choice, g_yamboot_safe, g_boot_installer_mode ? 1 : 0,
          kernel_is_uefi_boot() ? 1 : 0);

    /* ---- Boot splash (framebuffer only; serial untouched) ---- */
    splash_show();

    /* ---- Boot modules: userspace app images only (no splash assets) ---- */
    KINFO("SPLASH", "--- Boot Module Init (headless: no splash) ---");
    if (module_request.response) {
        if (!sb_verify_boot_modules(module_request.response)) {
            kpanic("[SEC-BOOT] Boot module Ed25519 signature check failed");
        }
        KINFO("MODULE", "Bootloader provided %lu module(s)",
              module_request.response->module_count);
        for (u64 i = 0; i < module_request.response->module_count; i++) {
            struct limine_file *mod = module_request.response->modules[i];
            KINFO("MODULE", "  [%lu] path='%s' addr=%p size=%lu",
                  (u64)i, mod->path ? mod->path : "(null)",
                  mod->address, mod->size);

            if (strstr(mod->path, "/authd.elf")) {
                g_authd_module = mod->address;
                g_authd_module_size = mod->size;
                KINFO("MODULE", "    -> matched AUTHD APP @ %p", g_authd_module);
            } else if (strstr(mod->path, "/hello.elf")) {
                g_hello_module = mod->address;
                g_hello_module_size = mod->size;
                KINFO("MODULE", "    -> matched HELLO APP @ %p", g_hello_module);
            } else if (strstr(mod->path, "/exec-test.elf")) {
                g_exec_test_module = mod->address;
                g_exec_test_module_size = mod->size;
                KINFO("MODULE", "    -> matched EXEC TEST APP @ %p", g_exec_test_module);
            } else if (strstr(mod->path, "/orphan-test.elf")) {
                g_orphan_test_module = mod->address;
                g_orphan_test_module_size = mod->size;
                KINFO("MODULE", "    -> matched ORPHAN TEST APP @ %p", g_orphan_test_module);
            } else if (strstr(mod->path, "/rename-test.elf")) {
                g_rename_test_module = mod->address;
                g_rename_test_module_size = mod->size;
                KINFO("MODULE", "    -> matched RENAME TEST APP @ %p", g_rename_test_module);
            } else if (strstr(mod->path, "/clock-test.elf")) {
                g_clock_test_module = mod->address;
                g_clock_test_module_size = mod->size;
                KINFO("MODULE", "    -> matched CLOCK TEST APP @ %p", g_clock_test_module);
            } else {
                register_extra_boot_module(mod->path, mod->address, mod->size);
            }
        }
    } else {
        KWARN("MODULE", "module_request.response is NULL — bootloader loaded no modules!");
    }

    /* ---- Print boot banner (goes to serial since fb text is off) ---- */
    KINFO("BOOT", "--- Kernel Init Phases ---");
    print_banner();
    {
        const arch_hal_t *hal = arch_hal();
        kprintf_color(0xFF00FF88, "[ARCH] HAL active: %s (page=%u shift=%u phys_bits=%u virt_bits=%u sec=0x%x)\n",
                      hal->name, hal->page_size, hal->page_shift,
                      hal->phys_bits, hal->virt_bits,
                      hal->security_features ? hal->security_features() : 0u);
    }

    /* ---- Stage 4: CPU Setup ---- */
    KINFO("INIT", "Stage 1: CPU Setup");
    kprintf_color(0xFFFFDD00, "=== Stage 1: CPU Setup ===\n");
    gdt_init(0);
    KTRACE("INIT", "GDT OK");
    idt_init();
    KTRACE("INIT", "IDT OK");
    cpuid_init();
    KTRACE("INIT", "CPUID OK");
    ucode_init(NULL, 0);
    tsc_init();
    KTRACE("INIT", "TSC OK");
    security_init();
    KTRACE("INIT", "Security OK");

    /* ---- Stage 5: Memory Management ---- */
    KINFO("INIT", "Stage 2: Memory Management");
    kprintf_color(0xFFFFDD00, "\n=== Stage 2: Memory (Cell Allocator) ===\n");
    
    if (!hhdm_request.response) {
        kpanic("HHDM request not fulfilled by bootloader");
    }
    u64 hhdm_offset = hhdm_request.response->offset;
    vmm_init(hhdm_offset);
    KTRACE("INIT", "VMM OK");

    if (kfile_request.response && kfile_request.response->kernel_file) {
        ksyms_init(kfile_request.response->kernel_file->address,
                   kfile_request.response->kernel_file->size);
    } else {
        ksyms_init(NULL, 0);
    }

    if (!memmap_request.response) {
        kpanic("Memory map request not fulfilled by bootloader");
    }
    pmm_init((void *)memmap_request.response, hhdm_offset);
    KTRACE("INIT", "PMM OK");
    heap_init();
    KTRACE("INIT", "Heap OK");
    pagecache_init();
    KTRACE("INIT", "PageCache OK");

    /* ---- Stage 5b: Modern interrupt + SMP topology ---- */
    KINFO("INIT", "Stage 2b: ACPI / APIC / SMP");
    kprintf_color(0xFFFFDD00, "\n=== Stage 2b: ACPI / APIC / SMP ===\n");
    acpi_init(rsdp_request.response ? rsdp_request.response->address : NULL,
              hhdm_offset);
    metrics_init();
    acpi_power_init();
    KTRACE("INIT", "ACPI OK");
    tpm2_init();
    {
        const char *kcmd = "";
        if (kfile_request.response && kfile_request.response->kernel_file &&
            kfile_request.response->kernel_file->cmdline) {
            kcmd = kfile_request.response->kernel_file->cmdline;
        }
        tpm2_measure_boot(g_boot_manifest, g_boot_manifest_len, kcmd,
                          yamboot_boot_mode());
    }
    apic_init(hhdm_offset);
    KTRACE("INIT", "APIC OK");
    ioapic_init(hhdm_offset);
    KTRACE("INIT", "IOAPIC OK");
    hpet_init(hhdm_offset);
    KTRACE("INIT", "HPET OK");
    tsc_calibrate();
    KTRACE("INIT", "Clock OK");
    
    /* Route legacy ISA IRQs to BSP LAPIC ID */
    u8 bsp_lapic = (u8)(lapic_id_value() & 0xFFu);
    ioapic_set_isa_irq(1, 33, bsp_lapic);  /* Keyboard -> Vector 33 (GSI per MADT override) */
    ioapic_set_isa_irq(12, 44, bsp_lapic); /* PS/2 Mouse -> Vector 44 (drain ISR) */
    
    percpu_init(0, 0);
    KTRACE("INIT", "PerCPU OK");
    smp_init(smp_request.response);
    KTRACE("INIT", "SMP OK");
    syscall_init();
    KTRACE("INIT", "Syscall OK");

    /* ---- Stage 6: YamGraph Core ---- */
    KINFO("INIT", "Stage 3: YamGraph Resource Graph");
    kprintf_color(0xFFFFDD00, "\n=== Stage 3: YamGraph Resource Graph ===\n");
    yamgraph_init();
    yam_ns_init();

    /* Register kernel subsystems as graph nodes */
    yam_node_id_t pmm_node = yamgraph_node_create(YAM_NODE_NAMESPACE, "pmm", NULL);
    yam_node_id_t vmm_node = yamgraph_node_create(YAM_NODE_NAMESPACE, "vmm", NULL);
    yam_node_id_t heap_node = yamgraph_node_create(YAM_NODE_NAMESPACE, "heap", NULL);
    yam_node_id_t jit_node = yamgraph_node_create(YAM_NODE_NAMESPACE, "jit", NULL);
    vmm_set_jit_cap_node(jit_node);

    /* Link kernel → subsystems */
    yamgraph_edge_link(0, pmm_node,  YAM_EDGE_OWNS, YAM_PERM_ALL);
    yamgraph_edge_link(0, vmm_node,  YAM_EDGE_OWNS, YAM_PERM_ALL);
    yamgraph_edge_link(0, heap_node, YAM_EDGE_OWNS, YAM_PERM_ALL);
    yamgraph_edge_link(0, jit_node,  YAM_EDGE_OWNS, YAM_PERM_ALL);

    kprintf("[YAMGRAPH] Kernel subsystems registered: nodes=%u, edges=%u\n",
            yamgraph_node_count(), yamgraph_edge_count());

    /* ---- Stage 7: Self-Tests ---- */
    KINFO("INIT", "Stage 4: Self-Tests");
    kprintf_color(0xFFFFDD00, "\n=== Stage 4: Self-Tests ===\n");
    kprintf_self_test();
    ksyms_self_test();
    clock_self_test();
    syscall_abi_selftest();
    pmm_self_test();
    reclaim_self_test();
    yamgraph_self_test();
    mac_init();
    if (mac_self_test() != 0) kpanic("[MAC] self-test failed");
    {
        extern void keyring_self_test(void);
        extern int  keyring_pqc_self_test(void);
        keyring_self_test();
        if (keyring_pqc_self_test() != 0) kpanic("[PQC] keyring PQC self-test failed");
    }
    security_exploit_self_test();
    ypkg_self_test();
    audit_init();
    audit_self_test();
    seccomp_init();
    vmware_backdoor_selftest();
    qr_selftest();
    yam_chacha20poly1305_self_test();
    block_crypto_self_test();
    yamfs_crypto_self_test();
    tpm2_self_test();
    {
        extern i64 spid3r_kernel_selftest(i64 scratch_addr);
        volatile u64 sp_scratch = 0;
        i64 sp_rc = spid3r_kernel_selftest((i64)(uintptr_t)&sp_scratch);
        /* expected: tag(0x53503352=1397764946) + sum_{i=0..7}((10+i)*4) = 1397764946 + 432 = 1397765378
         * and scratch has upper 32b from mmio_write64 + lower 32b from mmio_write32 = 0x11223344CAFEBABE */
        if (sp_rc != 1397765378LL || sp_scratch != 0x11223344CAFEBABEULL) {
            kpanic("Ring-0 Spid3r (--profile=kernel) selftest failed");
        }
        kprintf_color(0xFF00FF88, "[SPID3R-R0] kernel module selftest PASS (checksum=%ld scratch=0x%lx)\n",
                      sp_rc, sp_scratch);
    }
    KINFO("INIT", "Self-tests passed");

    /* ---- Stage 8: System Ready ---- */
    /* No box: the version string comes from one header, and a hand-padded
     * fixed-width box breaks every time that string changes length. */
    kprintf_color(0xFF00FF88, "\n  " YAMOS_VERSION_LINE " — boot complete\n\n");

    /* ---- Stage 9: Drivers, Subsystems & Input ---- */
    KINFO("INIT", "Stage 5: Drivers & Subsystems");
    pit_init(100);
    keyboard_init();
    app_registry_init();

    if (!g_yamboot_safe) {
        pci_init();
        ras_init();
        driver_manager_init();
        driver_bind_pci_inventory();
        ipmi_init();
        wdt_init();
        /* Low-speed bus frameworks + ext4 interop banner */
        i2c_init();
        spi_init();
        gpio_init();
        i2c_self_test();
        spi_self_test();
        gpio_self_test();
        ext4_init();
        ext4_self_test();
        iommu_init();
        iommu_self_test();
        virtio_rng_init();
        block_init();
        virtio_blk_init_all();
        virtio_scsi_init_all();
        nvme_init_all();
        /* PCI AHCI SATA + USB 3.0 xHCI storage/HID + SAS/RAID/NVMe-TCP */
        ahci_init_all();
        megaraid_sas_init_all();
        mpt3sas_init_all();
        nvme_tcp_init();
        ice_selftest();
        xhci_init_all();
        /* zram0 compressed swap device + swap core self-test */
        swap_init();
        zram_self_test();
        swap_self_test();
        block_dump();
        kdump_init();
        bcache_init();
        vfs_init();
        ipc_init();
        epoll_init();
        yamring_init();
        net_init();
        yamfilter_init();
        installer_init();
        evdev_init();
    }

    /* ---- Stage 10: Multitasking & Services ---- */
    KINFO("INIT", "Stage 6: Scheduler & Core Services");
    sched_init();
    seccomp_self_test();
    sched_install_timer();
    pagecache_start_daemon();
    cgroup_init();
    oom_init();
    power_init();

    if (YAM_PREEMPTIVE) {
        apic_timer_start(100);
        sched_enable();
    }
    smp_signal_sched_ready();

    __asm__ volatile ("sti");

    /* Keep the splash on screen until PID 1 reports services ready; headless
     * boots have no framebuffer and the splash was never shown. */
    if (!splash_active()) {
        fb_clear(FB_COLOR_DARK_BG);
        fb_enable_text(true);
    }
    splash_stage(SPLASH_STAGE_INIT);

    /* ---- Stage 11: System Init (PID 1) ---- */
    KINFO("BOOT", "Spawning PID 1...");
    extern void init_task(void *);
    sched_spawn("init", init_task, NULL, 0);

    /* Task 0 becomes the Idle Task */
    for (;;) {
        sched_cpu_idle();
    }
}
