/* ============================================================================
 * YamKernel — Lockless Crash Dump (kdump/minidump) Capture
 * Pure integer Ring-0 C11 (-mno-sse, zero heap, zero locks during panic).
 *
 * Writes a CRC32C-authenticated 16 KiB crash dump to the first dedicated
 * blank (or already-YAMKDMP1) writable non-RAM block device after vd0.
 * ============================================================================ */
#include "kdump.h"
#include "../drivers/block/block.h"
#include "../drivers/timer/pit.h"
#include "../cpu/percpu.h"
#include "../lib/klog.h"
#include "../lib/kprintf.h"
#include "../lib/string.h"
#include "../mem/vmm.h"
#include "../sched/sched.h"
#include <nexus/panic.h>

static block_device_t *g_kdump_dev = NULL;
static char g_kdump_dev_name[BLOCK_DEVICE_NAME_MAX];
static volatile bool g_kdump_active = false;
static u8 g_kdump_buf[YAM_KDUMP_TOTAL_BYTES];
static u8 g_kdump_probe_sec[YAM_KDUMP_SECTOR_SIZE];

static u32 kdump_crc32c(const u8 *data, usize len) {
    u32 crc = 0xFFFFFFFFu;
    for (usize i = 0; i < len; i++) {
        crc ^= (u32)data[i];
        for (int b = 0; b < 8; b++) {
            u32 mask = (u32)(-(i32)(crc & 1u));
            crc = (crc >> 1) ^ (0x82F63B78u & mask);
        }
    }
    return ~crc;
}

static bool kdump_addr_readable(u64 *pml4, u64 addr) {
    if (!pml4) return false;
    if (addr < 0xFFFF800000000000ULL) return false;
    if ((addr & 7ULL) != 0) return false;
    if (vmm_virt_to_phys(pml4, addr) == 0) return false;
    if (vmm_virt_to_phys(pml4, addr + 8ULL) == 0) return false;
    return true;
}

static bool kdump_sector_is_usable(const u8 sec[YAM_KDUMP_SECTOR_SIZE]) {
    if (memcmp(sec, YAM_KDUMP_MAGIC, 8) == 0) return true;
    for (usize i = 0; i < YAM_KDUMP_SECTOR_SIZE; i++) {
        if (sec[i] != 0) return false;
    }
    return true;
}

void kdump_init(void) {
    g_kdump_dev = NULL;
    g_kdump_dev_name[0] = '\0';

    u32 cnt = block_device_count();
    for (u32 i = 0; i < cnt; i++) {
        block_device_t *dev = block_device_at(i);
        if (!dev || !dev->read || !dev->write || dev->read_only) continue;
        if (dev->kind == BLOCK_DEVICE_RAM) continue;
        if (strcmp(dev->name, "vd0") == 0) continue;
        if (dev->sector_size != YAM_KDUMP_SECTOR_SIZE) continue;
        if (dev->sector_count < YAM_KDUMP_SECTORS) continue;

        memset(g_kdump_probe_sec, 0xFF, sizeof(g_kdump_probe_sec));
        if (dev->read(dev, 0, 1, g_kdump_probe_sec) != 0) continue;
        if (!kdump_sector_is_usable(g_kdump_probe_sec)) continue;

        g_kdump_dev = dev;
        strncpy(g_kdump_dev_name, dev->name, sizeof(g_kdump_dev_name) - 1);
        g_kdump_dev_name[sizeof(g_kdump_dev_name) - 1] = '\0';
        kprintf_color(0xFF00FF88,
                      "[KDUMP] Crash partition ready: %s (%lu sectors, %u KiB dump)\n",
                      g_kdump_dev_name, (unsigned long)dev->sector_count,
                      (unsigned)(YAM_KDUMP_TOTAL_BYTES / 1024u));
        return;
    }
    kprintf_color(0xFF888888, "[KDUMP] No blank crash partition detected (inactive)\n");
}

void kdump_get_info(bool *ready_out, char *dev_out, usize dev_cap) {
    if (ready_out) *ready_out = (g_kdump_dev != NULL);
    if (dev_out && dev_cap > 0) {
        if (g_kdump_dev) {
            strncpy(dev_out, g_kdump_dev_name, dev_cap - 1);
            dev_out[dev_cap - 1] = '\0';
        } else {
            strncpy(dev_out, "none", dev_cap - 1);
            dev_out[dev_cap - 1] = '\0';
        }
    }
}

bool kdump_in_progress(void) {
    return __atomic_load_n(&g_kdump_active, __ATOMIC_ACQUIRE);
}

void kdump_capture(const interrupt_frame_t *frame, const char *msg, u64 rip, u64 rbp) {
    if (__atomic_exchange_n(&g_kdump_active, true, __ATOMIC_ACQ_REL)) return;
    if (!g_kdump_dev || !g_kdump_dev->write) return;

    memset(g_kdump_buf, 0, sizeof(g_kdump_buf));
    yam_kdump_hdr_t *h = (yam_kdump_hdr_t *)g_kdump_buf;
    memcpy(h->magic, YAM_KDUMP_MAGIC, 8);
    h->version = YAM_KDUMP_VERSION;
    h->header_bytes = (u32)sizeof(yam_kdump_hdr_t);
    h->total_bytes = YAM_KDUMP_TOTAL_BYTES;
    h->crc32c = 0;
    h->uptime_ms = pit_uptime_ms();
    h->cpu_id = percpu_is_ready() ? percpu_current_id() : 0u;

    u64 cr3 = 0, cr2 = 0;
    __asm__ volatile ("mov %%cr3, %0" : "=r"(cr3));
    __asm__ volatile ("mov %%cr2, %0" : "=r"(cr2));
    h->cr3 = cr3;
    h->cr2 = cr2;

    if (frame) {
        h->has_frame = 1u;
        h->int_no = frame->int_no;
        h->error_code = frame->error_code;
        h->rip = frame->rip;
        h->cs = frame->cs;
        h->rflags = frame->rflags;
        h->rsp = frame->rsp;
        h->ss = frame->ss;
        h->rax = frame->rax; h->rbx = frame->rbx;
        h->rcx = frame->rcx; h->rdx = frame->rdx;
        h->rsi = frame->rsi; h->rdi = frame->rdi;
        h->rbp = frame->rbp;
        h->r8  = frame->r8;  h->r9  = frame->r9;
        h->r10 = frame->r10; h->r11 = frame->r11;
        h->r12 = frame->r12; h->r13 = frame->r13;
        h->r14 = frame->r14; h->r15 = frame->r15;
    } else {
        h->rip = rip;
        h->rbp = rbp;
    }

    task_t *cur = sched_current();
    if (cur && cur->name[0]) {
        strncpy(h->task_name, cur->name, sizeof(h->task_name) - 1);
    } else {
        strncpy(h->task_name, "kernel", sizeof(h->task_name) - 1);
    }
    if (msg && msg[0]) {
        strncpy(h->panic_msg, msg, sizeof(h->panic_msg) - 1);
    }

    u64 *pml4 = vmm_get_kernel_pml4();
    if (!pml4 && cr3) {
        pml4 = (u64 *)vmm_phys_to_virt(cr3 & 0x000FFFFFFFFFF000ULL);
    }

    u32 bt = 0;
    if (rip && bt < YAM_KDUMP_MAX_FRAMES) h->bt_addrs[bt++] = rip;
    u64 cur_rbp = rbp;
    for (; bt < YAM_KDUMP_MAX_FRAMES; bt++) {
        if (!kdump_addr_readable(pml4, cur_rbp)) break;
        const u64 *fp = (const u64 *)(uintptr_t)cur_rbp;
        u64 next_rbp = fp[0];
        u64 ret_rip = fp[1];
        if (ret_rip < 0xFFFFFFFF80000000ULL) break;
        h->bt_addrs[bt] = ret_rip;
        if (next_rbp <= cur_rbp || (next_rbp - cur_rbp) > 0x100000ULL) break;
        cur_rbp = next_rbp;
    }
    h->bt_count = bt;

    /* Copy recent klog lines into the remainder of the 16 KiB dump buffer. */
    char *log_dst = (char *)(g_kdump_buf + sizeof(yam_kdump_hdr_t));
    usize log_cap = YAM_KDUMP_TOTAL_BYTES - sizeof(yam_kdump_hdr_t);
    usize log_pos = 0;
    int total_lines = klog_count();
    int start = (total_lines > 80) ? (total_lines - 80) : 0;
    for (int i = start; i < total_lines && log_pos + 8 < log_cap; i++) {
        u64 ms = 0;
        const char *txt = NULL;
        if (!klog_get(i, &ms, &txt) || !txt) continue;
        int n = ksnprintf(log_dst + log_pos, log_cap - log_pos, "[%lu] %s\n",
                          (unsigned long)ms, txt);
        if (n <= 0) break;
        if ((usize)n >= log_cap - log_pos) {
            log_pos = log_cap - 1;
            break;
        }
        log_pos += (usize)n;
    }
    h->klog_bytes = (u32)log_pos;

    u32 crc = kdump_crc32c(g_kdump_buf, YAM_KDUMP_TOTAL_BYTES);
    h->crc32c = crc;

    bool ok = true;
    for (u32 s = 0; s < YAM_KDUMP_SECTORS; s++) {
        if (g_kdump_dev->write(g_kdump_dev, s, 1,
                               g_kdump_buf + (usize)s * YAM_KDUMP_SECTOR_SIZE) != 0) {
            ok = false;
            break;
        }
    }
    if (ok && g_kdump_dev->flush) {
        (void)g_kdump_dev->flush(g_kdump_dev);
    }

    if (ok) {
        kprintf_color(0xFF00FF88,
                      "[KDUMP] Captured %u bytes to %s (crc32c=0x%08x frames=%u klog=%uB)\n",
                      (unsigned)YAM_KDUMP_TOTAL_BYTES, g_kdump_dev_name,
                      (unsigned)crc, (unsigned)bt, (unsigned)log_pos);
    } else {
        kprintf_color(0xFFFF3333, "[KDUMP] Capture write failed on %s\n", g_kdump_dev_name);
    }
}

__attribute__((noinline)) void kdump_trigger_test_panic(void) {
    kpanic("kdump-test: induced panic for Phase 7 crash capture");
}
