#ifndef YAM_KERNEL_KDUMP_H
#define YAM_KERNEL_KDUMP_H

#include <nexus/types.h>
#include "../cpu/idt.h"

#define YAM_KDUMP_MAGIC       "YAMKDMP1"
#define YAM_KDUMP_VERSION     1u
#define YAM_KDUMP_TOTAL_BYTES 16384u
#define YAM_KDUMP_SECTOR_SIZE 512u
#define YAM_KDUMP_SECTORS     (YAM_KDUMP_TOTAL_BYTES / YAM_KDUMP_SECTOR_SIZE)
#define YAM_KDUMP_MAX_FRAMES  16u

typedef struct __attribute__((packed)) {
    char magic[8];
    u32  version;
    u32  header_bytes;
    u32  total_bytes;
    u32  crc32c;
    u64  uptime_ms;
    u32  cpu_id;
    u32  has_frame;
    u64  int_no;
    u64  error_code;
    u64  rip;
    u64  cs;
    u64  rflags;
    u64  rsp;
    u64  ss;
    u64  cr2;
    u64  cr3;
    u64  rax, rbx, rcx, rdx;
    u64  rsi, rdi, rbp;
    u64  r8, r9, r10, r11, r12, r13, r14, r15;
    char task_name[32];
    char panic_msg[256];
    u32  bt_count;
    u32  klog_bytes;
    u64  bt_addrs[YAM_KDUMP_MAX_FRAMES];
} yam_kdump_hdr_t;

void kdump_init(void);
void kdump_capture(const interrupt_frame_t *frame, const char *msg, u64 rip, u64 rbp);
void kdump_get_info(bool *ready_out, char *dev_out, usize dev_cap);
bool kdump_in_progress(void);
void kdump_trigger_test_panic(void);

#endif /* YAM_KERNEL_KDUMP_H */
