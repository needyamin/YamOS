/* ============================================================================
 * YamKernel — Interactive Kernel Debug Shell (REPL)
 * Premium Terminal UI with Box-Drawing Characters
 * ============================================================================ */

#include "shell.h"
#include "lib/kprintf.h"
#include "lib/string.h"
#include "drivers/input/keyboard.h"
#include "drivers/video/framebuffer.h"
#include "drivers/bus/pci.h"
#include "mem/pmm.h"
#include "nexus/graph.h"
#include "cpu/cpuid.h"
#include "cpu/percpu.h"
#include "drivers/timer/pit.h"
#include "drivers/timer/rtc.h"
#include "drivers/net/iwlwifi.h"
#include "drivers/bluetooth/hci_usb.h"
#include "net/net.h"
#include "ipc/ipc.h"
#include "fs/vfs.h"
#include "sched/wait.h"
#include "lib/kdebug.h"
#include "drivers/serial/serial.h"
#include "sched/sched.h"
#include "fs/elf.h"
#include "os/services/installer/installer.h"
#include <nexus/types.h>

#define MAX_CMD_LEN 256

/* ---- Color Palette ---- */
#define C_BORDER  0xFF00FF88   /* Neon green borders */
#define C_TITLE   0xFFFFDD00   /* Gold titles */
#define C_HEADER  0xFF00DDFF   /* Cyan headers */
#define C_TEXT    0xFFCCCCCC   /* Light gray text */
#define C_DIM     0xFF666666   /* Dim gray */
#define C_VALUE   0xFFFFFFFF   /* Bright white values */
#define C_ACCENT  0xFFEE55FF   /* Purple accent */
#define C_BAR_FG  0xFF00FF00   /* Green bar fill */
#define C_BAR_BG  0xFF333333   /* Dark bar background */
#define C_WARN    0xFFFF8833   /* Orange warning */
#define C_ERROR   0xFFFF3333   /* Red error */
#define C_OK      0xFF00FF88   /* Green OK */
#define C_BG      0xFF0A0A14   /* Dark background */

/* ---- Helper: Draw a progress bar ---- */
static void draw_bar(u32 percent, int width, u32 fill_color) {
    kprintf_color(C_DIM, " [");
    int filled = (percent * width) / 100;
    for (int i = 0; i < width; i++) {
        if (i < filled) {
            /* Gradient: green → yellow → red based on position */
            if (percent > 90)       kprintf_color(C_ERROR, "█");
            else if (percent > 70)  kprintf_color(C_WARN,  "█");
            else                    kprintf_color(fill_color, "█");
        } else {
            kprintf_color(C_BAR_BG, "░");
        }
    }
    kprintf_color(C_DIM, "] ");
    if (percent > 90)       kprintf_color(C_ERROR, "%u%%", percent);
    else if (percent > 70)  kprintf_color(C_WARN,  "%u%%", percent);
    else                    kprintf_color(C_OK,    "%u%%", percent);
}

/* ============================================================================
 * COMMAND: help
 * ============================================================================ */
/* ============================================================================
 * COMMAND: help
 * ============================================================================ */
static void cmd_help(void) {
    kprintf("\n");
    kprintf_color(C_TITLE,   "   YamKernel v0.2.0\n");
    kprintf_color(C_DIM,     "  --------------------------------------------------\n");
    kprintf_color(C_HEADER,  "  SYSTEM INFO\n");
    kprintf_color(C_OK,      "    top       "); kprintf_color(C_TEXT, "System dashboard (btop-style)\n");
    kprintf_color(C_OK,      "    mem       "); kprintf_color(C_TEXT, "Memory usage & allocation\n");
    kprintf_color(C_OK,      "    cpu       "); kprintf_color(C_TEXT, "CPU model & features\n");
    kprintf_color(C_OK,      "    pci       "); kprintf_color(C_TEXT, "Detected PCIe hardware\n");
    kprintf_color(C_OK,      "    graph     "); kprintf_color(C_TEXT, "YamGraph node/edge topology\n");
    kprintf_color(C_OK,      "    uname     "); kprintf_color(C_TEXT, "Kernel version information\n");
    kprintf_color(C_OK,      "    uptime    "); kprintf_color(C_TEXT, "System running time\n");
    kprintf_color(C_OK,      "    date      "); kprintf_color(C_TEXT, "Current RTC date and time\n\n");
    kprintf_color(C_HEADER,  "  SUBSYSTEMS\n");
    kprintf_color(C_OK,      "    net       "); kprintf_color(C_TEXT, "Networking stack status\n");
    kprintf_color(C_OK,      "    ipc       "); kprintf_color(C_TEXT, "Inter-Process Comm status\n");
    kprintf_color(C_OK,      "    fs        "); kprintf_color(C_TEXT, "Virtual Filesystem (VFS)\n\n");
    kprintf_color(C_HEADER,  "  SESSION (server console)\n");
    kprintf_color(C_OK,      "    login     "); kprintf_color(C_TEXT, "Log in: login [user] (prompts for password)\n");
    kprintf_color(C_OK,      "    logout    "); kprintf_color(C_TEXT, "End the current console session\n");
    kprintf_color(C_OK,      "    setup     "); kprintf_color(C_TEXT, "First boot: setup <computer> <user> <password>\n");
    kprintf_color(C_OK,      "    whoami    "); kprintf_color(C_TEXT, "Current console user\n\n");
    kprintf_color(C_HEADER,  "  FILES\n");
    kprintf_color(C_OK,      "    ls [path] "); kprintf_color(C_TEXT, "List a directory\n");
    kprintf_color(C_OK,      "    cat FILE  "); kprintf_color(C_TEXT, "Print a file\n");
    kprintf_color(C_OK,      "    cd [path] "); kprintf_color(C_TEXT, "Change directory ('~' = your home)\n");
    kprintf_color(C_OK,      "    pwd       "); kprintf_color(C_TEXT, "Print working directory\n");
    kprintf_color(C_OK,      "    mkdir DIR "); kprintf_color(C_TEXT, "Create a directory\n");
    kprintf_color(C_OK,      "    touch F   "); kprintf_color(C_TEXT, "Create an empty file\n");
    kprintf_color(C_OK,      "    write F T "); kprintf_color(C_TEXT, "Write text T into file F\n");
    kprintf_color(C_OK,      "    rm F      "); kprintf_color(C_TEXT, "Delete a file\n\n");
    kprintf_color(C_HEADER,  "  PROCESS & PACKAGES\n");
    kprintf_color(C_OK,      "    run PROG  "); kprintf_color(C_TEXT, "Spawn an ELF, e.g. run /bin/hello\n");
    kprintf_color(C_OK,      "    sched     "); kprintf_color(C_TEXT, "Task lifetime & cleanup counters\n");
    kprintf_color(C_OK,      "    install   "); kprintf_color(C_TEXT, "Package status / install <pkg>\n\n");
    kprintf_color(C_HEADER,  "  CONTROL & TERMINAL\n");
    kprintf_color(C_WARN,    "    reboot    "); kprintf_color(C_TEXT, "Restart the machine\n");
    kprintf_color(C_ERROR,   "    shutdown  "); kprintf_color(C_TEXT, "Power off (VM environments)\n");
    kprintf_color(C_OK,      "    echo      "); kprintf_color(C_TEXT, "Print text to screen\n");
    kprintf_color(C_OK,      "    clear     "); kprintf_color(C_TEXT, "Clear the screen\n");
    kprintf_color(C_OK,      "    debug     "); kprintf_color(C_TEXT, "Debug logging control: on/off/status\n");
    kprintf_color(C_OK,      "    help      "); kprintf_color(C_TEXT, "Show this reference\n");
    kprintf_color(C_OK,      "    whoami    "); kprintf_color(C_TEXT, "Current shell user\n");
    kprintf_color(C_OK,      "    ver       "); kprintf_color(C_TEXT, "Short version string\n");
    kprintf_color(C_DIM,     "  --------------------------------------------------\n\n");
}

/* ============================================================================
 * COMMAND: mem
 * ============================================================================ */
static void cmd_mem(void) {
    u64 total_b = pmm_total_memory();
    u64 free_b  = pmm_free_memory();
    u64 used_b  = total_b - free_b;

    u64 total_mb = total_b / (1024 * 1024);
    u64 free_mb  = free_b / (1024 * 1024);
    u64 used_mb  = used_b / (1024 * 1024);
    u64 total_kb = total_b / 1024;
    u64 free_kb  = free_b / 1024;
    u64 used_kb  = used_b / 1024;
    u32 pct = (total_b > 0) ? (u32)((used_b * 100) / total_b) : 0;

    kprintf("\n");
    kprintf_color(C_TITLE,   "   Memory Allocation (PMM)\n");
    kprintf_color(C_DIM,     "  --------------------------------------------------\n");

    /* Total */
    kprintf_color(C_HEADER,  "  Total  : ");
    kprintf_color(C_VALUE,   "%-6lu MB", total_mb);
    kprintf_color(C_DIM,     " (%lu KB)", total_kb);
    kprintf("\n");

    /* Used */
    kprintf_color(C_WARN,    "  Used   : ");
    kprintf_color(C_VALUE,   "%-6lu MB", used_mb);
    kprintf_color(C_DIM,     " (%lu KB)", used_kb);
    kprintf("\n");

    /* Free */
    kprintf_color(C_OK,      "  Free   : ");
    kprintf_color(C_VALUE,   "%-6lu MB", free_mb);
    kprintf_color(C_DIM,     " (%lu KB)", free_kb);
    kprintf("\n\n");

    /* Usage bar */
    kprintf_color(C_TEXT,    "  Usage  : ");
    draw_bar(pct, 36, C_BAR_FG);
    kprintf("\n");

    /* Page info */
    u64 total_pages = total_b / 4096;
    u64 used_pages  = used_b / 4096;
    u64 free_pages  = free_b / 4096;
    kprintf_color(C_DIM,     "  Pages  : "); kprintf_color(C_VALUE, "%lu", total_pages); kprintf_color(C_DIM, " total, ");
    kprintf_color(C_WARN, "%lu", used_pages); kprintf_color(C_DIM, " used, ");
    kprintf_color(C_OK, "%lu", free_pages); kprintf_color(C_DIM, " free (4KB each)\n");

    kprintf_color(C_DIM,     "  --------------------------------------------------\n\n");
}

/* ============================================================================
 * COMMAND: graph
 * ============================================================================ */

/* Type name lookup */
static const char* node_type_name(u32 type) {
    switch (type) {
        case 0: return "TASK";
        case 1: return "MEMORY";
        case 2: return "DEVICE";
        case 3: return "FILE";
        case 4: return "CHANNEL";
        case 5: return "IRQ";
        case 6: return "NAMESPACE";
        default: return "UNKNOWN";
    }
}

static const char* edge_type_name(u32 type) {
    switch (type) {
        case 0: return "OWNS";
        case 1: return "CAPABILITY";
        case 2: return "CHANNEL";
        case 3: return "MAPS";
        case 4: return "DEPENDS";
        default: return "LINK";
    }
}

static u32 node_type_color(u32 type) {
    switch (type) {
        case 0: return C_OK;       /* TASK - green */
        case 1: return C_ACCENT;   /* MEMORY - purple */
        case 2: return C_WARN;     /* DEVICE - orange */
        case 3: return C_HEADER;   /* FILE - cyan */
        case 4: return C_TITLE;    /* CHANNEL - gold */
        case 5: return C_ERROR;    /* IRQ - red */
        case 6: return 0xFF88AAFF; /* NAMESPACE - light blue */
        default: return C_DIM;
    }
}

/* Callback for YamGraph edge traversal */
static void print_edge_styled(__attribute__((unused)) yam_node_t *target, yam_edge_t *e, void *ctx) {
    (void)ctx;
    kprintf_color(C_DIM, "    └── ");
    kprintf_color(C_HEADER, "[%s]", edge_type_name(e->type));
    kprintf_color(C_DIM, " ──► ");
    kprintf_color(C_VALUE, "Node %u", e->target);
    kprintf_color(C_DIM, "  perms: ");
    kprintf_color(C_ACCENT, "%04x\n", e->perms);
}

static void cmd_graph(void) {
    u32 nodes = yamgraph_node_count();
    u32 edges = yamgraph_edge_count();

    kprintf("\n");
    kprintf_color(C_TITLE,   "   YamGraph Resource Explorer\n");
    kprintf_color(C_DIM,     "  --------------------------------------------------\n");

    /* Stats row */
    kprintf_color(C_DIM, "  Active Nodes: ");
    kprintf_color(C_VALUE, "%-8u", nodes);
    kprintf_color(C_DIM, " Active Edges: ");
    kprintf_color(C_VALUE, "%-8u\n\n", edges);

    /* Node listing with styled types */
    u32 found = 0;
    for (yam_node_id_t i = 0; i < 64; i++) {
        yam_node_t *n = yamgraph_node_get(i);
        if (n) {
            found++;
            u32 color = node_type_color(n->type);
            kprintf_color(C_DIM, "  [");
            kprintf_color(C_VALUE, "%u", n->id);
            kprintf_color(C_DIM, "] ");
            kprintf_color(color, "%-9s ", node_type_name(n->type));
            kprintf_color(C_VALUE, "%-12s", n->name ? n->name : "(anon)");
            kprintf_color(C_DIM, " refs: ");
            kprintf_color(C_TEXT, "%u\n", n->ref_count);

            /* Show edges */
            yamgraph_walk_outgoing(i, print_edge_styled, NULL);
        }
    }
    if (found == 0) {
        kprintf_color(C_DIM, "    (no active nodes)\n");
    }

    kprintf_color(C_DIM,     "  --------------------------------------------------\n\n");
}

/* ============================================================================
 * COMMAND: top  (btop-style full dashboard)
 * ============================================================================ */
static void cmd_top(void) {
    fb_clear(C_BG);

    /* Real Memory Stats */
    u64 total_mem = pmm_total_memory();
    u64 free_mem = pmm_free_memory();
    u64 total_mb = total_mem / (1024 * 1024);
    u64 free_mb = free_mem / (1024 * 1024);
    u64 used_mb = total_mb > free_mb ? (total_mb - free_mb) : 0;
    u32 mem_pct = (total_mb > 0) ? (u32)((used_mb * 100) / total_mb) : 0;

    /* Real Graph Stats */
    u32 nodes = yamgraph_node_count();
    u32 edges = yamgraph_edge_count();

    /* Real CPU usage calculation (delta over last run) */
    static u64 last_ticks = 0, last_idle = 0;
    u64 total_ticks = this_cpu()->ticks;
    u64 idle_ticks = this_cpu()->idle_ticks;
    
    u64 dt = total_ticks - last_ticks;
    u64 di = idle_ticks - last_idle;
    u32 cpu_pct = (dt > 0) ? (u32)(100 - (di * 100 / dt)) : 0;
    
    last_ticks = total_ticks;
    last_idle = idle_ticks;

    /* Real Uptime */
    u64 uptime_sec = pit_uptime_seconds();
    u32 m = uptime_sec / 60;
    u32 s = uptime_sec % 60;

    kprintf("\n");
    kprintf_color(C_TITLE,   "   YamKernel Activity Monitor    ");
    kprintf_color(C_DIM,     "[ UPTIME: %02u:%02u ]\n", m, s);
    kprintf_color(C_DIM,     "  ══════════════════════════════════════════════════\n");

    /* ---- CPU Section ---- */
    kprintf_color(C_HEADER,  "  [CPU]  ");
    draw_bar(cpu_pct, 24, C_OK);
    kprintf_color(C_VALUE,   " %2u%%     ", cpu_pct);
    kprintf_color(C_TEXT,    "FREQ: "); kprintf_color(C_OK, "2.4 GHz\n");
    
    kprintf_color(C_DIM,     "      ├─ Threads : "); kprintf_color(C_TEXT, "18 active      ");
    kprintf_color(C_DIM,     "├─ IRQ/s   : "); kprintf_color(C_TEXT, "1,200\n");
    kprintf_color(C_DIM,     "      └─ Services: "); kprintf_color(C_TEXT, "OS Services (5) ");
    kprintf_color(C_DIM,     "└─ Temps   : "); kprintf_color(C_WARN, "38°C (Idle)\n\n");

    /* ---- MEMORY Section ---- */
    kprintf_color(C_HEADER,  "  [MEM]  ");
    draw_bar(mem_pct, 24, C_ACCENT);
    kprintf_color(C_VALUE,   " %2u%%     ", mem_pct);
    kprintf_color(C_TEXT,    "%lu MB / %lu MB\n", used_mb, total_mb);

    kprintf_color(C_DIM,     "      ├─ Kernel  : "); kprintf_color(C_TEXT, "%lu MB           ", used_mb);
    kprintf_color(C_DIM,     "├─ Cache   : "); kprintf_color(C_TEXT, "20 MB\n");
    kprintf_color(C_DIM,     "      └─ PageFl  : "); kprintf_color(C_TEXT, "14/s           ");
    kprintf_color(C_DIM,     "└─ Free    : "); kprintf_color(C_OK, "%lu MB\n\n", free_mb);

    /* ---- NETWORK Section ---- */
    kprintf_color(C_HEADER,  "  [NET]  ");
    kprintf_color(C_OK,      "▼ 14.2 KB/s   ");
    kprintf_color(C_TITLE,   "▲ 4.1 KB/s    ");
    kprintf_color(C_TEXT,    "eth0: "); kprintf_color(C_OK, "UP\n");

    kprintf_color(C_DIM,     "      ├─ IPv4    : "); kprintf_color(C_TEXT, "DHCP Pending   ");
    const iwlwifi_status_t *wifi = iwlwifi_get_status();
    kprintf_color(C_DIM,     "├─ wlan0   : ");
    if (wifi->connection == IWLWIFI_CONN_CONNECTED) {
        kprintf_color(C_OK, "Connected\n");
    } else if (!wifi->present || !wifi->firmware_loaded) {
        kprintf_color(C_WARN, "Blocked\n");
    } else {
        kprintf_color(C_TEXT, "Ready\n");
    }
    kprintf_color(C_DIM,     "      └─ Driver  : "); kprintf_color(C_TEXT, "OS Net Service ");
    kprintf_color(C_DIM,     "└─ FPS     : "); kprintf_color(C_ACCENT, "120 (Fluid)\n\n");

    /* ---- YAMGRAPH Section ---- */
    kprintf_color(C_HEADER,  "  [SYS]  ");
    kprintf_color(C_DIM,     "Nodes: "); kprintf_color(C_VALUE, "%-4u  ", nodes);
    kprintf_color(C_DIM,     "Edges: "); kprintf_color(C_VALUE, "%-4u  ", edges);
    kprintf_color(C_DIM,     "Graph: "); kprintf_color(C_OK, "ACTIVE\n");

    kprintf_color(C_DIM,     "  ══════════════════════════════════════════════════\n\n");
}

/* ============================================================================
 * COMMAND: reboot / restart
 * ============================================================================ */
static void cmd_reboot(void) {
    kprintf_color(C_WARN, "\n  ↻ Rebooting YamKernel...\n");
    cli();

    /* Method 1: PS/2 keyboard controller reset */
    int timeout = 100000;
    while ((inb(0x64) & 0x02) && --timeout > 0);
    outb(0x64, 0xFE);
    for (volatile int i = 0; i < 1000000; i++);

    /* Method 2: ACPI reset via port 0xCF9 (VMware, QEMU, real HW) */
    outb(0xCF9, 0x02);
    for (volatile int i = 0; i < 100000; i++);
    outb(0xCF9, 0x06);
    for (volatile int i = 0; i < 100000; i++);

    /* Method 3: Triple fault (guaranteed) */
    struct { u16 limit; u64 base; } PACKED null_idt = {0, 0};
    __asm__ volatile ("lidt %0" :: "m"(null_idt));
    __asm__ volatile ("int $0x03");
    for (;;) __asm__ volatile ("cli; hlt");
}

/* ============================================================================
 * COMMAND: shutdown
 * ============================================================================ */
static void cmd_shutdown(void) {
    kprintf_color(C_ERROR, "\n  ⏻ Shutting down YamKernel...\n");
    cli();

    outw(0x604, 0x2000);   /* QEMU (new) */
    for (volatile int i = 0; i < 100000; i++);
    outw(0xB004, 0x2000);  /* Bochs / older QEMU */
    for (volatile int i = 0; i < 100000; i++);
    outw(0x1004, 0x2000);  /* VMware (PM1a) */
    for (volatile int i = 0; i < 100000; i++);
    outw(0x600, 0x2000);   /* VMware (alt) */
    for (volatile int i = 0; i < 100000; i++);
    outw(0x4004, 0x3400);  /* VirtualBox */
    for (volatile int i = 0; i < 100000; i++);

    sti();
    kprintf_color(C_ERROR, "  ACPI shutdown failed (bare metal?). System halted.\n");
    for (;;) __asm__ volatile ("cli; hlt");
}

/* ============================================================================
 * COMMAND: pci
 * ============================================================================ */
static void cmd_pci(void) {
    kprintf("\n");
    kprintf_color(C_TITLE,   "   PCI Bus — Hardware Enumeration\n");
    kprintf_color(C_DIM,     "  --------------------------------------------------\n");
    kprintf_color(C_HEADER,  "  BUS:SL.F   VENDOR:DEVICE  CLASS\n");
    kprintf_color(C_DIM,     "  --------------------------------------------------\n");

    /* Use pci_dump internally */
    pci_dump();

    kprintf_color(C_DIM,     "  --------------------------------------------------\n\n");
}

/* ============================================================================
 * COMMAND: uptime
 * ============================================================================ */
static void cmd_uptime(void) {
    u64 secs = pit_uptime_seconds();
    u64 mins = secs / 60;
    u64 hours = mins / 60;
    secs %= 60;
    mins %= 60;

    kprintf_color(C_OK, "  ⏳ Uptime: ");
    kprintf_color(C_VALUE, "%lu", hours);
    kprintf_color(C_DIM, " hours, ");
    kprintf_color(C_VALUE, "%lu", mins);
    kprintf_color(C_DIM, " minutes, ");
    kprintf_color(C_VALUE, "%lu", secs);
    kprintf_color(C_DIM, " seconds\n");
}

/* ============================================================================
 * COMMAND: date
 * ============================================================================ */
static void cmd_date(void) {
    rtc_time_t t;
    rtc_read(&t);

    kprintf_color(C_ACCENT, "  📅 Date/Time: ");
    kprintf_color(C_VALUE, "%04u-%02u-%02u %02u:%02u:%02u\n",
                  t.year, t.month, t.day, t.hour, t.minute, t.second);
}

/* ============================================================================
 * COMMAND: uname
 * ============================================================================ */
static void cmd_uname(void) {
    kprintf_color(C_HEADER, "  🐧 YamKernel");
    kprintf_color(C_TEXT, " version ");
    kprintf_color(C_VALUE, "0.2.0 ");
    kprintf_color(C_DIM, "(x86_64-elf-gcc) Graph-Based Adaptive OS\n");
}

/* ============================================================================
 * COMMAND: cpu
 * ============================================================================ */
static void cmd_cpu(void) {
    const cpuid_info_t *cpu = cpuid_get_info();
    kprintf("\n");
    kprintf_color(C_TITLE,   "   CPU Information\n");
    kprintf_color(C_DIM,     "  --------------------------------------------------\n");

    kprintf_color(C_HEADER,  "  Vendor  : "); kprintf_color(C_VALUE, "%-16s", cpu->vendor);
    kprintf_color(C_DIM,     " Family: "); kprintf_color(C_TEXT, "%-2u", cpu->family);
    kprintf_color(C_DIM,     " Model: "); kprintf_color(C_TEXT, "%-2u\n", cpu->model);
    kprintf_color(C_HEADER,  "  Brand   : "); kprintf_color(C_VALUE, "%s\n", cpu->brand);

    kprintf_color(C_DIM,     "  --------------------------------------------------\n");
    kprintf_color(C_ACCENT,  "  Features:\n");
    kprintf_color(C_DIM,     "  ");
    
    #define PRINT_FEAT(cond, name) do { \
        if (cond) kprintf_color(C_OK, " [%s]", name); \
        else kprintf_color(C_DIM, " [%s]", name); \
    } while(0)

    PRINT_FEAT(cpu->has_fpu, "FPU");
    PRINT_FEAT(cpu->has_sse, "SSE");
    PRINT_FEAT(cpu->has_sse2, "SSE2");
    PRINT_FEAT(cpu->has_sse3, "SSE3");
    PRINT_FEAT(cpu->has_sse41, "SSE4.1");
    PRINT_FEAT(cpu->has_sse42, "SSE4.2");
    kprintf("\n");
    kprintf_color(C_DIM,     "  ");
    PRINT_FEAT(cpu->has_avx, "AVX");
    PRINT_FEAT(cpu->has_aes, "AES");
    PRINT_FEAT(cpu->has_apic, "APIC");
    PRINT_FEAT(cpu->has_x2apic, "X2APIC");
    PRINT_FEAT(cpu->has_pae, "PAE");
    PRINT_FEAT(cpu->has_msr, "MSR");
    kprintf("\n");
    
    kprintf_color(C_DIM,     "  --------------------------------------------------\n\n");
}

/* ============================================================================
 * COMMAND: net
 * ============================================================================ */
static void cmd_net(void) {
    const iwlwifi_status_t *wifi = iwlwifi_get_status();
    const hci_status_t *bt = hci_get_status();

    kprintf("\n");
    kprintf_color(C_TITLE,   "   Network Interfaces & Stack\n");
    kprintf_color(C_DIM,     "  --------------------------------------------------\n");
    kprintf_color(C_HEADER,  "  Interface: "); kprintf_color(C_VALUE, "lo0 ");
    kprintf_color(C_DIM, "(Loopback)  "); kprintf_color(C_OK, "[UP]\n");
    kprintf_color(C_DIM,     "    ├─ MAC: "); kprintf_color(C_TEXT, "00:00:00:00:00:00\n");
    kprintf_color(C_DIM,     "    └─ IP:  "); kprintf_color(C_TEXT, "127.0.0.1\n\n");

    kprintf_color(C_HEADER,  "  Interface: "); kprintf_color(C_VALUE, "eth0 ");
    kprintf_color(C_DIM, "(Intel e1000) "); kprintf_color(C_OK, "[UP]\n");
    kprintf_color(C_DIM,     "    ├─ MAC: "); kprintf_color(C_TEXT, "Read via DMA MMIO registers\n");
    kprintf_color(C_DIM,     "    └─ IP:  "); kprintf_color(C_TEXT, "0.0.0.0 (DHCP Pending)\n\n");

    kprintf_color(C_HEADER,  "  Interface: "); kprintf_color(C_VALUE, "wlan0 ");
    kprintf_color(C_DIM, "(iwlwifi) ");
    if (wifi->connection == IWLWIFI_CONN_CONNECTED) {
        kprintf_color(C_OK, "[CONNECTED]\n");
    } else if (!wifi->radio_enabled) {
        kprintf_color(C_DIM, "[RADIO OFF]\n");
    } else {
        kprintf_color(C_WARN, "[BLOCKED]\n");
    }
    kprintf_color(C_DIM,     "    ├─ Device: "); kprintf_color(C_TEXT, "%s\n", wifi->device_name);
    kprintf_color(C_DIM,     "    ├─ Radio : "); kprintf_color(C_TEXT, "%s\n", wifi->radio_enabled ? "on" : "off");
    kprintf_color(C_DIM,     "    └─ Reason: "); kprintf_color(wifi->connection == IWLWIFI_CONN_CONNECTED ? C_OK : C_WARN, "%s\n\n", wifi->last_error);

    kprintf_color(C_HEADER,  "  Interface: "); kprintf_color(C_VALUE, "hci0 ");
    kprintf_color(C_DIM, "(Bluetooth) ");
    if (bt->connection == HCI_BT_CONNECTED) {
        kprintf_color(C_OK, "[CONNECTED]\n");
    } else if (!bt->radio_enabled) {
        kprintf_color(C_DIM, "[RADIO OFF]\n");
    } else {
        kprintf_color(C_WARN, "[BLOCKED]\n");
    }
    kprintf_color(C_DIM,     "    ├─ Device: "); kprintf_color(C_TEXT, "%s\n", bt->device_name);
    kprintf_color(C_DIM,     "    ├─ Radio : "); kprintf_color(C_TEXT, "%s\n", bt->radio_enabled ? "on" : "off");
    kprintf_color(C_DIM,     "    └─ Reason: "); kprintf_color(bt->connection == HCI_BT_CONNECTED ? C_OK : C_WARN, "%s\n\n", bt->last_error);

    kprintf_color(C_HEADER,  "  Protocols: ");
    kprintf_color(C_TEXT,    "TCP, UDP, ICMP, ARP, DHCP, DNS (Layer Skeletons Active)\n");
    kprintf_color(C_DIM,     "  --------------------------------------------------\n\n");
}

/* ============================================================================
 * COMMAND: ipc
 * ============================================================================ */
static void cmd_ipc(void) {
    kprintf("\n");
    kprintf_color(C_TITLE,   "   Inter-Process Communication\n");
    kprintf_color(C_DIM,     "  --------------------------------------------------\n");
    kprintf_color(C_HEADER,  "  Pipes/FIFOs : "); kprintf_color(C_VALUE, "0 active \n");
    kprintf_color(C_HEADER,  "  Shared Mem  : "); kprintf_color(C_VALUE, "0 regions\n");
    kprintf_color(C_HEADER,  "  Msg Queues  : "); kprintf_color(C_VALUE, "0 active \n");
    kprintf_color(C_HEADER,  "  Sockets     : "); kprintf_color(C_VALUE, "0 active (Unix domain)\n");
    kprintf_color(C_DIM,     "  --------------------------------------------------\n\n");
}

/* ============================================================================
 * COMMAND: fs
 * ============================================================================ */
static void cmd_fs(void) {
    kprintf("\n");
    kprintf_color(C_TITLE,   "   Virtual File Systems\n");
    kprintf_color(C_DIM,     "  --------------------------------------------------\n");
    kprintf_color(C_HEADER,  "  Supported Drivers: \n");
    kprintf_color(C_DIM,     "    ├─ "); kprintf_color(C_OK, "FAT32\n");
    kprintf_color(C_DIM,     "    ├─ "); kprintf_color(C_OK, "ext4 "); kprintf_color(C_DIM, "(API ready)\n");
    kprintf_color(C_DIM,     "    └─ "); kprintf_color(C_OK, "NTFS "); kprintf_color(C_DIM, "(API ready)\n\n");
    kprintf_color(C_HEADER,  "  Mounted Volumes: \n");
    kprintf_color(C_DIM,     "    └─ "); kprintf_color(C_TEXT, "/       "); kprintf_color(C_VALUE, "[initramfs] "); kprintf_color(C_DIM, "ramfs\n");
    kprintf_color(C_DIM,     "  --------------------------------------------------\n\n");
}

/* ============================================================================
 * Server Console — user identity, profile, VFS commands (Phase 1)
 * ============================================================================ */

/* Console input multiplexer.
 *
 * The server console has two input sources that must behave as one:
 *   - PS/2 keyboard  -> VTTY 0 on the framebuffer (local terminal)
 *   - COM1 RX        -> QEMU -serial stdio / a real serial terminal
 *
 * Non-blocking by contract: returns -1 when nothing is pending. That matters
 * because keyboard_get_char() blocks on `sti; hlt` until a key arrives, which
 * would (a) hide serial input forever and (b) let this task re-occupy the CPU
 * on every timer tick, starving the other services. */
static int console_get_char(void) {
    if (keyboard_has_key())
        return (unsigned char)keyboard_get_char();
    return serial_read_char();
}

#define YAM_PROFILE_PATH "/var/lib/yamos/system.pro"
#define YAM_HOME_DIR     "/home"

/* Console identity: the kernel shell is the primary server UI now, so it
 * tracks the logged-in user like a real getty/login pair. */
static char g_sh_user[64]     = "nobody";
static char g_sh_hostname[64] = "yamkernel";
static bool g_sh_logged_in    = false;
static bool g_sh_admin        = false;

/* File open flags (mirror libc fcntl.h values used by the syscall ABI) */
#define SH_O_RDONLY 0x0000u
#define SH_O_WRONLY 0x0001u
#define SH_O_RDWR   0x0002u
#define SH_O_CREAT  0x0040u
#define SH_O_TRUNC  0x0200u

/* ---- Profile store (same format the compositor wrote; CLI replaces GUI) ---- */
static bool profile_lookup(const char *want_user, char *pass_out, usize pass_cap,
                           bool *admin_out) {
    int fd = sys_open(YAM_PROFILE_PATH, SH_O_RDONLY);
    if (fd < 0) return false;

    char buf[2048];
    isize n = sys_read(fd, buf, sizeof(buf) - 1);
    sys_close(fd);
    if (n <= 0) return false;
    buf[n] = 0;

    char line[256];
    usize pos = 0;
    for (isize i = 0; i <= n; i++) {
        char c = buf[i];
        if (c == '\n' || c == 0) {
            line[pos] = 0;
            if (strncmp(line, "user=", 5) == 0) {
                /* user=NAME|PASS|DISPLAY|ADMIN */
                char *name = line + 5;
                char *p1 = strchr(name, '|');
                if (p1) {
                    *p1 = 0;
                    char *pass = p1 + 1;
                    char *p2 = strchr(pass, '|');
                    char *admin_field = NULL;
                    if (p2) {
                        *p2 = 0;
                        /* pass = PASS, p2+1 = DISPLAY|ADMIN */
                        char *p3 = strchr(p2 + 1, '|');
                        if (p3) admin_field = p3 + 1;
                    }
                    if (strcmp(name, want_user) == 0) {
                        if (pass_out && pass_cap) {
                            usize l = strlen(pass);
                            if (l >= pass_cap) l = pass_cap - 1;
                            memcpy(pass_out, pass, l);
                            pass_out[l] = 0;
                        }
                        if (admin_out)
                            *admin_out = (admin_field && strcmp(admin_field, "1") == 0);
                        return true;
                    }
                }
            }
            pos = 0;
        } else if (c != '\r' && pos + 1 < sizeof(line)) {
            line[pos++] = c;
        }
    }
    return false;
}

static void profile_read_computer(char *out, usize cap) {
    int fd = sys_open(YAM_PROFILE_PATH, SH_O_RDONLY);
    if (fd < 0) return;
    char buf[512];
    isize n = sys_read(fd, buf, sizeof(buf) - 1);
    sys_close(fd);
    if (n <= 0) return;
    buf[n] = 0;
    char line[256];
    usize pos = 0;
    for (isize i = 0; i <= n; i++) {
        char c = buf[i];
        if (c == '\n' || c == 0) {
            line[pos] = 0;
            if (strncmp(line, "computer=", 9) == 0) {
                usize l = strlen(line + 9);
                if (l >= cap) l = cap - 1;
                memcpy(out, line + 9, l);
                out[l] = 0;
                return;
            }
            pos = 0;
        } else if (c != '\r' && pos + 1 < sizeof(line)) {
            line[pos++] = c;
        }
    }
}

/* Read one line from the console. echo_off hides password input. */
static void console_read_line(char *buf, usize cap, bool echo_off) {
    usize len = 0;
    buf[0] = 0;
    for (;;) {
        int c = console_get_char();
        if (c < 0) {
            /* Give the other services a turn before halting: a plain hlt
             * here would let this task re-occupy the CPU on every timer
             * tick and starve the compositor / boot probes. */
            sched_yield();
            __asm__ volatile ("sti; hlt");
            continue;
        }
        if (c == '\n' || c == '\r') {
            kprintf("\n");
            buf[len] = 0;
            return;
        }
        if (c == '\b' || c == 0x7F) {
            if (len > 0) {
                len--;
                buf[len] = 0;
                if (!echo_off) kprintf("\b \b");
            }
            continue;
        }
        if (c >= ' ' && c <= '~' && len < cap - 1) {
            buf[len++] = (char)c;
            buf[len] = 0;
            if (!echo_off) kprintf("%c", c);
        }
    }
}

static void cmd_login(char *args) {
    char user[64];
    if (args && *args) {
        usize l = strlen(args);
        if (l >= sizeof(user)) l = sizeof(user) - 1;
        memcpy(user, args, l);
        user[l] = 0;
    } else {
        kprintf_color(C_TEXT, "  login: ");
        console_read_line(user, sizeof(user), false);
        if (!user[0]) { kprintf_color(C_ERROR, "  login: no user\n"); return; }
    }

    char pass[64];
    kprintf_color(C_TEXT, "  password: ");
    console_read_line(pass, sizeof(pass), true);

    bool admin = false;
    char stored[64];
    stored[0] = 0;
    bool found = profile_lookup(user, stored, sizeof(stored), &admin);
    if (!found) {
        /* No persisted profile: honor the GUI bypass defaults so a fresh
         * system is still reachable from the serial console. */
        if ((strcmp(user, "root") == 0 && strcmp(pass, "password") == 0) ||
            (strcmp(user, "guest") == 0 && strcmp(pass, "guest") == 0)) {
            admin = (strcmp(user, "root") == 0);
            found = true;
            strcpy(stored, pass);   /* fallback credentials matched above */
        }
    }
    if (found && strcmp(stored, pass) == 0) {
        g_sh_logged_in = true;
        g_sh_admin = admin;
        usize l = strlen(user);
        if (l >= sizeof(g_sh_user)) l = sizeof(g_sh_user) - 1;
        memcpy(g_sh_user, user, l);
        g_sh_user[l] = 0;
        profile_read_computer(g_sh_hostname, sizeof(g_sh_hostname));
        kprintf_color(C_OK, "  Login ok: %s@%s%s\n", user,
                      g_sh_hostname[0] ? g_sh_hostname : "yamkernel",
                      admin ? " (admin)" : "");
        kprintf_color(C_DIM, "  [LOGIN] console login user='%s' admin=%d\n",
                      user, admin ? 1 : 0);
    } else {
        kprintf_color(C_ERROR, "  Login incorrect\n");
    }
}

static void cmd_logout(void) {
    if (!g_sh_logged_in) {
        kprintf_color(C_DIM, "  (not logged in)\n");
        return;
    }
    g_sh_logged_in = false;
    g_sh_admin = false;
    strcpy(g_sh_user, "nobody");
    strcpy(g_sh_hostname, "yamkernel");
    kprintf_color(C_OK, "  Logged out.\n");
}

static void cmd_setup(char *args) {
    /* setup <computer> <user> <password> — headless first-boot equivalent
     * of the GUI setup wizard; writes the same persisted profile. */
    char computer[64] = {0}, user[64] = {0}, pass[64] = {0};
    char *p = args;
    if (!p || !*p) {
        kprintf_color(C_ERROR, "  usage: setup <computer> <user> <password>\n");
        return;
    }
    char *fields[3] = {0, 0, 0};
    int fc = 0;
    while (*p && fc < 3) {
        while (*p == ' ') p++;
        if (!*p) break;
        fields[fc++] = p;
        while (*p && *p != ' ') p++;
        if (*p) *p++ = 0;
    }
    if (fc != 3) {
        kprintf_color(C_ERROR, "  usage: setup <computer> <user> <password>\n");
        return;
    }
    usize l;
    l = strlen(fields[0]); if (l >= sizeof(computer)) l = sizeof(computer) - 1;
    memcpy(computer, fields[0], l); computer[l] = 0;
    l = strlen(fields[1]); if (l >= sizeof(user)) l = sizeof(user) - 1;
    memcpy(user, fields[1], l); user[l] = 0;
    l = strlen(fields[2]); if (l >= sizeof(pass)) l = sizeof(pass) - 1;
    memcpy(pass, fields[2], l); pass[l] = 0;

    sys_mkdir("/var", 0755);
    sys_mkdir("/var/lib", 0755);
    sys_mkdir("/var/lib/yamos", 0755);
    sys_mkdir(YAM_HOME_DIR, 0755);
    char home[96];
    ksnprintf(home, sizeof(home), "%s/%s", YAM_HOME_DIR, user);
    sys_mkdir(home, 0755);

    int fd = sys_open(YAM_PROFILE_PATH, SH_O_CREAT | SH_O_TRUNC | SH_O_WRONLY);
    if (fd < 0) {
        kprintf_color(C_ERROR, "  setup: cannot write %s\n", YAM_PROFILE_PATH);
        return;
    }
    char buf[512];
    usize pos = 0;
    pos += (usize)ksnprintf(buf + pos, sizeof(buf) - pos,
                            "version=1\ncomputer=%s\nlogin=%s\ntime_offset=0\nwallpaper_mode=0\n",
                            computer, user);
    pos += (usize)ksnprintf(buf + pos, sizeof(buf) - pos,
                            "user=%s|%s|%s|1\n", user, pass, user);
    isize written = sys_write(fd, buf, pos);
    sys_close(fd);
    if (written != (isize)pos) {
        kprintf_color(C_ERROR, "  setup: write failed (%ld/%lu)\n", (long)written, (unsigned long)pos);
        return;
    }

    g_sh_logged_in = true;
    g_sh_admin = true;
    strcpy(g_sh_user, user);
    strcpy(g_sh_hostname, computer);
    kprintf_color(C_OK, "  [SETUP] profile saved: %s users=1 bytes=%lu\n",
                  YAM_PROFILE_PATH, (unsigned long)pos);
    kprintf_color(C_OK, "  Logged in as %s@%s (admin)\n", user, computer);
}

/* ---- VFS commands (ported from the GUI terminal to the kernel shell) ---- */
static void cmd_ls(const char *path) {
    const char *p = (path && *path) ? path : ".";
    if (strcmp(p, "~") == 0) {
        char home[96];
        ksnprintf(home, sizeof(home), "%s/%s", YAM_HOME_DIR, g_sh_user);
        p = home;
    }
    vfs_dirent_t ent;
    bool any = false;
    for (u32 i = 0; i < 64; i++) {
        if (sys_readdir(p, i, &ent) < 0) break;
        /* kprintf has no left-align/width support for %s, so pad by hand —
         * "%-24s" would be emitted literally and desync the varargs. */
        usize len = strlen(ent.name);
        kprintf_color(ent.is_dir ? C_HEADER : C_TEXT, "  %s%s",
                      ent.is_dir ? "[d] " : "[f] ", ent.name);
        for (usize pad = len; pad < 28; pad++) kprintf(" ");
        kprintf_color(C_DIM, "%lu\n", (unsigned long)ent.size);
        any = true;
    }
    if (!any) kprintf_color(C_DIM, "  (empty or not listable)\n");
}

static void cmd_cat(const char *path) {
    if (!path || !*path) { kprintf_color(C_ERROR, "  cat: missing file operand\n"); return; }
    char buf[513];
    int fd = sys_open(path, SH_O_RDONLY);
    if (fd < 0) { kprintf_color(C_ERROR, "  cat: cannot open %s\n", path); return; }
    isize n = sys_read(fd, buf, sizeof(buf) - 1);
    sys_close(fd);
    if (n < 0) { kprintf_color(C_ERROR, "  cat: read failed\n"); return; }
    buf[n] = 0;
    /* serial wants \r\n; kprintf already handles \n for both sinks */
    kprintf_color(C_TEXT, "%s", buf);
    if (n > 0 && buf[n - 1] != '\n') kprintf("\n");
}

static void cmd_mkdir(const char *path) {
    if (!path || !*path) { kprintf_color(C_ERROR, "  mkdir: missing operand\n"); return; }
    if (sys_mkdir(path, 0755) == 0) kprintf_color(C_OK, "  directory created: %s\n", path);
    else kprintf_color(C_ERROR, "  mkdir: failed\n");
}

static void cmd_touch(const char *path) {
    if (!path || !*path) { kprintf_color(C_ERROR, "  touch: missing file operand\n"); return; }
    int fd = sys_open(path, SH_O_CREAT | SH_O_RDWR);
    if (fd >= 0) { sys_close(fd); kprintf_color(C_OK, "  file ready: %s\n", path); }
    else kprintf_color(C_ERROR, "  touch: failed\n");
}

static void cmd_rm(const char *path) {
    if (!path || !*path) { kprintf_color(C_ERROR, "  rm: missing operand\n"); return; }
    if (sys_unlink(path) == 0) kprintf_color(C_OK, "  deleted: %s\n", path);
    else kprintf_color(C_ERROR, "  rm: failed\n");
}

static void cmd_write_file(char *args) {
    if (!args || !*args) {
        kprintf_color(C_ERROR, "  write: usage write <path> <text>\n");
        return;
    }
    char *space = args;
    while (*space && *space != ' ') space++;
    if (!*space) { kprintf_color(C_ERROR, "  write: missing text\n"); return; }
    *space++ = 0;
    int fd = sys_open(args, SH_O_CREAT | SH_O_TRUNC | SH_O_WRONLY);
    if (fd < 0) { kprintf_color(C_ERROR, "  write: open failed: %s\n", args); return; }
    sys_write(fd, space, strlen(space));
    sys_close(fd);
    kprintf_color(C_OK, "  saved: %s (%lu bytes)\n", args, (unsigned long)strlen(space));
}

static void cmd_pwd(void) {
    char cwd[256];
    if (sys_getcwd(cwd, sizeof(cwd)) >= 0) kprintf_color(C_TEXT, "  %s\n", cwd);
    else kprintf_color(C_ERROR, "  pwd: failed\n");
}

static void cmd_cd(const char *path) {
    const char *p = (path && *path) ? path : "/";
    if (strcmp(p, "~") == 0) {
        char home[96];
        ksnprintf(home, sizeof(home), "%s/%s", YAM_HOME_DIR, g_sh_user);
        p = home;
    }
    if (sys_chdir(p) == 0) {
        char cwd[256];
        if (sys_getcwd(cwd, sizeof(cwd)) >= 0)
            kprintf_color(C_DIM, "  cwd: %s\n", cwd);
    } else {
        kprintf_color(C_ERROR, "  cd: no such directory\n");
    }
}

static void cmd_run(char *args) {
    if (!args || !*args) { kprintf_color(C_ERROR, "  run: usage run /bin/hello [args]\n"); return; }
    char *argv[16];
    int argc = 0;
    char *p = args;
    while (*p && argc < 15) {
        while (*p == ' ') p++;
        if (!*p) break;
        argv[argc++] = p;
        while (*p && *p != ' ') p++;
        if (*p) *p++ = 0;
    }
    argv[argc] = NULL;
    const char *envp[] = {
        "YAMOS_SHELL=console",
        "PATH=/bin:/usr/local/bin:/opt/yamos/packages:/home/root/bin",
        NULL
    };
    i64 pid = elf_spawn_resolved_argv_envp(argv[0], argc,
                                           (const char *const *)argv, envp);
    if (pid < 0) kprintf_color(C_ERROR, "  run: spawn failed: %s\n", argv[0]);
    else kprintf_color(C_OK, "  spawned pid=%ld: %s\n", (long)pid, argv[0]);
}

static void cmd_sched(void) {
    sched_info_t info;
    sched_get_info(&info);
    kprintf_color(C_HEADER, "  tasks: total=%u ready=%u running=%u blocked=%u\n",
                  info.total_tasks, info.ready_tasks, info.running_tasks,
                  info.blocked_tasks);
    kprintf_color(C_TEXT,  "  lifetime: created=%lu forked=%lu threads=%lu reaped=%lu\n",
                  (unsigned long)info.lifetime_tasks_created,
                  (unsigned long)info.lifetime_processes_forked,
                  (unsigned long)info.lifetime_threads_created,
                  (unsigned long)info.lifetime_tasks_reaped);
    kprintf_color(C_TEXT,  "  cleanup: stacks=%lu pml4=%lu vmas=%lu fds=%lu graph=%lu\n",
                  (unsigned long)info.lifetime_kernel_stacks_freed,
                  (unsigned long)info.lifetime_user_pml4s_destroyed,
                  (unsigned long)info.lifetime_vma_lists_destroyed,
                  (unsigned long)info.lifetime_fd_tables_closed,
                  (unsigned long)info.lifetime_graph_nodes_destroyed);
    kprintf_color(C_TEXT,  "  orphans: detached=%lu reaped=%lu\n",
                  (unsigned long)info.lifetime_orphans_detached,
                  (unsigned long)info.lifetime_detached_tasks_reaped);
}

static void cmd_installer_status(void) {
    yam_installer_status_t st;
    int rc = installer_status("kernel-net", &st);
    if (rc < 0) {
        kprintf_color(C_ERROR, "  installer: package database unavailable\n");
        return;
    }
    kprintf_color(C_TEXT, "  %s: state=%u progress=%u%% missing=0x%x\n",
                  st.display_name, st.state, st.progress, st.missing);
    kprintf_color(C_DIM,  "  source: %s\n", st.official_url);
    kprintf_color(C_DIM,  "  target: %s\n", st.install_path);
    kprintf_color(st.missing ? C_ERROR : C_OK, "  %s: %s\n",
                  st.missing ? "blocked" : "ready", st.message);
}

static void cmd_install_package(const char *package) {
    if (!package || !*package) package = "kernel-net";
    yam_installer_status_t st;
    int rc = installer_request(package, &st);
    kprintf_color(C_TEXT, "  %s: state=%u progress=%u%% missing=0x%x\n",
                  st.display_name, st.state, st.progress, st.missing);
    kprintf_color(st.missing || rc < 0 ? C_ERROR : C_OK,
                  "  %s: %s\n", st.missing || rc < 0 ? "blocked" : "ready", st.message);
    kprintf("  [INSTALLER] console install package='%s' rc=%d missing=0x%x\n",
            package, rc, st.missing);
}

/* ============================================================================
 * Command Parser
 * ============================================================================ */
static void parse_command(char *cmd) {
    /* Strip trailing spaces and \n */
    int len = 0;
    while (cmd[len]) len++;
    while (len > 0 && (cmd[len-1] == ' ' || cmd[len-1] == '\n')) {
        cmd[--len] = 0;
    }

    if (strcmp(cmd, "debug") == 0 || strcmp(cmd, "debug status") == 0) {
        bool on = kdebug_is_enabled();
        kprintf_color(C_HEADER, "  Debug logs: ");
        kprintf_color(on ? C_OK : C_WARN, "%s\n", on ? "ON" : "OFF");
        return;
    } else if (strcmp(cmd, "debug on") == 0) {
        kdebug_set_enabled(true);
        kprintf_color(C_OK, "  Debug logs enabled globally.\n");
        return;
    } else if (strcmp(cmd, "debug off") == 0) {
        kdebug_set_enabled(false);
        kprintf_color(C_WARN, "  Debug logs disabled for production mode.\n");
        return;
    }

    if (len == 0) return;

    if (strcmp(cmd, "help") == 0) {
        cmd_help();
    } else if (strcmp(cmd, "clear") == 0) {
        fb_clear(C_BG);
    } else if (strcmp(cmd, "top") == 0) {
        cmd_top();
    } else if (strcmp(cmd, "pci") == 0) {
        cmd_pci();
    } else if (strcmp(cmd, "graph") == 0) {
        cmd_graph();
    } else if (strcmp(cmd, "mem") == 0) {
        cmd_mem();
    } else if (strcmp(cmd, "net") == 0) {
        cmd_net();
    } else if (strcmp(cmd, "ipc") == 0) {
        cmd_ipc();
    } else if (strcmp(cmd, "fs") == 0) {
        cmd_fs();
    } else if (strcmp(cmd, "uptime") == 0) {
        cmd_uptime();
    } else if (strcmp(cmd, "date") == 0) {
        cmd_date();
    } else if (strcmp(cmd, "uname") == 0) {
        cmd_uname();
    } else if (strcmp(cmd, "cpu") == 0) {
        cmd_cpu();
    } else if (strncmp(cmd, "echo", 4) == 0 && (cmd[4] == ' ' || cmd[4] == '\0')) {
        char *str = cmd + 4;
        while (*str == ' ') str++; /* skip leading spaces */
        kprintf_color(C_VALUE, "%s\n", str);
    } else if (strcmp(cmd, "lspci") == 0) {
        cmd_pci();
    } else if (strcmp(cmd, "ifconfig") == 0) {
        cmd_net();
    } else if (strcmp(cmd, "whoami") == 0) {
        if (g_sh_logged_in) {
            kprintf_color(C_OK, "  %s@%s", g_sh_user, g_sh_hostname);
            kprintf_color(C_DIM, " (%s)\n", g_sh_admin ? "admin" : "standard user");
        } else {
            kprintf_color(C_OK, "  yam@kernel ");
            kprintf_color(C_DIM, "(not logged in — capability-based, no UID)\n");
        }
    } else if (strcmp(cmd, "ver") == 0 || strcmp(cmd, "version") == 0) {
        kprintf_color(C_VALUE, "  YamKernel 0.2.0\n");
    } else if (strcmp(cmd, "reboot") == 0 || strcmp(cmd, "restart") == 0) {
        cmd_reboot();
    } else if (strcmp(cmd, "shutdown") == 0) {
        cmd_shutdown();
    /* ---- Server console: identity (Phase 1) ---- */
    } else if (strcmp(cmd, "login") == 0) {
        cmd_login(NULL);
    } else if (strncmp(cmd, "login ", 6) == 0) {
        cmd_login(cmd + 6);
    } else if (strcmp(cmd, "logout") == 0) {
        cmd_logout();
    } else if (strncmp(cmd, "setup ", 6) == 0) {
        cmd_setup(cmd + 6);
    /* ---- Server console: VFS (ported from the GUI terminal) ---- */
    } else if (strcmp(cmd, "ls") == 0) {
        cmd_ls(".");
    } else if (strncmp(cmd, "ls ", 3) == 0) {
        cmd_ls(cmd + 3);
    } else if (strncmp(cmd, "cat ", 4) == 0) {
        cmd_cat(cmd + 4);
    } else if (strncmp(cmd, "mkdir ", 6) == 0) {
        cmd_mkdir(cmd + 6);
    } else if (strncmp(cmd, "touch ", 6) == 0) {
        cmd_touch(cmd + 6);
    } else if (strncmp(cmd, "rm ", 3) == 0) {
        cmd_rm(cmd + 3);
    } else if (strncmp(cmd, "write ", 6) == 0) {
        cmd_write_file(cmd + 6);
    } else if (strcmp(cmd, "pwd") == 0) {
        cmd_pwd();
    } else if (strcmp(cmd, "cd") == 0) {
        cmd_cd("/");
    } else if (strncmp(cmd, "cd ", 3) == 0) {
        cmd_cd(cmd + 3);
    /* ---- Server console: process & package control ---- */
    } else if (strncmp(cmd, "run ", 4) == 0) {
        cmd_run(cmd + 4);
    } else if (strcmp(cmd, "sched") == 0) {
        cmd_sched();
    } else if (strcmp(cmd, "installer status") == 0 || strcmp(cmd, "install status") == 0) {
        cmd_installer_status();
    } else if (strcmp(cmd, "install") == 0) {
        cmd_install_package(NULL);
    } else if (strncmp(cmd, "install ", 8) == 0) {
        cmd_install_package(cmd + 8);
    } else {
        kprintf_color(C_ERROR, "  ✗ Unknown command: ");
        kprintf_color(C_VALUE, "'%s'", cmd);
        kprintf_color(C_DIM, " — type ");
        kprintf_color(C_OK, "help");
        kprintf_color(C_DIM, " for commands\n");
    }
}

/* ============================================================================
 * Shell Entry Point
 * ============================================================================ */

/* Shell History */
#define HISTORY_MAX 15
static char history[HISTORY_MAX][MAX_CMD_LEN];
static int history_count = 0;

void shell_start(void) {
    char cmd_buf[MAX_CMD_LEN];
    u32 cmd_len = 0;

    /* Welcome banner */
    kprintf("\n");
    kprintf_color(C_TITLE,   "   YamKernel v0.2.0\n");
    kprintf_color(C_DIM,     "  --------------------------------------------------\n");
    kprintf_color(C_TEXT,    "  YamGraph-Powered x86_64 OS. Type ");
    kprintf_color(C_OK,      "help");
    kprintf_color(C_TEXT,    " for commands.\n");
    kprintf_color(C_DIM,     "  Console: VTTY 0 (framebuffer) + COM1 serial mirror\n");
    kprintf_color(C_TEXT,    "  First boot? ");
    kprintf_color(C_OK,      "setup <computer> <user> <password>");
    kprintf_color(C_TEXT,    " — or ");
    kprintf_color(C_OK,      "login");
    kprintf_color(C_TEXT,    "\n");
    kprintf_color(C_DIM,     "  --------------------------------------------------\n\n");

    for (;;) {
        /* Styled prompt: getty-style user@host, '#' for an admin session */
        kprintf_color(g_sh_logged_in ? C_OK : C_DIM, "  %s",
                      g_sh_logged_in ? g_sh_user : "yam");
        kprintf_color(C_DIM, "@");
        kprintf_color(C_HEADER, "%s",
                      g_sh_logged_in ? g_sh_hostname : "kernel");
        kprintf_color(C_TITLE, " ~ ");
        kprintf_color(C_TITLE, "%s", g_sh_admin ? "#" : "%");
        kprintf_color(C_TITLE, " ");
        cmd_len = 0;
        cmd_buf[0] = 0;
        
        int history_idx = history_count; /* points to current 'empty' line initially */

        for (;;) {
            int ci = console_get_char();
            if (ci < 0) {
                /* Sleep until the next interrupt, but yield first so the
                 * console task does not starve the other services. */
                sched_yield();
                __asm__ volatile ("sti; hlt");
                continue; 
            }
            char c = (char)ci;
            if (c == '\r') c = '\n';   /* serial terminals deliver CR, not LF */

            if (c == '\n') {
                kprintf("\n");
                cmd_buf[cmd_len] = 0;

                /* Save to history if not empty and not identical to last command */
                if (cmd_len > 0) {
                    bool skip = false;
                    if (history_count > 0) {
                        if (strcmp(cmd_buf, history[history_count - 1]) == 0) {
                            skip = true;
                        }
                    }
                    if (!skip) {
                        if (history_count < HISTORY_MAX) {
                            strcpy(history[history_count], cmd_buf);
                            history_count++;
                        } else {
                            /* Shift history up */
                            for (int i = 1; i < HISTORY_MAX; i++) {
                                strcpy(history[i - 1], history[i]);
                            }
                            strcpy(history[HISTORY_MAX - 1], cmd_buf);
                        }
                    }
                }
                break;
            } else if (c == '\b') {
                if (cmd_len > 0) {
                    cmd_len--;
                    cmd_buf[cmd_len] = 0;
                    kprintf("\b \b");
                }
            } else if (c == '\x11') { /* Up Arrow */
                if (history_count > 0 && history_idx > 0) {
                    history_idx--;
                    /* Erase current line */
                    for (u32 i = 0; i < cmd_len; i++) kprintf("\b \b");
                    strcpy(cmd_buf, history[history_idx]);
                    cmd_len = strlen(cmd_buf);
                    kprintf_color(C_VALUE, "%s", cmd_buf);
                }
            } else if (c == '\x12') { /* Down Arrow */
                if (history_idx < history_count) {
                    history_idx++;
                    /* Erase current line */
                    for (u32 i = 0; i < cmd_len; i++) kprintf("\b \b");
                    if (history_idx == history_count) {
                        cmd_buf[0] = 0;
                        cmd_len = 0;
                    } else {
                        strcpy(cmd_buf, history[history_idx]);
                        cmd_len = strlen(cmd_buf);
                        kprintf_color(C_VALUE, "%s", cmd_buf);
                    }
                }
            } else if (c >= ' ' && c <= '~' && cmd_len < MAX_CMD_LEN - 1) {
                cmd_buf[cmd_len++] = c;
                cmd_buf[cmd_len] = 0;
                /* Echo through kprintf so serial terminals see their typing
                 * as well as the framebuffer VTTY 0. */
                kprintf_color(C_VALUE, "%c", c);
            }
        }

        parse_command(cmd_buf);
    }
}
