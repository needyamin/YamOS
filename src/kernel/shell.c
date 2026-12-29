/* ============================================================================
 * YamKernel — Interactive Kernel Debug Shell (REPL)
 * Premium Terminal UI with Box-Drawing Characters
 * ============================================================================ */

#include "shell.h"
#include <yamos_version.h>
#include "lib/kprintf.h"
#include "lib/string.h"
#include "drivers/input/keyboard.h"
#include "drivers/video/framebuffer.h"
#include "drivers/bus/pci.h"
#include "mem/pmm.h"
#include "nexus/graph.h"
#include "cpu/cpuid.h"
#include "cpu/percpu.h"
#include "cpu/apic.h"
#include "cpu/tsc.h"
#include "drivers/crypto/virtio_rng.h"
#include "drivers/timer/pit.h"
#include "drivers/timer/rtc.h"
#include "net/net.h"
#include "net/yamfilter/yamfilter.h"
#include "net/remote_console.h"
#include "ipc/ipc.h"
#include "fs/vfs.h"
#include "sched/wait.h"
#include "lib/kdebug.h"
#include "drivers/serial/serial.h"
#include "sched/sched.h"
#include "fs/elf.h"
#include "os/services/installer/installer.h"
#include "os/services/ypkg/ypkg.h"
#include "lib/klog.h"
#include "os/services/config/yamos_config.h"
#include "os/services/config/onboarding.h"
#include "os/bin/service_manager.h"
#include "cpu/acpi.h"
#include "cpu/power.h"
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

/* Console identity: the kernel shell is the primary server UI now, so it
 * tracks the logged-in user like a real getty/login pair. Accounts come from
 * /etc/yamos/passwd (hashed), not from the old GUI profile file. */
static char g_sh_user[64]     = "nobody";
static char g_sh_hostname[64] = "yamkernel";
static bool g_sh_logged_in    = false;
static bool g_sh_admin        = false;
static u32  g_sh_uid          = 0xFFFFFFFFu;   /* nobody */
static u32  g_sh_gid          = 0xFFFFFFFFu;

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

static void cmd_clock(void) {
    u64 mono = clock_monotonic_ns();
    u64 real = clock_realtime_ns();
    apic_timer_stats_t ts;
    apic_timer_get_stats(&ts);
    kprintf_color(C_HEADER, "  Clocksource : %s (hv=%s kvm=%u)\n",
                  clock_source_name(), clock_hypervisor_name(), clock_kvm_active() ? 1u : 0u);
    kprintf_color(C_HEADER, "  Timer Mode  : %s (nohz=%u irqs=%lu halts=%lu suppressed=%lu)\n",
                  apic_timer_mode_name(), ts.nohz_enabled ? 1u : 0u,
                  (unsigned long)ts.total_timer_irqs,
                  (unsigned long)ts.total_cstate_halts,
                  (unsigned long)ts.total_suppressed_ticks);
    kprintf_color(C_DIM,    "  TSC Hz      : %lu\n", (unsigned long)clock_tsc_hz());
    kprintf_color(C_DIM,    "  Resolution  : %lu ns\n", (unsigned long)clock_res_ns());
    kprintf_color(C_VALUE,  "  Monotonic   : %lu.%09lu s\n",
                  (unsigned long)(mono / 1000000000ULL),
                  (unsigned long)(mono % 1000000000ULL));
    kprintf_color(C_VALUE,  "  Realtime    : %lu.%09lu s\n",
                  (unsigned long)(real / 1000000000ULL),
                  (unsigned long)(real % 1000000000ULL));
}

static void cmd_hypervisor(void) {
    apic_timer_stats_t ts;
    apic_timer_get_stats(&ts);
    virtio_rng_stats_t vr;
    virtio_rng_get_stats(&vr);
    kprintf_color(C_HEADER, "  Hypervisor  : %s\n", clock_hypervisor_name());
    kprintf_color(C_VALUE,  "  Clocksource : %s (kvm_clock=%u tsc_deadline=%u nohz=%u mode=%s)\n",
                  clock_source_name(), clock_kvm_active() ? 1u : 0u,
                  ts.tsc_deadline ? 1u : 0u, ts.nohz_enabled ? 1u : 0u,
                  apic_timer_mode_name());
    kprintf_color(C_VALUE,  "  Timer Stats : total_irqs=%lu cpu0=%lu cpu1=%lu cstate_halts=%lu suppressed=%lu\n",
                  (unsigned long)ts.total_timer_irqs,
                  (unsigned long)ts.per_cpu_timer_irqs[0],
                  (unsigned long)ts.per_cpu_timer_irqs[1],
                  (unsigned long)ts.total_cstate_halts,
                  (unsigned long)ts.total_suppressed_ticks);
    kprintf_color(C_VALUE,  "  VirtIO-RNG  : present=%u mode=%s bytes=%lu health=%s\n",
                  vr.present ? 1u : 0u, vr.modern ? "modern" : "legacy",
                  (unsigned long)vr.bytes_drawn, vr.health_ok ? "PASS" : "N/A");
}

__attribute__((noinline))
static void yamos_deliberate_pf_test(void) {
    kprintf_color(0xFFFFAA33, "[FAULT-TEST] Triggering deliberate kernel #PF...\n");
    volatile u64 *bad = (volatile u64 *)0xFFFFFFFF90000000ULL;
    (void)*bad;
}

/* ============================================================================
 * COMMAND: help
 * ============================================================================ */
static void cmd_help(void) {
    kprintf("\n");
    kprintf_color(C_TITLE,   "  " YAMOS_VERSION_LINE "\n");
    kprintf_color(C_DIM,     "  --------------------------------------------------\n");
    kprintf_color(C_HEADER,  "  SYSTEM INFO\n");
    kprintf_color(C_OK,      "    top       "); kprintf_color(C_TEXT, "System dashboard (btop-style)\n");
    kprintf_color(C_OK,      "    mem       "); kprintf_color(C_TEXT, "Memory usage & allocation\n");
    kprintf_color(C_OK,      "    cpu       "); kprintf_color(C_TEXT, "CPU model & features\n");
    kprintf_color(C_OK,      "    irq       "); kprintf_color(C_TEXT, "IO-APIC routing table; 'irq test' proves delivery\n");
    kprintf_color(C_OK,      "    pci       "); kprintf_color(C_TEXT, "Detected PCIe hardware\n");
    kprintf_color(C_OK,      "    graph     "); kprintf_color(C_TEXT, "YamGraph node/edge topology\n");
    kprintf_color(C_OK,      "    uname     "); kprintf_color(C_TEXT, "Kernel version information\n");
    kprintf_color(C_OK,      "    uptime    "); kprintf_color(C_TEXT, "System running time\n");
    kprintf_color(C_OK,      "    date      "); kprintf_color(C_TEXT, "Current RTC date and time\n\n");
    kprintf_color(C_HEADER,  "  SUBSYSTEMS\n");
    kprintf_color(C_OK,      "    ipc       "); kprintf_color(C_TEXT, "Inter-Process Comm status\n");
    kprintf_color(C_OK,      "    fs        "); kprintf_color(C_TEXT, "Virtual Filesystem (VFS)\n\n");
    kprintf_color(C_HEADER,  "  NETWORK\n");
    kprintf_color(C_OK,      "    ip link   "); kprintf_color(C_TEXT, "eth0 link state, MAC, carrier\n");
    kprintf_color(C_OK,      "    ip addr   "); kprintf_color(C_TEXT, "Addresses (alias: ifconfig, net)\n");
    kprintf_color(C_OK,      "    ip addr set "); kprintf_color(C_TEXT, "ip addr set 10.0.2.15/24  (static, persisted)\n");
    kprintf_color(C_OK,      "    ip addr dhcp "); kprintf_color(C_TEXT, "Switch eth0 back to DHCP\n");
    kprintf_color(C_OK,      "    ip route  "); kprintf_color(C_TEXT, "ip route [set default via <gw>]\n");
    kprintf_color(C_OK,      "    ping HOST "); kprintf_color(C_TEXT, "ICMP echo: ping <host|ip> [count]\n");
    kprintf_color(C_OK,      "    netstat   "); kprintf_color(C_TEXT, "Live TCP/UDP sockets and listeners\n\n");
    kprintf_color(C_HEADER,  "  SESSION (server console)\n");
    kprintf_color(C_OK,      "    login     "); kprintf_color(C_TEXT, "Log in: login [user] (prompts for password)\n");
    kprintf_color(C_OK,      "    logout    "); kprintf_color(C_TEXT, "End the current console session (also: exit)\n");
    kprintf_color(C_OK,      "    setup     "); kprintf_color(C_TEXT, "First boot: setup <computer> <user> <password>\n");
    kprintf_color(C_OK,      "    wizard    "); kprintf_color(C_TEXT, "First-run wizard: hostname, password, TOTP, timezone, opt-ins\n");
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
    kprintf_color(C_HEADER,  "  USERS & HOST\n");
    kprintf_color(C_OK,      "    useradd   "); kprintf_color(C_TEXT, "Create a user: useradd <name> [password]\n");
    kprintf_color(C_OK,      "    passwd    "); kprintf_color(C_TEXT, "Change a password: passwd [user]\n");
    kprintf_color(C_OK,      "    userdel   "); kprintf_color(C_TEXT, "Delete a user: userdel <name>\n");
    kprintf_color(C_OK,      "    su        "); kprintf_color(C_TEXT, "Switch user: su [user]\n");
    kprintf_color(C_OK,      "    hostname  "); kprintf_color(C_TEXT, "Show or set the machine name\n\n");
    kprintf_color(C_HEADER,  "  SERVICES\n");
    kprintf_color(C_OK,      "    service   "); kprintf_color(C_TEXT, "service list | status|start|stop|restart <name>\n\n");
    kprintf_color(C_HEADER,  "  PROCESS & PACKAGES\n");
    kprintf_color(C_OK,      "    run PROG  "); kprintf_color(C_TEXT, "Spawn an ELF, e.g. run /bin/hello\n");
    kprintf_color(C_OK,      "    sched     "); kprintf_color(C_TEXT, "Task lifetime & cleanup counters\n");
    kprintf_color(C_OK,      "    ypkg      "); kprintf_color(C_TEXT, "ypkg update | list | install <pkg> | remove <pkg>\n\n");
    kprintf_color(C_HEADER,  "  LOGS & STORAGE\n");
    kprintf_color(C_OK,      "    dmesg     "); kprintf_color(C_TEXT, "Kernel/service log ring (dmesg -c clears)\n");
    kprintf_color(C_OK,      "    mounts    "); kprintf_color(C_TEXT, "Mounted filesystems and their backing device\n\n");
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

    static const char *znames[ZONE_COUNT] = { "DMA", "DMA32", "Normal" };
    for (int z = 0; z < ZONE_COUNT; z++) {
        const mem_zone_t *mz = pmm_get_zone((mem_zone_type_t)z);
        if (!mz || mz->total_pages == 0) continue;
        kprintf_color(C_DIM, "  Zone %-6s: ", znames[z]);
        kprintf_color(C_VALUE, "%lu", mz->free_pages);
        kprintf_color(C_DIM, " / %lu free (%lu allocs)\n", mz->total_pages, mz->alloc_count);
    }
    bool audit_ok = pmm_audit_zones();
    kprintf_color(C_DIM, "  Audit  : ");
    kprintf_color(audit_ok ? C_OK : C_ERROR, "%s\n", audit_ok ? "OK" : "MISMATCH");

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

    /* ---- NETWORK Section ----
     * Link state, address and driver come from net_interface_t so this block
     * cannot name a NIC that is not bound. The two throughput figures are
     * still placeholders: nothing samples rx_bytes/tx_bytes over time yet. */
    bool net_up = g_net_iface.link_up ? g_net_iface.link_up() : false;
    kprintf_color(C_HEADER,  "  [NET]  ");
    kprintf_color(C_OK,      "▼ 14.2 KB/s   ");
    kprintf_color(C_TITLE,   "▲ 4.1 KB/s    ");
    kprintf_color(C_TEXT,    "eth0: "); kprintf_color(net_up ? C_OK : C_WARN, "%s\n", net_up ? "UP" : "DOWN");

    if (g_net_iface.ip_addr) {
        u32 ip = g_net_iface.ip_addr;
        kprintf_color(C_DIM, "      ├─ IPv4    : ");
        kprintf_color(C_TEXT, "%u.%u.%u.%u", (ip >> 24) & 0xFF, (ip >> 16) & 0xFF,
                      (ip >> 8) & 0xFF, ip & 0xFF);
    } else {
        kprintf_color(C_DIM, "      ├─ IPv4    : "); kprintf_color(C_WARN, "none");
    }
    kprintf_color(C_DIM,     "      └─ Driver  : ");
    kprintf_color(C_TEXT,    "%s    ", g_net_iface.name ? g_net_iface.name : "none");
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
/* Phase 4 t4: privileged ordered reboot. A logged-in non-admin session is
 * denied; the pre-login boot console remains the operator console (probes and
 * recovery rely on it). Services stop in reverse order and filesystems sync
 * before the clean reset. */
static void cmd_reboot(void) {
    if (g_sh_logged_in && !g_sh_admin) {
        kprintf_color(C_ERROR, "  reboot: permission denied (admin login required)\n");
        return;
    }
    kprintf_color(C_WARN, "\n  ↻ Rebooting YamKernel...\n");
    int stopped = yam_service_shutdown_all();
    kprintf_color(C_DIM, "  [POWER] stopped %d service(s), filesystems synced\n", stopped);
    power_clean_reset();
}

/* ============================================================================
 * COMMAND: shutdown
 * ============================================================================ */
static void cmd_shutdown(void) {
    if (g_sh_logged_in && !g_sh_admin) {
        kprintf_color(C_ERROR, "  shutdown: permission denied (admin login required)\n");
        return;
    }
    kprintf_color(C_ERROR, "\n  Shutting down YamOS...\n");
    int stopped = yam_service_shutdown_all();
    kprintf_color(C_DIM, "  [POWER] stopped %d service(s), filesystems synced\n", stopped);
    if (!power_acpi_s5()) {
        kprintf_color(C_ERROR, "  shutdown failed (no ACPI power management?). System halted.\n");
    }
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
    kprintf_color(C_HEADER, "  " YAMOS_NAME);
    kprintf_color(C_TEXT,   " version ");
    kprintf_color(C_VALUE,  YAMOS_VERSION " ");
    kprintf_color(C_DIM,    "(" YAMOS_ARCH "-elf-gcc) " YAMOS_MODEL "\n");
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
 * COMMAND: irq
 *
 * Reads the interrupt routing state back instead of trusting it.
 *
 * `irq` dumps the IO-APIC redirection table plus the LAPIC's TPR/SVR/ISR/IRR.
 * `irq test` arms a spare vector on IRQ0 (the PIT, which is provably running)
 * and reports how many interrupts actually landed in 100 ms. That last part is
 * the difference between "the entry looks right" and "delivery works" — the two
 * were conflated once already, and docs/known-issues.md carried the result.
 * ============================================================================ */
#define IRQ_PROBE_VECTOR 0x22   /* free: 0x20 LAPIC timer, 0x21 kbd, 0x2C mouse */

static void cmd_irq(const char *args) {
    if (args && strncmp(args, "test", 4) == 0) {
        kprintf_color(C_DIM, "  PIT counter running: %s\n",
                      pit_counter_running() ? "yes" : "NO");
        kprintf_color(C_DIM, "  arming ISA IRQ0 (PIT) -> vector 0x%x, edge, 100 ms\n", IRQ_PROBE_VECTOR);
        ioapic_probe_begin_trig(0, IRQ_PROBE_VECTOR, false);
        kprintf_color(C_DIM, "  resolved to GSI %u via the MADT override table\n", ioapic_probe_gsi());
        pit_sleep_ms(100);
        u32 edge_hits = ioapic_probe_count();
        ioapic_probe_end(0);

        kprintf_color(C_DIM, "  arming ISA IRQ0 (PIT) -> vector 0x%x, level, 100 ms\n", IRQ_PROBE_VECTOR);
        ioapic_probe_begin_trig(0, IRQ_PROBE_VECTOR, true);
        pit_sleep_ms(100);
        u32 lvl_hits = ioapic_probe_count();
        ioapic_probe_end(0);

        u32 hits = edge_hits + lvl_hits;
        if (edge_hits) kprintf_color(C_OK,    "  edge  delivered %u\n", edge_hits);
        else           kprintf_color(C_ERROR, "  edge  delivered 0\n");
        if (lvl_hits)  kprintf_color(C_OK,    "  level delivered %u\n", lvl_hits);
        else           kprintf_color(C_ERROR, "  level delivered 0\n");

        /* Same vector, same handler, but injected by the LAPIC itself. This is
         * the control: it separates "the LAPIC/IDT/EOI path is broken" from
         * "the chipset never forwards the line". */
        u32 ipi = ioapic_probe_self_ipi(IRQ_PROBE_VECTOR);
        if (ipi == 0) {
            kprintf_color(C_ERROR, "  self-IPI delivered 0 interrupts (LAPIC path broken)\n");
        } else {
            kprintf_color(C_OK,    "  self-IPI delivered %u (LAPIC path works)\n", ipi);
        }

        if (hits == 0 && ipi > 0)
            kprintf_color(C_WARN, "  -> plumbing works, the chipset is not forwarding ISA lines\n");
        else if (hits == 0 && ipi == 0)
            kprintf_color(C_WARN, "  -> LAPIC delivery itself is broken; routing is not the issue\n");
        return;
    }
    ioapic_dump();
}

/* ============================================================================
 * Server console — networking (Phase 5)
 *
 * Everything here reports real state, and it reports it through
 * net_interface_t only: link state from g_net_iface.link_up, counters from
 * g_net_iface.stats, the driver's name from g_net_iface.name. No command names
 * a NIC, so a virtio-net boot and an e1000 boot print the same screen with
 * different numbers — and neither can print a driver that is not bound.
 * ============================================================================ */

/* Right-pad by hand: kprintf's width handling is not dependable for %s. */
static void sh_pad(usize len, usize width) {
    for (usize i = len; i < width; i++) kprintf(" ");
}

static void net_ip_str(char *out, usize cap, u32 ip) {
    ksnprintf(out, cap, "%u.%u.%u.%u",
              (ip >> 24) & 0xFF, (ip >> 16) & 0xFF, (ip >> 8) & 0xFF, ip & 0xFF);
}

/* Parses "a.b.c.d" (no prefix). Returns false for anything else, so callers
 * can fall back to a DNS lookup. */
static bool net_parse_ip(const char *s, u32 *out) {
    if (!s || !*s) return false;
    u32 addr = 0;
    int part = 0;
    const char *p = s;
    while (part < 4) {
        if (*p < '0' || *p > '9') return false;
        u32 v = 0;
        int digits = 0;
        while (*p >= '0' && *p <= '9') {
            v = v * 10 + (u32)(*p - '0');
            p++;
            if (++digits > 3) return false;
        }
        if (v > 255) return false;
        addr = (addr << 8) | v;
        part++;
        if (part < 4) {
            if (*p != '.') return false;
            p++;
        }
    }
    if (*p != '\0' && *p != '/' && *p != ' ') return false;
    *out = addr;
    return true;
}

/* Parses "a.b.c.d/prefix" or "a.b.c.d" (default /24). */
static bool net_parse_cidr(const char *s, u32 *ip_out, u8 *prefix_out) {
    u32 ip = 0;
    if (!net_parse_ip(s, &ip)) return false;
    u8 prefix = 24;
    const char *slash = s;
    while (*slash && *slash != '/') slash++;
    if (*slash == '/') {
        const char *q = slash + 1;
        u32 v = 0;
        int digits = 0;
        while (*q >= '0' && *q <= '9') {
            v = v * 10 + (u32)(*q - '0');
            q++;
            if (++digits > 2) return false;
        }
        if (digits == 0 || v > 32) return false;
        prefix = (u8)v;
    }
    *ip_out = ip;
    *prefix_out = prefix;
    return true;
}

static void net_apply_static(u32 ip, u8 prefix, u32 gateway, u32 dns) {
    g_net_iface.ip_addr    = ip;
    g_net_iface.netmask    = net_mask_from_prefix(prefix);
    g_net_iface.gateway    = gateway;
    g_net_iface.dns_server = dns;
    g_net_iface.is_up      = true;
    g_net_iface.dhcp_done  = false;   /* static, not leased */
}

static void cmd_ip_link(void) {
    char ip_s[20], mask_s[20], mac[20];
    net_ip_str(ip_s, sizeof(ip_s), g_net_iface.ip_addr);
    net_ip_str(mask_s, sizeof(mask_s), g_net_iface.netmask);
    ksnprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x",
              g_net_iface.mac_addr[0], g_net_iface.mac_addr[1],
              g_net_iface.mac_addr[2], g_net_iface.mac_addr[3],
              g_net_iface.mac_addr[4], g_net_iface.mac_addr[5]);

    bool up = g_net_iface.link_up ? g_net_iface.link_up() : false;
    kprintf_color(C_HEADER, "1: ");
    kprintf_color(C_VALUE, "eth0");
    kprintf_color(C_DIM, ": <BROADCAST,MULTICAST,");
    kprintf_color(up ? C_OK : C_ERROR, up ? "UP" : "DOWN");
    kprintf_color(C_DIM, ",LOWER_UP> mtu 1500\n");
    kprintf_color(C_DIM, "    link/ether ");
    kprintf_color(C_TEXT, "%s", mac);
    kprintf_color(C_DIM, " brd ff:ff:ff:ff:ff:ff\n");
    kprintf_color(C_DIM, "    driver  ");
    kprintf_color(C_TEXT, "%s", g_net_iface.name ? g_net_iface.name : "none");
    /* Only drivers that have such a register provide the hook. */
    if (g_net_iface.status_word)
        kprintf_color(C_DIM, "  reg=0x%x\n", g_net_iface.status_word());
    else
        kprintf_color(C_DIM, "\n");
    kprintf_color(C_DIM, "    status  ");
    if (!g_net_iface.send) {
        kprintf_color(C_ERROR, "no driver bound\n");
    } else {
        kprintf_color(up ? C_OK : C_WARN, "%s", up ? "link up" : "no carrier");
        kprintf_color(C_DIM, "  ip=%s/%u\n", ip_s,
                      (unsigned)net_prefix_from_mask(g_net_iface.netmask));
    }

    kprintf_color(C_HEADER, "2: ");
    kprintf_color(C_VALUE, "lo");
    kprintf_color(C_DIM, ": <LOOPBACK,UP,LOWER_UP> mtu 65536\n");
    kprintf_color(C_DIM, "    link/loopback 00:00:00:00:00:00\n");
    kprintf_color(C_DIM, "    inet 127.0.0.1/8 scope host lo\n");
    (void)mask_s;
}

static void cmd_ip_addr(void) {
    char ip_s[20], mask_s[20], mac[20], brd_s[20];
    net_ip_str(ip_s, sizeof(ip_s), g_net_iface.ip_addr);
    net_ip_str(mask_s, sizeof(mask_s), g_net_iface.netmask);
    net_ip_str(brd_s, sizeof(brd_s), g_net_iface.ip_addr | ~g_net_iface.netmask);
    ksnprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x",
              g_net_iface.mac_addr[0], g_net_iface.mac_addr[1],
              g_net_iface.mac_addr[2], g_net_iface.mac_addr[3],
              g_net_iface.mac_addr[4], g_net_iface.mac_addr[5]);

    kprintf_color(C_HEADER, "1: ");
    kprintf_color(C_VALUE, "eth0");
    kprintf_color(C_DIM, ": <BROADCAST,MULTICAST,UP> mtu 1500\n");
    if (g_net_iface.ip_addr) {
        kprintf_color(C_DIM, "    inet ");
        kprintf_color(C_OK, "%s/%u", ip_s,
                      (unsigned)net_prefix_from_mask(g_net_iface.netmask));
        kprintf_color(C_DIM, " brd %s scope global eth0\n", brd_s);
        kprintf_color(C_DIM, "       valid_lft forever  preferred_lft forever  (%s)\n",
                      g_net_iface.dhcp_done ? "dhcp" : "static");
    } else {
        kprintf_color(C_DIM, "    inet ");
        kprintf_color(C_WARN, "0.0.0.0");
        kprintf_color(C_DIM, "  (no address: run `ip addr set <ip>/<pfx>` or `service restart dhcpd`)\n");
    }
    kprintf_color(C_DIM, "    link/ether %s\n", mac);

    kprintf_color(C_HEADER, "2: ");
    kprintf_color(C_VALUE, "lo");
    kprintf_color(C_DIM, ": <LOOPBACK,UP,LOWER_UP> mtu 65536\n");
    kprintf_color(C_DIM, "    inet 127.0.0.1/8 scope host lo\n");
    (void)mask_s;
}

static void cmd_ip_route(void) {
    char gw[20];
    net_ip_str(gw, sizeof(gw), g_net_iface.gateway);
    if (g_net_iface.gateway) {
        kprintf_color(C_DIM, "default via ");
        kprintf_color(C_TEXT, "%s", gw);
        kprintf_color(C_DIM, " dev eth0\n");
    } else {
        kprintf_color(C_WARN, "default route: none");
        kprintf_color(C_DIM, "  (set with `ip route set default via <gw>`)\n");
    }
    if (g_net_iface.ip_addr) {
        char net_s[20];
        u8 pfx = net_prefix_from_mask(g_net_iface.netmask);
        net_ip_str(net_s, sizeof(net_s), g_net_iface.ip_addr & g_net_iface.netmask);
        kprintf_color(C_DIM, "%s/%u dev eth0 scope link src ", net_s, (unsigned)pfx);
        char ip_s[20];
        net_ip_str(ip_s, sizeof(ip_s), g_net_iface.ip_addr);
        kprintf_color(C_TEXT, "%s\n", ip_s);
    }
}

static void ip_usage(void) {
    kprintf_color(C_DIM, "  usage:\n");
    kprintf_color(C_TEXT, "    ip link\n");
    kprintf_color(C_TEXT, "    ip addr\n");
    kprintf_color(C_TEXT, "    ip addr set <ip>/<prefix>\n");
    kprintf_color(C_TEXT, "    ip addr dhcp\n");
    kprintf_color(C_TEXT, "    ip route\n");
    kprintf_color(C_TEXT, "    ip route set default via <gateway>\n");
}

static void cmd_ip(const char *args) {
    if (!args || !*args) { cmd_ip_addr(); return; }

    if (strcmp(args, "link") == 0) { cmd_ip_link(); return; }
    if (strcmp(args, "addr") == 0 || strcmp(args, "a") == 0) { cmd_ip_addr(); return; }
    if (strcmp(args, "route") == 0 || strcmp(args, "r") == 0) { cmd_ip_route(); return; }

    if (strncmp(args, "addr set ", 9) == 0) {
        u32 ip = 0;
        u8 prefix = 24;
        if (!net_parse_cidr(args + 9, &ip, &prefix)) {
            kprintf_color(C_ERROR, "  ip: bad address '%s' (want a.b.c.d/prefix)\n", args + 9);
            return;
        }
        yam_net_cfg_t cfg;
        if (!yam_net_cfg_load(&cfg)) {
            cfg.mode = YAM_NET_STATIC; cfg.ip = 0; cfg.prefix = 24;
            cfg.gateway = 0; cfg.dns = 0;
        }
        cfg.mode   = YAM_NET_STATIC;
        cfg.ip     = ip;
        cfg.prefix = prefix;
        /* Keep an existing gateway/DNS: setting an address should not silently
         * drop the default route. */
        if (!cfg.gateway) cfg.gateway = g_net_iface.gateway;
        if (!cfg.dns)     cfg.dns     = g_net_iface.dns_server;

        net_apply_static(cfg.ip, cfg.prefix, cfg.gateway, cfg.dns);
        if (yam_net_cfg_save(&cfg)) {
            char s[20];
            net_ip_str(s, sizeof(s), ip);
            kprintf_color(C_OK, "  eth0: inet %s/%u (static, persisted to %s)\n",
                          s, (unsigned)prefix, YAM_CFG_NET);
        } else {
            kprintf_color(C_WARN, "  eth0: applied but %s could not be written\n",
                          YAM_CFG_NET);
        }
        return;
    }

    if (strcmp(args, "addr dhcp") == 0) {
        yam_net_cfg_t cfg;
        if (!yam_net_cfg_load(&cfg)) {
            cfg.ip = 0; cfg.prefix = 24; cfg.gateway = 0; cfg.dns = 0;
        }
        cfg.mode = YAM_NET_DHCP;
        if (yam_net_cfg_save(&cfg))
            kprintf_color(C_OK, "  eth0: mode=dhcp persisted - `service restart dhcpd` renews\n");
        else
            kprintf_color(C_ERROR, "  ip: cannot write %s\n", YAM_CFG_NET);
        return;
    }

    if (strncmp(args, "route set default via ", 22) == 0) {
        u32 gw = 0;
        if (!net_parse_ip(args + 22, &gw)) {
            kprintf_color(C_ERROR, "  ip: bad gateway '%s'\n", args + 22);
            return;
        }
        yam_net_cfg_t cfg;
        if (!yam_net_cfg_load(&cfg)) {
            cfg.mode = g_net_iface.dhcp_done ? YAM_NET_DHCP : YAM_NET_STATIC;
            cfg.ip = g_net_iface.ip_addr;
            cfg.prefix = net_prefix_from_mask(g_net_iface.netmask);
            cfg.dns = 0;
        }
        cfg.gateway = gw;
        g_net_iface.gateway = gw;
        if (yam_net_cfg_save(&cfg)) {
            char s[20];
            net_ip_str(s, sizeof(s), gw);
            kprintf_color(C_OK, "  default via %s (persisted to %s)\n", s, YAM_CFG_NET);
        } else {
            kprintf_color(C_WARN, "  applied but %s could not be written\n", YAM_CFG_NET);
        }
        return;
    }

    kprintf_color(C_ERROR, "  ip: unknown subcommand\n");
    ip_usage();
}

static void cmd_netstat(void) {
    net_sock_info_t socks[40];
    int n = net_tcp_snapshot(socks, 40);
    n += net_udp_snapshot(socks + n, 40 - n);

    kprintf("\n");
    kprintf_color(C_TITLE, "  Active Internet connections\n");
    kprintf_color(C_DIM, "  Proto  ");
    kprintf_color(C_DIM, "Local Address");
    sh_pad(13, 22);
    kprintf_color(C_DIM, "Foreign Address");
    sh_pad(15, 22);
    kprintf_color(C_DIM, "State\n");
    kprintf_color(C_DIM, "  -----------------------------------------------------------------\n");

    if (n == 0) {
        kprintf_color(C_DIM, "  (no sockets open)\n\n");
        return;
    }

    for (int i = 0; i < n; i++) {
        char local[32], remote[32];
        char lip[20], rip[20];
        net_ip_str(lip, sizeof(lip), socks[i].local_ip);
        net_ip_str(rip, sizeof(rip), socks[i].remote_ip);
        ksnprintf(local, sizeof(local), "%s:%u", lip, (unsigned)socks[i].local_port);
        if (socks[i].proto == IP_PROTO_TCP)
            ksnprintf(remote, sizeof(remote), "%s:%u", rip, (unsigned)socks[i].remote_port);
        else
            ksnprintf(remote, sizeof(remote), "*:*");

        kprintf_color(C_TEXT, "  %s", net_proto_name(socks[i].proto));
        sh_pad(strlen(net_proto_name(socks[i].proto)), 7);
        kprintf_color(C_VALUE, "%s", local);
        sh_pad(strlen(local), 22);
        kprintf_color(C_TEXT, "%s", remote);
        sh_pad(strlen(remote), 22);
        const char *state = socks[i].proto == IP_PROTO_TCP
                            ? net_sock_state_name(socks[i].state)
                            : (socks[i].listening ? "LISTEN" : "UNCONN");
        bool live = socks[i].listening || socks[i].state == SOCK_STATE_ESTABLISHED;
        kprintf_color(live ? C_OK : C_TEXT, "%s", state);
        if (socks[i].rx_queued) {
            kprintf_color(C_DIM, "  (rx %lu)", (unsigned long)socks[i].rx_queued);
        }
        kprintf("\n");
    }
    kprintf("\n");
}

static void cmd_ping(char *args) {
    if (!args || !*args) {
        kprintf_color(C_ERROR, "  ping: usage ping <host|ip> [count]\n");
        return;
    }
    char target[64];
    char count_s[8];
    target[0] = 0; count_s[0] = 0;
    {
        const char *p = args;
        usize n = 0;
        while (*p == ' ') p++;
        while (*p && *p != ' ' && n + 1 < sizeof(target)) target[n++] = *p++;
        target[n] = 0;
        while (*p == ' ') p++;
        n = 0;
        while (*p && *p != ' ' && n + 1 < sizeof(count_s)) count_s[n++] = *p++;
        count_s[n] = 0;
    }
    if (!target[0]) {
        kprintf_color(C_ERROR, "  ping: missing host\n");
        return;
    }

    int count = 4;
    if (count_s[0]) {
        count = 0;
        for (const char *c = count_s; *c >= '0' && *c <= '9'; c++) count = count * 10 + (*c - '0');
        if (count <= 0) count = 4;
        if (count > 20) count = 20;
    }

    u32 ip = 0;
    if (!net_parse_ip(target, &ip)) {
        kprintf_color(C_DIM, "  resolving %s ... ", target);
        if (dns_resolve(target, &ip) != 0 || !ip) {
            kprintf_color(C_ERROR, "cannot resolve\n");
            return;
        }
        char s[20];
        net_ip_str(s, sizeof(s), ip);
        kprintf_color(C_OK, "%s\n", s);
    }
    if (!g_net_iface.ip_addr) {
        kprintf_color(C_ERROR, "  ping: eth0 has no address (run `service restart dhcpd`)\n");
        return;
    }

    char ip_s[20];
    net_ip_str(ip_s, sizeof(ip_s), ip);
    kprintf_color(C_DIM, "  PING %s (%s): 32 data bytes\n", target, ip_s);

    int sent = 0, received = 0;
    u64 best_ns = 0, total_ns = 0;
    for (int i = 1; i <= count; i++) {
        sent++;
        u64 t0 = clock_monotonic_ns();
        int rc = icmp_ping(ip, (u16)i, 1000);
        u64 dt_ns = clock_monotonic_ns() - t0;
        if (rc == 0) {
            received++;
            total_ns += dt_ns;
            if (best_ns == 0 || dt_ns < best_ns) best_ns = dt_ns;
            u64 us = dt_ns / 1000ULL;
            kprintf_color(C_OK, "  32 bytes from %s", ip_s);
            kprintf_color(C_DIM, ": icmp_seq=%d time=%lu.%03lums\n",
                          i, (unsigned long)(us / 1000ULL), (unsigned long)(us % 1000ULL));
        } else {
            kprintf_color(C_ERROR, "  Request timeout for icmp_seq %d\n", i);
        }
    }
    kprintf_color(C_DIM, "  --- %s ping statistics ---\n", target);
    kprintf_color(C_TEXT, "  %d packets transmitted, %d received, %d%% packet loss\n",
                  sent, received, sent ? ((sent - received) * 100) / sent : 0);
    if (received) {
        u64 avg_us = (total_ns / (u64)received) / 1000ULL;
        u64 best_us = best_ns / 1000ULL;
        kprintf_color(C_TEXT, "  rtt min/avg = %lu.%03lu/%lu.%03lu ms\n",
                      (unsigned long)(best_us / 1000ULL), (unsigned long)(best_us % 1000ULL),
                      (unsigned long)(avg_us / 1000ULL), (unsigned long)(avg_us % 1000ULL));
    }
}

/* ============================================================================
 * COMMAND: ifconfig / net  (kept as an alias of `ip addr`)
 * ============================================================================ */
static void cmd_net(void) {
    net_hw_stats_t st;
    memset(&st, 0, sizeof(st));
    if (g_net_iface.stats) g_net_iface.stats(&st);
    char ip_s[20], mask_s[20], bc_s[20], mac[20];
    net_ip_str(ip_s, sizeof(ip_s), g_net_iface.ip_addr);
    net_ip_str(mask_s, sizeof(mask_s), g_net_iface.netmask);
    net_ip_str(bc_s, sizeof(bc_s), g_net_iface.ip_addr | ~g_net_iface.netmask);
    ksnprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x",
              g_net_iface.mac_addr[0], g_net_iface.mac_addr[1],
              g_net_iface.mac_addr[2], g_net_iface.mac_addr[3],
              g_net_iface.mac_addr[4], g_net_iface.mac_addr[5]);

    bool up = g_net_iface.link_up ? g_net_iface.link_up() : false;
    kprintf("\n");
    kprintf_color(C_VALUE, "eth0");
    kprintf_color(C_DIM, ": flags=4163<UP,BROADCAST,");
    kprintf_color(up ? C_OK : C_ERROR, "%s", up ? "RUNNING" : "NO-CARRIER");
    kprintf_color(C_DIM, ",MULTICAST>  mtu 1500\n");
    if (g_net_iface.ip_addr) {
        kprintf_color(C_DIM, "        inet ");
        kprintf_color(C_TEXT, "%s", ip_s);
        kprintf_color(C_DIM, "  netmask ");
        kprintf_color(C_TEXT, "%s", mask_s);
        kprintf_color(C_DIM, "  broadcast ");
        kprintf_color(C_TEXT, "%s", bc_s);
        kprintf_color(C_DIM, "  (%s)\n", g_net_iface.dhcp_done ? "dhcp" : "static");
    } else {
        kprintf_color(C_DIM, "        inet ");
        kprintf_color(C_WARN, "0.0.0.0");
        kprintf_color(C_DIM, "  (no lease: run `service restart dhcpd`)\n");
    }
    kprintf_color(C_DIM, "        ether ");
    kprintf_color(C_TEXT, "%s", mac);
    kprintf_color(C_DIM, "  driver %s  txqueuelen %lu\n",
                  g_net_iface.name ? g_net_iface.name : "none", (unsigned long)64);
    kprintf_color(C_DIM, "        RX packets %lu  bytes %lu  dropped %lu\n",
                  (unsigned long)st.rx_packets, (unsigned long)st.rx_bytes,
                  (unsigned long)st.rx_errors);
    kprintf_color(C_DIM, "        TX packets %lu  dropped %lu\n",
                  (unsigned long)st.tx_packets, (unsigned long)st.tx_errors);

    kprintf("\n");
    kprintf_color(C_VALUE, "lo");
    kprintf_color(C_DIM, ": flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n");
    kprintf_color(C_DIM, "        inet ");
    kprintf_color(C_TEXT, "127.0.0.1");
    kprintf_color(C_DIM, "  netmask ");
    kprintf_color(C_TEXT, "255.0.0.0");
    kprintf_color(C_DIM, "\n\n");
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
/* Console input multiplexer. A remote console client (phase 7, telnetd) feeds
 * the same session through rc_input_pop(); it is checked first so a client that
 * has already typed does not have to wait behind an idle keyboard. */
static int console_get_char(void) {
    int rc = rc_input_pop();
    if (rc >= 0)
        return rc;
    if (keyboard_has_key())
        return (unsigned char)keyboard_get_char();
    return serial_read_char();
}

#define YAM_HOME_DIR     "/home"

/* File open flags (mirror libc fcntl.h values used by the syscall ABI) */
#define SH_O_RDONLY 0x0000u
#define SH_O_WRONLY 0x0001u
#define SH_O_RDWR   0x0002u
#define SH_O_CREAT  0x0040u
#define SH_O_TRUNC  0x0200u

/* Defined below; declared here so the password helpers can use it. */
static void console_read_line(char *buf, usize cap, bool echo_off);

static void sh_apply_hostname(void) {
    if (!yam_hostname_get(g_sh_hostname, sizeof(g_sh_hostname)))
        strcpy(g_sh_hostname, "yamkernel");
}

static void sh_set_identity(const yam_account_t *a) {
    usize n = strlen(a->name);
    if (n >= sizeof(g_sh_user)) n = sizeof(g_sh_user) - 1;
    memcpy(g_sh_user, a->name, n);
    g_sh_user[n] = 0;
    g_sh_admin   = a->admin;
    g_sh_uid     = a->uid;
    g_sh_gid     = a->gid;
    g_sh_logged_in = true;
    task_t *cur = sched_current();
    if (cur) {
        cur->uid = a->uid;
        cur->gid = a->gid;
    }

    /* A session starts in its home directory, like a real login(1). If the
     * home is missing (or the account has none) fall back to the root so the
     * prompt still shows a sane cwd. */
    if (!a->home[0] || sys_chdir(a->home) != 0) (void)sys_chdir("/");
}

/* Prompt for a password twice and make sure the two entries match. */
static void sh_zero(void *p, usize n);
static bool sh_prompt_new_password(char *out, usize cap) {
    char again[64];
    kprintf_color(C_TEXT, "  new password: ");
    console_read_line(out, cap, true);
    if (!out[0]) {
        kprintf_color(C_ERROR, "  password unchanged (empty)\n");
        return false;
    }
    kprintf_color(C_TEXT, "  repeat password: ");
    console_read_line(again, sizeof(again), true);
    bool match = (strcmp(out, again) == 0);
    if (!match) {
        kprintf_color(C_ERROR, "  passwords do not match\n");
        sh_zero(out, cap);
    }
    sh_zero(again, sizeof(again));
    return match;
}

/* Require an admin console session for account/hostname changes. */
static bool sh_require_admin(const char *what) {
    if (g_sh_logged_in && g_sh_admin) return true;
    kprintf_color(C_ERROR, "  %s: permission denied (log in as an admin)\n", what);
    return false;
}

/* P2-T6: wipe secret material from kernel stack buffers. */
static void sh_zero(void *p, usize n) {
    volatile u8 *v = (volatile u8 *)p;
    while (n--) *v++ = 0;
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
             * tick and starve the other services / boot probes. */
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
    if (g_sh_logged_in) {
        kprintf_color(C_WARN, "  already logged in as %s (use logout or su)\n", g_sh_user);
        return;
    }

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

    yam_account_t acct;
    bool verified = yam_account_verify(user, pass, &acct);
    sh_zero(pass, sizeof(pass));
    if (!verified) {
        kprintf_color(C_ERROR, "  Login incorrect\n");
        kprintf_color(C_DIM, "  [LOGIN] failed user='%s'\n", user);
        return;
    }

    if (acct.must_change) {
        kprintf_color(C_WARN, "  password change required for %s\n", user);
        char newpw[64];
        if (!sh_prompt_new_password(newpw, sizeof(newpw)) ||
            !yam_account_set_ex(user, newpw, acct.admin, false)) {
            sh_zero(newpw, sizeof(newpw));
            kprintf_color(C_ERROR, "  login: password rotation failed; login aborted\n");
            return;
        }
        sh_zero(newpw, sizeof(newpw));
        acct.must_change = false;
    }

    sh_set_identity(&acct);
    sh_apply_hostname();
    kprintf_color(C_OK, "  Login ok: %s@%s%s\n", user,
                  g_sh_hostname[0] ? g_sh_hostname : "yamkernel",
                  acct.admin ? " (admin)" : "");
    kprintf_color(C_DIM, "  [LOGIN] console login user='%s' uid=%u admin=%d\n",
                  user, acct.uid, acct.admin ? 1 : 0);
}

static void cmd_logout(void) {
    if (!g_sh_logged_in) {
        kprintf_color(C_DIM, "  (not logged in)\n");
        return;
    }
    g_sh_logged_in = false;
    g_sh_admin = false;
    g_sh_uid = 0xFFFFFFFFu;
    g_sh_gid = 0xFFFFFFFFu;
    strcpy(g_sh_user, "nobody");
    sh_apply_hostname();
    kprintf_color(C_OK, "  Logged out.\n");
}

/* su [user] — switch identity after proving you know the target password. */
static void cmd_su(char *args) {
    char user[64] = "root";
    if (args && *args) {
        usize l = strlen(args);
        if (l >= sizeof(user)) l = sizeof(user) - 1;
        memcpy(user, args, l);
        user[l] = 0;
    }

    char pass[64];
    kprintf_color(C_TEXT, "  password for %s: ", user);
    console_read_line(pass, sizeof(pass), true);

    yam_account_t acct;
    bool verified = yam_account_verify(user, pass, &acct);
    sh_zero(pass, sizeof(pass));
    if (!verified) {
        kprintf_color(C_ERROR, "  su: authentication failure\n");
        return;
    }
    sh_set_identity(&acct);
    kprintf_color(C_OK, "  Now %s@%s%s\n", acct.name, g_sh_hostname,
                  acct.admin ? " (admin)" : "");
}

/* setup <computer> <user> <password> — first-boot provisioning. Writes the
 * hostname and an admin account into /etc/yamos (no GUI profile file). */
static void cmd_setup(char *args) {
    if (!args || !*args) {
        kprintf_color(C_ERROR, "  usage: setup <computer> <user> <password>\n");
        return;
    }

    char *fields[3] = {0, 0, 0};
    int fc = 0;
    char *p = args;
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

    const char *computer = fields[0];
    const char *user     = fields[1];
    const char *pass     = fields[2];

    if (!yam_hostname_set(computer)) {
        kprintf_color(C_ERROR, "  setup: cannot write %s\n", YAM_CFG_HOSTNAME);
        return;
    }
    if (!yam_account_set(user, pass, true)) {
        sh_zero((void *)pass, strlen(pass));
        kprintf_color(C_ERROR, "  setup: cannot write %s\n", YAM_CFG_PASSWD);
        return;
    }
    sh_zero((void *)pass, strlen(pass));

    char home[96];
    ksnprintf(home, sizeof(home), "%s/%s", YAM_HOME_DIR, user);
    sys_mkdir(YAM_HOME_DIR, 0755);
    sys_mkdir(home, 0755);

    sh_apply_hostname();
    yam_account_t acct;
    if (yam_account_lookup(user, &acct)) {
        /* DAC: hand the new home directory to the account owner. */
        (void)sys_chown(home, acct.uid, acct.gid);
        sh_set_identity(&acct);
    }

    kprintf_color(C_OK, "  [SETUP] hostname=%s account=%s (admin) written to %s\n",
                  computer, user, YAM_CFG_DIR);
    kprintf_color(C_OK, "  Logged in as %s@%s\n", user, computer);
}

/* ============================================================================
 * Phase 3 — first-run console wizard (`wizard`)
 *
 * Shares /etc/yamos/onboarding.conf with /admin: hostname, admin password,
 * TOTP enrollment, timezone, Spid3rWeb opt-in and Docker walkthrough.
 * Skippable (skip a step or 'q' to save & quit) and resumable ('wizard').
 * Opt-ins write configuration only; no service/listener is started here.
 * ============================================================================ */

static int sh_wiz_hostname_valid(const char *s) {
    if (!s || !*s) return 0;
    usize n = strlen(s);
    if (n > 32) return 0;
    for (usize i = 0; i < n; i++) {
        char c = s[i];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '-' || c == '.';
        if (!ok) return 0;
    }
    return 1;
}

static void sh_wiz_trim(char *s) {
    usize n = strlen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r'))
        s[--n] = 0;
    usize i = 0;
    while (s[i] == ' ' || s[i] == '\t') i++;
    if (i > 0) memmove(s, s + i, strlen(s + i) + 1);
}

static void sh_wiz_status(const yam_onboarding_t *s) {
    kprintf_color(C_TITLE, "  YamOS first-run wizard status\n");
    kprintf_color(C_DIM, "  ------------------------------------------------\n");
    for (int i = 0; i < YAM_ONBOARD_STEPS; i++) {
        const char *id = yam_onboarding_step_id(i);
        int done = yam_onboarding_step_done(s, id);
        kprintf_color(done ? C_OK : C_WARN, "  [%s] ", done ? "x" : " ");
        kprintf_color(C_TEXT, "%s\n", yam_onboarding_step_title(id));
    }
    kprintf_color(C_DIM, "  wizard_step=%d skipped=%d completed=%d dismissed=%d\n",
                  s->wizard_step, s->wizard_skipped ? 1 : 0,
                  s->wizard_completed ? 1 : 0, s->dismissed ? 1 : 0);
    kprintf_color(C_DIM, "  timezone=%s spid3rweb=%s tunnel=%s\n",
                  s->timezone,
                  yam_onboarding_spid3rweb_enabled() ? "enabled" : "disabled",
                  yam_onboarding_tunnel_enabled() ? "opt-in" : "off");
}

static void cmd_wizard_impl(char *args);

static void cmd_wizard(char *args) {
    bool is_status = args && strcmp(args, "status") == 0;
    bool is_reset = args && strcmp(args, "reset") == 0;
    if (is_reset && !sh_require_admin("wizard reset")) return;
    if (!is_status && !is_reset && yam_accounts_exist() &&
        !(g_sh_logged_in && g_sh_admin)) {
        kprintf_color(C_ERROR, "  wizard: admin login required (run 'login <admin>' first)\n");
        return;
    }
    /* Admin login is the authorization gate. While the wizard writes config
     * files under /etc/yamos (root-owned), elevate the shell task's DAC creds
     * so an admin account (uid >= 1000) is not denied by the VFS; restored on
     * return. Read-only `wizard status` does not elevate. */
    task_t *cur = sched_current();
    u32 old_uid = cur ? cur->uid : 0;
    u32 old_gid = cur ? cur->gid : 0;
    bool elevate = !is_status && cur && (old_uid != 0 || old_gid != 0);
    if (elevate) {
        cur->uid = 0;
        cur->gid = 0;
    }
    cmd_wizard_impl(args);
    if (elevate) {
        cur->uid = old_uid;
        cur->gid = old_gid;
    }
}

static void cmd_wizard_impl(char *args) {
    static yam_onboarding_t s;
    yam_onboarding_load(&s);

    if (args && strcmp(args, "status") == 0) {
        sh_wiz_status(&s);
        return;
    }
    if (args && strcmp(args, "reset") == 0) {
        if (!sh_require_admin("wizard reset")) return;
        s.wizard_completed = false;
        s.wizard_skipped = false;
        s.wizard_step = 0;
        (void)yam_onboarding_save(&s);
        kprintf_color(C_OK, "  wizard: reset to step 1/5 (checklist flags kept)\n");
        return;
    }
    if (yam_accounts_exist() && !(g_sh_logged_in && g_sh_admin)) {
        kprintf_color(C_ERROR, "  wizard: admin login required (run 'login <admin>' first)\n");
        return;
    }
    if (s.wizard_completed && !(args && strcmp(args, "restart") == 0)) {
        kprintf_color(C_OK, "  [WIZARD] already complete - use 'wizard status' or 'wizard reset'\n");
        sh_wiz_status(&s);
        return;
    }
    if (args && strcmp(args, "restart") == 0) {
        s.wizard_completed = false;
        s.wizard_skipped = false;
        s.wizard_step = 0;
    }

    char admin_user[40];
    if (g_sh_logged_in && g_sh_admin) {
        usize ul = strlen(g_sh_user);
        if (ul >= sizeof(admin_user)) ul = sizeof(admin_user) - 1;
        memcpy(admin_user, g_sh_user, ul);
        admin_user[ul] = 0;
    } else {
        strcpy(admin_user, "admin");
    }

    int step = s.wizard_step;
    if (step < 0 || step >= YAM_WIZARD_STEPS) step = 0;
    kprintf_color(C_HEADER, "\n  [WIZARD] YamOS first-run wizard (resumable)\n");
    kprintf_color(C_DIM, "  Enter accepts the default, 'skip' skips a step, 'q' saves & exits.\n\n");
    if (step > 0)
        kprintf_color(C_WARN, "  [WIZARD] Resuming at step %d/%d\n", step + 1, YAM_WIZARD_STEPS);

    while (step < YAM_WIZARD_STEPS) {
        char line[128];

        if (step == 0) {
            /* ---- 1/5 Hostname ---- */
            char cur[64];
            if (!yam_hostname_get(cur, sizeof(cur))) strcpy(cur, "yamos");
            kprintf_color(C_TITLE, "  [WIZARD] 1/5 Hostname\n");
            kprintf_color(C_DIM, "    current: %s\n", cur);
            for (;;) {
                kprintf_color(C_TEXT, "    hostname [%s]: ", cur);
                console_read_line(line, sizeof(line), false);
                sh_wiz_trim(line);
                if (strcmp(line, "q") == 0 || strcmp(line, "quit") == 0) {
                    s.wizard_step = step;
                    (void)yam_onboarding_save(&s);
                    kprintf_color(C_OK, "    [WIZARD] saved at step %d/%d - run 'wizard' to resume\n",
                                  step + 1, YAM_WIZARD_STEPS);
                    return;
                }
                if (strcmp(line, "skip") == 0) {
                    kprintf_color(C_WARN, "    hostname skipped\n");
                    break;
                }
                if (!line[0]) {
                    usize cl = strlen(cur);
                    if (cl >= sizeof(line)) cl = sizeof(line) - 1;
                    memcpy(line, cur, cl);
                    line[cl] = 0;
                }
                if (!sh_wiz_hostname_valid(line)) {
                    kprintf_color(C_ERROR, "    ! invalid hostname: letters, digits, '-' or '.' (max 32)\n");
                    continue;
                }
                if (!yam_hostname_set(line)) {
                    kprintf_color(C_ERROR, "    ! cannot write %s\n", YAM_CFG_HOSTNAME);
                    continue;
                }
                sh_apply_hostname();
                s.hostname_done = true;
                kprintf_color(C_OK, "    hostname set to %s\n", line);
                break;
            }
            step++;
            s.wizard_step = step;
            (void)yam_onboarding_save(&s);
        } else if (step == 1) {
            /* ---- 2/5 Admin password ---- */
            kprintf_color(C_TITLE, "  [WIZARD] 2/5 Admin password (user %s)\n", admin_user);
            for (;;) {
                kprintf_color(C_TEXT, "    new password (min 8, empty=skip): ");
                console_read_line(line, sizeof(line), true);
                if (strcmp(line, "q") == 0) {
                    sh_zero(line, sizeof(line));
                    s.wizard_step = step;
                    (void)yam_onboarding_save(&s);
                    kprintf_color(C_OK, "    [WIZARD] saved at step %d/%d - run 'wizard' to resume\n",
                                  step + 1, YAM_WIZARD_STEPS);
                    return;
                }
                if (!line[0]) {
                    kprintf_color(C_WARN, "    password unchanged\n");
                    break;
                }
                if (strlen(line) < 8) {
                    sh_zero(line, sizeof(line));
                    kprintf_color(C_ERROR, "    ! password must be at least 8 characters\n");
                    continue;
                }
                char again[128];
                kprintf_color(C_TEXT, "    confirm password: ");
                console_read_line(again, sizeof(again), true);
                if (strcmp(line, again) != 0) {
                    sh_zero(line, sizeof(line));
                    sh_zero(again, sizeof(again));
                    kprintf_color(C_ERROR, "    ! passwords do not match - try again\n");
                    continue;
                }
                if (!yam_account_set_ex(admin_user, line, true, false)) {
                    sh_zero(line, sizeof(line));
                    sh_zero(again, sizeof(again));
                    kprintf_color(C_ERROR, "    ! failed to update password (authd unavailable?)\n");
                    continue;
                }
                sh_zero(line, sizeof(line));
                sh_zero(again, sizeof(again));
                s.password_done = true;
                kprintf_color(C_OK, "    admin password updated for %s\n", admin_user);
                break;
            }
            step++;
            s.wizard_step = step;
            (void)yam_onboarding_save(&s);
        } else if (step == 2) {
            /* ---- 3/5 TOTP enrollment ---- */
            kprintf_color(C_TITLE, "  [WIZARD] 3/5 TOTP enrollment (two-factor for admin login)\n");
            kprintf_color(C_TEXT, "    enroll TOTP now? [y/N] ('q'=save & quit): ");
            console_read_line(line, sizeof(line), false);
            sh_wiz_trim(line);
            if (strcmp(line, "q") == 0) {
                s.wizard_step = step;
                (void)yam_onboarding_save(&s);
                kprintf_color(C_OK, "    [WIZARD] saved at step %d/%d - run 'wizard' to resume\n",
                              step + 1, YAM_WIZARD_STEPS);
                return;
            }
            if (line[0] == 'y' || line[0] == 'Y') {
                char sec[41], b32[64], uri[192], code[16];
                yam_onboarding_random_hex(sec, 20);
                yam_onboarding_base32_from_hex(sec, b32, sizeof(b32));
                ksnprintf(uri, sizeof(uri),
                          "otpauth://totp/YamOS:%s?secret=%s&issuer=YamOS&algorithm=SHA1&digits=6&period=30",
                          admin_user, b32);
                kprintf_color(C_DIM, "    secret (hex): %s\n", sec);
                kprintf_color(C_DIM, "    otpauth: %s\n", uri);
                kprintf_color(C_TEXT, "    enter 6-digit code from your app (empty=skip): ");
                console_read_line(code, sizeof(code), false);
                sh_wiz_trim(code);
                if (strlen(code) == 6 &&
                    yam_account_totp_verify(admin_user, sec, code) &&
                    yam_account_set_totp(admin_user, sec)) {
                    s.totp_done = true;
                    kprintf_color(C_OK, "    TOTP enrolled for %s\n", admin_user);
                } else if (code[0]) {
                    kprintf_color(C_ERROR, "    ! code not verified - TOTP not enrolled (retry later)\n");
                } else {
                    kprintf_color(C_WARN, "    TOTP skipped\n");
                }
                sh_zero(sec, sizeof(sec));
                sh_zero(code, sizeof(code));
            } else {
                kprintf_color(C_WARN, "    TOTP skipped\n");
            }
            step++;
            s.wizard_step = step;
            (void)yam_onboarding_save(&s);
        } else if (step == 3) {
            /* ---- 4/5 Timezone ---- */
            kprintf_color(C_TITLE, "  [WIZARD] 4/5 Timezone\n");
            kprintf_color(C_DIM, "    choices: UTC, Europe/London, Europe/Berlin, America/New_York,\n");
            kprintf_color(C_DIM, "             America/Los_Angeles, Asia/Dhaka, Asia/Kolkata, Asia/Tokyo,\n");
            kprintf_color(C_DIM, "             Australia/Sydney\n");
            for (;;) {
                kprintf_color(C_TEXT, "    timezone [%s] (Enter=keep, 'skip', 'q'): ", s.timezone);
                console_read_line(line, sizeof(line), false);
                sh_wiz_trim(line);
                if (strcmp(line, "q") == 0) {
                    s.wizard_step = step;
                    (void)yam_onboarding_save(&s);
                    kprintf_color(C_OK, "    [WIZARD] saved at step %d/%d - run 'wizard' to resume\n",
                                  step + 1, YAM_WIZARD_STEPS);
                    return;
                }
                if (strcmp(line, "skip") == 0) {
                    kprintf_color(C_WARN, "    timezone skipped\n");
                    break;
                }
                if (!line[0]) {
                    usize tl = strlen(s.timezone);
                    if (tl >= sizeof(line)) tl = sizeof(line) - 1;
                    memcpy(line, s.timezone, tl);
                    line[tl] = 0;
                }
                const char *canon = yam_onboarding_tz_name(line, NULL);
                if (!canon) {
                    kprintf_color(C_ERROR, "    ! unknown timezone - pick one from the list\n");
                    continue;
                }
                if (!yam_onboarding_write_timezone(canon)) {
                    kprintf_color(C_ERROR, "    ! cannot write %s\n", YAM_ONBOARD_TZ_FILE);
                    continue;
                }
                usize cl = strlen(canon);
                if (cl >= sizeof(s.timezone)) cl = sizeof(s.timezone) - 1;
                memcpy(s.timezone, canon, cl);
                s.timezone[cl] = 0;
                s.timezone_done = true;
                kprintf_color(C_OK, "    timezone set to %s\n", s.timezone);
                break;
            }
            step++;
            s.wizard_step = step;
            (void)yam_onboarding_save(&s);
        } else {
            /* ---- 5/5 Spid3rWeb + remote tunnel opt-ins ---- */
            kprintf_color(C_TITLE, "  [WIZARD] 5/5 Spid3rWeb and remote tunnel\n");
            kprintf_color(C_TEXT, "    set up Spid3rWeb now? [Y/n] ('q'=save & quit): ");
            console_read_line(line, sizeof(line), false);
            sh_wiz_trim(line);
            if (strcmp(line, "q") == 0) {
                s.wizard_step = step;
                (void)yam_onboarding_save(&s);
                kprintf_color(C_OK, "    [WIZARD] saved at step %d/%d - run 'wizard' to resume\n",
                              step + 1, YAM_WIZARD_STEPS);
                return;
            }
            int want_s3w = !(line[0] == 'n' || line[0] == 'N');
            if (yam_onboarding_spid3rweb_set(want_s3w != 0)) {
                s.spid3rweb_done = want_s3w != 0;
                kprintf_color(want_s3w ? C_OK : C_WARN,
                              "    Spid3rWeb: %s (no listener until the admin enables it)\n",
                              want_s3w ? "configured" : "skipped");
            }
            kprintf_color(C_TEXT, "    enable remote tunnel opt-in? [y/N] (default off): ");
            console_read_line(line, sizeof(line), false);
            sh_wiz_trim(line);
            int want_tun = (line[0] == 'y' || line[0] == 'Y');
            if (yam_onboarding_tunnel_set(want_tun != 0)) {
                s.tunnel_enabled = want_tun != 0;
                kprintf_color(want_tun ? C_WARN : C_OK,
                              "    Remote tunnel: %s (no listener in this build)\n",
                              want_tun ? "opted in (config only)" : "off (default)");
            }
            s.wizard_completed = true;
            s.wizard_skipped = false;
            s.wizard_step = YAM_WIZARD_STEPS - 1;
            (void)yam_onboarding_save(&s);
            kprintf_color(C_OK, "  [WIZARD] complete - saved to %s\n", YAM_ONBOARD_CONF);
            kprintf_color(C_DIM, "  Continue anytime in /admin > Getting Started, or run 'wizard status'.\n");
            step++;
        }
    }
}

/* useradd <name> [password] */
static void cmd_useradd(char *args) {
    if (!sh_require_admin("useradd")) return;
    if (!args || !*args) {
        kprintf_color(C_ERROR, "  usage: useradd <name> [password]\n");
        return;
    }

    char user[32];
    char *rest = args;
    while (*rest == ' ') rest++;
    char *space = rest;
    while (*space && *space != ' ') space++;
    usize l = (usize)(space - rest);
    if (l == 0 || l >= sizeof(user)) {
        kprintf_color(C_ERROR, "  useradd: invalid user name\n");
        return;
    }
    memcpy(user, rest, l);
    user[l] = 0;
    while (*space == ' ') space++;

    if (yam_account_lookup(user, NULL)) {
        kprintf_color(C_ERROR, "  useradd: user '%s' already exists\n", user);
        return;
    }

    char pass[64];
    if (*space) {
        usize pl = strlen(space);
        if (pl >= sizeof(pass)) pl = sizeof(pass) - 1;
        memcpy(pass, space, pl);
        pass[pl] = 0;
    } else if (!sh_prompt_new_password(pass, sizeof(pass))) {
        return;
    }

    if (!yam_account_set(user, pass, false)) {
        sh_zero(pass, sizeof(pass));
        kprintf_color(C_ERROR, "  useradd: cannot write %s\n", YAM_CFG_PASSWD);
        return;
    }
    sh_zero(pass, sizeof(pass));

    char home[96];
    ksnprintf(home, sizeof(home), "%s/%s", YAM_HOME_DIR, user);
    sys_mkdir(YAM_HOME_DIR, 0755);
    bool home_ok = (sys_mkdir(home, 0755) == 0);
    yam_account_t newacct;
    u32 newuid = yam_account_next_uid() - 1;
    if (yam_account_lookup(user, &newacct)) newuid = newacct.uid;
    if (home_ok) (void)sys_chown(home, newuid, newuid);

    kprintf_color(C_OK, "  useradd: created %s (uid %u) home=%s%s\n",
                  user, newuid, home,
                  home_ok ? "" : " [home not created]");
}

/* passwd [user] */
static void cmd_passwd(char *args) {
    char target[64];
    if (args && *args) {
        usize l = strlen(args);
        if (l >= sizeof(target)) l = sizeof(target) - 1;
        memcpy(target, args, l);
        target[l] = 0;
        if (!g_sh_logged_in || strcmp(target, g_sh_user) != 0) {
            if (!sh_require_admin("passwd")) return;
        }
    } else {
        if (!g_sh_logged_in) {
            kprintf_color(C_ERROR, "  passwd: not logged in\n");
            return;
        }
        strcpy(target, g_sh_user);
    }

    if (!yam_account_lookup(target, NULL)) {
        kprintf_color(C_ERROR, "  passwd: unknown user '%s'\n", target);
        return;
    }

    char pass[64];
    if (!sh_prompt_new_password(pass, sizeof(pass))) return;

    yam_account_t acct;
    yam_account_lookup(target, &acct);
    if (!yam_account_set(target, pass, acct.admin)) {
        sh_zero(pass, sizeof(pass));
        kprintf_color(C_ERROR, "  passwd: cannot write %s\n", YAM_CFG_PASSWD);
        return;
    }
    sh_zero(pass, sizeof(pass));
    kprintf_color(C_OK, "  passwd: updated %s\n", target);
}

/* userdel <name> */
static void cmd_userdel(char *args) {
    if (!sh_require_admin("userdel")) return;
    if (!args || !*args) {
        kprintf_color(C_ERROR, "  usage: userdel <name>\n");
        return;
    }
    if (!yam_account_lookup(args, NULL)) {
        kprintf_color(C_ERROR, "  userdel: unknown user '%s'\n", args);
        return;
    }
    if (!yam_account_delete(args)) {
        kprintf_color(C_ERROR, "  userdel: cannot delete '%s' (root is protected)\n", args);
        return;
    }
    kprintf_color(C_OK, "  userdel: removed %s from %s\n", args, YAM_CFG_PASSWD);
    kprintf_color(C_DIM, "  note: /home/%s was left on disk\n", args);
}

/* sshkey <user> <64hex_ed25519_pubkey> */
static void cmd_sshkey(char *args) {
    if (!sh_require_admin("sshkey")) return;
    if (!args || !*args) {
        kprintf_color(C_ERROR, "  usage: sshkey <user> <ed25519_pk_64hex>\n");
        return;
    }
    char user[32], pk[80];
    while (*args == ' ') args++;
    char *sp = strchr(args, ' ');
    if (!sp) {
        kprintf_color(C_ERROR, "  usage: sshkey <user> <ed25519_pk_64hex>\n");
        return;
    }
    usize ul = (usize)(sp - args);
    if (ul == 0 || ul >= sizeof(user)) return;
    memcpy(user, args, ul);
    user[ul] = 0;
    sp++;
    while (*sp == ' ') sp++;
    usize pl = strlen(sp);
    if (pl != 64) {
        kprintf_color(C_ERROR, "  sshkey: expected 64-hex Ed25519 pubkey\n");
        return;
    }
    memcpy(pk, sp, 65);
    if (!yam_account_set_sshkey(user, pk)) {
        kprintf_color(C_ERROR, "  sshkey: failed for '%s'\n", user);
        return;
    }
    kprintf_color(C_OK, "  sshkey: enrolled ed25519 key for %s\n", user);
}

/* hostname [name] */
static void cmd_hostname(char *args) {
    if (!args || !*args) {
        kprintf_color(C_TEXT, "  %s\n", g_sh_hostname);
        return;
    }
    if (!sh_require_admin("hostname")) return;
    if (!yam_hostname_set(args)) {
        kprintf_color(C_ERROR, "  hostname: cannot write %s\n", YAM_CFG_HOSTNAME);
        return;
    }
    char old[64];
    strcpy(old, g_sh_hostname);
    sh_apply_hostname();
    kprintf_color(C_OK, "  hostname: %s -> %s (persisted)\n", old, g_sh_hostname);
}

/* service list | status <name> | start <name> | stop <name> | restart <name> */
static void cmd_service(char *args) {
    if (!args || !*args || strcmp(args, "list") == 0) {
        int n = yam_service_count();
        kprintf("\n");
        kprintf_color(C_TITLE, "  Services\n");
        kprintf_color(C_DIM,   "  --------------------------------------------\n");
        kprintf_color(C_DIM,   "  %-16s %-9s %-9s %s\n", "NAME", "STATE", "AUTOSTART", "POLICY");
        for (int i = 0; i < n; i++) {
            yam_service_info_t info;
            if (!yam_service_get(i, &info)) continue;
            kprintf_color(C_VALUE, "  %-16s ", info.name);
            kprintf_color(info.running ? C_OK : C_DIM, "%-9s ",
                          info.running ? "running" : "stopped");
            kprintf_color(C_DIM, "%-9s ", info.autostart ? "yes" : "no");
            kprintf_color(info.enabled ? C_OK : C_WARN, "%s\n",
                          info.enabled ? "enabled" : "disabled");
        }
        kprintf_color(C_DIM,   "  --------------------------------------------\n\n");
        return;
    }

    char sub[16] = {0};
    char *p = args;
    usize sl = 0;
    while (*p && *p != ' ' && sl + 1 < sizeof(sub)) sub[sl++] = *p++;
    sub[sl] = 0;
    while (*p == ' ') p++;

    if (strcmp(sub, "status") == 0) {
        int idx = yam_service_find(p);
        if (idx < 0) { kprintf_color(C_ERROR, "  service: unknown '%s'\n", p); return; }
        yam_service_info_t info;
        yam_service_get(idx, &info);
        kprintf_color(C_HEADER, "  %s\n", info.name);
        kprintf_color(C_DIM,    "    state    : ");
        kprintf_color(info.running ? C_OK : C_DIM, "%s\n", info.running ? "running" : "stopped");
        kprintf_color(C_DIM,    "    autostart: "); kprintf_color(C_TEXT, "%s\n", info.autostart ? "yes" : "no");
        kprintf_color(C_DIM,    "    policy   : "); kprintf_color(info.enabled ? C_OK : C_WARN, "%s\n",
                                                                  info.enabled ? "enabled" : "disabled");
        return;
    }

    int rc;
    if (strcmp(sub, "start") == 0)        rc = yam_service_start(p);
    else if (strcmp(sub, "stop") == 0)    rc = yam_service_stop(p);
    else if (strcmp(sub, "restart") == 0) rc = yam_service_restart(p);
    else {
        kprintf_color(C_ERROR, "  usage: service list | status|start|stop|restart <name>\n");
        return;
    }

    switch (rc) {
        case 0:
            kprintf_color(C_OK, "  service %s: %s\n", p, sub);
            if (strcmp(sub, "stop") == 0)
                kprintf_color(C_DIM, "  (stop requested and disabled for next boot; kernel "
                                     "services are cooperative, check `service status`)\n");
            break;
        case -1: kprintf_color(C_ERROR, "  service: unknown '%s'\n", p); break;
        case -2: kprintf_color(C_WARN,  "  service %s: already running\n", p); break;
        case -3: kprintf_color(C_WARN,  "  service %s: not running (disabled for next boot)\n", p); break;
        case -4: kprintf_color(C_ERROR, "  service %s: refused (this is the console you are using)\n", p); break;
        default: kprintf_color(C_ERROR, "  service %s: spawn failed\n", p); break;
    }
}

/* ---- VFS commands (ported from the GUI terminal to the kernel shell) ---- */
/* Expand a leading '~' to the current user's home directory.
 * Returns `in` unchanged when there is nothing to expand, otherwise writes the
 * expanded path into `buf` and returns that. The buffer belongs to the caller
 * so no pointer escapes a narrower scope than the caller's. */
static const char *sh_expand_home(const char *in, char *buf, usize cap) {
    if (!in || in[0] != '~') return in;
    usize n = 0;
    const char *pre = YAM_HOME_DIR "/";
    for (usize i = 0; pre[i] && n + 1 < cap; i++) buf[n++] = pre[i];
    for (usize i = 0; g_sh_user[i] && n + 1 < cap; i++) buf[n++] = g_sh_user[i];
    /* "~" -> /home/user, "~/x" -> /home/user/x */
    for (usize i = 1; in[i] && n + 1 < cap; i++) buf[n++] = in[i];
    buf[n] = 0;
    return buf;
}

static void cmd_ls(const char *path) {
    char hb[96];
    const char *p = sh_expand_home((path && *path) ? path : ".", hb, sizeof(hb));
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
    if (!any) {
        /* sys_readdir signals end-of-listing with -1, so an empty directory is
         * indistinguishable from a missing one without a stat. */
        yam_stat_t st;
        if (sys_stat(p, &st) == 0 && (st.mode & YAM_S_IFMT) == YAM_S_IFDIR)
            kprintf_color(C_DIM, "  (empty directory)\n");
        else
            kprintf_color(C_ERROR, "  ls: no such directory: %s\n", p);
    }
}

static void cmd_cat(const char *path) {
    if (!path || !*path) { kprintf_color(C_ERROR, "  cat: missing file operand\n"); return; }
    char buf[513];
    int fd = sys_open(path, SH_O_RDONLY);
    if (fd < 0) { kprintf_color(C_ERROR, "  cat: cannot open %s\n", path); return; }
    bool any = false;
    char last = '\n';
    for (;;) {
        /* kprintf() formats through a 512-byte buffer (511 chars max), so
         * never hand it a full 512-byte chunk: the last byte would be lost
         * at the chunk boundary (e.g. the 'm' of "mysqld" in /proc/services). */
        isize n = sys_read(fd, buf, sizeof(buf) - 2);
        if (n <= 0) break;
        buf[n] = 0;
        kprintf_color(C_TEXT, "%s", buf);
        last = buf[n - 1];
        any = true;
    }
    sys_close(fd);
    if (any && last != '\n') kprintf("\n");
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
    char hb[96];
    const char *p = sh_expand_home((path && *path) ? path : "/", hb, sizeof(hb));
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

/* ============================================================================
 * COMMAND: dmesg — kernel + service log ring
 * ============================================================================ */
static void cmd_dmesg(char *args) {
    bool clear = false;
    if (args) {
        while (*args == ' ') args++;
        if (strcmp(args, "-c") == 0 || strcmp(args, "clear") == 0) clear = true;
        else if (*args) {
            kprintf_color(C_ERROR, "  usage: dmesg [-c]\n");
            return;
        }
    }

    int n = klog_count();
    if (n == 0) {
        kprintf_color(C_DIM, "  dmesg: ring is empty\n");
        return;
    }

    kprintf_color(C_HEADER, "  [dmesg] %d line(s) in the kernel ring\n", n);
    kprintf_color(C_DIM,    "  --------------------------------------------------\n");

    for (int i = 0; i < n; i++) {
        u64 ms = 0;
        const char *text = NULL;
        if (!klog_get(i, &ms, &text)) break;
        /* Same "[sec.frac]" shape as /var/log/messages, so the two views of
         * the same history line up. */
        kprintf_color(C_DIM, "  [%6lu.%03lu] ", (unsigned long)(ms / 1000),
                      (unsigned long)(ms % 1000));
        kprintf_color(C_TEXT, "%s\n", text);
    }
    kprintf_color(C_DIM, "  --------------------------------------------------\n");

    if (clear) {
        klog_clear();
        kprintf_color(C_WARN, "  dmesg: ring cleared (%d line(s) dropped)\n", n);
    }
}

/* ============================================================================
 * COMMAND: mounts — real mount table (no more hardcoded "ramfs" fiction)
 * ============================================================================ */
static void cmd_mounts(void) {
    /* Static, not stack: 16 entries are ~4 KB and the console task only has a
     * 16 KB kernel stack. */
    static vfs_mount_info_t mi[16];
    int n = vfs_mount_list(mi, 16);

    kprintf("\n");
    kprintf_color(C_HEADER, "  MOUNT POINT      TYPE     DEVICE  BACKING\n");
    kprintf_color(C_DIM,    "  --------------------------------------------------\n");

    int persistent = 0;
    for (int i = 0; i < n; i++) {
        const char *mp = mi[i].mount_point;
        kprintf_color(C_OK, "  %s", mp);
        sh_pad(strlen(mp), 17);
        kprintf_color(C_TEXT, "%s", mi[i].fs_type);
        sh_pad(strlen(mi[i].fs_type), 9);
        kprintf_color(C_TEXT, "%s", mi[i].device);
        sh_pad(strlen(mi[i].device), 8);
        if (mi[i].block_backed) {
            kprintf_color(C_OK, "persistent");
            if (mi[i].root_dir[0])
                /* root_dir already carries its leading slash ("/var"), so a
                 * plain "%s/%s" printed "vd0//var". */
                kprintf_color(C_DIM, " (%s%s%s)", mi[i].device,
                              mi[i].root_dir[0] == '/' ? "" : "/",
                              mi[i].root_dir);
            persistent++;
        } else {
            kprintf_color(C_WARN, "volatile");
        }
        kprintf("\n");
    }
    kprintf_color(C_DIM, "  --------------------------------------------------\n");
    kprintf_color(persistent ? C_OK : C_WARN,
                  "  %d of %d mount(s) on persistent storage\n\n", persistent, n);
}

static char *sh_next_tok(char **p) {
    if (!p || !*p) return NULL;
    char *s = *p;
    while (*s == ' ') s++;
    if (!*s) { *p = s; return NULL; }
    char *tok = s;
    while (*s && *s != ' ') s++;
    if (*s) *s++ = 0;
    *p = s;
    return tok;
}

static void cmd_yamfs(char *args) {
    yamfs_ctl_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    char *p = args;
    char *sub = sh_next_tok(&p);
    if (!sub || strcmp(sub, "info") == 0) {
        char *vol = sh_next_tok(&p);
        if (vol) strncpy(arg.volume, vol, sizeof(arg.volume) - 1);
        if (sys_yamfs_ctl(YAMFS_CTL_INFO, &arg, NULL, 0) < 0) {
            kprintf_color(C_ERROR, "  yamfs: no mounted YamFS volume\n");
            return;
        }
        kprintf_color(C_OK, "  yamfs info: gen=%lu blocks=%lu/%lu root=%lu sb_slot=%u snaps=%u crc_err=%lu lz4_saved=%lu\n",
                      (unsigned long)arg.gen, (unsigned long)arg.free_blocks,
                      (unsigned long)arg.total_blocks, (unsigned long)arg.root_tree_block,
                      arg.active_sb_slot, arg.snap_count,
                      (unsigned long)arg.crc_errors, (unsigned long)arg.lz4_saved_bytes);
        return;
    }
    if (strcmp(sub, "mkfs") == 0) {
        char *dev = sh_next_tok(&p);
        char *mp  = sh_next_tok(&p);
        if (!dev) { kprintf_color(C_ERROR, "  usage: yamfs mkfs <dev> [mount]\n"); return; }
        strncpy(arg.volume, dev, sizeof(arg.volume) - 1);
        if (mp) strncpy(arg.name, mp, sizeof(arg.name) - 1);
        if (sys_yamfs_ctl(YAMFS_CTL_MKFS, &arg, NULL, 0) < 0) {
            kprintf_color(C_ERROR, "  yamfs: mkfs failed on %s\n", dev);
            return;
        }
        kprintf_color(C_OK, "  yamfs mkfs %s PASS\n", dev);
        return;
    }
    if (strcmp(sub, "scrub") == 0) {
        char *vol = sh_next_tok(&p);
        if (vol) strncpy(arg.volume, vol, sizeof(arg.volume) - 1);
        i64 rc = sys_yamfs_ctl(YAMFS_CTL_SCRUB, &arg, NULL, 0);
        kprintf_color(rc == 0 ? C_OK : C_ERROR,
                      "  yamfs scrub: checked=%lu errors=%lu %s\n",
                      (unsigned long)arg.uarg1, (unsigned long)arg.uarg2,
                      rc == 0 ? "PASS" : "FAIL");
        return;
    }
    if (strcmp(sub, "snapshot") == 0) {
        char *op = sh_next_tok(&p);
        if (!op) { kprintf_color(C_ERROR, "  usage: yamfs snapshot <create|clone|rollback|list> ...\n"); return; }
        if (strcmp(op, "create") == 0) {
            char *name = sh_next_tok(&p);
            char *vol  = sh_next_tok(&p);
            if (!name) { kprintf_color(C_ERROR, "  usage: yamfs snapshot create <name> [vol]\n"); return; }
            strncpy(arg.name, name, sizeof(arg.name) - 1);
            if (vol) strncpy(arg.volume, vol, sizeof(arg.volume) - 1);
            u64 t0 = clock_monotonic_ns();
            i64 rc = sys_yamfs_ctl(YAMFS_CTL_SNAP_CREATE, &arg, NULL, 0);
            u64 us = (clock_monotonic_ns() - t0) / 1000ULL;
            kprintf_color(rc == 0 ? C_OK : C_ERROR,
                          "  yamfs snapshot create %s %s us=%lu\n",
                          name, rc == 0 ? "PASS" : "FAIL", (unsigned long)us);
            return;
        }
        if (strcmp(op, "clone") == 0) {
            char *src = sh_next_tok(&p);
            char *dst = sh_next_tok(&p);
            char *vol = sh_next_tok(&p);
            if (!src || !dst) { kprintf_color(C_ERROR, "  usage: yamfs snapshot clone <src> <dst> [vol]\n"); return; }
            strncpy(arg.name, src, sizeof(arg.name) - 1);
            strncpy(arg.name2, dst, sizeof(arg.name2) - 1);
            if (vol) strncpy(arg.volume, vol, sizeof(arg.volume) - 1);
            u64 t0 = clock_monotonic_ns();
            i64 rc = sys_yamfs_ctl(YAMFS_CTL_SNAP_CLONE, &arg, NULL, 0);
            u64 us = (clock_monotonic_ns() - t0) / 1000ULL;
            kprintf_color(rc == 0 ? C_OK : C_ERROR,
                          "  yamfs snapshot clone %s -> %s (/mnt/%s) %s us=%lu\n",
                          src, dst, dst, rc == 0 ? "PASS" : "FAIL", (unsigned long)us);
            return;
        }
        if (strcmp(op, "rollback") == 0) {
            char *name = sh_next_tok(&p);
            char *vol  = sh_next_tok(&p);
            if (!name) { kprintf_color(C_ERROR, "  usage: yamfs snapshot rollback <name> [vol]\n"); return; }
            strncpy(arg.name, name, sizeof(arg.name) - 1);
            if (vol) strncpy(arg.volume, vol, sizeof(arg.volume) - 1);
            i64 rc = sys_yamfs_ctl(YAMFS_CTL_SNAP_ROLLBACK, &arg, NULL, 0);
            kprintf_color(rc == 0 ? C_OK : C_ERROR,
                          "  yamfs snapshot rollback %s %s\n",
                          name, rc == 0 ? "PASS" : "FAIL");
            return;
        }
        if (strcmp(op, "list") == 0) {
            static u8 snap_raw[32 * 120];
            char *vol = sh_next_tok(&p);
            if (vol) strncpy(arg.volume, vol, sizeof(arg.volume) - 1);
            i64 n = sys_yamfs_ctl(YAMFS_CTL_SNAP_LIST, &arg, snap_raw, sizeof(snap_raw));
            kprintf_color(C_HEADER, "  yamfs snapshots (%ld):\n", (long)n);
            for (i64 i = 0; i < n; i++) {
                u64 root_b = *(u64 *)(snap_raw + i * 120 + 8);
                u64 gen    = *(u64 *)(snap_raw + i * 120 + 32);
                const char *nm = (const char *)(snap_raw + i * 120 + 56);
                kprintf_color(C_TEXT, "    %s root=%lu gen=%lu\n", nm, (unsigned long)root_b, (unsigned long)gen);
            }
            return;
        }
    }
    kprintf_color(C_ERROR, "  yamfs: unknown subcommand '%s'\n", sub);
}

/* ============================================================================
 * COMMAND: ypkg — update / list / install / remove
 * ============================================================================ */

static void cmd_installer_status(void);

/* Where the package index lives. Kept in /etc/yamos so it is editable and
 * survives reboot like every other bit of server config. */
#define YPKG_CONF      "/etc/yamos/ypkg.conf"
#define YPKG_DEFAULT_INDEX \
    "https://raw.githubusercontent.com/needyamin/YamOS/main/packages/index.txt"

static const char *ypkg_index_url(void) {
    static char url[256];
    static bool loaded = false;
    if (loaded) return url;

    url[0] = 0;
    int fd = sys_open(YPKG_CONF, 0);
    if (fd >= 0) {
        char buf[512];
        isize n = sys_read(fd, buf, sizeof(buf) - 1);
        sys_close(fd);
        if (n > 0) {
            buf[n] = 0;
            char *p = buf;
            while (*p) {
                char *nl = p;
                while (*nl && *nl != '\n') nl++;
                char saved = *nl;
                *nl = 0;
                if (strncmp(p, "index=", 6) == 0) {
                    const char *v = p + 6;
                    usize i = 0;
                    for (; i + 1 < sizeof(url) && v[i]; i++) url[i] = v[i];
                    url[i] = 0;
                }
                *nl = saved;
                if (!saved) break;
                p = nl + 1;
            }
        }
    }
    if (!url[0]) {
        usize i = 0;
        const char *d = YPKG_DEFAULT_INDEX;
        for (; i + 1 < sizeof(url) && d[i]; i++) url[i] = d[i];
        url[i] = 0;
    }
    loaded = true;
    return url;
}

typedef struct {
    int total;
    int installed;
} ypkg_list_ctx_t;

static int ypkg_list_row(const ypkg_index_row_t *row, void *ctx) {
    ypkg_list_ctx_t *c = (ypkg_list_ctx_t *)ctx;
    yam_stat_t st;
    bool present = sys_stat(row->install_path, &st) == 0;

    kprintf_color(C_OK, "  %s", row->name);
    sh_pad(strlen(row->name), 18);
    kprintf_color(C_DIM, "%s", row->version);
    sh_pad(strlen(row->version), 8);
    kprintf_color(present ? C_OK : C_DIM, "%s", present ? "installed" : "-");
    sh_pad(present ? 9 : 1, 11);
    kprintf_color(C_TEXT, "%s\n", row->install_path);

    c->total++;
    if (present) c->installed++;
    return 0;
}

static void cmd_ypkg(char *args) {
    while (args && *args == ' ') args++;
    char *sub = args;
    char *rest = NULL;
    if (args) {
        while (*args && *args != ' ') args++;
        if (*args) {
            *args = 0;
            rest = args + 1;
            while (*rest == ' ') rest++;
        }
    }

    if (!sub || !*sub) {
        kprintf_color(C_HEADER, "  ypkg — package manager\n");
        kprintf_color(C_DIM,    "  --------------------------------------------------\n");
        kprintf_color(C_OK,     "  ypkg update            ");
        kprintf_color(C_TEXT,   "Refresh the package index (HTTPS)\n");
        kprintf_color(C_OK,     "  ypkg list              ");
        kprintf_color(C_TEXT,   "List indexed packages and install state\n");
        kprintf_color(C_OK,     "  ypkg install <pkg>     ");
        kprintf_color(C_TEXT,   "Fetch, verify signature, install\n");
        kprintf_color(C_OK,     "  ypkg remove <pkg>      ");
        kprintf_color(C_TEXT,   "Delete an installed package\n");
        kprintf_color(C_DIM,    "  --------------------------------------------------\n");
        kprintf_color(C_DIM,    "  index: %s\n\n", ypkg_index_url());
        return;
    }

    if (strcmp(sub, "update") == 0) {
        char msg[160];
        kprintf_color(C_TEXT, "  fetching index: %s\n", ypkg_index_url());
        int rows = ypkg_index_fetch(ypkg_index_url(), msg, sizeof(msg));
        if (rows < 0) {
            kprintf_color(C_ERROR, "  ✗ ypkg update failed: %s\n", msg);
            return;
        }
        kprintf_color(C_OK, "  ✓ index updated: %s\n", msg);
        return;
    }

    if (strcmp(sub, "list") == 0 || strcmp(sub, "ls") == 0) {
        ypkg_list_ctx_t c = { 0, 0 };
        int seen = ypkg_index_each(ypkg_list_row, &c);
        if (seen < 0) {
            kprintf_color(C_ERROR,
                          "  ✗ no index cache — run `ypkg update` first\n");
            return;
        }
        kprintf_color(C_DIM, "  --------------------------------------------------\n");
        kprintf_color(C_TEXT, "  %d package(s), %d installed\n\n", c.total,
                      c.installed);
        return;
    }

    if (strcmp(sub, "install") == 0) {
        if (!rest || !*rest) {
            kprintf_color(C_ERROR, "  usage: ypkg install <pkg>\n");
            return;
        }
        yam_installer_status_t st;
        int rc = installer_request(rest, &st);
        if (rc == 0) {
            kprintf_color(C_OK, "  ✓ %s installed -> %s\n", st.package,
                          st.install_path);
        } else {
            kprintf_color(C_ERROR, "  ✗ %s: %s (err=%u)\n", st.package,
                          st.message, st.last_error);
        }
        return;
    }

    if (strcmp(sub, "remove") == 0 || strcmp(sub, "rm") == 0) {
        if (!rest || !*rest) {
            kprintf_color(C_ERROR, "  usage: ypkg remove <pkg>\n");
            return;
        }
        char msg[160];
        if (ypkg_remove(rest, msg, sizeof(msg)) == 0)
            kprintf_color(C_OK, "  ✓ %s\n", msg);
        else
            kprintf_color(C_ERROR, "  ✗ %s\n", msg);
        return;
    }

    if (strcmp(sub, "status") == 0) {
        cmd_installer_status();
        return;
    }

    kprintf_color(C_ERROR, "  ✗ ypkg: unknown subcommand '%s'\n", sub);
    kprintf_color(C_DIM,   "  try: ypkg update | list | install <pkg> | remove <pkg>\n");
}

static void cmd_installer_status(void) {
    yam_installer_status_t st;
    int rc = installer_status("yamtool", &st);
    if (rc < 0) {
        kprintf_color(C_ERROR, "  installer: %s\n", st.message);
        return;
    }
    kprintf_color(C_TEXT, "  %s %s: state=%u progress=%u%%\n", st.package,
                  st.display_name, st.state, st.progress);
    kprintf_color(C_DIM,  "  manifest: %s\n", st.official_url);
    kprintf_color(C_DIM,  "  target:   %s\n", st.install_path);
    kprintf_color(st.state == YAM_INSTALL_STATE_INSTALLED ? C_OK : C_WARN,
                  "  %s\n", st.message);
}

static void cmd_install_package(const char *package) {
    if (!package || !*package) package = "yamtool";
    yam_installer_status_t st;
    int rc = installer_request(package, &st);
    if (rc == 0)
        kprintf_color(C_OK, "  ✓ %s installed -> %s\n", st.package,
                      st.install_path);
    else
        kprintf_color(C_ERROR, "  ✗ %s: %s (err=%u)\n", st.package, st.message,
                      st.last_error);
}

/* ============================================================================
 * Run an installed program (PATH-resolved), foreground, like a POSIX shell.
 *
 * Without this, `ypkg install` only ever meant "write a file": nothing could
 * launch what it installed. Resolution uses the ELF loader's own search path
 * (/bin, /usr/local/bin, /opt/yamos/{apps,packages}, /home/root/bin), so a
 * package that lands in /usr/local/bin is runnable by name, and by absolute
 * path as well. The child is waited for, so the prompt returns only after the
 * program exits.
 * ============================================================================ */
static bool sh_run_program(char *line) {
    const char *argv[18];
    int argc = 0;

    char *p = line;
    while (*p && argc < 16) {
        while (*p == ' ' || *p == '\t') *p++ = 0;
        if (!*p) break;
        if (*p == '"' || *p == '\'') {
            char q = *p++;
            argv[argc++] = p;
            while (*p && *p != q) p++;
            if (*p == q) *p++ = 0;
        } else {
            argv[argc++] = p;
            while (*p && *p != ' ' && *p != '\t') p++;
        }
    }
    argv[argc] = NULL;
    if (argc == 0) return false;

    /* Native YamOS CLI aliases (zero Linux compat) */
    if (strcmp(argv[0], "git") == 0) {
        argv[0] = "yamgit";
    } else if (strcmp(argv[0], "ssh") == 0) {
        argv[0] = "yamssh-cli";
    } else if (strcmp(argv[0], "ssh-keygen") == 0 && argc < 17) {
        for (int i = argc; i >= 1; i--) argv[i + 1] = argv[i];
        argv[0] = "yamssh-cli";
        argv[1] = "keygen";
        argc += 1;
        argv[argc] = NULL;
    } else if ((strcmp(argv[0], "sftp") == 0 || strcmp(argv[0], "scp") == 0) && argc < 17) {
        const char *sub = argv[0];
        for (int i = argc; i >= 1; i--) argv[i + 1] = argv[i];
        argv[0] = "yamssh-cli";
        argv[1] = sub;
        argc += 1;
        argv[argc] = NULL;
    } else if (strcmp(argv[0], "curl") == 0) {
        argv[0] = "yamcurl";
    } else if ((strcmp(argv[0], "tar") == 0 || strcmp(argv[0], "gzip") == 0 ||
                strcmp(argv[0], "gunzip") == 0) && argc < 17) {
        const char *sub = argv[0];
        for (int i = argc; i >= 1; i--) argv[i + 1] = argv[i];
        argv[0] = "yamtar";
        argv[1] = sub;
        argc += 1;
        argv[argc] = NULL;
    } else if (strcmp(argv[0], "edit") == 0 || strcmp(argv[0], "nano") == 0) {
        argv[0] = "yamedit";
    } else if (argc < 17 && (
                strcmp(argv[0], "grep") == 0 || strcmp(argv[0], "find") == 0 ||
                strcmp(argv[0], "diff") == 0 || strcmp(argv[0], "head") == 0 ||
                strcmp(argv[0], "tail") == 0 || strcmp(argv[0], "wc") == 0 ||
                strcmp(argv[0], "sort") == 0 || strcmp(argv[0], "uniq") == 0 ||
                strcmp(argv[0], "dig") == 0 || strcmp(argv[0], "nslookup") == 0 ||
                strcmp(argv[0], "sha256sum") == 0 || strcmp(argv[0], "sha1sum") == 0 ||
                strcmp(argv[0], "cp") == 0 || strcmp(argv[0], "mv") == 0 ||
                strcmp(argv[0], "rm") == 0 || strcmp(argv[0], "mkdir") == 0 ||
                strcmp(argv[0], "chmod") == 0 || strcmp(argv[0], "env") == 0)) {
        const char *sub = argv[0];
        for (int i = argc; i >= 1; i--) argv[i + 1] = argv[i];
        argv[0] = "yamutils";
        argv[1] = sub;
        argc += 1;
        argv[argc] = NULL;
    }

    char home_env[96];
    if (g_sh_logged_in)
        ksnprintf(home_env, sizeof(home_env), "HOME=%s/%s", YAM_HOME_DIR, g_sh_user);
    else
        ksnprintf(home_env, sizeof(home_env), "HOME=/");

    const char *envp[] = {
        "PATH=/bin:/usr/local/bin:/opt/yamos/apps:/opt/yamos/packages",
        home_env,
        NULL,
    };

    i64 pid = elf_spawn_resolved_argv_envp(argv[0], argc, argv, envp);
    if (pid < 0) {
        kprintf_color(C_ERROR, "  ✗ command not found: ");
        kprintf_color(C_VALUE, "%s\n", argv[0]);
        kprintf_color(C_DIM, "  searched /bin, /usr/local/bin, "
                             "/opt/yamos/apps, /opt/yamos/packages\n");
        return true;
    }

    i32 status = 0;
    sched_waitpid(pid, &status, 0);
    return true;
}

static void cmd_yfw(const char *args) {
    if (args && strcmp(args, "flush") == 0) {
        yamfilter_flush();
        kprintf_color(C_OK, "  YamFilter rules & buckets flushed.\n");
        return;
    }
    yam_yfw_ctl_arg_t st;
    yamfilter_get_stats(&st);
    kprintf_color(C_HEADER, "  YamFilter (Spid3r Kernel Firewall & Conntrack)\n");
    kprintf_color(C_VALUE, "  rules=%u  conntrack=%lu  inspected=%lu  dropped=%lu  ratelimited=%lu  spoof_dropped=%lu  masqueraded=%lu\n",
                  st.rule_count, st.conntrack_entries, st.packets_inspected,
                  st.packets_dropped, st.packets_ratelimited,
                  st.packets_spoof_dropped, st.packets_masqueraded);
}

/* ============================================================================
 * Command Parser
 * ============================================================================ */
static void parse_command_inner(char *cmd) {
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
    } else if (strcmp(cmd, "irq") == 0) {
        cmd_irq(NULL);
    } else if (strncmp(cmd, "irq ", 4) == 0) {
        cmd_irq(cmd + 4);
    } else if (strncmp(cmd, "echo", 4) == 0 && (cmd[4] == ' ' || cmd[4] == '\0')) {
        char *str = cmd + 4;
        while (*str == ' ') str++; /* skip leading spaces */
        kprintf_color(C_VALUE, "%s\n", str);
    } else if (strcmp(cmd, "lspci") == 0) {
        cmd_pci();
    } else if (strcmp(cmd, "ifconfig") == 0) {
        cmd_net();
    } else if (strcmp(cmd, "ip") == 0) {
        cmd_ip(NULL);
    } else if (strncmp(cmd, "ip ", 3) == 0) {
        cmd_ip(cmd + 3);
    } else if (strcmp(cmd, "netstat") == 0) {
        cmd_netstat();
    } else if (strcmp(cmd, "yfw") == 0) {
        cmd_yfw(NULL);
    } else if (strncmp(cmd, "yfw ", 4) == 0) {
        cmd_yfw(cmd + 4);
    } else if (strcmp(cmd, "ping") == 0) {
        cmd_ping(NULL);
    } else if (strncmp(cmd, "ping ", 5) == 0) {
        cmd_ping(cmd + 5);
    } else if (strcmp(cmd, "whoami") == 0) {
        if (g_sh_logged_in) {
            kprintf_color(C_OK, "  %s@%s", g_sh_user, g_sh_hostname);
            kprintf_color(C_DIM, " uid=%u gid=%u (%s)\n", g_sh_uid, g_sh_gid,
                          g_sh_admin ? "admin" : "standard user");
        } else {
            kprintf_color(C_OK, "  yam@kernel ");
            kprintf_color(C_DIM, "(not logged in \xe2\x80\x94 use `login <user>`)\n");
        }
    } else if (strcmp(cmd, "ver") == 0 || strcmp(cmd, "version") == 0) {
        kprintf_color(C_VALUE, "  " YAMOS_VERSION_LINE "\n");
        kprintf_color(C_DIM,   "  %s \xc2\xb7 %s\n", YAMOS_ARCH, YAMOS_MODEL);
    } else if (strcmp(cmd, "reboot") == 0 || strcmp(cmd, "restart") == 0) {
        cmd_reboot();
    } else if (strcmp(cmd, "shutdown") == 0) {
        cmd_shutdown();
    /* ---- Server console: identity (Phase 1) ---- */
    } else if (strcmp(cmd, "login") == 0) {
        cmd_login(NULL);
    } else if (strncmp(cmd, "login ", 6) == 0) {
        cmd_login(cmd + 6);
    } else if (strcmp(cmd, "logout") == 0 || strcmp(cmd, "exit") == 0) {
        cmd_logout();
    } else if (strncmp(cmd, "setup ", 6) == 0) {
        cmd_setup(cmd + 6);
    } else if (strcmp(cmd, "wizard") == 0) {
        cmd_wizard(NULL);
    } else if (strncmp(cmd, "wizard ", 7) == 0) {
        cmd_wizard(cmd + 7);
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
    /* ---- Server console: packages, logs, storage (Phase 6) ---- */
    } else if (strcmp(cmd, "ypkg") == 0) {
        cmd_ypkg(NULL);
    } else if (strncmp(cmd, "ypkg ", 5) == 0) {
        cmd_ypkg(cmd + 5);
    } else if (strcmp(cmd, "dmesg") == 0) {
        cmd_dmesg(NULL);
    } else if (strncmp(cmd, "dmesg ", 6) == 0) {
        cmd_dmesg(cmd + 6);
    } else if (strcmp(cmd, "mounts") == 0 || strcmp(cmd, "df") == 0) {
        cmd_mounts();
    } else if (strcmp(cmd, "yamfs") == 0) {
        cmd_yamfs(NULL);
    } else if (strncmp(cmd, "yamfs ", 6) == 0) {
        cmd_yamfs(cmd + 6);
    /* ---- Server console: users, hostname, services (Phase 4) ---- */
    } else if (strcmp(cmd, "su") == 0) {
        cmd_su(NULL);
    } else if (strncmp(cmd, "su ", 3) == 0) {
        cmd_su(cmd + 3);
    } else if (strncmp(cmd, "useradd ", 8) == 0) {
        cmd_useradd(cmd + 8);
    } else if (strcmp(cmd, "passwd") == 0) {
        cmd_passwd(NULL);
    } else if (strncmp(cmd, "passwd ", 7) == 0) {
        cmd_passwd(cmd + 7);
    } else if (strncmp(cmd, "userdel ", 8) == 0) {
        cmd_userdel(cmd + 8);
    } else if (strncmp(cmd, "sshkey ", 7) == 0) {
        cmd_sshkey(cmd + 7);
    } else if (strcmp(cmd, "hostname") == 0) {
        cmd_hostname(NULL);
    } else if (strncmp(cmd, "hostname ", 9) == 0) {
        cmd_hostname(cmd + 9);
    } else if (strcmp(cmd, "service") == 0) {
        cmd_service(NULL);
    } else if (strncmp(cmd, "service ", 8) == 0) {
        cmd_service(cmd + 8);
    } else if (strcmp(cmd, "fault-test") == 0) {
        yamos_deliberate_pf_test();
    } else if (strcmp(cmd, "clock") == 0) {
        cmd_clock();
    } else if (strcmp(cmd, "hypervisor") == 0) {
        cmd_hypervisor();
    } else {
        /* Not a builtin: treat it as a program to run (ypkg packages, /bin). */
        sh_run_program(cmd);
    }
}

/* ============================================================================
 * Shell Entry Point
 * ============================================================================ */

/* User-visible output must not enter the kernel ring.
 *
 * The shell prints through the same kprintf as the kernel, so without this a
 * single `ls` or `help` would push hundreds of lines through the 256-line ring
 * and evict the boot history that `dmesg` and /var/log/messages exist to keep.
 * Explicit service events use klog_event(), which bypasses the suppression, so
 * `ypkg install` and `service start` still show up in dmesg. */
static void parse_command(char *cmd) {
    klog_suspend();
    parse_command_inner(cmd);
    klog_resume();
}

/* Shell History */
#define HISTORY_MAX 15
static char history[HISTORY_MAX][MAX_CMD_LEN];
static int history_count = 0;

void shell_start(void) {
    char cmd_buf[MAX_CMD_LEN];
    u32 cmd_len = 0;

    /* Welcome banner */
    kprintf("\n");
    kprintf_color(C_TITLE,   "  " YAMOS_VERSION_LINE "\n");
    kprintf_color(C_DIM,     "  --------------------------------------------------\n");
    kprintf_color(C_TEXT,    "  " YAMOS_MODEL ", " YAMOS_ARCH ". Type ");
    kprintf_color(C_OK,      "help");
    kprintf_color(C_TEXT,    " for commands.\n");
    kprintf_color(C_DIM,     "  Console: VTTY 0 (framebuffer) + COM1 serial mirror\n");
    kprintf_color(C_TEXT,    "  First boot? ");
    kprintf_color(C_OK,      "setup <computer> <user> <password>");
    kprintf_color(C_TEXT,    " — or ");
    kprintf_color(C_OK,      "login");
    kprintf_color(C_TEXT,    "\n");
    kprintf_color(C_TEXT,    "  Guided first-run: ");
    kprintf_color(C_OK,      "wizard");
    kprintf_color(C_DIM,     " (skippable, resumable; also available in /admin)\n");
    kprintf_color(C_DIM,     "  --------------------------------------------------\n\n");

    for (;;) {
        /* Prompt and keystroke echo are console furniture, not kernel events. */
        klog_suspend();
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

        klog_resume();
        parse_command(cmd_buf);
    }
}
