/* ============================================================================
 * YamOS Phase 8 Userspace Hardware & Storage Verification Utility
 * (/bin/p8-hw-test)
 *
 * Exercises the Phase 8 kernel surfaces through capability-gated syscalls:
 *   t1  SYS_SWAP_CTL      zram0 / swap / MGLRU telemetry
 *   t2  SYS_YAMFS_CTL     multi-disk YamFS mirror + RAID-Z pools, degraded
 *                         read after member offline, hot rebuild, pool scrub
 *   t3  SYS_EXT4_CTL      ext4 mount (rw), file create/write/read, sync, umount
 *   t4  SYS_BUS_CTL       AHCI/xHCI telemetry + hotplug poll, YamFS on
 *                         ahci0 / usb0 to force real SATA/USB-MSC I/O
 *   t5  SYS_BUS_CTL / SYS_ACPI_CTL  I2C/SPI/GPIO + ACPI FADT/AML selftest
 *
 * Usage:
 *   p8-hw-test [--scratch vd1,vd2,vd3,vd4] [--ext4 vd5]
 *              [--ahci ahci0] [--usb usb0]
 *   p8-hw-test --poll      (hotplug poll + storage telemetry line)
 *   p8-hw-test --info      (storage telemetry line only)
 * ============================================================================ */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include "../../os/lib/libyam/syscall.h"

static int g_fail;

static void mark(const char *name, bool ok, const char *detail) {
    printf("P8_%s %s %s\n", name, ok ? "PASS" : "FAIL", detail ? detail : "");
    if (!ok) g_fail++;
}

static bool write_file(const char *path, const void *data, usize len) {
    int fd = open(path, O_CREAT | O_TRUNC | O_RDWR);
    if (fd < 0) return false;
    const u8 *p = (const u8 *)data;
    usize done = 0;
    while (done < len) {
        ssize_t n = write(fd, p + done, len - done);
        if (n <= 0) { close(fd); return false; }
        done += (usize)n;
    }
    bool ok = (fsync(fd) == 0);
    close(fd);
    return ok;
}

static bool verify_file(const char *path, const void *data, usize len) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return false;
    u8 buf[4096];
    if (len > sizeof(buf)) { close(fd); return false; }
    usize got = 0;
    while (got < len) {
        ssize_t n = read(fd, buf + got, len - got);
        if (n <= 0) break;
        got += (usize)n;
    }
    close(fd);
    return got == len && memcmp(buf, data, len) == 0;
}

static void storage_info(yam_storage_info_t *si) {
    memset(si, 0, sizeof(*si));
    (void)syscall4(SYS_BUS_CTL, YAM_BUS_CTL_STORAGE_INFO, (u64)(usize)si, 0, 0);
}

static void test_swap(void) {
    yam_swap_info_t si;
    memset(&si, 0, sizeof(si));
    i64 rc = syscall4(SYS_SWAP_CTL, YAM_SWAP_CTL_INFO, (u64)(usize)&si, 0, 0);
    i64 rec = syscall4(SYS_SWAP_CTL, YAM_SWAP_CTL_RECLAIM, 16, 0, 0);
    bool ok = (rc == 0 && si.zram_slots_total > 0 && rec >= 0);
    char d[128];
    snprintf(d, sizeof(d), "zram_slots=%lu used=%lu swap_out=%lu swap_in=%lu reclaim=%ld mglru_gen=%lu/%lu",
             (unsigned long)si.zram_slots_total, (unsigned long)si.zram_slots_used,
             (unsigned long)si.swap_out_pages, (unsigned long)si.swap_in_pages,
             (long)rec, (unsigned long)si.mglru_gen_pages[0],
             (unsigned long)si.mglru_gen_pages[1]);
    mark("SWAP", ok, d);
}

/* YamFS pool test: format, mount, write/verify, offline member, degraded
 * read, hot rebuild onto spare, scrub. */
static void test_pool(const char *label, u32 mode, char devs[][32], u32 ndevs,
                      const char *spare, const char *mp) {
    yamfs_ctl_arg_t ctl;
    memset(&ctl, 0, sizeof(ctl));
    ctl.pool_mode = mode;
    ctl.pool_members = ndevs;
    for (u32 i = 0; i < ndevs; i++)
        strncpy(ctl.pool_dev[i], devs[i], sizeof(ctl.pool_dev[i]) - 1);
    strncpy(ctl.name, mp, sizeof(ctl.name) - 1);

    i64 rc = syscall4(SYS_YAMFS_CTL, YAMFS_CTL_POOL_FORMAT, (u64)(usize)&ctl, 0, 0);
    if (rc != 0) {
        char d[128];
        snprintf(d, sizeof(d), "format rc=%ld ndevs=%u mode=%u", (long)rc,
                 (unsigned)ndevs, (unsigned)mode);
        mark(label, false, d);
        return;
    }

    u8 pattern[4096];
    for (u32 i = 0; i < sizeof(pattern); i++) pattern[i] = (u8)((i * 37u + mode * 11u) & 0xFFu);
    char path[128];
    snprintf(path, sizeof(path), "%s/pool.dat", mp);
    bool wr = write_file(path, pattern, sizeof(pattern));
    bool rd = wr && verify_file(path, pattern, sizeof(pattern));

    /* Pool info before failure */
    memset(&ctl, 0, sizeof(ctl));
    strncpy(ctl.volume, mp, sizeof(ctl.volume) - 1);
    (void)syscall4(SYS_YAMFS_CTL, YAMFS_CTL_POOL_INFO, (u64)(usize)&ctl, 0, 0);
    bool info_ok = (ctl.pool_mode == mode && ctl.pool_members == ndevs &&
                    ctl.pool_online == ndevs);

    /* Mark slot 0 offline: reads must be served by the surviving replica /
     * reconstructed from RAID-Z parity. */
    memset(&ctl, 0, sizeof(ctl));
    strncpy(ctl.volume, mp, sizeof(ctl.volume) - 1);
    ctl.uarg1 = 0;
    i64 off_rc = syscall4(SYS_YAMFS_CTL, YAMFS_CTL_POOL_OFFLINE, (u64)(usize)&ctl, 0, 0);
    bool degraded_read = (off_rc == 0) && verify_file(path, pattern, sizeof(pattern));

    /* Hot rebuild slot 0 onto the spare device. */
    memset(&ctl, 0, sizeof(ctl));
    strncpy(ctl.volume, mp, sizeof(ctl.volume) - 1);
    ctl.uarg1 = 0;
    strncpy(ctl.pool_dev[0], spare, sizeof(ctl.pool_dev[0]) - 1);
    i64 reb_rc = syscall4(SYS_YAMFS_CTL, YAMFS_CTL_POOL_REBUILD, (u64)(usize)&ctl, 0, 0);

    memset(&ctl, 0, sizeof(ctl));
    strncpy(ctl.volume, mp, sizeof(ctl.volume) - 1);
    (void)syscall4(SYS_YAMFS_CTL, YAMFS_CTL_POOL_INFO, (u64)(usize)&ctl, 0, 0);
    bool rebuilt_online = (reb_rc == 0 && ctl.pool_online == ndevs);
    bool post_read = verify_file(path, pattern, sizeof(pattern));

    /* Scrub the healthy pool. */
    memset(&ctl, 0, sizeof(ctl));
    strncpy(ctl.volume, mp, sizeof(ctl.volume) - 1);
    i64 scrub_rc = syscall4(SYS_YAMFS_CTL, YAMFS_CTL_POOL_SCRUB, (u64)(usize)&ctl, 0, 0);
    bool scrub_ok = (scrub_rc == 0 && ctl.pool_errors == 0);

    bool ok = wr && rd && info_ok && degraded_read && rebuilt_online && post_read && scrub_ok;
    char d[220];
    snprintf(d, sizeof(d),
             "mode=%u members=%u wr=%d rd=%d info=%d offline=%ld degraded_rd=%d rebuild=%ld online=%u scrub=%ld errs=%lu",
             (unsigned)mode, (unsigned)ndevs, wr, rd, info_ok, (long)off_rc,
             degraded_read, (long)reb_rc, (unsigned)ctl.pool_online,
             (long)scrub_rc, (unsigned long)ctl.pool_errors);
    mark(label, ok, d);
}

static void test_ext4(const char *dev) {
    if (!dev || !dev[0]) { mark("EXT4", false, "no ext4 device configured"); return; }
    yam_ext4_ctl_arg_t ctl;
    memset(&ctl, 0, sizeof(ctl));
    strncpy(ctl.volume, dev, sizeof(ctl.volume) - 1);
    strncpy(ctl.name, "/mnt/ext4", sizeof(ctl.name) - 1);
    ctl.uarg1 = 1; /* read-write */
    i64 mrc = syscall4(SYS_EXT4_CTL, YAM_EXT4_CTL_MOUNT, (u64)(usize)&ctl, 0, 0);
    if (mrc != 0) {
        char d[96];
        snprintf(d, sizeof(d), "mount %s rc=%ld", dev, (long)mrc);
        mark("EXT4", false, d);
        return;
    }
    u64 blocks = ctl.blocks;
    u8 data[2048];
    for (u32 i = 0; i < sizeof(data); i++) data[i] = (u8)((i * 13u + 7u) & 0xFFu);
    bool wr = write_file("/mnt/ext4/p8_ext4.dat", data, sizeof(data));
    bool rd = wr && verify_file("/mnt/ext4/p8_ext4.dat", data, sizeof(data));

    memset(&ctl, 0, sizeof(ctl));
    strncpy(ctl.volume, "/mnt/ext4", sizeof(ctl.volume) - 1);
    i64 src = syscall4(SYS_EXT4_CTL, YAM_EXT4_CTL_SYNC, (u64)(usize)&ctl, 0, 0);
    memset(&ctl, 0, sizeof(ctl));
    strncpy(ctl.volume, "/mnt/ext4", sizeof(ctl.volume) - 1);
    i64 urc = syscall4(SYS_EXT4_CTL, YAM_EXT4_CTL_UMOUNT, (u64)(usize)&ctl, 0, 0);
    bool ok = wr && rd && src == 0 && urc == 0 && blocks > 0;
    char d[160];
    snprintf(d, sizeof(d), "dev=%s blocks=%lu wr=%d rd=%d sync=%ld umount=%ld",
             dev, (unsigned long)blocks, wr, rd, (long)src, (long)urc);
    mark("EXT4", ok, d);
}

/* Format/mount a YamFS volume on a hardware block device and do real I/O. */
static bool yamfs_on_block(const char *dev, const char *mp) {
    yamfs_ctl_arg_t ctl;
    memset(&ctl, 0, sizeof(ctl));
    strncpy(ctl.volume, dev, sizeof(ctl.volume) - 1);
    strncpy(ctl.name, mp, sizeof(ctl.name) - 1);
    i64 rc = syscall4(SYS_YAMFS_CTL, YAMFS_CTL_MKFS, (u64)(usize)&ctl, 0, 0);
    if (rc != 0) return false;
    u8 data[1024];
    for (u32 i = 0; i < sizeof(data); i++) data[i] = (u8)(i ^ 0x5Au);
    char path[128];
    snprintf(path, sizeof(path), "%s/hw.dat", mp);
    return write_file(path, data, sizeof(data)) && verify_file(path, data, sizeof(data));
}

static void test_ahci(const char *ahci_dev) {
    yam_storage_info_t si;
    storage_info(&si);
    bool dev_ok = (si.ahci_ctrls >= 1 && si.ahci_devices >= 1);
    bool io_ok = false;
    if (dev_ok && ahci_dev && ahci_dev[0])
        io_ok = yamfs_on_block(ahci_dev, "/mnt/ahci");
    storage_info(&si);
    bool ok = dev_ok && io_ok && si.ahci_io_count > 0;
    char d[200];
    snprintf(d, sizeof(d), "ctrls=%u ports=%u devices=%u online=%u io=%lu errors=%lu",
             (unsigned)si.ahci_ctrls, (unsigned)si.ahci_ports,
             (unsigned)si.ahci_devices, (unsigned)si.ahci_online,
             (unsigned long)si.ahci_io_count, (unsigned long)si.ahci_errors);
    mark("AHCI", ok, d);
}

static void test_xhci(const char *usb_dev) {
    yam_storage_info_t si;
    storage_info(&si);
    bool dev_ok = (si.xhci_ctrls >= 1 && si.xhci_msc >= 1 && si.xhci_hid >= 1);
    bool io_ok = false;
    if (dev_ok && usb_dev && usb_dev[0])
        io_ok = yamfs_on_block(usb_dev, "/mnt/usb");
    storage_info(&si);
    bool ok = dev_ok && io_ok && si.xhci_io_count > 0;
    char d[220];
    snprintf(d, sizeof(d), "ctrls=%u ports=%u devs=%u online=%u msc=%u hid=%u io=%lu errors=%lu",
             (unsigned)si.xhci_ctrls, (unsigned)si.xhci_ports,
             (unsigned)si.xhci_devices, (unsigned)si.xhci_online,
             (unsigned)si.xhci_msc, (unsigned)si.xhci_hid,
             (unsigned long)si.xhci_io_count, (unsigned long)si.xhci_errors);
    mark("XHCI", ok, d);
}

static void test_bus_acpi(void) {
    i64 st = syscall4(SYS_BUS_CTL, YAM_BUS_CTL_SELFTEST, 0, 0, 0);
    bool buses_ok = (st == 0);
    u32 present = 0;
    for (u32 kind = YAM_BUS_I2C; kind <= YAM_BUS_GPIO; kind++) {
        yam_bus_info_t bi;
        memset(&bi, 0, sizeof(bi));
        if (syscall4(SYS_BUS_CTL, YAM_BUS_CTL_INFO, (u64)(usize)&bi, kind, 0) == 0 &&
            bi.present) present++;
    }
    buses_ok = buses_ok && (present == 3);

    yam_acpi_info_t ai;
    memset(&ai, 0, sizeof(ai));
    i64 arc = syscall4(SYS_ACPI_CTL, YAM_ACPI_CTL_INFO, (u64)(usize)&ai, 0, 0);
    i64 aml = syscall4(SYS_ACPI_CTL, YAM_ACPI_CTL_AML_SELFTEST, 0, 0, 0);
    bool acpi_ok = (arc == 0 && ai.has_fadt && ai.aml_tables > 0 && aml == 0);

    char d[200];
    snprintf(d, sizeof(d),
             "buses_selftest=%ld present=%u/3 acpi_info=%ld fadt=%u aml_tables=%u aml_ops=%u aml_selftest=%ld thermal=%u batt=%u",
             (long)st, (unsigned)present, (long)arc, (unsigned)ai.has_fadt,
             (unsigned)ai.aml_tables, (unsigned)ai.aml_ops, (long)aml,
             (unsigned)ai.thermal_count, (unsigned)ai.battery_count);
    mark("BUS_ACPI", buses_ok && acpi_ok, d);
}

static int parse_dev_list(const char *s, char devs[][32], u32 max) {
    if (!s || !s[0]) return 0;
    u32 n = 0;
    const char *p = s;
    while (*p && n < max) {
        const char *c = p;
        while (*c && *c != ',') c++;
        usize len = (usize)(c - p);
        if (len > 0) {
            if (len > 31) len = 31;
            memcpy(devs[n], p, len);
            devs[n][len] = 0;
            n++;
        }
        if (*c == ',') p = c + 1;
        else break;
    }
    return (int)n;
}

int main(int argc, char **argv) {
    const char *scratch_arg = "vd1,vd2,vd3,vd4";
    const char *ext4_dev = "vd5";
    const char *ahci_dev = "ahci0";
    const char *usb_dev = "usb0";
    bool poll_mode = false;
    bool info_mode = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--poll") == 0) poll_mode = true;
        else if (strcmp(argv[i], "--info") == 0) info_mode = true;
        else if (strcmp(argv[i], "--scratch") == 0 && i + 1 < argc) scratch_arg = argv[++i];
        else if (strcmp(argv[i], "--ext4") == 0 && i + 1 < argc) ext4_dev = argv[++i];
        else if (strcmp(argv[i], "--ahci") == 0 && i + 1 < argc) ahci_dev = argv[++i];
        else if (strcmp(argv[i], "--usb") == 0 && i + 1 < argc) usb_dev = argv[++i];
    }

    if (poll_mode) {
        (void)syscall4(SYS_BUS_CTL, YAM_BUS_CTL_HOTPLUG_POLL, 0, 0, 0);
        yam_storage_info_t si;
        storage_info(&si);
        printf("P8_POLL ahci_devices=%u xhci_msc=%u xhci_hid=%u xhci_online=%u "
               "xhci_hotplug=%lu ahci_hotplug=%lu\n",
               (unsigned)si.ahci_devices, (unsigned)si.xhci_msc,
               (unsigned)si.xhci_hid, (unsigned)si.xhci_online,
               (unsigned long)si.xhci_hotplug_events,
               (unsigned long)si.ahci_hotplug_events);
        return 0;
    }
    if (info_mode) {
        yam_storage_info_t si;
        storage_info(&si);
        printf("P8_INFO ahci_ctrls=%u ahci_devices=%u ahci_io=%lu xhci_ctrls=%u "
               "xhci_msc=%u xhci_hid=%u xhci_io=%lu\n",
               (unsigned)si.ahci_ctrls, (unsigned)si.ahci_devices,
               (unsigned long)si.ahci_io_count, (unsigned)si.xhci_ctrls,
               (unsigned)si.xhci_msc, (unsigned)si.xhci_hid,
               (unsigned long)si.xhci_io_count);
        return 0;
    }

    char devs[8][32];
    int ndevs = parse_dev_list(scratch_arg, devs, 8);

    test_swap();

    if (ndevs >= 3) {
        test_pool("YAMFS_MIRROR", YAMFS_POOL_MODE_MIRROR, devs, 2, devs[2], "/mnt/pool");
    } else {
        mark("YAMFS_MIRROR", false, "need at least 3 scratch devices");
    }
    if (ndevs >= 4) {
        test_pool("YAMFS_RAIDZ", YAMFS_POOL_MODE_RAIDZ, devs, 3, devs[3], "/mnt/raidz");
    } else {
        mark("YAMFS_RAIDZ", false, "need at least 4 scratch devices");
    }

    test_ext4(ext4_dev);
    test_ahci(ahci_dev);
    test_xhci(usb_dev);
    test_bus_acpi();

    printf("P8_HW_TEST %s failures=%d\n", g_fail == 0 ? "PASS" : "FAIL", g_fail);
    return g_fail == 0 ? 0 : 1;
}

void _start(int argc, char **argv, char **envp) {
    (void)envp;
    exit(main(argc, argv));
}
