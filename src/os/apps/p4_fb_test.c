/* ============================================================================
 * YamOS Phase 4 t5 gate — /dev/fb0 framebuffer userland test.
 *
 * Verifies the Limine/UEFI GOP linear framebuffer device end to end:
 *   - ioctl(fd, YAM_FBIO_QUERY, &info) returns sane geometry/stride/size
 *   - pread/pwrite at pixel offsets read back what was written
 *   - MAP_SHARED mmap is coherent with the device in both directions
 *   - offsets past the end return 0 bytes (bounds-checked, no fault)
 *   - headless serial boots (no GOP framebuffer) yield -ENODEV cleanly
 *
 * Prints "P4_FB PASS ..." on a working framebuffer or
 * "P4_FB ENODEV headless-ok" when /dev/fb0 reports -ENODEV.
 * ============================================================================ */
#include "stdio.h"
#include "stdlib.h"
#include "string.h"
#include "unistd.h"
#include "fcntl.h"
#include "errno.h"
#include "sys/mman.h"
#include "sys/ioctl.h"

void _start(int argc, char **argv, char **envp);
int main(int argc, char **argv);

void _start(int argc, char **argv, char **envp) {
    (void)envp;
    exit(main(argc, argv));
}

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;

    int fd = open("/dev/fb0", O_RDWR);
    if (fd < 0) {
        if (errno == ENODEV) {
            printf("P4_FB ENODEV headless-ok\n");
            return 0;
        }
        printf("P4_FB FAIL open errno=%d\n", errno);
        return 1;
    }

    yam_fb_info_t info;
    memset(&info, 0, sizeof(info));
    if (ioctl(fd, YAM_FBIO_QUERY, &info) != 0) {
        int e = errno;
        close(fd);
        if (e == ENODEV) {
            printf("P4_FB ENODEV headless-ok\n");
            return 0;
        }
        printf("P4_FB FAIL ioctl errno=%d\n", e);
        return 2;
    }

    u64 bytes_pp = (u64)(info.bpp / 8);
    if (info.width == 0 || info.height == 0 || info.pitch == 0 ||
        info.bpp < 8 || info.bpp > 64 || bytes_pp == 0 ||
        info.pitch < info.width * bytes_pp ||
        info.size != info.pitch * info.height) {
        printf("P4_FB FAIL geometry w=%lu h=%lu pitch=%lu bpp=%u size=%lu\n",
               (unsigned long)info.width, (unsigned long)info.height,
               (unsigned long)info.pitch, (unsigned)info.bpp,
               (unsigned long)info.size);
        close(fd);
        return 3;
    }

    /* Pick a pixel on a middle scanline so console text output near the
     * cursor/scroll region does not race with the pattern. */
    u64 pix_off = (u64)(info.height / 2) * info.pitch + (u64)(info.width / 2) * bytes_pp;
    if (pix_off + bytes_pp > info.size) pix_off = 0;

    u32 orig = 0, pat = 0x5A4F5244u, got = 0;
    if (pread(fd, &orig, sizeof(orig), (off_t)pix_off) != (ssize_t)sizeof(orig)) {
        printf("P4_FB FAIL pread errno=%d\n", errno);
        close(fd);
        return 4;
    }
    if (pwrite(fd, &pat, sizeof(pat), (off_t)pix_off) != (ssize_t)sizeof(pat)) {
        printf("P4_FB FAIL pwrite errno=%d\n", errno);
        close(fd);
        return 5;
    }
    if (pread(fd, &got, sizeof(got), (off_t)pix_off) != (ssize_t)sizeof(got) || got != pat) {
        printf("P4_FB FAIL pwrite readback got=0x%x want=0x%x\n",
               (unsigned)got, (unsigned)pat);
        (void)pwrite(fd, &orig, sizeof(orig), (off_t)pix_off);
        close(fd);
        return 6;
    }

    /* MAP_SHARED mapping of the first framebuffer page: writes through the
     * mapping must be visible via pread, and pwrite must be visible in the map. */
    void *map = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (map == MAP_FAILED || !map) {
        printf("P4_FB FAIL mmap errno=%d\n", errno);
        (void)pwrite(fd, &orig, sizeof(orig), (off_t)pix_off);
        close(fd);
        return 7;
    }
    volatile u32 *mp = (volatile u32 *)map;
    u32 orig0 = 0, pat2 = 0xA5C3F00Du, back = 0;
    if (pread(fd, &orig0, sizeof(orig0), 0) != (ssize_t)sizeof(orig0)) {
        printf("P4_FB FAIL mmap pread errno=%d\n", errno);
        munmap(map, 4096);
        (void)pwrite(fd, &orig, sizeof(orig), (off_t)pix_off);
        close(fd);
        return 8;
    }
    mp[0] = pat2;
    if (pread(fd, &back, sizeof(back), 0) != (ssize_t)sizeof(back) || back != pat2) {
        printf("P4_FB FAIL mmap write not visible to device got=0x%x\n", (unsigned)back);
        mp[0] = orig0;
        munmap(map, 4096);
        (void)pwrite(fd, &orig, sizeof(orig), (off_t)pix_off);
        close(fd);
        return 9;
    }
    u32 pat3 = 0x13579BDFu;
    if (pwrite(fd, &pat3, sizeof(pat3), 0) != (ssize_t)sizeof(pat3)) {
        printf("P4_FB FAIL mmap pwrite errno=%d\n", errno);
        mp[0] = orig0;
        munmap(map, 4096);
        (void)pwrite(fd, &orig, sizeof(orig), (off_t)pix_off);
        close(fd);
        return 10;
    }
    if (mp[0] != pat3) {
        printf("P4_FB FAIL device write not visible in mmap got=0x%x\n", (unsigned)mp[0]);
        mp[0] = orig0;
        munmap(map, 4096);
        (void)pwrite(fd, &orig, sizeof(orig), (off_t)pix_off);
        close(fd);
        return 11;
    }
    mp[0] = orig0;
    if (munmap(map, 4096) != 0) {
        printf("P4_FB FAIL munmap errno=%d\n", errno);
        (void)pwrite(fd, &orig, sizeof(orig), (off_t)pix_off);
        close(fd);
        return 12;
    }

    /* Offset-aware write() path and bounds check past the end. */
    u32 pat4 = 0x2468ACE0u;
    if (write(fd, &pat4, sizeof(pat4)) != (ssize_t)sizeof(pat4)) {
        printf("P4_FB FAIL write errno=%d\n", errno);
        (void)pwrite(fd, &orig, sizeof(orig), (off_t)pix_off);
        close(fd);
        return 13;
    }
    if (pread(fd, &got, sizeof(got), 0) != (ssize_t)sizeof(got) || got != pat4) {
        printf("P4_FB FAIL write readback got=0x%x\n", (unsigned)got);
        (void)pwrite(fd, &orig, sizeof(orig), (off_t)pix_off);
        close(fd);
        return 14;
    }
    u32 tail = 0;
    ssize_t at_end = pread(fd, &tail, sizeof(tail), (off_t)info.size);
    if (at_end != 0) {
        printf("P4_FB FAIL bounds past-end n=%ld\n", (long)at_end);
        (void)pwrite(fd, &orig, sizeof(orig), (off_t)pix_off);
        close(fd);
        return 15;
    }

    (void)pwrite(fd, &orig, sizeof(orig), (off_t)pix_off);
    close(fd);

    printf("P4_FB PASS width=%lu height=%lu pitch=%lu bpp=%u size=%lu mmap=ok pwrite=ok write=ok bounds=ok\n",
           (unsigned long)info.width, (unsigned long)info.height,
           (unsigned long)info.pitch, (unsigned)info.bpp,
           (unsigned long)info.size);
    return 0;
}
