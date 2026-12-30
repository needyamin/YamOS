/* ============================================================================
 * YamKernel — Protective-MBR + IEEE-802.3 CRC32-Verified GPT Partition Scanner
 * ============================================================================ */
#include "gpt.h"
#include "../../lib/kprintf.h"
#include "../../lib/string.h"
#include "../../mem/heap.h"

typedef struct PACKED {
    u8  status;
    u8  chs_first[3];
    u8  type;
    u8  chs_last[3];
    u32 lba_first;
    u32 sector_count;
} pmbr_part_t;

typedef struct PACKED {
    u8          bootstrap[446];
    pmbr_part_t part[4];
    u16         signature;
} pmbr_t;

typedef struct PACKED {
    u8  signature[8];
    u32 revision;
    u32 header_size;
    u32 header_crc32;
    u32 reserved;
    u64 current_lba;
    u64 backup_lba;
    u64 first_usable_lba;
    u64 last_usable_lba;
    u8  disk_guid[16];
    u64 part_entry_lba;
    u32 part_entry_count;
    u32 part_entry_size;
    u32 part_array_crc32;
} gpt_hdr_raw_t;

typedef struct PACKED {
    u8  type_guid[16];
    u8  unique_guid[16];
    u64 first_lba;
    u64 last_lba;
    u64 attrs;
    u16 name[36];
} gpt_ent_raw_t;

/* EFI System Partition GUID: C12A7328-F81F-11D2-BA4B-00A0C93EC93B */
static const u8 GUID_ESP[16] = {
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
    0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B
};

/* Microsoft Basic Data / FAT32: EBD0A0A2-B9E5-4433-87C0-68B6B72699C7 */
static const u8 GUID_BASIC_DATA[16] = {
    0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44,
    0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7
};

/* YamFS Partition Type GUID: 59414D46-5300-4000-8000-000000000001 ("YAMFS") */
static const u8 GUID_YAMFS[16] = {
    0x46, 0x4D, 0x41, 0x59, 0x00, 0x53, 0x00, 0x40,
    0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
};

/* Linux Filesystem Data GUID: 0FC63DAF-8483-4772-8E79-3D69D8477DE4 */
static const u8 GUID_LINUX_FS[16] = {
    0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47,
    0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4
};

/* Swap Partition Type GUID: 0657FD6D-A4AB-43C4-84E5-0933C84B4F4F */
static const u8 GUID_SWAP[16] = {
    0x6D, 0xFD, 0x57, 0x06, 0xAB, 0xA4, 0xC4, 0x43,
    0x84, 0xE5, 0x09, 0x33, 0xC8, 0x4B, 0x4F, 0x4F
};

u32 gpt_crc32_ieee(const void *data, usize len) {
    const u8 *p = (const u8 *)data;
    u32 crc = 0xFFFFFFFFu;
    for (usize i = 0; i < len; i++) {
        crc ^= p[i];
        for (int b = 0; b < 8; b++) {
            u32 mask = (u32)(-(i32)(crc & 1u));
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

static bool guid_is_zero(const u8 g[16]) {
    for (int i = 0; i < 16; i++) {
        if (g[i] != 0) return false;
    }
    return true;
}

static gpt_part_kind_t classify_guid(const u8 g[16]) {
    if (memcmp(g, GUID_ESP, 16) == 0)        return GPT_PART_ESP;
    if (memcmp(g, GUID_YAMFS, 16) == 0)      return GPT_PART_YAMFS;
    if (memcmp(g, GUID_LINUX_FS, 16) == 0)   return GPT_PART_YAMFS;
    if (memcmp(g, GUID_BASIC_DATA, 16) == 0) return GPT_PART_BASIC_DATA;
    if (memcmp(g, GUID_SWAP, 16) == 0)       return GPT_PART_SWAP;
    return GPT_PART_UNKNOWN;
}

static bool gpt_try_header_at(block_device_t *dev, u64 hdr_lba, gpt_table_t *out) {
    u32 sec_sz = dev->sector_size;
    if (sec_sz < 512 || sec_sz > 4096 || hdr_lba >= dev->sector_count) return false;

    u8 sec[4096];
    if (dev->read(dev, hdr_lba, 1, sec) < 0) return false;

    gpt_hdr_raw_t *hdr = (gpt_hdr_raw_t *)sec;
    if (memcmp(hdr->signature, "EFI PART", 8) != 0) return false;
    if (hdr->header_size < 92 || hdr->header_size > sec_sz) return false;

    u32 recorded_hdr_crc = hdr->header_crc32;
    u8 hdr_copy[512];
    u32 chk_len = hdr->header_size < sizeof(hdr_copy) ? hdr->header_size : sizeof(hdr_copy);
    memcpy(hdr_copy, sec, chk_len);
    ((gpt_hdr_raw_t *)hdr_copy)->header_crc32 = 0;
    if (gpt_crc32_ieee(hdr_copy, hdr->header_size) != recorded_hdr_crc) {
        return false;
    }

    if (hdr->part_entry_size < sizeof(gpt_ent_raw_t) ||
        hdr->part_entry_count == 0 || hdr->part_entry_count > 1024) {
        return false;
    }

    u64 array_bytes = (u64)hdr->part_entry_count * hdr->part_entry_size;
    u64 array_secs  = (array_bytes + sec_sz - 1) / sec_sz;
    if (array_secs == 0 || array_secs > 128) return false;
    if (hdr->part_entry_lba + array_secs > dev->sector_count) return false;

    u8 *entries = (u8 *)kmalloc((usize)(array_secs * sec_sz));
    if (!entries) return false;

    u64 lba = hdr->part_entry_lba;
    u64 rem = array_secs;
    u8 *dst = entries;
    bool io_ok = true;
    while (rem > 0) {
        u32 chunk = rem > 64 ? 64u : (u32)rem;
        if (dev->read(dev, lba, chunk, dst) < 0) {
            io_ok = false;
            break;
        }
        lba += chunk;
        rem -= chunk;
        dst += (usize)chunk * sec_sz;
    }
    if (!io_ok) {
        kfree(entries);
        return false;
    }

    if (gpt_crc32_ieee(entries, (usize)array_bytes) != hdr->part_array_crc32) {
        kfree(entries);
        return false;
    }

    out->valid            = true;
    out->crc_ok           = true;
    out->header_crc32     = recorded_hdr_crc;
    out->part_array_crc32 = hdr->part_array_crc32;
    out->first_usable_lba = hdr->first_usable_lba;
    out->last_usable_lba  = hdr->last_usable_lba;
    out->count            = 0;

    for (u32 i = 0; i < hdr->part_entry_count && out->count < GPT_MAX_PARTS; i++) {
        const gpt_ent_raw_t *e = (const gpt_ent_raw_t *)(entries + (usize)i * hdr->part_entry_size);
        if (guid_is_zero(e->type_guid)) continue;
        if (e->first_lba == 0 || e->last_lba < e->first_lba || e->last_lba >= dev->sector_count) continue;

        gpt_part_info_t *p = &out->parts[out->count++];
        memcpy(p->type_guid, e->type_guid, 16);
        memcpy(p->unique_guid, e->unique_guid, 16);
        p->first_lba    = e->first_lba;
        p->last_lba     = e->last_lba;
        p->sector_count = e->last_lba - e->first_lba + 1ULL;
        p->attrs        = e->attrs;
        p->kind         = classify_guid(e->type_guid);

        usize n = 0;
        for (u32 c = 0; c < 36 && n + 1 < sizeof(p->name); c++) {
            u16 ch = e->name[c];
            if (ch == 0) break;
            p->name[n++] = (ch < 128) ? (char)ch : '?';
        }
        p->name[n] = 0;
    }

    kfree(entries);
    return true;
}

bool gpt_scan_device(block_device_t *dev, gpt_table_t *out) {
    if (!dev || !out || !dev->read) return false;
    memset(out, 0, sizeof(*out));
    if (dev->sector_size < 512 || dev->sector_size > 4096 || dev->sector_count < 34) return false;

    u8 lba0[4096];
    if (dev->read(dev, 0, 1, lba0) < 0) return false;
    const pmbr_t *mbr = (const pmbr_t *)lba0;
    if (mbr->signature != 0xAA55) return false;

    bool has_ee = false;
    for (int i = 0; i < 4; i++) {
        if (mbr->part[i].type == 0xEE) {
            has_ee = true;
            break;
        }
    }
    if (!has_ee) return false;

    if (gpt_try_header_at(dev, 1, out)) {
        out->used_backup = false;
        kprintf("[GPT] %s: primary CRC32 OK (hdr=0x%x arr=0x%x parts=%u)\n",
                dev->name, out->header_crc32, out->part_array_crc32, out->count);
        return true;
    }

    if (gpt_try_header_at(dev, dev->sector_count - 1ULL, out)) {
        out->used_backup = true;
        kprintf("[GPT] %s: backup CRC32 OK (hdr=0x%x arr=0x%x parts=%u)\n",
                dev->name, out->header_crc32, out->part_array_crc32, out->count);
        return true;
    }

    kprintf("[GPT] %s: protective MBR found but GPT header/array CRC32 invalid\n", dev->name);
    return false;
}
