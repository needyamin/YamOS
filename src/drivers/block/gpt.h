#ifndef YAM_DRIVERS_BLOCK_GPT_H
#define YAM_DRIVERS_BLOCK_GPT_H

#include <nexus/types.h>
#include "block.h"

#define GPT_MAX_PARTS 32

typedef enum {
    GPT_PART_UNKNOWN = 0,
    GPT_PART_ESP,
    GPT_PART_YAMFS,
    GPT_PART_BASIC_DATA,
    GPT_PART_SWAP,
} gpt_part_kind_t;

typedef struct {
    u8              type_guid[16];
    u8              unique_guid[16];
    u64             first_lba;
    u64             last_lba;
    u64             sector_count;
    u64             attrs;
    char            name[37];
    gpt_part_kind_t kind;
} gpt_part_info_t;

typedef struct {
    bool            valid;
    bool            crc_ok;
    bool            used_backup;
    u32             header_crc32;
    u32             part_array_crc32;
    u64             first_usable_lba;
    u64             last_usable_lba;
    u32             count;
    gpt_part_info_t parts[GPT_MAX_PARTS];
} gpt_table_t;

u32  gpt_crc32_ieee(const void *data, usize len);
bool gpt_scan_device(block_device_t *dev, gpt_table_t *out);

#endif /* YAM_DRIVERS_BLOCK_GPT_H */
