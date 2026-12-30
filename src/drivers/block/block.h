#ifndef YAM_DRIVERS_BLOCK_BLOCK_H
#define YAM_DRIVERS_BLOCK_BLOCK_H

#include <nexus/types.h>

#define BLOCK_DEVICE_NAME_MAX 32
#define BLOCK_MAX_DEVICES     64

#define BLOCK_CRYPTO_KEY_BYTES     32
#define BLOCK_CRYPTO_TAG_BYTES     16
#define BLOCK_CRYPTO_NONCE_BYTES   12
#define BLOCK_CRYPTO_SEALED_BYTES  (BLOCK_CRYPTO_NONCE_BYTES + 32 + BLOCK_CRYPTO_TAG_BYTES)
#define BLOCK_CRYPTO_CIPHER_CHACHA20_POLY1305 0u
#define BLOCK_CRYPTO_CIPHER_AES256_GCM_SIV    1u

typedef enum {
    BLOCK_DEVICE_UNKNOWN = 0,
    BLOCK_DEVICE_NVME,
    BLOCK_DEVICE_VIRTIO,
    BLOCK_DEVICE_SCSI,
    BLOCK_DEVICE_RAM,
    BLOCK_DEVICE_AHCI,
    BLOCK_DEVICE_USB,
    BLOCK_DEVICE_SAS,
    BLOCK_DEVICE_RAID,
    BLOCK_DEVICE_NVME_TCP,
} block_device_kind_t;

typedef struct block_device block_device_t;

typedef int (*block_read_fn)(block_device_t *dev, u64 lba, u32 count, void *buf);
typedef int (*block_write_fn)(block_device_t *dev, u64 lba, u32 count, const void *buf);
typedef int (*block_flush_fn)(block_device_t *dev);
typedef int (*block_trim_fn)(block_device_t *dev, u64 lba, u32 count);

struct block_device {
    char name[BLOCK_DEVICE_NAME_MAX];
    block_device_kind_t kind;
    u64 sector_count;
    u32 sector_size;
    bool read_only;
    void *driver_data;
    block_read_fn read;
    block_write_fn write;
    block_flush_fn flush;
    block_trim_fn trim;

    /* Phase 7 t4: transparent per-sector ChaCha20-Poly1305 encryption.
     * Tags live in a reserved region at the end of the device; the logical
     * sector_count shrinks to the authenticated data region while unlocked. */
    bool crypto_enabled;
    u8   crypto_cipher; /* BLOCK_CRYPTO_CIPHER_* */
    u8   crypto_enc_key[BLOCK_CRYPTO_KEY_BYTES];
    u8   crypto_salt[4];
    u64  crypto_phys_sectors;
    u64  crypto_data_sectors;
    u64  crypto_tag_sectors;
    u32  crypto_tags_per_sector;
    block_read_fn  raw_read;
    block_write_fn raw_write;
    block_flush_fn raw_flush;
    block_trim_fn  raw_trim;

    /* Phase 5: SCSI/NVMe-style Persistent Reservation fencing state */
    u64  pr_generation;
    u64  pr_owner_key;
    u64  pr_fenced_keys[8];
    u32  pr_fenced_count;
    bool pr_active;
};

void block_init(void);
int block_register(block_device_t dev);
u32 block_device_count(void);
block_device_t *block_device_at(u32 index);
block_device_t *block_find(const char *name);
void block_dump(void);

/* Phase 7 t4: volume encryption helpers. */
int  block_crypto_enable(block_device_t *dev, const u8 key[BLOCK_CRYPTO_KEY_BYTES]);
int  block_crypto_enable_cipher(block_device_t *dev, const u8 key[BLOCK_CRYPTO_KEY_BYTES], u8 cipher);
int  block_crypto_rotate_key(block_device_t *dev, const u8 new_key[BLOCK_CRYPTO_KEY_BYTES]);
int  block_crypto_shred(block_device_t *dev, const char *volume);
int  block_crypto_disable(block_device_t *dev);
bool block_crypto_enabled(const block_device_t *dev);
int  block_crypto_derive_key(const char *passphrase, const char *volume, u8 key_out[32]);
int  block_crypto_seal_key(const u8 seal_key[32], const u8 volume_key[32],
                           u8 sealed[BLOCK_CRYPTO_SEALED_BYTES]);
int  block_crypto_unseal_key(const u8 seal_key[32], const u8 sealed[BLOCK_CRYPTO_SEALED_BYTES],
                             u8 volume_key[32]);
void block_crypto_self_test(void);

/* Phase 5: Persistent Reservation (PR) storage fencing against split-brain. */
int  block_pr_reserve(block_device_t *dev, u64 owner_key, u64 fence_victim_key, u64 *gen_out);
int  block_pr_check_write(const block_device_t *dev, u64 caller_key);
int  block_pr_clear(block_device_t *dev, u64 owner_key);

#endif
