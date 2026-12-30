/* ============================================================================
 * YamKernel - Block Device Core + Transparent Volume AEAD (Phase 7 t4)
 * ============================================================================
 * When a volume is unlocked, every sector written through the device is
 * sealed with ChaCha20-Poly1305 (RFC 8439) using a nonce derived from a
 * key-derived salt and the sector LBA. The 16-byte tag is stored in a
 * reserved tag table at the end of the device, so the data region keeps its
 * native sector layout (YamFS sees an ordinary block device). Reads verify
 * the tag before decrypting; tampering returns -EIO and logs the LBA.
 */
#include "block.h"
#include "../../crypto/chacha20poly1305.h"
#include "../../crypto/aes_gcm_siv.h"
#include "../../crypto/ed25519.h"
#include "../../security/keyring.h"
#include "../../lib/kprintf.h"
#include "../../lib/string.h"
#include "../../mem/heap.h"
#include <nexus/errno.h>

extern void kpanic(const char *msg);

static block_device_t g_block_devices[BLOCK_MAX_DEVICES];
static u32 g_block_device_count;

static const char *block_kind_name(block_device_kind_t kind) {
    switch (kind) {
        case BLOCK_DEVICE_NVME:   return "nvme";
        case BLOCK_DEVICE_VIRTIO: return "virtio";
        case BLOCK_DEVICE_SCSI:   return "scsi";
        case BLOCK_DEVICE_RAM:    return "ram";
        case BLOCK_DEVICE_AHCI:     return "ahci";
        case BLOCK_DEVICE_USB:      return "usb";
        case BLOCK_DEVICE_SAS:      return "sas";
        case BLOCK_DEVICE_RAID:     return "raid";
        case BLOCK_DEVICE_NVME_TCP: return "nvme-tcp";
        default:                    return "unknown";
    }
}

void block_init(void) {
    memset(g_block_devices, 0, sizeof(g_block_devices));
    g_block_device_count = 0;
    kprintf("[BLOCK] core initialized: max_devices=%u\n", BLOCK_MAX_DEVICES);
}

int block_register(block_device_t dev) {
    if (g_block_device_count >= BLOCK_MAX_DEVICES) {
        kprintf("[BLOCK] register failed: table full name=%s\n",
                dev.name[0] ? dev.name : "(unnamed)");
        return -1;
    }
    if (!dev.name[0] || dev.sector_size == 0 || dev.sector_count == 0 || !dev.read) {
        kprintf("[BLOCK] register failed: invalid descriptor name=%s sectors=%lu sector_size=%u read=%p\n",
                dev.name[0] ? dev.name : "(unnamed)",
                dev.sector_count, dev.sector_size, dev.read);
        return -1;
    }

    g_block_devices[g_block_device_count] = dev;
    g_block_devices[g_block_device_count].name[BLOCK_DEVICE_NAME_MAX - 1] = 0;
    kprintf("[BLOCK] registered %s kind=%s sectors=%lu sector_size=%u readonly=%d\n",
            g_block_devices[g_block_device_count].name,
            block_kind_name(g_block_devices[g_block_device_count].kind),
            g_block_devices[g_block_device_count].sector_count,
            g_block_devices[g_block_device_count].sector_size,
            g_block_devices[g_block_device_count].read_only ? 1 : 0);
    return (int)g_block_device_count++;
}

u32 block_device_count(void) {
    return g_block_device_count;
}

block_device_t *block_device_at(u32 index) {
    if (index >= g_block_device_count) return NULL;
    return &g_block_devices[index];
}

block_device_t *block_find(const char *name) {
    if (!name) return NULL;
    for (u32 i = 0; i < g_block_device_count; i++) {
        if (strcmp(g_block_devices[i].name, name) == 0) return &g_block_devices[i];
    }
    return NULL;
}

void block_dump(void) {
    kprintf("[BLOCK] inventory: devices=%u\n", g_block_device_count);
    for (u32 i = 0; i < g_block_device_count; i++) {
        block_device_t *dev = &g_block_devices[i];
        kprintf("[BLOCK]  %s kind=%s sectors=%lu sector_size=%u readonly=%d\n",
                dev->name, block_kind_name(dev->kind), dev->sector_count,
                dev->sector_size, dev->read_only ? 1 : 0);
    }
}

/* ---- Phase 7 t4: transparent sector AEAD ---- */

static void crypto_zeroize(void *p, usize n) {
    volatile u8 *v = (volatile u8 *)p;
    while (n--) *v++ = 0;
}

static void crypto_derive_subkey(const u8 key[32], const char *label, u8 out[32]) {
    u8 buf[32 + 32];
    memset(buf, 0, sizeof(buf));
    memcpy(buf, key, 32);
    usize n = 0;
    if (label) {
        for (; n < 32 && label[n]; n++) buf[32 + n] = (u8)label[n];
    }
    yam_sha256(buf, 32 + n, out);
    crypto_zeroize(buf, sizeof(buf));
}

static void crypto_make_nonce(const block_device_t *dev, u64 lba, u8 nonce[12]) {
    for (int i = 0; i < 4; i++) nonce[i] = dev->crypto_salt[i];
    for (int i = 0; i < 8; i++) nonce[4 + i] = (u8)((lba >> (i * 8)) & 0xFFu);
}

static u64 crypto_tag_lba(const block_device_t *dev, u64 lba) {
    return dev->crypto_data_sectors + lba / dev->crypto_tags_per_sector;
}

static u32 crypto_tag_off(const block_device_t *dev, u64 lba) {
    return (u32)((lba % dev->crypto_tags_per_sector) * BLOCK_CRYPTO_TAG_BYTES);
}

static int crypto_tag_get(block_device_t *dev, u64 lba, u8 tag[BLOCK_CRYPTO_TAG_BYTES]) {
    u8 *sec = (u8 *)kmalloc(dev->sector_size);
    if (!sec) return -ENOMEM;
    int rc = dev->raw_read(dev, crypto_tag_lba(dev, lba), 1, sec);
    if (rc == 0) {
        memcpy(tag, sec + crypto_tag_off(dev, lba), BLOCK_CRYPTO_TAG_BYTES);
    } else {
        memset(tag, 0, BLOCK_CRYPTO_TAG_BYTES);
        rc = 0;
    }
    kfree(sec);
    return rc;
}

static int crypto_tag_put(block_device_t *dev, u64 lba, const u8 tag[BLOCK_CRYPTO_TAG_BYTES]) {
    u8 *sec = (u8 *)kmalloc(dev->sector_size);
    if (!sec) return -ENOMEM;
    int rc = dev->raw_read(dev, crypto_tag_lba(dev, lba), 1, sec);
    if (rc != 0) memset(sec, 0, dev->sector_size);
    memcpy(sec + crypto_tag_off(dev, lba), tag, BLOCK_CRYPTO_TAG_BYTES);
    rc = dev->raw_write(dev, crypto_tag_lba(dev, lba), 1, sec);
    kfree(sec);
    return rc;
}

static bool crypto_all_zero(const u8 *p, usize n) {
    for (usize i = 0; i < n; i++) {
        if (p[i]) return false;
    }
    return true;
}

static int block_crypto_read(block_device_t *dev, u64 lba, u32 count, void *buf) {
    if (!dev || !dev->crypto_enabled || !buf) return -EINVAL;
    if (count == 0) return 0;
    if (lba >= dev->crypto_data_sectors ||
        (u64)count > dev->crypto_data_sectors - lba) return -EINVAL;

    int rc = dev->raw_read(dev, lba, count, buf);
    if (rc != 0) return rc;

    u8 *p = (u8 *)buf;
    for (u32 i = 0; i < count; i++) {
        u64 slba = lba + i;
        u8 *sec = p + (usize)i * dev->sector_size;
        u8 tag[BLOCK_CRYPTO_TAG_BYTES];
        int trc = crypto_tag_get(dev, slba, tag);
        if (trc != 0) return trc;

        bool tag_zero = crypto_all_zero(tag, sizeof(tag));
        if (tag_zero) {
            if (!crypto_all_zero(sec, dev->sector_size)) {
                kprintf_color(0xFFFF5555,
                              "[CRYPTO] tamper: zero tag on non-zero sector dev=%s lba=%lu\n",
                              dev->name, slba);
                return -EIO;
            }
            continue; /* sparse / never-written sector reads as zeros */
        }

        u8 nonce[BLOCK_CRYPTO_NONCE_BYTES];
        crypto_make_nonce(dev, slba, nonce);
        /* Verify AEAD tag before returning plaintext (cipher-selectable). */
        int arc = (dev->crypto_cipher == BLOCK_CRYPTO_CIPHER_AES256_GCM_SIV)
            ? aes256_gcm_siv_open(dev->crypto_enc_key, nonce, NULL, 0, sec,
                                  dev->sector_size, tag, sec)
            : yam_aead_open(dev->crypto_enc_key, nonce, NULL, 0, sec,
                            dev->sector_size, tag, sec);
        if (arc != 0) {
            kprintf_color(0xFFFF5555,
                          "[CRYPTO] tamper: AEAD tag mismatch dev=%s lba=%lu\n",
                          dev->name, slba);
            return -EIO;
        }
    }
    return 0;
}

static int block_crypto_write(block_device_t *dev, u64 lba, u32 count, const void *buf) {
    if (!dev || !dev->crypto_enabled || !buf) return -EINVAL;
    if (count == 0) return 0;
    if (lba >= dev->crypto_data_sectors ||
        (u64)count > dev->crypto_data_sectors - lba) return -EINVAL;

    const u8 *p = (const u8 *)buf;
    u8 *tmp = (u8 *)kmalloc(dev->sector_size);
    if (!tmp) return -ENOMEM;
    u8 zero_tag[BLOCK_CRYPTO_TAG_BYTES];
    memset(zero_tag, 0, sizeof(zero_tag));

    int rc = 0;
    for (u32 i = 0; i < count && rc == 0; i++) {
        u64 slba = lba + i;
        const u8 *sec = p + (usize)i * dev->sector_size;
        if (crypto_all_zero(sec, dev->sector_size)) {
            memset(tmp, 0, dev->sector_size);
            rc = dev->raw_write(dev, slba, 1, tmp);
            if (rc == 0) rc = crypto_tag_put(dev, slba, zero_tag);
            continue;
        }
        u8 nonce[BLOCK_CRYPTO_NONCE_BYTES];
        u8 tag[BLOCK_CRYPTO_TAG_BYTES];
        crypto_make_nonce(dev, slba, nonce);
        if (dev->crypto_cipher == BLOCK_CRYPTO_CIPHER_AES256_GCM_SIV) {
            (void)aes256_gcm_siv_seal(dev->crypto_enc_key, nonce, NULL, 0, sec,
                                      dev->sector_size, tmp, tag);
        } else {
            yam_aead_seal(dev->crypto_enc_key, nonce, NULL, 0, sec,
                          dev->sector_size, tmp, tag);
        }
        rc = dev->raw_write(dev, slba, 1, tmp);
        if (rc == 0) rc = crypto_tag_put(dev, slba, tag);
    }
    crypto_zeroize(tmp, dev->sector_size);
    kfree(tmp);
    return rc;
}

static int block_crypto_trim(block_device_t *dev, u64 lba, u32 count) {
    (void)dev; (void)lba; (void)count;
    return -EINVAL; /* trimming encrypted sectors is not supported */
}

int block_crypto_enable_cipher(block_device_t *dev, const u8 key[BLOCK_CRYPTO_KEY_BYTES], u8 cipher) {
    if (!dev || !key || dev->crypto_enabled) return -EINVAL;
    if (cipher > BLOCK_CRYPTO_CIPHER_AES256_GCM_SIV) return -EINVAL;
    if (dev->sector_size < 128 || (dev->sector_size % 16u) != 0) return -EINVAL;
    if (!dev->read || !dev->write || dev->sector_count < 8) return -EINVAL;

    u64 phys = dev->sector_count;
    u64 tags_per_sector = dev->sector_size / BLOCK_CRYPTO_TAG_BYTES;
    /* tag_sectors >= ceil(phys * 16 / (sector_size + 16)) */
    u64 denom = (u64)dev->sector_size + BLOCK_CRYPTO_TAG_BYTES;
    u64 tag_sectors = (phys * BLOCK_CRYPTO_TAG_BYTES + denom - 1) / denom;
    if (tag_sectors == 0) tag_sectors = 1;
    if (tag_sectors >= phys) return -EINVAL;
    u64 data_sectors = phys - tag_sectors;
    if (data_sectors < 4) return -EINVAL;

    u8 salt32[32];
    crypto_derive_subkey(key, "yamvol-enc-v1", dev->crypto_enc_key);
    crypto_derive_subkey(key, "yamvol-salt-v1", salt32);
    memcpy(dev->crypto_salt, salt32, 4);
    crypto_zeroize(salt32, sizeof(salt32));

    dev->raw_read = dev->read;
    dev->raw_write = dev->write;
    dev->raw_trim = dev->trim;
    dev->raw_flush = dev->flush;
    dev->read = block_crypto_read;
    dev->write = block_crypto_write;
    dev->trim = block_crypto_trim;

    dev->crypto_cipher = cipher;
    dev->crypto_phys_sectors = phys;
    dev->crypto_data_sectors = data_sectors;
    dev->crypto_tag_sectors = tag_sectors;
    dev->crypto_tags_per_sector = (u32)tags_per_sector;
    dev->sector_count = data_sectors;
    dev->crypto_enabled = true;

    kprintf("[CRYPTO] volume unlocked dev=%s data_sectors=%lu tag_sectors=%lu (%s per sector)\n",
            dev->name, data_sectors, tag_sectors,
            cipher == BLOCK_CRYPTO_CIPHER_AES256_GCM_SIV ? "AES-256-GCM-SIV" : "ChaCha20-Poly1305");
    return 0;
}

int block_crypto_enable(block_device_t *dev, const u8 key[BLOCK_CRYPTO_KEY_BYTES]) {
    return block_crypto_enable_cipher(dev, key, BLOCK_CRYPTO_CIPHER_CHACHA20_POLY1305);
}

int block_crypto_rotate_key(block_device_t *dev, const u8 new_key[BLOCK_CRYPTO_KEY_BYTES]) {
    if (!dev || !dev->crypto_enabled || !new_key) return -EINVAL;
    u8 new_enc[32], new_salt32[32], new_salt[4];
    crypto_derive_subkey(new_key, "yamvol-enc-v1", new_enc);
    crypto_derive_subkey(new_key, "yamvol-salt-v1", new_salt32);
    memcpy(new_salt, new_salt32, 4);
    crypto_zeroize(new_salt32, sizeof(new_salt32));

    u8 *pt = (u8 *)kmalloc(dev->sector_size);
    u8 *ct = (u8 *)kmalloc(dev->sector_size);
    if (!pt || !ct) {
        if (pt) kfree(pt);
        if (ct) kfree(ct);
        crypto_zeroize(new_enc, sizeof(new_enc));
        return -ENOMEM;
    }

    int rc = 0;
    for (u64 slba = 0; slba < dev->crypto_data_sectors && rc == 0; slba++) {
        u8 old_tag[BLOCK_CRYPTO_TAG_BYTES];
        if (crypto_tag_get(dev, slba, old_tag) != 0) { rc = -EIO; break; }
        if (crypto_all_zero(old_tag, sizeof(old_tag))) continue;
        rc = block_crypto_read(dev, slba, 1, pt);
        if (rc != 0) break;
        u8 nonce[12], new_tag[BLOCK_CRYPTO_TAG_BYTES];
        for (int i = 0; i < 4; i++) nonce[i] = new_salt[i];
        for (int i = 0; i < 8; i++) nonce[4 + i] = (u8)((slba >> (i * 8)) & 0xFFu);
        if (dev->crypto_cipher == BLOCK_CRYPTO_CIPHER_AES256_GCM_SIV) {
            (void)aes256_gcm_siv_seal(new_enc, nonce, NULL, 0, pt, dev->sector_size, ct, new_tag);
        } else {
            yam_aead_seal(new_enc, nonce, NULL, 0, pt, dev->sector_size, ct, new_tag);
        }
        rc = dev->raw_write(dev, slba, 1, ct);
        if (rc == 0) rc = crypto_tag_put(dev, slba, new_tag);
    }

    crypto_zeroize(pt, dev->sector_size);
    crypto_zeroize(ct, dev->sector_size);
    kfree(pt);
    kfree(ct);
    if (rc == 0) {
        crypto_zeroize(dev->crypto_enc_key, sizeof(dev->crypto_enc_key));
        memcpy(dev->crypto_enc_key, new_enc, 32);
        memcpy(dev->crypto_salt, new_salt, 4);
    }
    crypto_zeroize(new_enc, sizeof(new_enc));
    crypto_zeroize(new_salt, sizeof(new_salt));
    return rc;
}

int block_crypto_shred(block_device_t *dev, const char *volume) {
    if (!dev || !dev->crypto_enabled) return -EINVAL;
    /* Overwrite tag sectors with non-zero cryptographic wipe pattern so old data is unrecoverable */
    u8 *wipe = (u8 *)kmalloc(dev->sector_size);
    if (!wipe) return -ENOMEM;
    u8 seed[32];
    yam_sha256(dev->crypto_enc_key, 32, seed);
    for (u32 i = 0; i < dev->sector_size; i++) {
        wipe[i] = (u8)(seed[i & 31u] ^ (u8)(0xA5u + i));
    }
    crypto_zeroize(seed, sizeof(seed));
    for (u64 t = 0; t < dev->crypto_tag_sectors; t++) {
        (void)dev->raw_write(dev, dev->crypto_data_sectors + t, 1, wipe);
    }
    crypto_zeroize(wipe, dev->sector_size);
    kfree(wipe);
    if (volume && volume[0] && keyring_volume_key_present(volume)) {
        (void)keyring_volume_key_zeroize(volume);
    }
    return block_crypto_disable(dev);
}

int block_crypto_disable(block_device_t *dev) {
    if (!dev || !dev->crypto_enabled) return -EINVAL;
    dev->read = dev->raw_read;
    dev->write = dev->raw_write;
    dev->trim = dev->raw_trim;
    dev->flush = dev->raw_flush;
    dev->raw_read = NULL;
    dev->raw_write = NULL;
    dev->raw_trim = NULL;
    dev->raw_flush = NULL;
    dev->sector_count = dev->crypto_phys_sectors;
    dev->crypto_phys_sectors = 0;
    dev->crypto_data_sectors = 0;
    dev->crypto_tag_sectors = 0;
    dev->crypto_tags_per_sector = 0;
    crypto_zeroize(dev->crypto_enc_key, sizeof(dev->crypto_enc_key));
    crypto_zeroize(dev->crypto_salt, sizeof(dev->crypto_salt));
    dev->crypto_enabled = false;
    kprintf("[CRYPTO] volume locked dev=%s (key material zeroized)\n", dev->name);
    return 0;
}

bool block_crypto_enabled(const block_device_t *dev) {
    return dev && dev->crypto_enabled;
}

int block_crypto_derive_key(const char *passphrase, const char *volume, u8 key_out[32]) {
    if (!passphrase || !volume || !key_out) return -EINVAL;
    u8 salt[32];
    u8 buf[256];
    memset(buf, 0, sizeof(buf));
    const char *prefix = "yamos-vol-kdf-v1:";
    usize pos = 0;
    for (usize i = 0; prefix[i] && pos < sizeof(buf); i++) buf[pos++] = (u8)prefix[i];
    for (usize i = 0; volume[i] && pos < sizeof(buf); i++) buf[pos++] = (u8)volume[i];
    yam_sha256(buf, pos, salt);

    /* iterated SHA-256 KDF (2048 rounds) over salt || passphrase */
    memset(buf, 0, sizeof(buf));
    memcpy(buf, salt, 16);
    pos = 16;
    for (usize i = 0; passphrase[i] && pos < sizeof(buf); i++) buf[pos++] = (u8)passphrase[i];
    u8 h[32];
    yam_sha256(buf, pos, h);
    for (u32 round = 0; round < 2048; round++) {
        u8 in[32 + 16 + 4];
        memcpy(in, h, 32);
        memcpy(in + 32, salt, 16);
        in[48] = (u8)(round & 0xFFu);
        in[49] = (u8)((round >> 8) & 0xFFu);
        in[50] = (u8)((round >> 16) & 0xFFu);
        in[51] = (u8)((round >> 24) & 0xFFu);
        yam_sha256(in, sizeof(in), h);
    }
    memcpy(key_out, h, 32);
    crypto_zeroize(h, sizeof(h));
    crypto_zeroize(buf, sizeof(buf));
    crypto_zeroize(salt, sizeof(salt));
    return 0;
}

int block_crypto_seal_key(const u8 seal_key[32], const u8 volume_key[32],
                          u8 sealed[BLOCK_CRYPTO_SEALED_BYTES]) {
    if (!seal_key || !volume_key || !sealed) return -EINVAL;
    u8 msg[32 + 32 + 32];
    memset(msg, 0, sizeof(msg));
    const char *label = "yamos-seal-nonce-v1";
    usize pos = 0;
    for (usize i = 0; label[i] && pos < sizeof(msg); i++) msg[pos++] = (u8)label[i];
    memcpy(msg + pos, seal_key, 32);
    pos += 32;
    memcpy(msg + pos, volume_key, 32);
    pos += 32;
    u8 nhash[32];
    yam_sha256(msg, pos, nhash);
    u8 *nonce = sealed;
    memcpy(nonce, nhash, BLOCK_CRYPTO_NONCE_BYTES);
    const u8 aad[] = "yamvol-seal-v1";
    yam_aead_seal(seal_key, nonce, aad, sizeof(aad) - 1,
                  volume_key, 32, sealed + BLOCK_CRYPTO_NONCE_BYTES,
                  sealed + BLOCK_CRYPTO_NONCE_BYTES + 32);
    crypto_zeroize(msg, sizeof(msg));
    crypto_zeroize(nhash, sizeof(nhash));
    return 0;
}

int block_crypto_unseal_key(const u8 seal_key[32], const u8 sealed[BLOCK_CRYPTO_SEALED_BYTES],
                            u8 volume_key[32]) {
    if (!seal_key || !sealed || !volume_key) return -EINVAL;
    const u8 aad[] = "yamvol-seal-v1";
    int rc = yam_aead_open(seal_key, sealed, aad, sizeof(aad) - 1,
                           sealed + BLOCK_CRYPTO_NONCE_BYTES, 32,
                           sealed + BLOCK_CRYPTO_NONCE_BYTES + 32, volume_key);
    if (rc != 0) {
        crypto_zeroize(volume_key, 32);
        return -EACCES;
    }
    return 0;
}

/* ---- Self-test: RAM-backed block device, encrypt/tamper/seal/zeroize ---- */

typedef struct {
    u8 *data;
    u64 sectors;
    u32 sector_size;
} block_ram_disk_t;

static int ramtest_read(block_device_t *dev, u64 lba, u32 count, void *buf) {
    block_ram_disk_t *d = (block_ram_disk_t *)dev->driver_data;
    if (!d || lba >= d->sectors || (u64)count > d->sectors - lba) return -EIO;
    memcpy(buf, d->data + lba * d->sector_size, (usize)count * d->sector_size);
    return 0;
}

static int ramtest_write(block_device_t *dev, u64 lba, u32 count, const void *buf) {
    block_ram_disk_t *d = (block_ram_disk_t *)dev->driver_data;
    if (!d || lba >= d->sectors || (u64)count > d->sectors - lba) return -EIO;
    memcpy(d->data + lba * d->sector_size, buf, (usize)count * d->sector_size);
    return 0;
}

void block_crypto_self_test(void) {
    enum { RT_SECTORS = 96, RT_SECSZ = 512 };
    u8 *backing = (u8 *)kmalloc((usize)RT_SECTORS * RT_SECSZ);
    if (!backing) {
        kpanic("[CRYPTO] block self-test: OOM");
    }
    memset(backing, 0, (usize)RT_SECTORS * RT_SECSZ);
    block_ram_disk_t disk = { .data = backing, .sectors = RT_SECTORS, .sector_size = RT_SECSZ };
    block_device_t dev;
    memset(&dev, 0, sizeof(dev));
    for (usize i = 0; i < sizeof(dev.name) - 1 && "ramtest"[i]; i++) dev.name[i] = "ramtest"[i];
    dev.kind = BLOCK_DEVICE_RAM;
    dev.sector_count = RT_SECTORS;
    dev.sector_size = RT_SECSZ;
    dev.driver_data = &disk;
    dev.read = ramtest_read;
    dev.write = ramtest_write;

    static const u8 vkey[32] = {
        0x42,0x11,0x9a,0x07,0x55,0xde,0x31,0xc4,0x88,0x6f,0x20,0x1b,0xe7,0x0c,0xa9,0x3d,
        0x71,0x5e,0xb2,0x8f,0x16,0xd3,0x40,0x2a,0x97,0x63,0xf5,0x0e,0xc8,0x34,0x7b,0xd1
    };
    if (block_crypto_enable(&dev, vkey) != 0 || !dev.crypto_enabled) {
        kpanic("[CRYPTO] block self-test: enable failed");
    }
    u64 data_sectors = dev.sector_count;

    u8 plain[RT_SECSZ], readback[RT_SECSZ];
    for (u32 i = 0; i < RT_SECSZ; i++) plain[i] = (u8)(i * 7u + 3u);
    memcpy(plain, "YAMOS-ENCRYPTED-SECTOR-TEST", 27);

    if (dev.write(&dev, 3, 1, plain) != 0) {
        kpanic("[CRYPTO] block self-test: write failed");
    }
    /* Ciphertext at rest must differ from plaintext. */
    u8 raw[RT_SECSZ];
    if (dev.raw_read(&dev, 3, 1, raw) != 0) {
        kpanic("[CRYPTO] block self-test: raw read failed");
    }
    if (memcmp(raw, plain, RT_SECSZ) == 0) {
        kpanic("[CRYPTO] block self-test: ciphertext equals plaintext at rest");
    }
    memset(readback, 0, sizeof(readback));
    if (dev.read(&dev, 3, 1, readback) != 0 || memcmp(readback, plain, RT_SECSZ) != 0) {
        kpanic("[CRYPTO] block self-test: decrypt roundtrip failed");
    }

    /* Tamper ciphertext -> authentication failure. */
    u8 saved_raw[RT_SECSZ];
    memcpy(saved_raw, raw, sizeof(raw));
    raw[100] ^= 0x5Au;
    (void)dev.raw_write(&dev, 3, 1, raw);
    if (dev.read(&dev, 3, 1, readback) == 0) {
        kpanic("[CRYPTO] block self-test: tampered ciphertext accepted");
    }
    (void)dev.raw_write(&dev, 3, 1, saved_raw);
    if (dev.read(&dev, 3, 1, readback) != 0 || memcmp(readback, plain, RT_SECSZ) != 0) {
        kpanic("[CRYPTO] block self-test: restore failed");
    }

    /* Tamper tag -> authentication failure. */
    u64 tag_lba = data_sectors + 3 / dev.crypto_tags_per_sector;
    u32 tag_off = (3 % dev.crypto_tags_per_sector) * BLOCK_CRYPTO_TAG_BYTES;
    u8 tag_sec[RT_SECSZ];
    if (dev.raw_read(&dev, tag_lba, 1, tag_sec) != 0) {
        kpanic("[CRYPTO] block self-test: tag read failed");
    }
    u8 saved_tag = tag_sec[tag_off];
    tag_sec[tag_off] ^= 0x01u;
    (void)dev.raw_write(&dev, tag_lba, 1, tag_sec);
    if (dev.read(&dev, 3, 1, readback) == 0) {
        kpanic("[CRYPTO] block self-test: tampered tag accepted");
    }
    tag_sec[tag_off] = saved_tag;
    (void)dev.raw_write(&dev, tag_lba, 1, tag_sec);

    /* Passphrase KDF determinism + separation. */
    u8 k1[32], k2[32], k3[32];
    if (block_crypto_derive_key("correct horse battery staple", "vol0", k1) != 0 ||
        block_crypto_derive_key("correct horse battery staple", "vol0", k2) != 0 ||
        block_crypto_derive_key("wrong passphrase", "vol0", k3) != 0) {
        kpanic("[CRYPTO] block self-test: KDF failed");
    }
    if (memcmp(k1, k2, 32) != 0 || memcmp(k1, k3, 32) == 0) {
        kpanic("[CRYPTO] block self-test: KDF not deterministic/separated");
    }

    /* Sealed-key wrap roundtrip + tamper rejection. */
    u8 seal_key[32];
    for (u32 i = 0; i < 32; i++) seal_key[i] = (u8)(0xA0u + i);
    u8 sealed[BLOCK_CRYPTO_SEALED_BYTES], unsealed[32];
    if (block_crypto_seal_key(seal_key, vkey, sealed) != 0 ||
        block_crypto_unseal_key(seal_key, sealed, unsealed) != 0 ||
        memcmp(unsealed, vkey, 32) != 0) {
        kpanic("[CRYPTO] block self-test: seal/unseal roundtrip failed");
    }
    sealed[BLOCK_CRYPTO_SEALED_BYTES - 1] ^= 0x80u;
    if (block_crypto_unseal_key(seal_key, sealed, unsealed) == 0) {
        kpanic("[CRYPTO] block self-test: tampered sealed key accepted");
    }

    /* Lock zeroizes key material and restores the raw geometry. */
    if (block_crypto_disable(&dev) != 0 || dev.crypto_enabled ||
        dev.sector_count != RT_SECTORS) {
        kpanic("[CRYPTO] block self-test: disable failed");
    }
    if (!crypto_all_zero(dev.crypto_enc_key, sizeof(dev.crypto_enc_key))) {
        kpanic("[CRYPTO] block self-test: key material not zeroized on lock");
    }
    kfree(backing);
    crypto_zeroize(plain, sizeof(plain));
    crypto_zeroize(readback, sizeof(readback));

    kprintf_color(0xFF00FF88,
                  "[CRYPTO] Volume AEAD sector encryption self-test: PASS "
                  "(ChaCha20-Poly1305 detached tags, tamper/tag rejected, sealed-key wrap, keys zeroized)\n");
}

/* ---- Phase 5: Persistent Reservation (PR) storage fencing ---- */

int block_pr_reserve(block_device_t *dev, u64 owner_key, u64 fence_victim_key, u64 *gen_out) {
    if (!dev || owner_key == 0) return -EINVAL;
    dev->pr_generation++;
    dev->pr_owner_key = owner_key;
    dev->pr_active = true;
    /* If the new owner was previously fenced, remove it only on explicit re-registration?
     * No: strictly preserve fenced history so a stale partitioned node stays fenced
     * unless cleared by the current owner. */
    if (fence_victim_key != 0 && fence_victim_key != owner_key) {
        bool already = false;
        for (u32 i = 0; i < dev->pr_fenced_count && i < 8; i++) {
            if (dev->pr_fenced_keys[i] == fence_victim_key) { already = true; break; }
        }
        if (!already) {
            u32 slot = (dev->pr_fenced_count < 8) ? dev->pr_fenced_count++ : (u32)(dev->pr_generation & 7u);
            dev->pr_fenced_keys[slot] = fence_victim_key;
        }
        kprintf("[BLOCK-FENCE] dev=%s owner=0x%lx fenced=0x%lx gen=%lu\n",
                dev->name, (unsigned long)owner_key,
                (unsigned long)fence_victim_key, (unsigned long)dev->pr_generation);
    }
    if (gen_out) *gen_out = dev->pr_generation;
    return 0;
}

int block_pr_check_write(const block_device_t *dev, u64 caller_key) {
    if (!dev || !dev->pr_active) return 0;
    for (u32 i = 0; i < dev->pr_fenced_count && i < 8; i++) {
        if (dev->pr_fenced_keys[i] == caller_key) return -EPERM;
    }
    if (caller_key != dev->pr_owner_key) return -EPERM;
    return 0;
}

int block_pr_clear(block_device_t *dev, u64 owner_key) {
    if (!dev) return -EINVAL;
    if (!dev->pr_active) return 0;
    if (dev->pr_owner_key != owner_key) return -EPERM;
    dev->pr_owner_key = 0;
    dev->pr_fenced_count = 0;
    memset(dev->pr_fenced_keys, 0, sizeof(dev->pr_fenced_keys));
    dev->pr_active = false;
    return 0;
}
