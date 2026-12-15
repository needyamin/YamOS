#ifndef YAMOS_YPKG_H
#define YAMOS_YPKG_H

#include <nexus/types.h>

/*
 * ypkg — package install for YamOS.
 *
 * Manifest ("YAMOSYPKG2", line-oriented key=value):
 *   YAMOSYPKG2
 *   name=yamtool
 *   version=1
 *   payload_url=https://host/path/payload
 *   payload_sha256=<64 hex chars>
 *   payload_sig=<hex, DER ECDSA P-256 over SHA-256(payload)>
 *   signer=yamos-dev
 *
 * Both the SHA-256 and the signature are mandatory. The signature is checked
 * against the public key compiled into the kernel; a mismatch aborts the
 * install before anything is written.
 *
 * If manifest_https_host/path are set, the manifest is fetched over TLS. When
 * that fails (or the body is not a manifest) and manifest_embedded_text is
 * non-NULL, the embedded copy is used instead — it is subject to exactly the
 * same signature check.
 */
int ypkg_install(const char *manifest_https_host, const char *manifest_https_path,
                 const char *manifest_embedded_text, const char *payload_install_path,
                 u32 *out_last_error, char *msg_buf, usize msg_cap);

/* ---- CLI support ---- */

typedef struct {
  char name[64];
  char version[32];
  char manifest_url[256];
  char install_path[192];
} ypkg_index_row_t;

/* Splits https://host/path into its parts. Returns 0 on success. */
int ypkg_split_https_url(const char *url, char *host, usize host_cap,
                         char *path, usize path_cap);

/* Downloads the package index over HTTPS and caches it at
 * /var/cache/yamos/ypkg/index. Returns the number of package rows, or < 0. */
int ypkg_index_fetch(const char *index_url, char *msg, usize msg_cap);

/* Looks a package up in the cached index. 0 = found, -2 = no cache, -4 = miss. */
int ypkg_index_lookup(const char *name, ypkg_index_row_t *out);

/* Walks the cached index. Returns the number of rows visited, or < 0. */
int ypkg_index_each(int (*cb)(const ypkg_index_row_t *row, void *ctx), void *ctx);

/* Deletes the installed file and records the removal. */
int ypkg_remove(const char *name, char *msg, usize msg_cap);

/* Phase 8: Ed25519 + ECDSA package signature enforcement self-test. */
void ypkg_self_test(void);

#endif
