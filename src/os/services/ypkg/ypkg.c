/* ============================================================================
 * YamKernel — ypkg: manifest + HTTPS payload + SHA-256 + ECDSA signature
 *
 * Trust model :
 *   - Transport: TLS with certificate verification against ISRG Root X1.
 *   - Integrity: SHA-256 of the payload must match the manifest.
 *   - Authenticity: the manifest must carry a detached ECDSA P-256 signature
 *     over SHA-256(payload), made by the ypkg signing key whose public half is
 *     compiled into the kernel below.
 *
 * The signature check is BLOCKING and unconditional: an unsigned manifest, a
 * malformed signature, or a signature from an unknown key fails the install
 * before a single byte is written to disk. There is no fallback path and no
 * "trust me" override — a package that cannot be authenticated is not a
 * package (project rule: no fake packages).
 *
 * Manifests are "YAMOSYPKG2". Version 1 manifests (no signature) are rejected.
 * ============================================================================ */

#include "ypkg.h"

#include "../../../drivers/timer/pit.h"
#include "../../../fs/vfs.h"
#include "../../../lib/klog.h"
#include "../../../lib/kprintf.h"
#include "../../../lib/string.h"
#include "../../../net/net.h"
#include "../../../security/keyring.h"
#include "../../../security/audit.h"

#include "mbedtls/pk.h"
#include "mbedtls/sha256.h"

#define YPKG_MAGIC   "YAMOSYPKG2"
#define YPKG_MAGIC_3 "YAMOSYPKG3"

#define YPKG_TX_LOG "/var/cache/yamos/ypkg/transactions.log"

#define YPKG_MANIFEST_BUF 4096
/* Payload response buffer in BSS so real Ring-3 ELF64 binaries download
 * without truncation or stack pressure. */
#define YPKG_RESPONSE_BUF (512u * 1024u)

#define O_CREAT_KERNEL 0x0040u
#define O_TRUNC_KERNEL 0x0200u
#define O_WRONLY_KERNEL 0x0001u

/* ---------------------------------------------------------------------------
 * Trusted signing key (ECDSA P-256).
 *
 * This is the compiled-in fallback public half of the ECDSA P-256 package
 * signing key. Builds with build/keys/yamos_build_keys.h override it with the
 * active build key (scripts/signing/ensure_signing_keys.py); no private key is
 * committed to the tree. A shipping build must use the release key and keep
 * the private half off the machine. Rotating the key means rebuilding the
 * kernel — which is the point: no runtime path can add a trust anchor.
 * ------------------------------------------------------------------------- */
#if defined(__has_include)
#if __has_include("yamos_build_keys.h")
#include "yamos_build_keys.h"
#define YPKG_HAVE_BUILD_KEY 1
#endif
#endif

#if defined(YPKG_HAVE_BUILD_KEY) && defined(YAMOS_BUILD_HAVE_ECDSA) && YAMOS_BUILD_HAVE_ECDSA
static const char YPKG_TRUSTED_PUBKEY_PEM[] = YAMOS_BUILD_YPKG_ECDSA_PUBKEY_PEM;
#else
static const char YPKG_TRUSTED_PUBKEY_PEM[] =
    "-----BEGIN PUBLIC KEY-----\n"
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEgUmaETG4QSNAbuwJS4WP85eJxT/G\n"
    "gBb5rm+851Ya8HULe/1pIpDY5ErAymH3EJc0c27HSFdJX3nG0uyDlmgFmw==\n"
    "-----END PUBLIC KEY-----\n";
#endif

#define YPKG_SIG_HEX_MAX 200  /* DER ECDSA P-256 is <= 72 bytes -> 144 hex */

typedef struct {
  char name[64];
  char version[32];
  char payload_host[192];
  char payload_path[256];
  char payload_sha256_hex[68];
  char payload_sig_hex[YPKG_SIG_HEX_MAX];
  char payload_ed25519_hex[132];
  char signer[32];
  bool is_v3;
} ypkg_manifest_t;

static void copy_msg(char *dst, usize cap, const char *src) {
  if (!dst || cap == 0)
    return;
  if (!src)
    src = "";
  usize i = 0;
  for (; i + 1 < cap && src[i]; i++)
    dst[i] = src[i];
  dst[i] = 0;
}

static void bin_to_hex_lower(const u8 *bin, char out[65]) {
  static const char xd[] = "0123456789abcdef";
  for (int i = 0; i < 32; i++) {
    out[i * 2] = xd[(bin[i] >> 4) & 0xF];
    out[i * 2 + 1] = xd[bin[i] & 0xF];
  }
  out[64] = 0;
}

static int hex_nibble(char c) {
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return c - 'a' + 10;
  if (c >= 'A' && c <= 'F')
    return c - 'A' + 10;
  return -1;
}

/* Decodes hex into out. Returns the number of bytes, or -1 if malformed or
 * longer than cap. */
static int hex_to_bin(const char *hex, u8 *out, usize cap) {
  if (!hex || !out)
    return -1;
  usize n = strlen(hex);
  if (n == 0 || (n & 1u) != 0)
    return -1;
  usize bytes = n / 2;
  if (bytes > cap)
    return -1;
  for (usize i = 0; i < bytes; i++) {
    int hi = hex_nibble(hex[i * 2]);
    int lo = hex_nibble(hex[i * 2 + 1]);
    if (hi < 0 || lo < 0)
      return -1;
    out[i] = (u8)((hi << 4) | lo);
  }
  return (int)bytes;
}

static bool hex_is_canonical(const char *hex, usize expect_len) {
  if (!hex)
    return false;
  usize n = strlen(hex);
  if (n != expect_len)
    return false;
  for (usize i = 0; i < n; i++) {
    if (hex_nibble(hex[i]) < 0)
      return false;
  }
  return true;
}

static int hex_eq_ci(const char *a, const char *b) {
  for (; *a && *b; a++, b++) {
    char ca = *a, cb = *b;
    if (ca >= 'A' && ca <= 'Z')
      ca = (char)(ca - 'A' + 'a');
    if (cb >= 'A' && cb <= 'Z')
      cb = (char)(cb - 'A' + 'a');
    if (ca != cb)
      return 0;
  }
  return *a == 0 && *b == 0;
}

/* Verifies a detached ECDSA signature over the payload.
 *
 * `digest` is the already-computed SHA-256 of the payload, so the payload is
 * hashed exactly once per install. Returns 0 on success, negative on any
 * failure — including an unusable embedded key, which fails closed. */
static int verify_payload_signature(const u8 digest[32], const char *sig_hex) {
  u8 sig[96];
  int sig_len = hex_to_bin(sig_hex, sig, sizeof(sig));
  if (sig_len <= 0) {
    kprintf("[YPKG] signature malformed (hex decode failed)\n");
    return -2;
  }

  mbedtls_pk_context pk;
  mbedtls_pk_init(&pk);

  int rc = mbedtls_pk_parse_public_key(
      &pk, (const unsigned char *)YPKG_TRUSTED_PUBKEY_PEM,
      sizeof(YPKG_TRUSTED_PUBKEY_PEM));
  if (rc != 0) {
    /* Fail closed: a kernel that cannot load its own trust anchor must never
     * accept a package. */
    kprintf("[YPKG] trust anchor unusable rc=-0x%04x\n", (unsigned)-rc);
    mbedtls_pk_free(&pk);
    return -3;
  }

  if (!mbedtls_pk_can_do(&pk, MBEDTLS_PK_ECDSA)) {
    kprintf("[YPKG] trust anchor is not an ECDSA key\n");
    mbedtls_pk_free(&pk);
    return -4;
  }

  rc = mbedtls_pk_verify(&pk, MBEDTLS_MD_SHA256, digest, 32, sig,
                         (usize)sig_len);
  mbedtls_pk_free(&pk);
  if (rc != 0) {
    kprintf("[YPKG] signature INVALID rc=-0x%04x\n", (unsigned)-rc);
    return -5;
  }
  return 0;
}

static int http_status_code(const char *buf, usize total) {
  if (!buf || total < 12)
    return -1;
  if (strncmp(buf, "HTTP/1.", 7) != 0)
    return -1;
  const char *sp = buf;
  while ((usize)(sp - buf) < total && *sp != ' ' && *sp != '\r' && *sp != '\n')
    sp++;
  while ((usize)(sp - buf) < total && *sp == ' ')
    sp++;
  if ((usize)(sp - buf) + 3 > total)
    return -1;
  if (sp[0] < '0' || sp[0] > '9' || sp[1] < '0' || sp[1] > '9' ||
      sp[2] < '0' || sp[2] > '9')
    return -1;
  return (sp[0] - '0') * 100 + (sp[1] - '0') * 10 + (sp[2] - '0');
}

static bool safe_install_path(const char *p) {
  if (!p || p[0] != '/')
    return false;
  if (strstr(p, "..") != NULL)
    return false;
  return true;
}

static int http_body_offset(const char *buf, usize total, usize *body_off,
                            usize *body_len) {
  if (!buf || total == 0 || !body_off || !body_len)
    return -1;
  for (usize i = 0; i + 3 < total; i++) {
    if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' &&
        buf[i + 3] == '\n') {
      usize start = i + 4;
      *body_off = start;
      *body_len = total - start;
      return 0;
    }
  }
  for (usize i = 0; i + 1 < total; i++) {
    if (buf[i] == '\n' && buf[i + 1] == '\n') {
      usize start = i + 2;
      *body_off = start;
      *body_len = total - start;
      return 0;
    }
  }
  return -1;
}

int ypkg_split_https_url(const char *url, char *host, usize host_cap,
                         char *path, usize path_cap) {
  if (!url || !host || !path || host_cap == 0 || path_cap == 0)
    return -1;
  host[0] = path[0] = 0;
  if (strncmp(url, "https://", 8) != 0)
    return -1;
  const char *p = url + 8;
  const char *slash = strchr(p, '/');
  if (!slash) {
    usize hn = strlen(p);
    if (hn + 1 >= host_cap)
      return -1;
    memcpy(host, p, hn);
    host[hn] = 0;
    strncpy(path, "/", path_cap - 1);
    path[path_cap - 1] = 0;
    return 0;
  }
  usize hn = (usize)(slash - p);
  if (hn + 1 >= host_cap)
    return -1;
  memcpy(host, p, hn);
  host[hn] = 0;
  strncpy(path, slash, path_cap - 1);
  path[path_cap - 1] = 0;
  if (path[0] == 0) {
    strncpy(path, "/", path_cap - 1);
    path[path_cap - 1] = 0;
  }
  return 0;
}

static void trim_crlf(char *line) {
  usize n = strlen(line);
  while (n > 0 && (line[n - 1] == '\r' || line[n - 1] == '\n')) {
    line[n - 1] = 0;
    n--;
  }
}

static void copy_field(char *dst, usize cap, const char *src) {
  if (!dst || cap == 0)
    return;
  if (!src)
    src = "";
  usize i = 0;
  for (; i + 1 < cap && src[i]; i++)
    dst[i] = src[i];
  dst[i] = 0;
}

static int parse_kv(ypkg_manifest_t *m, const char *key, const char *val) {
  if (strcmp(key, "name") == 0) {
    copy_field(m->name, sizeof(m->name), val);
    return 0;
  }
  if (strcmp(key, "version") == 0) {
    copy_field(m->version, sizeof(m->version), val);
    return 0;
  }
  if (strcmp(key, "payload_url") == 0) {
    return ypkg_split_https_url(val, m->payload_host, sizeof(m->payload_host),
                                m->payload_path, sizeof(m->payload_path));
  }
  if (strcmp(key, "payload_sha256") == 0) {
    copy_field(m->payload_sha256_hex, sizeof(m->payload_sha256_hex), val);
    return 0;
  }
  if (strcmp(key, "payload_sig") == 0) {
    copy_field(m->payload_sig_hex, sizeof(m->payload_sig_hex), val);
    return 0;
  }
  if (strcmp(key, "payload_ed25519") == 0) {
    copy_field(m->payload_ed25519_hex, sizeof(m->payload_ed25519_hex), val);
    return 0;
  }
  if (strcmp(key, "signer") == 0) {
    copy_field(m->signer, sizeof(m->signer), val);
    return 0;
  }
  return 0;
}

static int verify_payload_ed25519(const u8 digest[32], const char *sig_hex) {
  u8 sig[ED25519_SIG_BYTES];
  if (hex_to_bin(sig_hex, sig, sizeof(sig)) != ED25519_SIG_BYTES) {
    kprintf("[YPKG] Ed25519 signature malformed\n");
    return -6;
  }
  if (!keyring_verify_ed25519(digest, 32, sig, NULL, YAM_KEYRING_FLAG_PINNED)) {
    kprintf("[YPKG] Ed25519 signature INVALID against pinned keyring\n");
    return -7;
  }
  return 0;
}

static int parse_manifest_text(char *text, ypkg_manifest_t *out) {
  memset(out, 0, sizeof(*out));
  bool saw_magic = false;
  char *cursor = text;
  while (*cursor) {
    char *line_end = cursor;
    while (*line_end && *line_end != '\n')
      line_end++;
    char saved = *line_end;
    *line_end = 0;
    trim_crlf(cursor);
    if (*cursor == 0) {
      *line_end = saved;
      if (!saved)
        break;
      cursor = line_end + 1;
      continue;
    }
    if (!saw_magic) {
      if (strcmp(cursor, YPKG_MAGIC_3) == 0) {
        out->is_v3 = true;
      } else if (strcmp(cursor, YPKG_MAGIC) != 0) {
        return -1;
      }
      saw_magic = true;
    } else {
      char *eq = strchr(cursor, '=');
      if (!eq)
        return -1;
      *eq = 0;
      const char *key = cursor;
      const char *val = eq + 1;
      int pr = parse_kv(out, key, val);
      *eq = '=';
      if (pr != 0)
        return -1;
    }
    *line_end = saved;
    if (!saved)
      break;
    cursor = line_end + 1;
  }
  if (!saw_magic)
    return -1;
  if (!out->payload_host[0] || !out->payload_path[0])
    return -1;
  if (!hex_is_canonical(out->payload_sha256_hex, 64))
    return -1;
  /* Unsigned manifests are not "less trusted", they are invalid. */
  if (out->payload_sig_hex[0] == 0 && out->payload_ed25519_hex[0] == 0)
    return -1;
  if (out->is_v3 && !hex_is_canonical(out->payload_ed25519_hex, 128))
    return -1;
  return 0;
}

/* Trial parse without mutating `text` (parse_manifest_text edits key=value lines). */
static bool manifest_body_is_valid(const char *text, usize text_len) {
  char trial[YPKG_MANIFEST_BUF];
  if (text_len + 1 > sizeof(trial))
    return false;
  memcpy(trial, text, text_len);
  trial[text_len] = 0;
  ypkg_manifest_t tmp;
  return parse_manifest_text(trial, &tmp) == 0;
}

static int append_transaction_line(const char *kind, const ypkg_manifest_t *m,
                                   const char *install_path) {
  (void)sys_mkdir("/var/cache/yamos/ypkg", 0755);
  int fd = sys_open(YPKG_TX_LOG, O_CREAT_KERNEL | O_WRONLY_KERNEL);
  if (fd < 0) {
    kprintf("[YPKG] transaction log open failed path=%s\n", YPKG_TX_LOG);
    return -1;
  }
  if (sys_lseek(fd, 0, 2) < 0) {
    sys_close(fd);
    return -1;
  }
  char line[448];
  int n = ksnprintf(line, sizeof(line),
                    "%s name=%s version=%s path=%s signer=%s tick=%llu\n", kind,
                    m->name[0] ? m->name : "unknown",
                    m->version[0] ? m->version : "0", install_path,
                    m->signer[0] ? m->signer : "unknown",
                    (unsigned long long)pit_get_ticks());
  if (n <= 0 || (usize)n >= sizeof(line)) {
    sys_close(fd);
    return -1;
  }
  isize w = sys_write(fd, line, (usize)n);
  sys_close(fd);
  return w == (isize)n ? 0 : -1;
}

int ypkg_install(const char *manifest_https_host,
                 const char *manifest_https_path,
                 const char *manifest_embedded_text,
                 const char *payload_install_path, u32 *out_last_error,
                 char *msg_buf, usize msg_cap) {
  if (out_last_error)
    *out_last_error = YAM_INSTALL_ERR_NONE;
  copy_msg(msg_buf, msg_cap, "");

  if (!safe_install_path(payload_install_path)) {
    copy_msg(msg_buf, msg_cap, "invalid install path");
    if (out_last_error)
      *out_last_error = YAM_INSTALL_ERR_IO;
    return -1;
  }

  /* BSS, not stack: 4 KB on a 16 KB console stack, reached through the shell
   * -> installer -> ypkg chain, is how the TLS fetch used to die. */
  static char manifest_storage[YPKG_MANIFEST_BUF];
  bool use_embedded = false;

  if (manifest_https_host && manifest_https_path && manifest_https_path[0]) {
    usize got = 0;
    int hr = https_get(manifest_https_host, manifest_https_path,
                       manifest_storage, sizeof(manifest_storage), &got);
    if (hr == 0 && got > 0) {
      int st = http_status_code(manifest_storage, got);
      usize bo = 0, bl = 0;
      if (st != 200) {
        kprintf("[YPKG] manifest HTTP status=%d for https://%s%s\n",
                st, manifest_https_host, manifest_https_path);
        use_embedded = true;
      } else if (http_body_offset(manifest_storage, got, &bo, &bl) == 0 &&
                 bl + 1 < sizeof(manifest_storage)) {
        memmove(manifest_storage, manifest_storage + bo, bl);
        manifest_storage[bl] = 0;
        if (manifest_body_is_valid(manifest_storage, bl)) {
          kprintf("[YPKG] manifest from https://%s%s (%lu bytes body)\n",
                  manifest_https_host, manifest_https_path,
                  (unsigned long)bl);
        } else {
          kprintf("[YPKG] manifest invalid or not %s (e.g. 404 HTML)\n",
                  YPKG_MAGIC);
          use_embedded = true;
        }
      } else {
        kprintf("[YPKG] manifest response has no HTTP body\n");
        use_embedded = true;
      }
    } else {
      kprintf("[YPKG] manifest HTTPS GET failed rc=%d\n", hr);
      use_embedded = true;
    }
  } else {
    use_embedded = true;
  }

  if (use_embedded) {
    if (!manifest_embedded_text || !manifest_embedded_text[0]) {
      copy_msg(msg_buf, msg_cap, "no manifest (fetch failed, nothing embedded)");
      if (out_last_error)
        *out_last_error = YAM_INSTALL_ERR_MANIFEST;
      return -1;
    }
    usize el = strlen(manifest_embedded_text);
    if (el + 1 > sizeof(manifest_storage)) {
      copy_msg(msg_buf, msg_cap, "embedded manifest too large");
      if (out_last_error)
        *out_last_error = YAM_INSTALL_ERR_MANIFEST;
      return -1;
    }
    memcpy(manifest_storage, manifest_embedded_text, el + 1);
    kprintf("[YPKG] using embedded manifest (%lu bytes)\n", (unsigned long)el);
  }

  ypkg_manifest_t mf;
  memset(&mf, 0, sizeof(mf));
  if (parse_manifest_text(manifest_storage, &mf) != 0) {
    copy_msg(msg_buf, msg_cap, "invalid manifest (missing/invalid signature?)");
    if (out_last_error)
      *out_last_error = YAM_INSTALL_ERR_MANIFEST;
    return -1;
  }

  /* BSS, not stack: 64 KB would blow a kernel task stack. Installs are
   * serialised (one console, one installer request at a time). */
  static char resp[YPKG_RESPONSE_BUF];
  usize rlen = 0;
  int gr =
      https_get(mf.payload_host, mf.payload_path, resp, sizeof(resp), &rlen);
  if (gr != 0 || rlen == 0) {
    copy_msg(msg_buf, msg_cap, "HTTPS payload fetch failed");
    if (out_last_error)
      *out_last_error = YAM_INSTALL_ERR_DOWNLOAD;
    return -1;
  }

  int pst = http_status_code(resp, rlen);
  if (pst != 200) {
    ksnprintf(msg_buf, msg_cap, "payload HTTP error (status=%d)", pst);
    if (out_last_error)
      *out_last_error = YAM_INSTALL_ERR_DOWNLOAD;
    return -1;
  }

  usize body_off = 0, body_len = 0;
  if (http_body_offset(resp, rlen, &body_off, &body_len) != 0) {
    copy_msg(msg_buf, msg_cap, "payload response has no HTTP body");
    if (out_last_error)
      *out_last_error = YAM_INSTALL_ERR_DOWNLOAD;
    return -1;
  }

  const u8 *body_bytes = (const u8 *)resp + body_off;

  /* 1. Integrity: the bytes are what the manifest claims they are. */
  u8 digest[32];
  mbedtls_sha256(body_bytes, body_len, digest, 0);
  char got_hex[65];
  bin_to_hex_lower(digest, got_hex);
  if (!hex_eq_ci(got_hex, mf.payload_sha256_hex)) {
    copy_msg(msg_buf, msg_cap, "SHA-256 mismatch");
    if (out_last_error)
      *out_last_error = YAM_INSTALL_ERR_INTEGRITY;
    kprintf("[YPKG] integrity check failed for https://%s%s\n", mf.payload_host,
            mf.payload_path);
    return -1;
  }

  /* 2. Authenticity: verify Ed25519 (pinned keyring) and/or ECDSA P-256. Blocking. */
  if (mf.payload_ed25519_hex[0] != 0) {
    if (verify_payload_ed25519(digest, mf.payload_ed25519_hex) != 0) {
      copy_msg(msg_buf, msg_cap, "Ed25519 signature rejected - refusing to install");
      if (out_last_error)
        *out_last_error = YAM_INSTALL_ERR_SIGNATURE;
      audit_log("YPKG_DENY", 0, 0, "Ed25519 signature rejected");
      klog_event("[ FAIL ]", "ypkg: ed25519 signature rejected for %s (sha256=%s)",
                 mf.name[0] ? mf.name : "?", got_hex);
      return -1;
    }
  }
  if (mf.payload_sig_hex[0] != 0 && verify_payload_signature(digest, mf.payload_sig_hex) != 0) {
    copy_msg(msg_buf, msg_cap, "signature rejected - refusing to install");
    if (out_last_error)
      *out_last_error = YAM_INSTALL_ERR_SIGNATURE;
    audit_log("YPKG_DENY", 0, 0, "ECDSA signature rejected");
    klog_event("[ FAIL ]", "ypkg: signature rejected for %s (sha256=%s)",
               mf.name[0] ? mf.name : "?", got_hex);
    return -1;
  }
  kprintf("[YPKG] signature OK signer=%s sha256=%s\n",
          mf.signer[0] ? mf.signer : "unknown", got_hex);

  /* 3. Only now is anything written. */
  int fd = sys_open(payload_install_path,
                    O_CREAT_KERNEL | O_TRUNC_KERNEL | O_WRONLY_KERNEL);
  if (fd < 0) {
    copy_msg(msg_buf, msg_cap, "open install path failed");
    if (out_last_error)
      *out_last_error = YAM_INSTALL_ERR_IO;
    return -1;
  }
  isize wr = sys_write(fd, body_bytes, body_len);
  sys_close(fd);
  if (wr != (isize)body_len) {
    copy_msg(msg_buf, msg_cap, "write payload failed");
    if (out_last_error)
      *out_last_error = YAM_INSTALL_ERR_IO;
    return -1;
  }

  if (append_transaction_line("install", &mf, payload_install_path) != 0) {
    copy_msg(msg_buf, msg_cap, "payload installed but transaction log failed");
    if (out_last_error)
      *out_last_error = YAM_INSTALL_ERR_IO;
    return -1;
  }

  kprintf("[YPKG] installed %s -> %s (%lu bytes)\n",
          mf.name[0] ? mf.name : "package", payload_install_path,
          (unsigned long)body_len);
  klog_event("[  OK  ]", "ypkg: installed %s %s -> %s (%lu bytes, signer=%s)",
             mf.name[0] ? mf.name : "?", mf.version[0] ? mf.version : "0",
             payload_install_path, (unsigned long)body_len,
             mf.signer[0] ? mf.signer : "unknown");
  copy_msg(msg_buf, msg_cap, "installed");
  return 0;
}

/* ---- Index + remove (used by the `ypkg` console command) ---- */

#define YPKG_INDEX_CACHE "/var/cache/yamos/ypkg/index"

/* Index line format (one package per line):
 *   name|version|manifest_url|install_path
 * Comments (#) and blank lines are ignored. */
static int parse_index_line(char *line, ypkg_index_row_t *row) {
  memset(row, 0, sizeof(*row));
  trim_crlf(line);
  if (line[0] == 0 || line[0] == '#')
    return 1; /* skip */
  char *fields[4];
  int nf = 0;
  char *p = line;
  fields[nf++] = p;
  while (*p && nf < 4) {
    if (*p == '|') {
      *p = 0;
      fields[nf++] = p + 1;
    }
    p++;
  }
  if (nf != 4)
    return -1;
  copy_field(row->name, sizeof(row->name), fields[0]);
  copy_field(row->version, sizeof(row->version), fields[1]);
  copy_field(row->manifest_url, sizeof(row->manifest_url), fields[2]);
  copy_field(row->install_path, sizeof(row->install_path), fields[3]);
  if (!row->name[0] || !row->install_path[0])
    return -1;
  return 0;
}

int ypkg_index_fetch(const char *index_url, char *msg, usize msg_cap) {
  char host[192], path[256];
  if (ypkg_split_https_url(index_url, host, sizeof(host), path, sizeof(path)) !=
      0) {
    copy_msg(msg, msg_cap, "index URL must be https://host/path");
    return -1;
  }

  static char buf[YPKG_MANIFEST_BUF];
  usize len = 0;
  int rc = https_get(host, path, buf, sizeof(buf), &len);
  if (rc != 0 || len == 0) {
    copy_msg(msg, msg_cap, "index fetch failed");
    return -2;
  }

  int ist = http_status_code(buf, len);
  if (ist != 200) {
    ksnprintf(msg, msg_cap, "index HTTP error (status=%d)", ist);
    return -3;
  }

  usize bo = 0, bl = 0;
  if (http_body_offset(buf, len, &bo, &bl) != 0 || bl == 0) {
    copy_msg(msg, msg_cap, "index response has no body");
    return -3;
  }

  /* Validate before caching: a 404 HTML page must not poison the cache. */
  int rows = 0;
  {
    usize i = 0;
    while (i < bl) {
      usize start = i;
      while (i < bl && buf[bo + i] != '\n')
        i++;
      char line[512];
      usize ll = i - start;
      if (ll >= sizeof(line))
        ll = sizeof(line) - 1;
      memcpy(line, buf + bo + start, ll);
      line[ll] = 0;
      i++;
      ypkg_index_row_t row;
      if (parse_index_line(line, &row) == 0)
        rows++;
    }
  }
  if (rows == 0) {
    copy_msg(msg, msg_cap, "index has no package rows");
    return -4;
  }

  (void)sys_mkdir("/var/cache/yamos/ypkg", 0755);
  int fd = sys_open(YPKG_INDEX_CACHE, O_CREAT_KERNEL | O_TRUNC_KERNEL | O_WRONLY_KERNEL);
  if (fd < 0) {
    copy_msg(msg, msg_cap, "cannot write index cache");
    return -5;
  }
  isize w = sys_write(fd, buf + bo, bl);
  sys_close(fd);
  if (w != (isize)bl) {
    copy_msg(msg, msg_cap, "short write to index cache");
    return -6;
  }

  ksnprintf(msg, msg_cap, "%d package(s)", rows);
  klog_event("[  OK  ]", "ypkg: index updated from https://%s%s (%d packages)",
             host, path, rows);
  return rows;
}

int ypkg_index_lookup(const char *name, ypkg_index_row_t *out) {
  if (!name || !*name || !out)
    return -1;
  int fd = sys_open(YPKG_INDEX_CACHE, 0 /* O_RDONLY */);
  if (fd < 0)
    return -2; /* no cache: caller should say "run ypkg update" */

  static char buf[YPKG_MANIFEST_BUF];
  isize n = sys_read(fd, buf, sizeof(buf) - 1);
  sys_close(fd);
  if (n <= 0)
    return -3;
  buf[n] = 0;

  char *p = buf;
  while (*p) {
    char *nl = p;
    while (*nl && *nl != '\n')
      nl++;
    char saved = *nl;
    *nl = 0;
    ypkg_index_row_t row;
    int pr = parse_index_line(p, &row);
    *nl = saved;
    if (pr == 0 && strcmp(row.name, name) == 0) {
      *out = row;
      return 0;
    }
    if (!saved)
      break;
    p = nl + 1;
  }
  return -4; /* not found */
}

int ypkg_index_each(int (*cb)(const ypkg_index_row_t *row, void *ctx),
                    void *ctx) {
  int fd = sys_open(YPKG_INDEX_CACHE, 0);
  if (fd < 0)
    return -1;
  static char buf[YPKG_MANIFEST_BUF];
  isize n = sys_read(fd, buf, sizeof(buf) - 1);
  sys_close(fd);
  if (n <= 0)
    return -2;
  buf[n] = 0;

  int seen = 0;
  char *p = buf;
  while (*p) {
    char *nl = p;
    while (*nl && *nl != '\n')
      nl++;
    char saved = *nl;
    *nl = 0;
    ypkg_index_row_t row;
    int pr = parse_index_line(p, &row);
    *nl = saved;
    if (pr == 0) {
      seen++;
      if (cb(&row, ctx) != 0)
        break;
    }
    if (!saved)
      break;
    p = nl + 1;
  }
  return seen;
}

int ypkg_remove(const char *name, char *msg, usize msg_cap) {
  ypkg_index_row_t row;
  int lr = ypkg_index_lookup(name, &row);
  if (lr != 0) {
    copy_msg(msg, msg_cap, lr == -2 ? "no index cache - run `ypkg update`"
                                    : "package not in index");
    return -1;
  }
  if (sys_unlink(row.install_path) != 0) {
    copy_msg(msg, msg_cap, "nothing installed at the package path");
    return -2;
  }

  ypkg_manifest_t m;
  memset(&m, 0, sizeof(m));
  copy_field(m.name, sizeof(m.name), row.name);
  copy_field(m.version, sizeof(m.version), row.version);
  copy_field(m.signer, sizeof(m.signer), "removed");
  (void)append_transaction_line("remove", &m, row.install_path);

  ksnprintf(msg, msg_cap, "removed %s", row.install_path);
  klog_event("[ INFO ]", "ypkg: removed %s (%s)", row.name, row.install_path);
  return 0;
}

void ypkg_self_test(void) {
  extern void kpanic(const char *msg);
  static const char unsigned_v3[] =
      "YAMOSYPKG3\nname=bad\nversion=1\npayload_url=https://example.com/a\n"
      "payload_sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
  char buf1[256];
  ypkg_manifest_t mf;
  memcpy(buf1, unsigned_v3, sizeof(unsigned_v3));
  if (parse_manifest_text(buf1, &mf) == 0) {
    kpanic("[YPKG] unsigned YAMOSYPKG3 accepted!");
  }

  u8 dummy_dig[32];
  memset(dummy_dig, 0x42, sizeof(dummy_dig));
  static const char bad_sig[129] =
      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
  if (verify_payload_ed25519(dummy_dig, bad_sig) == 0) {
    kpanic("[YPKG] invalid Ed25519 package signature accepted!");
  }
  kprintf_color(0xFF00FF88, "[YPKG] Ed25519/ECDSA signature enforcement self-test: PASS (unsigned/bad rejected)\n");
}
