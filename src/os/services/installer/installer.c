/* ============================================================================
 * YamKernel — installer: the package database behind `ypkg`
 *
 * This used to be a GUI-era widget that "probed capabilities" (TCP reachable?
 * HTTP responded? TLS handshake ok?) and reported a readiness score before
 * letting you install a package that did not exist, from a URL that served an
 * HTML page. That was theater: the probes proved nothing about the install and
 * the payload was never authenticated.
 *
 * It is now a thin, honest layer over ypkg:
 *   - a package is "available" when the cached index lists it,
 *   - a package is "installed" when its target file exists,
 *   - an install either succeeds with a verified signature or fails with the
 *     real reason (no index, no network, bad signature, write error).
 * ============================================================================ */
#include "installer.h"
#include "../ypkg/ypkg.h"
#include "fs/vfs.h"
#include "lib/klog.h"
#include "lib/kprintf.h"
#include "lib/string.h"

static bool g_installer_ready = false;

static void copy_text(char *dst, usize cap, const char *src) {
  if (!dst || cap == 0)
    return;
  if (!src)
    src = "";
  usize i = 0;
  for (; i + 1 < cap && src[i]; i++)
    dst[i] = src[i];
  dst[i] = 0;
}

/* Fills `out` from the cached index plus the filesystem. No probes. */
static void fill_status(const char *package, ypkg_index_row_t *row,
                        bool row_ok, int lookup_rc,
                        yam_installer_status_t *out) {
  memset(out, 0, sizeof(*out));

  if (!package || !*package) {
    out->state = YAM_INSTALL_STATE_EMPTY;
    out->last_error = YAM_INSTALL_ERR_UNKNOWN_PACKAGE;
    copy_text(out->message, sizeof(out->message), "no package name given");
    return;
  }

  copy_text(out->package, sizeof(out->package), package);

  if (!row_ok) {
    out->state = YAM_INSTALL_STATE_FAILED;
    out->last_error = YAM_INSTALL_ERR_UNKNOWN_PACKAGE;
    copy_text(out->message, sizeof(out->message),
              lookup_rc == -2 ? "no package index - run `ypkg update`"
                              : "package not in index");
    return;
  }

  copy_text(out->display_name, sizeof(out->display_name), row->name);
  copy_text(out->official_url, sizeof(out->official_url), row->manifest_url);
  copy_text(out->install_path, sizeof(out->install_path), row->install_path);

  yam_stat_t st;
  if (sys_stat(row->install_path, &st) == 0) {
    out->state = YAM_INSTALL_STATE_INSTALLED;
    out->progress = 100;
    copy_text(out->message, sizeof(out->message), "installed");
  } else {
    out->state = YAM_INSTALL_STATE_AVAILABLE;
    out->progress = 0;
    copy_text(out->message, sizeof(out->message), "available, not installed");
  }
}

void installer_init(void) {
  g_installer_ready = true;
  kprintf("[INSTALLER] package database ready (index cache: %s)\n",
          "/var/cache/yamos/ypkg/index");
}

int installer_status(const char *package, yam_installer_status_t *out) {
  if (!out)
    return -1;
  ypkg_index_row_t row;
  int lr = package && *package ? ypkg_index_lookup(package, &row) : -1;
  fill_status(package, &row, lr == 0, lr, out);
  return lr == 0 ? 0 : -2;
}

int installer_request(const char *package, yam_installer_status_t *out) {
  if (!out)
    return -1;

  if (!package || !*package) {
    fill_status(package, NULL, false, -1, out);
    return -2;
  }

  ypkg_index_row_t row;
  int lr = ypkg_index_lookup(package, &row);
  if (lr != 0) {
    fill_status(package, NULL, false, lr, out);
    klog_event("[ FAIL ]", "installer: %s not installable (%s)", package,
               out->message);
    return -3;
  }

  char host[192], path[256];
  if (ypkg_split_https_url(row.manifest_url, host, sizeof(host), path,
                           sizeof(path)) != 0) {
    fill_status(package, &row, true, 0, out);
    out->state = YAM_INSTALL_STATE_FAILED;
    out->last_error = YAM_INSTALL_ERR_MANIFEST;
    copy_text(out->message, sizeof(out->message),
              "index manifest URL is not https://");
    return -4;
  }

  klog_event("[ INFO ]", "installer: installing %s %s from https://%s%s",
             row.name, row.version, host, path);

  fill_status(package, &row, true, 0, out);
  out->state = YAM_INSTALL_STATE_INSTALLING;
  out->progress = 50;

  u32 yerr = YAM_INSTALL_ERR_NONE;
  char ymsg[160];
  int yrc = ypkg_install(host, path, NULL, row.install_path, &yerr, ymsg,
                         sizeof(ymsg));
  if (yrc != 0) {
    out->state = YAM_INSTALL_STATE_FAILED;
    out->last_error = yerr ? yerr : YAM_INSTALL_ERR_DOWNLOAD;
    out->progress = 0;
    copy_text(out->message, sizeof(out->message), ymsg);
    klog_event("[ FAIL ]", "installer: %s failed err=%u (%s)", row.name,
               out->last_error, ymsg);
    return -5;
  }

  out->state = YAM_INSTALL_STATE_INSTALLED;
  out->last_error = YAM_INSTALL_ERR_NONE;
  out->progress = 100;
  copy_text(out->message, sizeof(out->message), "installed");
  return 0;
}
