/* ============================================================================
 * YamOS — Web Admin Dashboard REST API (/api/admin/...)
 * ============================================================================ */
#pragma once

#include "httpd.h"

bool admin_access_allowed(const httpd_req_t *req, const char **deny_reason);
void admin_api_handle(int fd, const httpd_req_t *req);
void admin_exec_async_tick(void);
