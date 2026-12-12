/* ============================================================================
 * YamOS — httpd: the stage B status server (Phase 7)
 *
 * Serves GET /status from live kernel state (uptime, memory, network,
 * services). Plain HTTP on port 80; stage C is what puts TLS in front of the
 * console listener, and this server stays deliberately read-only and
 * single-request-per-connection so there is nothing to authenticate.
 * ============================================================================ */
#pragma once

/* Runs forever as a PID 1 service. Returns only if the socket cannot be set up. */
void httpd_run(void *arg);
