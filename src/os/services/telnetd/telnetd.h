/* ============================================================================
 * YamOS — telnetd: the stage A remote console (Phase 7)
 *
 * Listens on TCP 2323 and bridges the connection to the single console session
 * through the remote_console rings. Plain text, no PTY, no per-connection
 * identity — the client shares the console login. Stage C wraps this in TLS;
 * stage A is explicitly lab-only, so it must not look more capable than it is.
 * ============================================================================ */
#pragma once

/* Runs forever as a PID 1 service. Returns only if the socket cannot be set up. */
void telnetd_run(void *arg);
