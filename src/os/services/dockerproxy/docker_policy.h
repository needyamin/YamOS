/* YamOS YamTunnel Docker Engine connector policy
 *
 * Explicit endpoint & payload allowlist for the Docker Engine API:
 *   - Read-only: GET /_ping, /version, /info, /images/json,
 *     /containers/json, /containers/<id>/{json,logs,stats}
 *   - Opt-in control (allow_control != 0):
 *     POST /containers/<id>/{start,stop,restart,pause,unpause}
 *     POST /containers/create (JSON body validated safe by C scanner)
 *     POST /images/create?fromImage=...
 *     DELETE /containers/<id>
 * Unconditionally denies exec, attach, build, commit, archive, export,
 * volumes/networks/swarm/secrets, privileged containers, host bind mounts,
 * host namespaces, path traversal, metadata SSRF, and CRLF injection.
 */
#ifndef YAM_DOCKER_POLICY_H
#define YAM_DOCKER_POLICY_H

int yam_docker_policy_check(const char *method, const char *path, int allow_control);
const char *yam_docker_policy_reason(int code);
int yam_docker_socket_valid(const char *sock_path);
int yam_docker_endpoint_valid(const char *endpoint, const char *pin_sha256);
int yam_docker_create_body_safe(const char *json_body);

#endif
