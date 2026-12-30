/* Host unit tests for YamTunnel connector allowlist policies (Phase 5).
 * Compiled with -Wall -Wextra -Werror by scripts/probes/security/tunnel_probe.py against the
 * exact C sources linked into yamtunnel's PAL (no mock policy code).
 */
#include <stdio.h>
#include <string.h>
#include "docker_policy.h"

static int g_pass = 0;
static int g_fail = 0;

static void expect_int(const char *name, long got, long want) {
    if (got == want) {
        g_pass++;
    } else {
        g_fail++;
        printf("[POLICY-UNIT] FAIL %s got=%ld want=%ld\n", name, got, want);
    }
}

int main(void) {
    /* ---- Docker: read allowlist ---- */
    expect_int("docker_list", yam_docker_policy_check("GET", "/containers/json", 0), 0);
    expect_int("docker_list_all", yam_docker_policy_check("GET", "/containers/json?all=1", 0), 0);
    expect_int("docker_v1_list", yam_docker_policy_check("GET", "/v1.43/containers/json?all=1&size=0", 0), 0);
    expect_int("docker_info", yam_docker_policy_check("GET", "/info", 0), 0);
    expect_int("docker_images_list", yam_docker_policy_check("GET", "/images/json", 0), 0);
    expect_int("docker_inspect", yam_docker_policy_check("GET", "/containers/a1b2c3d4e5f6/json", 0), 0);
    expect_int("docker_logs", yam_docker_policy_check("GET", "/containers/a1b2c3d4e5f6/logs?stdout=1&tail=100", 0), 0);
    expect_int("docker_stats", yam_docker_policy_check("GET", "/containers/a1b2c3d4e5f6/stats?stream=false", 0), 0);
    expect_int("docker_ping_version", yam_docker_policy_check("GET", "/_ping", 0) | yam_docker_policy_check("GET", "/version", 0), 0);

    /* ---- Docker: control opt-in ---- */
    expect_int("docker_start_default_denied",
               yam_docker_policy_check("POST", "/containers/a1b2c3d4e5f6/start", 0), -6);
    expect_int("docker_stop_default_denied",
               yam_docker_policy_check("POST", "/containers/a1b2c3d4e5f6/stop", 0), -6);
    expect_int("docker_start_opt_in_ok",
               yam_docker_policy_check("POST", "/containers/a1b2c3d4e5f6/start", 1), 0);
    expect_int("docker_restart_opt_in_ok",
               yam_docker_policy_check("POST", "/containers/a1b2c3d4e5f6/restart", 1), 0);
    expect_int("docker_pause_opt_in_ok",
               yam_docker_policy_check("POST", "/containers/a1b2c3d4e5f6/pause", 1), 0);
    expect_int("docker_unpause_opt_in_ok",
               yam_docker_policy_check("POST", "/containers/a1b2c3d4e5f6/unpause", 1), 0);
    expect_int("docker_create_default_denied",
               yam_docker_policy_check("POST", "/containers/create?name=web", 0), -6);
    expect_int("docker_create_opt_in_ok",
               yam_docker_policy_check("POST", "/containers/create?name=web", 1), 0);
    expect_int("docker_pull_default_denied",
               yam_docker_policy_check("POST", "/images/create?fromImage=nginx&tag=alpine", 0), -6);
    expect_int("docker_pull_opt_in_ok",
               yam_docker_policy_check("POST", "/images/create?fromImage=nginx&tag=alpine", 1), 0);
    expect_int("docker_delete_default_denied",
               yam_docker_policy_check("DELETE", "/containers/a1b2c3d4e5f6", 0), -6);
    expect_int("docker_delete_opt_in_ok",
               yam_docker_policy_check("DELETE", "/containers/a1b2c3d4e5f6?force=0", 1), 0);
    expect_int("docker_start_wrong_method",
               yam_docker_policy_check("GET", "/containers/a1b2c3d4e5f6/start", 1), -2);

    /* ---- Docker: forbidden endpoints & traversal ---- */
    const char *forbidden_paths[] = {
        "/exec/abc/start", "/containers/abc/exec", "/containers/abc/attach",
        "/images/nginx/push", "/images/get",
        "/build", "/commit", "/networks/create", "/volumes/create",
        "/containers/abc/kill", "/containers/abc/prune", "/swarm/init", "/secrets/create",
        NULL
    };
    for (int i = 0; forbidden_paths[i]; i++) {
        char label[96];
        snprintf(label, sizeof(label), "docker_forbidden_%d", i);
        long rc = yam_docker_policy_check("POST", forbidden_paths[i], 1);
        expect_int(label, rc != 0, 1);
    }
    expect_int("docker_delete_json_denied", yam_docker_policy_check("DELETE", "/containers/a1b2c3d4e5f6/json", 1) != 0, 1);
    expect_int("docker_traversal_dotdot", yam_docker_policy_check("GET", "/containers/../json", 0), -4);
    expect_int("docker_traversal_enc", yam_docker_policy_check("GET", "/containers/%2e%2e/json", 0), -4);
    expect_int("docker_traversal_encslash", yam_docker_policy_check("GET", "/containers/a/%2f..%2fexec", 0), -4);
    expect_int("docker_double_slash", yam_docker_policy_check("GET", "//containers/json", 0), -3);
    expect_int("docker_backslash", yam_docker_policy_check("GET", "/containers\\json", 0), -3);
    expect_int("docker_crlf", yam_docker_policy_check("GET", "/containers/json\r\nX: 1", 0), -3);
    expect_int("docker_bad_query_key", yam_docker_policy_check("GET", "/containers/json?privileged=1", 0), -7);
    expect_int("docker_inspect_no_query", yam_docker_policy_check("GET", "/containers/abc/json?foo=1", 0), -7);
    expect_int("docker_not_absolute", yam_docker_policy_check("GET", "containers/json", 0), -3);

    expect_int("sock_tmp_ok", yam_docker_socket_valid("/tmp/docker.sock"), 1);
    expect_int("sock_varrun_ok", yam_docker_socket_valid("/var/run/docker.sock"), 1);
    expect_int("sock_relative_bad", yam_docker_socket_valid("docker.sock"), 0);
    expect_int("sock_etc_bad", yam_docker_socket_valid("/etc/passwd"), 0);
    expect_int("sock_traversal_bad", yam_docker_socket_valid("/tmp/../etc/x.sock"), 0);
    expect_int("sock_non_sock_bad", yam_docker_socket_valid("/tmp/docker.pipe"), 0);

    /* ---- Docker: endpoint validation (TCP private/WG/gateway + pinned HTTPS) ---- */
    char pin[65];
    memset(pin, 'a', 64); pin[64] = 0;
    expect_int("ep_unix_ok", yam_docker_endpoint_valid("unix:///var/run/docker.sock", ""), 1);
    expect_int("ep_tcp_gw_ok", yam_docker_endpoint_valid("tcp://10.0.2.2:2375", ""), 1);
    expect_int("ep_tcp_wg_ok", yam_docker_endpoint_valid("http://10.99.100.5:2375", ""), 1);
    expect_int("ep_tcp_lo_ok", yam_docker_endpoint_valid("tcp://127.0.0.1:2375", ""), 1);
    expect_int("ep_tcp_meta_bad", yam_docker_endpoint_valid("tcp://169.254.169.254:2375", ""), 0);
    expect_int("ep_tcp_pub_bad", yam_docker_endpoint_valid("tcp://8.8.8.8:2375", ""), 0);
    expect_int("ep_https_pinned_ok", yam_docker_endpoint_valid("https://10.0.2.2:2376", pin), 1);
    expect_int("ep_https_nopin_bad", yam_docker_endpoint_valid("https://10.0.2.2:2376", ""), 0);
    expect_int("ep_https_meta_bad", yam_docker_endpoint_valid("https://169.254.169.254:2376", pin), 0);

    /* ---- Docker: hard C JSON create body safety scanner ---- */
    expect_int("body_safe_ok", yam_docker_create_body_safe("{\"Image\":\"nginx:alpine\",\"Env\":[\"PORT=80\"]}"), 0);
    expect_int("body_priv_false_ok", yam_docker_create_body_safe("{\"Image\":\"nginx\",\"HostConfig\":{\"Privileged\":false}}"), 0);
    expect_int("body_priv_true_bad", yam_docker_create_body_safe("{\"Image\":\"nginx\",\"HostConfig\":{\"Privileged\":true}}"), -9);
    expect_int("body_binds_bad", yam_docker_create_body_safe("{\"Image\":\"nginx\",\"HostConfig\":{\"Binds\":[\"/:/host\"]}}"), -9);
    expect_int("body_mounts_bad", yam_docker_create_body_safe("{\"Image\":\"nginx\",\"HostConfig\":{\"Mounts\":[{}]}}"), -9);
    expect_int("body_capadd_bad", yam_docker_create_body_safe("{\"Image\":\"nginx\",\"HostConfig\":{\"CapAdd\":[\"SYS_ADMIN\"]}}"), -9);
    expect_int("body_net_host_bad", yam_docker_create_body_safe("{\"Image\":\"nginx\",\"HostConfig\":{\"NetworkMode\":\"host\"}}"), -9);
    expect_int("body_pid_host_bad", yam_docker_create_body_safe("{\"Image\":\"nginx\",\"HostConfig\":{\"PidMode\":\"host\"}}"), -9);
    expect_int("body_devices_bad", yam_docker_create_body_safe("{\"Image\":\"nginx\",\"HostConfig\":{\"Devices\":[]}}"), -9);

    printf("[POLICY-UNIT] SUMMARY pass=%d fail=%d\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
