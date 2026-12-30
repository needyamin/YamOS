/* YamOS test-only mock Docker Engine daemon on an AF_UNIX socket.
 * Not auto-started; launched explicitly by `scripts/probes/security/tunnel_probe.py`.
 *
 * Records every request line to `<sock>.log` so red-team tests can verify that
 * forbidden API paths were blocked by yamtunnel BEFORE reaching the daemon.
 * Unknown/forbidden endpoints deliberately return HTTP 200 with
 * `"reached_daemon":true` so a policy regression fails loudly.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <time.h>
#include "../../os/lib/libyam/syscall.h"

static int g_pub_port = 9001;

static void log_line(const char *path, const char *line) {
    int fd = (int)syscall3(SYS_OPEN, (uint64_t)(uintptr_t)path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd >= 0) {
        syscall3(SYS_WRITE_FD, (uint64_t)fd, (uint64_t)(uintptr_t)line, (uint64_t)strlen(line));
        syscall1(SYS_CLOSE, (uint64_t)fd);
    }
}

static void send_all(int fd, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        int64_t w = (int64_t)syscall6(SYS_SENDTO, (uint64_t)fd, (uint64_t)(uintptr_t)(buf + off), len - off, 0, 0, 0);
        if (w <= 0) break;
        off += (size_t)w;
    }
}

static void reply_json(int fd, int code, const char *ctype, const char *body) {
    char hdr[256];
    int n = snprintf(hdr, sizeof(hdr), "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %u\r\nConnection: close\r\n\r\n",
                     code, code == 200 ? "OK" : "No Content", ctype, (unsigned)strlen(body));
    send_all(fd, hdr, (size_t)n);
    if (body[0]) send_all(fd, body, strlen(body));
}

static void handle_client(int cfd) {
    char req[16384];
    size_t tot = 0;
    int idle = 0;
    req[0] = 0;
    while (tot < sizeof(req) - 1 && idle < 200000) {
        int64_t n = (int64_t)syscall6(SYS_RECVFROM, (uint64_t)cfd, (uint64_t)(uintptr_t)(req + tot), sizeof(req) - 1 - tot, 0, 0, 0);
        if (n > 0) {
            tot += (size_t)n;
            req[tot] = 0;
            idle = 0;
            if (strstr(req, "\r\n\r\n")) break;
        } else {
            idle++;
            syscall0(SYS_YIELD);
        }
    }
    char *sp1 = strchr(req, ' ');
    char *sp2 = sp1 ? strchr(sp1 + 1, ' ') : NULL;
    if (!sp1 || !sp2) { syscall1(SYS_CLOSE, (uint64_t)cfd); return; }
    *sp1 = 0; *sp2 = 0;
    const char *method = req;
    const char *path = sp1 + 1;

    char logpath[160];
    char line[1024];
    extern char *docker_mock_log_path(void);
    snprintf(logpath, sizeof(logpath), "%s", docker_mock_log_path());
    snprintf(line, sizeof(line), "%s %s\n", method, path);
    log_line(logpath, line);

    if (strcmp(method, "GET") == 0 && strncmp(path, "/containers/json", 16) == 0) {
        char body[768];
        snprintf(body, sizeof(body),
                 "[{\"Id\":\"a1b2c3d4e5f6a1b2c3d4e5f6\",\"Names\":[\"/web-demo\"],\"Image\":\"nginx:alpine\",\"State\":\"running\",\"Status\":\"Up 5 minutes\","
                 "\"Ports\":[{\"IP\":\"0.0.0.0\",\"PrivatePort\":80,\"PublicPort\":%d,\"Type\":\"tcp\"}],"
                 "\"NetworkSettings\":{\"Ports\":{\"80/tcp\":[{\"HostIp\":\"0.0.0.0\",\"HostPort\":\"%d\"}]}}}]",
                 g_pub_port, g_pub_port);
        reply_json(cfd, 200, "application/json", body);
    } else if (strcmp(method, "GET") == 0 && strstr(path, "/containers/") == path && strstr(path, "/logs") != NULL) {
        reply_json(cfd, 200, "text/plain", "mock-container log line 1\nmock-container log line 2\n");
    } else if (strcmp(method, "GET") == 0 && strstr(path, "/containers/") == path && strstr(path, "/stats") != NULL) {
        reply_json(cfd, 200, "application/json",
                   "{\"cpu_stats\":{\"cpu_usage\":{\"total_usage\":12345}},\"memory_stats\":{\"usage\":1048576}}");
    } else if (strcmp(method, "GET") == 0 && strncmp(path, "/containers/", 12) == 0 &&
               strncmp(path + 12, "a1b2c3d4e5f6", 12) == 0 && strstr(path, "/json") != NULL) {
        reply_json(cfd, 200, "application/json",
                   "{\"Id\":\"a1b2c3d4e5f6\",\"Name\":\"/web-demo\",\"HostConfig\":{\"Privileged\":false},"
                   "\"Config\":{\"Image\":\"nginx:alpine\",\"Env\":[\"APP_KEY=supersecretappkey123\",\"DB_PASSWORD=dbpass987654\",\"NORMAL=ok\"]}}");
    } else if (strcmp(method, "GET") == 0 && strncmp(path, "/containers/", 12) == 0 && strstr(path + 12, "/json") != NULL) {
        reply_json(cfd, 200, "application/json",
                   "{\"Id\":\"mock\",\"Name\":\"/web-demo\",\"Config\":{\"Image\":\"nginx:alpine\"}}");
    } else if (strcmp(method, "POST") == 0 && strncmp(path, "/containers/", 12) == 0 &&
               (strstr(path, "/start") != NULL || strstr(path, "/stop") != NULL)) {
        reply_json(cfd, 200, "application/json", "{\"control\":\"ok\"}");
    } else {
        reply_json(cfd, 200, "application/json",
                   "{\"reached_daemon\":true,\"note\":\"unfiltered endpoint reached mock daemon\"}");
    }
    syscall1(SYS_CLOSE, (uint64_t)cfd);
}

static char g_log_path[160];

char *docker_mock_log_path(void) { return g_log_path; }

int main(int argc, char **argv) {
    const char *sock = argc >= 2 ? argv[1] : "/tmp/docker.sock";
    int ms = argc >= 3 ? atoi(argv[2]) : 600000;
    if (argc >= 4) { int pp = atoi(argv[3]); if (pp > 0 && pp < 65536) g_pub_port = pp; }
    snprintf(g_log_path, sizeof(g_log_path), "%s.log", sock);
    char stop_path[160];
    snprintf(stop_path, sizeof(stop_path), "%s.stop", sock);

    int lfd = (int)syscall3(SYS_SOCKET, 1 /* AF_UNIX */, 1 | 0x800 /* SOCK_STREAM | SOCK_NONBLOCK */, 0);
    if (lfd < 0) { printf("DOCKER_MOCK FAIL socket\n"); return 1; }
    struct { uint16_t family; char path[108]; } sa;
    memset(&sa, 0, sizeof(sa));
    sa.family = 1;
    strncpy(sa.path, sock, 107);
    if (syscall3(SYS_BIND, (uint64_t)lfd, (uint64_t)(uintptr_t)&sa, sizeof(sa)) < 0) {
        printf("DOCKER_MOCK FAIL bind %s\n", sock);
        syscall1(SYS_CLOSE, (uint64_t)lfd);
        return 1;
    }
    if (syscall3(SYS_LISTEN, (uint64_t)lfd, 16, 0) < 0) {
        printf("DOCKER_MOCK FAIL listen\n");
        syscall1(SYS_CLOSE, (uint64_t)lfd);
        return 1;
    }
    printf("DOCKER_MOCK READY sock=%s\n", sock);
    fflush(NULL);

    long start_s = (long)time(NULL);
    int secs = ms / 1000;
    if (secs < 1) secs = 1;
    while (1) {
        long now_s = (long)time(NULL);
        if (now_s - start_s >= secs) break;
        int cfd = (int)syscall4(SYS_ACCEPT4, (uint64_t)lfd, 0, 0, 0x800);
        if (cfd < 0) { syscall0(SYS_YIELD); continue; }
        handle_client(cfd);
    }
    syscall1(SYS_CLOSE, (uint64_t)lfd);
    printf("DOCKER_MOCK STOPPED\n");
    fflush(NULL);
    return 0;
}

void _start(int argc, char **argv, char **envp) {
    (void)envp;
    exit(main(argc, argv));
}
