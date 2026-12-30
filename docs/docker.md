# YamOS 1.1 — Docker Engine & Local YamPods

Linux `dockerd` does not run natively inside YamOS. Instead, YamOS exposes a
hardened **remote Docker Engine control plane** (`/admin/docker`, via
`yamtunnel`) alongside **native Local YamPods** (`/bin/yamctl`, namespace +
cgroup isolated workloads running directly on the YamKernel).

## 1. Remote Docker Engine Transports

Configured per host under **Containers → Add Docker Host** (or
`/api/admin/tunnel/hosts` with `kind: "docker"`):

| Transport | Example | Policy |
| --- | --- | --- |
| Pinned TLS 1.3 (`:2376`) | `https://10.99.100.2:2376` | Requires 64-hex leaf SHA-256 `pin_sha256`; verified before any HTTP bytes leave the guest |
| WireGuard peer HTTP (`:2375`) | `http://10.99.100.2:2375` | Allowed over RFC1918 / WireGuard subnet |
| Host-gateway HTTP (`:2375`) | `tcp://10.0.2.2:2375` | Reaches Docker Desktop / host Engine from QEMU SLIRP |
| Loopback / local socket | `unix:///var/run/docker.sock` | Local socket transport (tests / sidecars) |

Always blocked by `src/os/services/dockerproxy/docker_policy.c`:
- Link-local / cloud metadata IPs (`169.254.0.0/16`)
- `0.0.0.0` / broadcast / public plaintext TCP `:2375`
- Path traversal (`..`, `%2f`), `/exec`, `/attach`, `/archive`, `/commit`

## 2. Protocol Support

- **Stats:** always requests `?stream=false` so real Docker Engines return an
  immediate JSON snapshot instead of streaming indefinitely.
- **Logs:** decodes `Transfer-Encoding: chunked` and demultiplexes 8-byte
  `application/vnd.docker.raw-stream` headers (`[1|2, 0, 0, 0, len_be32]`) in
  binary C PAL (`yam_pal_tunnel.c`), preserving embedded NUL bytes safely.
- **Inspect:** secrets matching common key names (`APP_KEY`, `*PASSWORD*`,
  `*SECRET*`, `*TOKEN*`) are masked to `***` before returning to the UI.

## 3. Lifecycle Controls & Hard C Safety Scanner

Read-only views (`GET /_ping`, `/version`, `/info`, `/images/json`,
`/containers/json?all=1`, `/containers/<id>/json`, `/logs`, `/stats?stream=false`)
are allowed for every onboarded host.

With per-host `allow_control: true` and admin password re-auth:
- `POST /containers/<id>/{start,stop,restart,pause,unpause}`
- `POST /containers/create`, `POST /images/create?fromImage=...`
- `DELETE /containers/<id>?force=0`

Every `POST /containers/create` body is scanned by
`yam_docker_create_body_safe()` in C and **hard-blocked** (`unsafe_container_config_blocked`)
if it sets `Privileged` (non-false), `Binds`, `Mounts`, `Devices`, `CapAdd`,
`SecurityOpt`, `DeviceRequests`, `VolumeDriverHost`, `CgroupnsMode`, or
host/container namespace sharing (`NetworkMode`, `PidMode`, `IpcMode`,
`UTSMode`, `UsernsMode`).

## 4. Local YamPods

Native YamOS workloads run under `/bin/yamctl` with PID/MNT/NET/IPC/UTS/USER
namespaces and cgroup memory/CPU limits. `/admin/docker` provides Create/Run,
List, Logs, Exec, and Remove controls (with password re-auth for mutating ops).

## 5. Verification

```bash
make verify-docker   # host-side HTTP + pinned-TLS Docker mock + raw-stream log demux + safety blocks + YamPods CRUD
make verify-tunnel   # WireGuard, pinned TLS, gateway red-team, seccomp confinement, policy unit tests (-Werror)
```
