# YamTunnel — WireGuard + Filtered Gateway to Docker Engine

YamTunnel is YamOS's **opt-in** path for reaching remote Docker Engine hosts
through one encrypted WireGuard tunnel (or private/host-gateway TCP/TLS). YamOS
acts as a **filtered gateway, not a whole-LAN VPN server**: a remote peer can
only call the explicit per-route allowlist and per-host connector allowlist,
protected by YamOS admin session auth (Argon2id + TOTP). Docker credentials stay
on YamOS, encrypted at rest, and are never handed to the browser.

## 1. Default-off & least privilege

- `yamtunnel` is **not** in the boot service table (`services.conf` never starts it)
  and never listens on the physical NIC.
- A fresh install writes `/etc/yamos/yamtunnel.toml` with `enabled=0` and
  `mode="outbound"`. Opt-in writes config only; no daemon is started by onboarding.
- Capability profile: `YAM_PROFILE_TUNNEL` (`src/nexus/graph.c` — `NET`, `VFS`,
  `IPC`, `PROC`, `EXEC`; **no** `SHADOW`, `MMIO`, or raw device access).
- Seccomp profile `YAM_SECCOMP_PROFILE_TUNNEL` allows shared-memory/ring calls
  plus `SYS_NET_CTL` and `SYS_YFW_CTL` under narrow kernel-enforced sub-op
  allowlists (WireGuard `YAM_NET_CTL_WG_*` ops and `YFW_CTL_ADD/DEL/TEST_PKT`
  only; interface/route mutation and `YFW_CTL_FLUSH` remain denied with `-EPERM`).
- File-mode note: `0600` modes on `/etc/yamos/tunnel/*` are enforced on POSIX-mode
  filesystems (YamFS / ext4). FAT32 root filesystems only store a read-only
  attribute, so installed/production targets (and the probe's mounted YamFS
  volume at `/etc/yamos/tunnel`) are the reference for the `0600` gate.

## 2. WireGuard transport (`wg0`, `p5-1`)

`yamtunnel` drives the in-kernel WireGuard implementation (`src/net/wireguard.c`,
Noise_IKpsk2 + BLAKE2s + ChaCha20-Poly1305) through `SYS_NET_CTL` operations
wrapped by PAL helpers in `src/os/lib/pal/yam_pal_tunnel.c`.

- Static X25519 keypair: generated on first `init`/`enable` into
  `/etc/yamos/tunnel/wg.key` (`0600`); private key never appears in `status`, admin
  API responses, or audit logs. Public key is reported by `yamtunnel status`.
- **Outbound-only client mode (default):** `mode="outbound"` passes
  `YAM_WG_FLAG_OUTBOUND_ONLY` to `wireguard_ctl_config`. `wg0` uses an **ephemeral
  UDP source port**, does **not** bind UDP `51820`, and **drops unsolicited
  handshake INIT packets**. It initiates handshakes to the configured
  `wg_endpoint` and maintains `keepalive_s` (default 25 s) persistent keepalive and
  periodic rekeying (`wireguard_poll`).
- Managed-server mode (`mode="server"`) binds the configured `wg_listen_port` and
  accepts INITs only from registered peer public keys.
- Peer status: `YAM_NET_CTL_WG_PEER_STATUS` returns non-destructively whether a peer
  is `0` (idle), `1` (handshaking), or `2` (established) — unlike
  `YAM_NET_CTL_WG_HANDSHAKE`, polling it never resets an in-flight handshake.
- Peers can be added and removed individually (`YAM_NET_CTL_WG_ADD_PEER`,
  `YAM_NET_CTL_WG_DEL_PEER`); removal also removes the peer's `wg0` route.
- Loopback verification: `yamtunnel wg-loopback` runs the kernel self-test
  (`mask == 0x7F`) and performs a real two-party Noise_IK handshake on `wg0` over
  `127.0.0.1` UDP (initiator bound on UDP `51955`, independent responder keypair
  and socket on an ephemeral loopback port, established in both directions).
  WireGuard UDP TX is queued under `g_wg_lock` and flushed after releasing the
  spinlock (`wireguard_flush_tx`) so synchronous loopback delivery never
  re-acquires `g_wg_lock` on the same CPU.

## 3. Daemon state machine & metrics (`p5-2`)

Persistent state lives in `/var/lib/yamtunnel/state.json`; metrics in
`/var/lib/yamtunnel/metrics.json`:

```
disabled ──init──▶ idle ──enable──▶ configuring ──▶ configured/handshaking ──▶ active
   ▲                                      │                              │    │
   └──────── disable / recover ───────────┴──────── degraded ◀───────────┘    ▼
                                                                  killswitch / revoked
```

Metrics (persisted, never containing secrets) cover enrollment issue/redeem/fail,
auth/CSRF/Origin denials, rate-limit hits, requests served/refused, slowloris drops,
oversized header drops, SSRF refusals, and TLS pin failures.

## 4. One-time enrollment tokens

- `yamtunnel enroll-issue <device> [ttl_seconds]` creates a **128-bit** random token.
  Default TTL is 300 s (clamped to 1..600 s).
- **Only the SHA-256 hash** of the token is written to
  `/etc/yamos/tunnel/enroll.db` (`0600`), alongside device name, expiry and a `used`
  flag. The plaintext token is returned once on the admin CLI/API response and is
  never logged.
- Redeeming (`yamtunnel enroll-redeem <token> <device> <pubkey>` or
  `POST /api/tunnel/enroll` on the tunnel gateway) checks:
  - token hash present, `used == 0`, `now < expiry`, and device name matches;
  - on a match, marks `used=1` on disk **before** adding the peer (single-use);
  - assigns a `/32` tunnel address from the `wg_ip` pool and registers the peer.

Failure reasons are audited via `TUNNEL_ENROLL_FAIL` with `reason=expired|used|unknown|device|malformed`.

### Enrollment URI & QR flow

`yamtunnel enroll-issue` returns the device name and token. To onboard a mobile or
laptop WireGuard client, build the enrollment payload URI:

```
yam-tunnel://enroll?v=1&gw=<public_or_relay_wg_endpoint>&pub=<server_pubkey>&token=<128bit_token>&device=<device>
```

Any standard QR encoder can render this URI for scanning on the client; the client
redeems the token once against the tunnel gateway `/api/tunnel/enroll` (or via the
admin console) to receive its `/32` tunnel IP and register its public key. The
token can be used only once and expires within at most 10 minutes.

## 5. Gateway security (`p5-3`)

- **TLS 1.3 only**, bound strictly to the tunnel address `wg_ip`
  (default `10.99.100.1`, port `8443`) — wildcard `0.0.0.0` is refused, and kernel
  TCP listener lookup (`tcp_find_listener_fd`) matches exact bound IPs first so a
  socket bound to `10.99.100.1` will **not** answer SYNs addressed to the physical
  NIC address.
- **Admin session auth (Argon2id + TOTP):**
  - Login (`POST /api/tunnel/login` with `{user,password,totp}`) is delegated by
    loopback HTTP to httpd's real `/api/admin/login`, which performs authd
    Argon2id + TOTP verification and creates a standard admin session.
  - The tunnel gateway stores only `SHA-256(sid)` + CSRF token at `0600` in
    `/etc/yamos/tunnel/sessions.json`. Sessions expire after 30 minutes.
  - `/admin` sessions are also shared: httpd exports active session metadata to
    `/etc/yamos/tunnel/httpd_sessions.json` (`0600`) on session creation/destruction,
    and the gateway accepts the `yam_admin_sid` cookie with matching CSRF token.
- **CSRF & Origin:** every `POST` requires the session's `x-csrf-token` header and
  an `Origin` of `https://<wg_ip>[:port]`. Host header must match the gateway IP or
  `localhost` (DNS-rebinding protection). Cookies are `HttpOnly; Secure;
  SameSite=Strict`.
- **Per-route allowlist:** only `/api/tunnel/*` routes documented in code are
  dispatched; everything else is `404` audited as `TUNNEL_GATEWAY_ROUTE_DENY`.
  Non-`GET`/`POST` methods are `405`.
- **Rate limiting, header & slowloris limits:**
  - Fixed-window request limiter (`160` req / 10 s global — configurable via
    `yamtunnel set-config rate_limit <n>`, `30` auth / 10 s) → `429` +
    `TUNNEL_GATEWAY_RATELIMIT`.
  - Max header block 16 KiB and max 64 header lines → `431` +
    `TUNNEL_GATEWAY_HEADER_LIMIT`; max body 32 KiB → `413`.
  - Absolute 4.5 s connection age cap (non-blocking handshake and header parsing)
    defeats slowloris trickling; slow connections are dropped and audited via
    `TUNNEL_GATEWAY_TIMEOUT reason=slowloris`, while concurrent valid requests
    continue to be served.
- Session logout (`POST /api/tunnel/logout`) destroys the gateway session so
  replaying the old cookie fails with `401`.

## 6. Docker connector (`p5-4`)

Pure-C allowlist policy in `src/os/services/dockerproxy/docker_policy.c`, called
by `yamtunnel` before opening a Unix socket:

- Talks to the Docker Engine only over an **AF_UNIX socket** (filesystem-bound
  stream sockets supported in `src/cpu/syscall.c`), path validated (must be an
  absolute `.sock` path under `/var/run`, `/run`, or `/tmp`, no `..`).
- **Allowed (read):** `GET /containers/json`, `GET /containers/<id>/json`
  (inspect), `GET /containers/<id>/logs`, `GET /containers/<id>/stats`, with
  restricted query keys and value charsets.
- **Allowed (opt-in control):** `POST /containers/<id>/start` and `/stop` only when
  both the host's `allow_control` and global `yamtunnel.toml allow_control=1` are set.
- **Refused by default:** `/exec` (and attach/kill/prune/resize/archive), image pull
  (`/images/create`, `/images/.../pull`), `/containers/create` (so `Privileged` and
  `Binds` host-config payloads can never be sent), `/build`, `/commit`, network or
  volume mutations, `PUT`/`DELETE`/`PATCH`, unknown query keys, and path traversal
  (`..`, `%2e`, `%2f`, `%5c`, `//`, backslashes, CRLF).
- Denials never open the socket and audit `CONNECTOR_DENY`.

## 7. Host onboarding wizard

Admin can add Docker Engine hosts via CLI or `/admin/docker` (and `/admin/remote-access`):

1. Enter name, endpoint (`https://<ip>:2376` with 64-hex leaf SHA-256 pin,
   `tcp://10.99.100.x:2375` over WireGuard, opt-in host gateway `tcp://10.0.2.2:2375`,
   or local Unix socket `/var/run/docker.sock`), and optional `allow_control`.
2. `yamtunnel` **tests the connection** (`GET /_ping` + `GET /version`). A failed
   test refuses to save the host (`connection_test_failed`).
3. Host records are serialized to JSON and encrypted with **AES-256-GCM** under a
   32-byte random master key stored at `/etc/yamos/tunnel/master.key` (`0600`,
   AAD `yamtunnel-hosts-v1`) and written to `/etc/yamos/tunnel/hosts.enc` (`0600`,
   envelope `v1:<nonce_hex>:<ct||tag_hex>`).
4. Status and host-list APIs return redacted records only (`"secret":"***"`).

## 9. Network hardening & kill-switch (`p5-7`)

When tunnel is enabled, tracked YamFilter rules (removed by rule ID on disable —
never `yfw flush` over admin rules) enforce:

- **Metadata / link-local block:** DROP outbound and forwarded traffic to
  `169.254.169.254/32` and `169.254.0.0/16` (defense in depth on top of connector
  SSRF checks).
- **DNS inside tunnel:** outbound UDP port 53 is allowed only to `dns_server`
  (default `10.99.100.1`); other outbound UDP/53 destinations are dropped.
- **No NAT hairpin:** forwarded traffic from the `wg` subnet back into the `wg`
  subnet is dropped. The gateway never installs masquerade rules.
- **Kill-switch (`killswitch on`):** allows only WG endpoint UDP traffic
  (`wg_endpoint` IP:port) and loopback egress; drops all other outbound traffic.

`yamtunnel hardening-check` reports live `YFW_CTL_TEST_PKT` verdicts for metadata
egress and DNS blocking.

## 10. Revoking a device

- Console/CLI: `yamtunnel peer-revoke <device>` removes the peer from `wg0`
  (`YAM_NET_CTL_WG_DEL_PEER`), deletes its route, and marks it `revoked=true` in
  `peers.json`. State moves to `revoked` and `TUNNEL_PEER_REVOKE` is audited.
- Admin UI: `/admin` Apps → YamTunnel card, or `POST /api/admin/tunnel/revoke`
  (`{"name":"<device>"}`, admin session + CSRF + Origin required).
- Gateway peer revocation over the tunnel: `POST /api/tunnel/revoke`.

## 11. Recovery if misconfigured — console always works

Even if the tunnel, gateway or kill-switch is misconfigured, the serial console,
local kernel shell and physical-NIC `/admin` remain reachable (tunnel rules never
masquerade the physical NIC, and console recovery removes only YamTunnel rules):

```sh
# On the local serial console (no network required):
yamtunnel recover
```

`yamtunnel recover` stops the gateway loop (`stop` file + closes listener on exit),
brings `wg0` down (`YAM_NET_CTL_WG_DISABLE`), deletes tracked YamFilter rules by
rule ID, sets `enabled=0` and `killswitch=0` in `/etc/yamos/yamtunnel.toml`, resets
the state machine to `disabled` (`reason=console_recovery`) and audits
`TUNNEL_RECOVER`. Run `yamtunnel status` to verify `enabled:0` and
`state:"disabled"`.

## 12. Verification

`make verify-tunnel` (`scripts/probes/security/tunnel_probe.py`) and `make verify-docker`
(`scripts/probes/platform/docker_yampods_probe.py`) run:

- Host static wiring and default-off checks.
- Native unit tests of `docker_policy.c` compiled with `-Werror`.
- Full QEMU boot against host-side HTTP and pinned-TLS Docker Engine mocks
  reached over `10.0.2.2` (testing chunked transfer, 8-byte raw-stream log demux,
  `?stream=false` stats, safe policy blocks, TLS pin refusal, and Local YamPods).

It proves `wg-loopback` handshake, outbound-only `wg0`, no physical-NIC listener,
enrollment single-use/expiry/device binding, host onboarding encryption (`0600`)
and masked secrets, Docker allowlist/security blocks, TLS pin refusal, unauth/replay/
CSRF/Origin/SSRF/traversal/oversized-header/slowloris/rate-limit refusals, audit
events without leaked secrets, device revocation, and `yamtunnel recover`.


## 13. Dashboard pages — Remote Access & Docker

The `/admin` dashboard exposes two thin, audited views over YamTunnel
(all pages are SPA routes served by httpd; every API call below needs an
admin session and every `POST` needs the session CSRF header):

- **Remote Access** (`/admin/remote-access`, nav **Remote Access**):
  - Tunnel state, mode, gateway bind, kill-switch, peer count and
    enable/disable/init/kill-switch/console-recovery controls
    (`/api/admin/tunnel/{status,enable,disable,init,killswitch_on,killswitch_off,recover}`).
  - Peer table (`GET /api/admin/tunnel/peers` → `yamtunnel peers`): device name,
    AllowedIP, short public key, handshake state (`established` / `handshaking`
    / `idle` / `revoked`) and `last_handshake_age_s` from the kernel peer table
    (`YAM_NET_CTL_WG_PEER_STATUS` `out2`), plus per-device **Revoke**.
  - One-time enrollment token + inline QR SVG (`POST /api/admin/tunnel/enroll`):
    the response includes `result.token` (32 hex, shown once), `enroll_uri`
    (`yamtunnel://enroll/<token>`) and `qr_svg` generated in-kernel by
    `qr_encode` (byte mode, ECC-L, ≤ 78 bytes). The token is never written to
    audit or status responses; only `SHA-256(token)` is stored in `enroll.db`.
  - Connector cards (`GET/POST /api/admin/tunnel/hosts`,
    `POST /api/admin/tunnel/hosts/test`): endpoint, views, opt-in badges,
    masked `secret: "***"`, **Test connection**.
  - Audit feed: filtered `TUNNEL_*`, `CONNECTOR_*`, `ADMIN_TUNNEL_*`,
    `ADMIN_REAUTH_*`, `ADMIN_CONTAINER_ACTION` lines from `/api/admin/audit`.
- **Docker** (`/admin/docker`, nav **Docker**): inline Docker host management
  (Add/Test/Toggle-Control/Remove), Engine summary (`/info` + `/version`),
  containers table (logs tail with 8-byte raw-stream demux, `?stream=false` stats,
  masked inspect, opt-in start/stop/restart/pause/unpause/remove, policy-checked
  deploy modal, 1-click YamWeb link), images table (list + pull), and Local
  YamPods Create/Run/Logs/Exec/Remove UI. All mutating actions require explicit
  **re-authentication** (`password`, plus TOTP when enrolled) and hard C JSON
  safety checks reject `Privileged`, `Binds`, `Mounts`, `Devices`, `CapAdd`,
  `SecurityOpt`, and host namespaces.
- **Design system**: shared `--ds-*` tokens (mirrored in
  `assets/branding/tokens.css`) and `.ds-card`, `.ds-table`, `.ds-form`,
  `.ds-grid` classes; responsive down to tablet (`max-width:1023px` collapses
  two-column grids); no external CDN scripts/styles (fully self-contained page).
