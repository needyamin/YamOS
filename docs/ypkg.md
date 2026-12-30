# ypkg — Packages

`ypkg` is a real package manager: it fetches a signed index over HTTPS,
downloads a payload, verifies a SHA-256 digest **and** a detached ECDSA P-256
signature against a key compiled into the kernel, then writes the binary into
place.

There is no fake installer path. An unsigned or tampered package cannot install.

## Commands

```bash
ypkg                      # overview + the active index URL
ypkg update               # fetch the index into /var/cache/yamos/ypkg/index
ypkg list                 # indexed packages + install state
ypkg install yamtool      # manifest -> digest -> signature -> /usr/local/bin
ypkg remove yamtool
```

## The manifest

Format `YAMOSYPKG3` (adding Ed25519 `payload_ed25519` verification against the compiled keyring alongside `YAMOSYPKG2` SHA-256 + ECDSA P-256). Version 1 manifests (no signature) are **rejected**, not
upgraded. Example, `packages/yamtool.ypkg`:

```
YAMOSYPKG3
name=yamtool
version=1
payload_url=https://raw.githubusercontent.com/needyamin/YamOS/main/packages/payload/yamtool
payload_sha256=ca195dba412f19c7afcfe51e5921981d10d3b8fa6c25203b55b63134d85a8b24
payload_sig=3046022100eef9dfbe...
payload_ed25519=5f0a...
signer=yamos-dev
```

| Field | Meaning |
| --- | --- |
| `name` | Package name, must match the index entry |
| `version` | Integer version |
| `payload_url` | Must be `https://` — a plaintext URL is refused |
| `payload_sha256` | Hex digest of the payload bytes |
| `payload_sig` | Detached ECDSA P-256 signature over `SHA-256(payload)`, hex DER |
| `signer` | Informational key name |

`payload_url` is checked for the `https://` prefix, so a package cannot be
downgraded to plaintext even if the manifest says so.

## The index

`packages/index.txt`, one line per package, pipe-separated:

```
name|version|manifest_url|install_path
```

`ypkg update` fetches this through the same HTTPS client; `ypkg list` joins it
against what is installed.

## Verification chain

1. Index fetched over TLS 1.3 with peer verification against ISRG Root X1.
2. Manifest fetched, magic checked.
3. Payload fetched over TLS.
4. `SHA-256(payload)` compared to `payload_sha256` — constant-time compare.
5. ECDSA P-256 signature verified with the public key **compiled into the
   kernel**. The key is not on disk, so replacing the disk cannot forge a
   package.

Only after all five does the binary get written and marked executable.

## Building a package

```bash
tools/ypkg/make-package.sh <payload> <name> <version> <payload_url> <outdir>
```

No private signing key is committed to the repository. `make ensure-keys`
(`scripts/signing/ensure_signing_keys.py`) resolves the active key from environment/KMS
(`YAMOS_SIGNING_ECDSA_KEY`, `YAMOS_KMS_DIR`) or generates an ephemeral
development key under `build/keys/dev-signing-key.pem` (gitignored) so the flow
stays reproducible in CI. A release build must inject a KMS-held key whose
private half never leaves the signing host, and the kernel must be rebuilt with
the matching public key.

## Where things land

Installed binaries go to the path named in the index (for `yamtool`,
`/usr/local/bin/yamtool`), which is on the ELF loader's search path. Anything
that is not a shell builtin is resolved there and run in the foreground:

```bash
yamtool
```

Because `/usr/local/bin` is a subtree alias onto the persistent FAT32 volume,
an installed package survives a reboot. That was verified end to end: 28 242
bytes fetched from `raw.githubusercontent.com`, digest matched, signature
verified, binary present and runnable after reboot.

## Files

| File | Role |
| --- | --- |
| `src/os/services/ypkg/ypkg.c` | Manifest parsing, fetch, verify, install |
| `src/os/services/installer/installer.c` | Download/install helpers |
| `packages/index.txt` | Signed index |
| `packages/yamtool.ypkg` | Reference manifest |
| `packages/payload/` | Reference payload |
| `tools/ypkg/make-package.sh` | Package builder and signer |
| `scripts/signing/ensure_signing_keys.py` | Resolves KMS/env keys or materialises ephemeral dev keys under `build/keys/` (gitignored) |
