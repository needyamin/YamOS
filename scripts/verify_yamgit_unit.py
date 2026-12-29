#!/usr/bin/env python3
"""Host C11 unit & real upstream Git/SSHv2 interop suite for native YamGit & YamSSH.

Compiles tests/host/test_yamgit_yamssh.c with gcc -std=c11 -Wall -Wextra -Werror
against the exact same C11 sources linked into YamOS libyam_pal.a, and verifies:
  1. Zlib RFC 1950/1951 roundtrip + Python zlib interop + corrupt Adler-32 rejection.
  2. Real Git ODB/tree/commit/index v2 parity verified by host `git fsck --full`, `git status`, `git log`.
  3. Real `git gc --aggressive` delta-packed packfile (OFS_DELTA/REF_DELTA) unpack parity.
  4. Path-traversal attack rejection (`../escape.txt`, `.git/config`).
  5. OpenSSH `openssh-key-v1` Ed25519 keygen parsed by Python `cryptography`.
  6. Live loopback SSHv2 server (RFC 4253/4252/4254 + chacha20-poly1305@openssh.com)
     backed by real `/usr/bin/git-upload-pack` & `/usr/bin/git-receive-pack`:
     - strict reject unknown host key
     - accept-new TOFU + Ed25519 pubkey auth + command exec
     - MITM host-key mismatch hard reject
     - git clone (delta-packed) -> edit -> add -> commit -> push -> git fsck -> host commit -> git pull
  7. Live loopback TLS 1.3 HTTPS smart-Git server with test CA verification:
     - untrusted cert rejected (fail-closed)
     - trusted CA clone -> commit -> push -> host git fsck
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import http.server
import os
import shutil
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import zlib
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.x509.oid import NameOID
import ipaddress

REPO = Path(__file__).resolve().parent.parent


# ============================================================================
# Minimal RFC 4253/4252/4254 SSHv2 Server (curve25519-sha256, ssh-ed25519,
# chacha20-poly1305@openssh.com + aes256-gcm@openssh.com)
# ============================================================================
def _s_str(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def _s_mpint(mag: bytes) -> bytes:
    mag = mag.lstrip(b"\x00")
    if not mag:
        return struct.pack(">I", 0)
    if mag[0] & 0x80:
        mag = b"\x00" + mag
    return struct.pack(">I", len(mag)) + mag


def _r_str(buf: bytes, off: int) -> tuple[bytes, int]:
    (n,) = struct.unpack(">I", buf[off:off + 4])
    return buf[off + 4:off + 4 + n], off + 4 + n


def _kdf(k_mp: bytes, h: bytes, letter: bytes, sid: bytes, need: int) -> bytes:
    out = hashlib.sha256(k_mp + h + letter + sid).digest()
    while len(out) < need:
        out += hashlib.sha256(k_mp + h + out).digest()
    return out[:need]


def _poly1305_mac(key32: bytes, msg: bytes) -> bytes:
    # RFC 8439 Poly1305 in pure Python (for test server only)
    r = int.from_bytes(key32[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key32[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        block = msg[i:i + 16]
        n = int.from_bytes(block + b"\x01", "little")
        acc = ((acc + n) * r) % p
    return ((acc + s) % (1 << 128)).to_bytes(16, "little")


def _chacha_xor(key32: bytes, nonce12: bytes, ctr: int, data: bytes) -> bytes:
    full_nonce = struct.pack("<I", ctr) + nonce12
    c = Cipher(algorithms.ChaCha20(key32, full_nonce), mode=None).encryptor()
    return c.update(data)


class MiniSSHGitServer:
    def __init__(self, host_key: ed25519.Ed25519PrivateKey,
                 authorized_pubs: set[bytes],
                 repo_map: dict[str, Path],
                 cipher_offer: str = "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
                 sftp_root: Path | None = None):
        self.host_key = host_key
        self.authorized_pubs = authorized_pubs
        self.repo_map = repo_map
        self.cipher_offer = cipher_offer
        self.sftp_root = sftp_root
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._stop = True
        try:
            self.sock.close()
        except OSError:
            pass

    def _serve(self) -> None:
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                break
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def _handle_conn(self, conn: socket.socket) -> None:
        state = {
            "enc": False, "c2s": "none", "s2c": "none",
            "tx_seq": 0, "rx_seq": 0,
            "k_tx": b"", "k_rx": b"", "iv_tx": b"", "iv_rx": b"",
            "g_tx": 0, "g_rx": 0,
        }

        def recvall(n: int) -> bytes:
            out = bytearray()
            while len(out) < n:
                chunk = conn.recv(n - len(out))
                if not chunk:
                    raise EOFError()
                out.extend(chunk)
            return bytes(out)

        def send_pkt(payload: bytes) -> None:
            seq = state["tx_seq"]
            state["tx_seq"] = (seq + 1) & 0xFFFFFFFF
            c = state["s2c"] if state["enc"] else "none"
            block = 16 if c == "aes256-gcm@openssh.com" else 8
            rem = ((5 + len(payload)) % block) if c == "none" else ((1 + len(payload)) % block)
            pad_len = block - rem
            if pad_len < 4:
                pad_len += block
            body = bytes([pad_len]) + payload + os.urandom(pad_len)
            len4 = struct.pack(">I", len(body))
            if c == "none":
                conn.sendall(len4 + body)
            elif c == "chacha20-poly1305@openssh.com":
                nonce = b"\x00\x00\x00\x00" + struct.pack(">Q", seq)
                k_main, k_len = state["k_tx"][:32], state["k_tx"][32:64]
                el = _chacha_xor(k_len, nonce, 0, len4)
                pk = _chacha_xor(k_main, nonce, 0, b"\x00" * 32)
                eb = _chacha_xor(k_main, nonce, 1, body)
                tag = _poly1305_mac(pk, el + eb)
                conn.sendall(el + eb + tag)
            else:
                iv = state["iv_tx"][:4] + struct.pack(">Q", state["g_tx"])
                state["g_tx"] += 1
                ct_tag = AESGCM(state["k_tx"][:32]).encrypt(iv, body, len4)
                conn.sendall(len4 + ct_tag)

        def recv_pkt() -> bytes:
            seq = state["rx_seq"]
            state["rx_seq"] = (seq + 1) & 0xFFFFFFFF
            c = state["c2s"] if state["enc"] else "none"
            wl = recvall(4)
            if c == "none":
                (plen,) = struct.unpack(">I", wl)
                body = recvall(plen)
            elif c == "chacha20-poly1305@openssh.com":
                nonce = b"\x00\x00\x00\x00" + struct.pack(">Q", seq)
                k_main, k_len = state["k_rx"][:32], state["k_rx"][32:64]
                (plen,) = struct.unpack(">I", _chacha_xor(k_len, nonce, 0, wl))
                eb = recvall(plen)
                tag = recvall(16)
                pk = _chacha_xor(k_main, nonce, 0, b"\x00" * 32)
                assert _poly1305_mac(pk, wl + eb) == tag
                body = _chacha_xor(k_main, nonce, 1, eb)
            else:
                (plen,) = struct.unpack(">I", wl)
                ct_tag = recvall(plen + 16)
                iv = state["iv_rx"][:4] + struct.pack(">Q", state["g_rx"])
                state["g_rx"] += 1
                body = AESGCM(state["k_rx"][:32]).decrypt(iv, ct_tag, wl)
            pad_len = body[0]
            return body[1:len(body) - pad_len]

        try:
            srv_banner = b"SSH-2.0-YamTestSSHD_1.0"
            cli_banner_raw = b""
            while not cli_banner_raw.endswith(b"\n"):
                ch = conn.recv(1)
                if not ch:
                    return
                cli_banner_raw += ch
            cli_banner = cli_banner_raw.rstrip(b"\r\n")
            conn.sendall(srv_banner + b"\r\n")

            ci = recv_pkt()
            assert ci[0] == 20
            off = 17
            c_kex, off = _r_str(ci, off)
            c_hk, off = _r_str(ci, off)
            c_c2s, off = _r_str(ci, off)
            c_s2c, off = _r_str(ci, off)
            chosen_cipher = "chacha20-poly1305@openssh.com"
            for cand in self.cipher_offer.split(","):
                if cand.encode() in c_c2s.split(b","):
                    chosen_cipher = cand
                    break

            si = (
                bytes([20]) + os.urandom(16)
                + _s_str(b"curve25519-sha256")
                + _s_str(b"ssh-ed25519")
                + _s_str(chosen_cipher.encode())
                + _s_str(chosen_cipher.encode())
                + _s_str(b"hmac-sha2-256")
                + _s_str(b"hmac-sha2-256")
                + _s_str(b"none")
                + _s_str(b"none")
                + _s_str(b"") + _s_str(b"") + b"\x00" + struct.pack(">I", 0)
            )
            send_pkt(si)

            ei = recv_pkt()
            assert ei[0] == 30
            q_c, _ = _r_str(ei, 1)
            eph = x25519.X25519PrivateKey.generate()
            q_s = eph.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            shared = eph.exchange(x25519.X25519PublicKey.from_public_bytes(q_c))
            k_mp = _s_mpint(shared)

            host_pub_raw = self.host_key.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            ks = _s_str(b"ssh-ed25519") + _s_str(host_pub_raw)
            h = hashlib.sha256(
                _s_str(cli_banner) + _s_str(srv_banner) + _s_str(ci) + _s_str(si)
                + _s_str(ks) + _s_str(q_c) + _s_str(q_s) + k_mp
            ).digest()
            sig_blob = _s_str(b"ssh-ed25519") + _s_str(self.host_key.sign(h))
            send_pkt(bytes([31]) + _s_str(ks) + _s_str(q_s) + _s_str(sig_blob))

            nk = recv_pkt()
            assert nk[0] == 21
            send_pkt(bytes([21]))

            sid = h
            state["c2s"] = chosen_cipher
            state["s2c"] = chosen_cipher
            klen = 64 if chosen_cipher == "chacha20-poly1305@openssh.com" else 32
            state["iv_rx"] = _kdf(k_mp, h, b"A", sid, 12)
            state["iv_tx"] = _kdf(k_mp, h, b"B", sid, 12)
            state["k_rx"] = _kdf(k_mp, h, b"C", sid, klen)
            state["k_tx"] = _kdf(k_mp, h, b"D", sid, klen)
            state["g_rx"] = struct.unpack(">Q", state["iv_rx"][4:12])[0]
            state["g_tx"] = struct.unpack(">Q", state["iv_tx"][4:12])[0]
            state["enc"] = True

            # Service request ssh-userauth
            sr = recv_pkt()
            assert sr[0] == 5
            send_pkt(bytes([6]) + _s_str(b"ssh-userauth"))

            # Userauth (publickey ssh-ed25519)
            ua = recv_pkt()
            assert ua[0] == 50
            off = 1
            user, off = _r_str(ua, off)
            svc, off = _r_str(ua, off)
            meth, off = _r_str(ua, off)
            if meth != b"publickey":
                send_pkt(bytes([51]) + _s_str(b"publickey") + b"\x00")
                return
            has_sig = ua[off]; off += 1
            alg, off = _r_str(ua, off)
            pub_blob, off = _r_str(ua, off)
            if not has_sig:
                send_pkt(bytes([60]) + _s_str(alg) + _s_str(pub_blob))
                return
            sig_b, off = _r_str(ua, off)
            _, pk_off = _r_str(pub_blob, 0)
            pk_raw, _ = _r_str(pub_blob, pk_off)
            if pk_raw not in self.authorized_pubs:
                send_pkt(bytes([51]) + _s_str(b"publickey") + b"\x00")
                return
            _, sr_off = _r_str(sig_b, 0)
            sig_raw, _ = _r_str(sig_b, sr_off)
            signed_payload = (
                _s_str(sid) + bytes([50]) + _s_str(user) + _s_str(svc)
                + _s_str(b"publickey") + b"\x01" + _s_str(alg) + _s_str(pub_blob)
            )
            ed25519.Ed25519PublicKey.from_public_bytes(pk_raw).verify(sig_raw, signed_payload)
            send_pkt(bytes([52]))

            # Channel open
            co = recv_pkt()
            assert co[0] == 90
            off = 1
            _, off = _r_str(co, off)
            rem_chan, rem_win, rem_pkt = struct.unpack(">III", co[off:off + 12])
            send_pkt(bytes([91]) + struct.pack(">IIII", rem_chan, 0, 2 * 1024 * 1024, 32768))

            # Exec request
            cr = recv_pkt()
            assert cr[0] == 98
            off = 1
            _, off = _r_str(struct.pack(">I", 0), 0)
            off = 5
            rtype, off = _r_str(cr, off)
            want_reply = cr[off]; off += 1
            cmd_b, _ = _r_str(cr, off)
            cmd = cmd_b.decode("utf-8", "replace")
            if want_reply:
                send_pkt(bytes([99]) + struct.pack(">I", rem_chan))

            if rtype == b"subsystem" and cmd == "sftp" and self.sftp_root is not None:
                self._serve_sftp_v3(recv_pkt, send_pkt, rem_chan)
                return

            if (cmd.startswith("scp -f ") or cmd.startswith("scp -t ")) and self.sftp_root is not None:
                self._serve_scp(cmd, recv_pkt, send_pkt, rem_chan)
                return

            if cmd.startswith("git-upload-pack ") or cmd.startswith("git-receive-pack "):
                tool, rpath = cmd.split(" ", 1)
                rpath = rpath.strip().strip("'")
                bare = self.repo_map.get(rpath) or self.repo_map.get(rpath.lstrip("/"))
                if not bare:
                    send_pkt(bytes([95]) + struct.pack(">II", rem_chan, 1) + _s_str(b"repo not found\n"))
                    send_pkt(bytes([98]) + struct.pack(">I", rem_chan) + _s_str(b"exit-status") + b"\x00" + struct.pack(">I", 128))
                    send_pkt(bytes([97]) + struct.pack(">I", rem_chan))
                    return
                proc = subprocess.Popen(
                    ["/usr/bin/" + tool, str(bare)],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                )
                stop_tx = threading.Event()

                def pump_stdout() -> None:
                    while True:
                        chunk = os.read(proc.stdout.fileno(), 16384)
                        if not chunk:
                            break
                        send_pkt(bytes([94]) + struct.pack(">I", rem_chan) + _s_str(chunk))
                    proc.wait()
                    send_pkt(bytes([96]) + struct.pack(">I", rem_chan))
                    send_pkt(bytes([98]) + struct.pack(">I", rem_chan) + _s_str(b"exit-status") + b"\x00" + struct.pack(">I", proc.returncode))
                    send_pkt(bytes([97]) + struct.pack(">I", rem_chan))
                    stop_tx.set()

                t = threading.Thread(target=pump_stdout, daemon=True)
                t.start()
                while not stop_tx.is_set():
                    try:
                        p = recv_pkt()
                    except Exception:
                        break
                    if p[0] == 94:
                        _, dp_off = 0, 5
                        data, _ = _r_str(p, dp_off)
                        if proc.stdin and not proc.stdin.closed:
                            proc.stdin.write(data)
                            proc.stdin.flush()
                    elif p[0] == 96:
                        if proc.stdin and not proc.stdin.closed:
                            proc.stdin.close()
                    elif p[0] == 97:
                        break
                t.join(timeout=5)
            else:
                out = subprocess.check_output(["bash", "-lc", cmd], stderr=subprocess.STDOUT)
                if out:
                    send_pkt(bytes([94]) + struct.pack(">I", rem_chan) + _s_str(out))
                send_pkt(bytes([96]) + struct.pack(">I", rem_chan))
                send_pkt(bytes([98]) + struct.pack(">I", rem_chan) + _s_str(b"exit-status") + b"\x00" + struct.pack(">I", 0))
                send_pkt(bytes([97]) + struct.pack(">I", rem_chan))
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _sftp_resolve(self, p: str) -> Path:
        assert self.sftp_root is not None
        root = self.sftp_root.resolve()
        rel = p.lstrip("/")
        if rel in ("", "."):
            return root
        target = (root / rel).resolve()
        if target != root and root not in target.parents:
            raise PermissionError("path escape")
        return target

    def _serve_sftp_v3(self, recv_pkt, send_pkt, rem_chan: int) -> None:
        buf = bytearray()
        handles: dict[bytes, dict] = {}
        next_h = 1

        def send_sftp(pkt: bytes) -> None:
            wire = struct.pack(">I", len(pkt)) + pkt
            send_pkt(bytes([94]) + struct.pack(">I", rem_chan) + _s_str(wire))

        def send_status(rid: int, code: int, msg: str = "OK") -> None:
            send_sftp(bytes([101]) + struct.pack(">II", rid, code) + _s_str(msg.encode()) + _s_str(b"en"))

        while True:
            while len(buf) < 4:
                p = recv_pkt()
                if p[0] == 94:
                    d, _ = _r_str(p, 5)
                    buf.extend(d)
                elif p[0] in (96, 97):
                    send_pkt(bytes([97]) + struct.pack(">I", rem_chan))
                    return
            (plen,) = struct.unpack(">I", buf[:4])
            while len(buf) < 4 + plen:
                p = recv_pkt()
                if p[0] == 94:
                    d, _ = _r_str(p, 5)
                    buf.extend(d)
                elif p[0] in (96, 97):
                    send_pkt(bytes([97]) + struct.pack(">I", rem_chan))
                    return
            msg = bytes(buf[4:4 + plen])
            del buf[:4 + plen]
            mtype = msg[0]
            if mtype == 1:  # SSH_FXP_INIT
                send_sftp(bytes([2]) + struct.pack(">I", 3))
                continue
            (rid,) = struct.unpack(">I", msg[1:5])
            off = 5
            try:
                if mtype == 3:  # OPEN
                    path_b, off = _r_str(msg, off)
                    (pflags,) = struct.unpack(">I", msg[off:off + 4]); off += 4
                    tp = self._sftp_resolve(path_b.decode("utf-8", "replace"))
                    flags = 0
                    rd = bool(pflags & 0x01)
                    wr = bool(pflags & 0x02)
                    if rd and wr:
                        flags |= os.O_RDWR
                    elif wr:
                        flags |= os.O_WRONLY
                    else:
                        flags |= os.O_RDONLY
                    if pflags & 0x08:
                        flags |= os.O_CREAT
                    if pflags & 0x10:
                        flags |= os.O_TRUNC
                    if pflags & 0x04:
                        flags |= os.O_APPEND
                    if wr or (pflags & 0x08):
                        tp.parent.mkdir(parents=True, exist_ok=True)
                    fd = os.open(str(tp), flags, 0o644)
                    hb = struct.pack(">I", next_h); next_h += 1
                    handles[hb] = {"kind": "file", "fd": fd}
                    send_sftp(bytes([102]) + struct.pack(">I", rid) + _s_str(hb))
                elif mtype == 4:  # CLOSE
                    hb, _ = _r_str(msg, off)
                    h = handles.pop(hb, None)
                    if h and h["kind"] == "file":
                        os.close(h["fd"])
                    send_status(rid, 0, "OK")
                elif mtype == 5:  # READ
                    hb, off = _r_str(msg, off)
                    f_off, rlen = struct.unpack(">QI", msg[off:off + 12])
                    h = handles.get(hb)
                    if not h:
                        send_status(rid, 4, "bad handle")
                    else:
                        data = os.pread(h["fd"], rlen, f_off)
                        if not data:
                            send_status(rid, 1, "EOF")
                        else:
                            send_sftp(bytes([103]) + struct.pack(">I", rid) + _s_str(data))
                elif mtype == 6:  # WRITE
                    hb, off = _r_str(msg, off)
                    (f_off,) = struct.unpack(">Q", msg[off:off + 8]); off += 8
                    data, _ = _r_str(msg, off)
                    h = handles.get(hb)
                    if not h:
                        send_status(rid, 4, "bad handle")
                    else:
                        os.pwrite(h["fd"], data, f_off)
                        send_status(rid, 0, "OK")
                elif mtype == 11:  # OPENDIR
                    path_b, _ = _r_str(msg, off)
                    tp = self._sftp_resolve(path_b.decode("utf-8", "replace"))
                    entries = sorted(os.listdir(str(tp)))
                    hb = struct.pack(">I", next_h); next_h += 1
                    handles[hb] = {"kind": "dir", "entries": entries, "done": False, "path": tp}
                    send_sftp(bytes([102]) + struct.pack(">I", rid) + _s_str(hb))
                elif mtype == 12:  # READDIR
                    hb, _ = _r_str(msg, off)
                    h = handles.get(hb)
                    if not h or h["done"]:
                        send_status(rid, 1, "EOF")
                    else:
                        h["done"] = True
                        out = bytearray(bytes([104]) + struct.pack(">I", rid) + struct.pack(">I", len(h["entries"])))
                        for name in h["entries"]:
                            nb = name.encode()
                            out.extend(_s_str(nb) + _s_str(nb) + struct.pack(">I", 0))
                        send_sftp(bytes(out))
                elif mtype == 13:  # REMOVE
                    path_b, _ = _r_str(msg, off)
                    tp = self._sftp_resolve(path_b.decode("utf-8", "replace"))
                    os.unlink(str(tp))
                    send_status(rid, 0, "OK")
                elif mtype == 14:  # MKDIR
                    path_b, _ = _r_str(msg, off)
                    tp = self._sftp_resolve(path_b.decode("utf-8", "replace"))
                    os.mkdir(str(tp), 0o755)
                    send_status(rid, 0, "OK")
                elif mtype == 18:  # RENAME
                    old_b, off = _r_str(msg, off)
                    new_b, _ = _r_str(msg, off)
                    os.replace(str(self._sftp_resolve(old_b.decode("utf-8", "replace"))),
                               str(self._sftp_resolve(new_b.decode("utf-8", "replace"))))
                    send_status(rid, 0, "OK")
                else:
                    send_status(rid, 8, "unsupported")
            except FileNotFoundError:
                send_status(rid, 2, "no such file")
            except Exception as ex:
                send_status(rid, 4, str(ex))

    def _serve_scp(self, cmd: str, recv_pkt, send_pkt, rem_chan: int) -> None:
        parts = cmd.split(" ", 2)
        mode = parts[1]
        rpath = parts[2].strip().strip("'")
        rx_buf = bytearray()

        def c_read(n: int) -> bytes:
            while len(rx_buf) < n:
                p = recv_pkt()
                if p[0] == 94:
                    d, _ = _r_str(p, 5)
                    rx_buf.extend(d)
                elif p[0] in (96, 97):
                    return b""
            out = bytes(rx_buf[:n])
            del rx_buf[:n]
            return out

        def c_readline() -> bytes:
            out = bytearray()
            while True:
                b = c_read(1)
                if not b:
                    break
                out.extend(b)
                if b == b"\n":
                    break
            return bytes(out)

        def c_write(data: bytes) -> None:
            send_pkt(bytes([94]) + struct.pack(">I", rem_chan) + _s_str(data))

        tp = self._sftp_resolve(rpath)
        rc = 0
        if mode == "-t":
            c_write(b"\x00")
            hdr = c_readline().decode("utf-8", "replace").strip()
            if hdr.startswith("C"):
                _, sz_s, fname = hdr.split(" ", 2)
                sz = int(sz_s)
                c_write(b"\x00")
                data = c_read(sz)
                _ = c_read(1)
                if tp.is_dir():
                    tp = tp / Path(fname).name
                tp.parent.mkdir(parents=True, exist_ok=True)
                tp.write_bytes(data)
                c_write(b"\x00")
            else:
                rc = 1
        elif mode == "-f":
            _ = c_read(1)
            if not tp.is_file():
                c_write(b"\x01file not found\n")
                rc = 1
            else:
                data = tp.read_bytes()
                hdr = f"C0644 {len(data)} {tp.name}\n".encode()
                c_write(hdr)
                _ = c_read(1)
                c_write(data + b"\x00")
                _ = c_read(1)
        send_pkt(bytes([96]) + struct.pack(">I", rem_chan))
        send_pkt(bytes([98]) + struct.pack(">I", rem_chan) + _s_str(b"exit-status") + b"\x00" + struct.pack(">I", rc))
        send_pkt(bytes([97]) + struct.pack(">I", rem_chan))
        try:
            while True:
                p = recv_pkt()
                if p[0] == 97:
                    break
        except Exception:
            pass


def make_test_tls_cert(tmp: Path) -> tuple[Path, Path, Path]:
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "YamGit-Test-CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    srv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    srv_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(srv_name).issuer_name(ca_name)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([
            x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
            x509.DNSName("localhost"),
        ]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    ca_p = tmp / "ca.pem"
    cert_p = tmp / "srv.pem"
    key_p = tmp / "srv.key"
    ca_p.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    cert_p.write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))
    key_p.write_bytes(srv_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ))
    return ca_p, cert_p, key_p


def start_https_git_server(bare: Path, cert_p: Path, key_p: Path, expected_auth: str):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def _check_auth(self) -> bool:
            auth = self.headers.get("Authorization", "")
            want = "Basic " + base64.b64encode(expected_auth.encode()).decode()
            if auth != want:
                self.send_response(401)
                self.end_headers()
                return False
            return True

        def do_GET(self):
            if not self._check_auth():
                return
            if "service=git-upload-pack" in self.path:
                svc = "upload-pack"
            elif "service=git-receive-pack" in self.path:
                svc = "receive-pack"
            else:
                self.send_response(404); self.end_headers(); return
            adv = subprocess.check_output(["git", svc, "--stateless-rpc", "--advertise-refs", str(bare)])
            line = f"# service=git-{svc}\n".encode()
            body = f"{len(line)+4:04x}".encode() + line + b"0000" + adv
            self.send_response(200)
            self.send_header("Content-Type", f"application/x-git-{svc}-advertisement")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            if not self._check_auth():
                return
            if self.path.endswith("/git-upload-pack"):
                svc = "upload-pack"
            elif self.path.endswith("/git-receive-pack"):
                svc = "receive-pack"
            else:
                self.send_response(404); self.end_headers(); return
            cl = int(self.headers.get("Content-Length", "0"))
            req = self.rfile.read(cl)
            res = subprocess.run(["git", svc, "--stateless-rpc", str(bare)],
                                 input=req, stdout=subprocess.PIPE, check=True)
            self.send_response(200)
            self.send_header("Content-Type", f"application/x-git-{svc}-result")
            self.send_header("Content-Length", str(len(res.stdout)))
            self.end_headers()
            self.wfile.write(res.stdout)

    httpd = socketserver.TCPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert_p), str(key_p))
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, port


def run(cmd: list[str], cwd: Path | None = None, env: dict | None = None, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, env=env, text=True, capture_output=True, check=check)


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="yamgit_unit_") as td:
        tmp = Path(td)
        bin_path = tmp / "test_yamgit_yamssh"
        srcs = [
            "tests/host/test_yamgit_yamssh.c",
            "src/os/lib/yamgit/yam_zlib.c",
            "src/os/lib/yamgit/yam_git_obj.c",
            "src/os/lib/yamgit/yam_git_pack.c",
            "src/os/lib/yamgit/yam_git_index.c",
            "src/os/lib/yamgit/yam_git_proto.c",
            "src/os/lib/yamgit/yam_git_cmd.c",
            "src/os/lib/yamutils/yam_utils.c",
            "src/os/lib/yamssh/ssh_client.c",
            "src/crypto/ed25519.c",
        ]
        compile_cmd = [
            "gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-D_POSIX_C_SOURCE=200809L", "-DYAM_HOST_TEST",
            "-Isrc", "-Isrc/include", "-Ithird_party/mbedtls/include",
            *srcs,
            "third_party/mbedtls/library/libmbedtls.a",
            "third_party/mbedtls/library/libmbedx509.a",
            "third_party/mbedtls/library/libmbedcrypto.a",
            "-o", str(bin_path),
        ]
        r = run(compile_cmd, cwd=REPO, check=False)
        if r.returncode != 0:
            print(r.stdout + r.stderr, file=sys.stderr)
            return 1
        print("[PASS] compiled host C11 test harness (-Wall -Wextra -Werror)")

        # 1. Core unit tests (zlib + path safety)
        print(run([str(bin_path), "unit"]).stdout, end="")

        # 2. Python zlib interop
        raw_p = tmp / "sample.bin"
        pyz_p = tmp / "py.z"
        c_out_p = tmp / "c.out"
        cz_p = tmp / "c.z"
        payload = (b"YamOS native Git zlib interop test!\n" * 200) + bytes(range(256))
        raw_p.write_bytes(payload)
        pyz_p.write_bytes(zlib.compress(payload, level=9))
        run([str(bin_path), "inflate", str(pyz_p), str(c_out_p)])
        assert c_out_p.read_bytes() == payload
        run([str(bin_path), "deflate", str(raw_p), str(cz_p)])
        assert zlib.decompress(cz_p.read_bytes()) == payload
        print("[PASS] Python zlib <-> yam_zlib bidirectional interop")

        # 3. Local YamGit repo verified by real host `git fsck --full`
        local_repo = tmp / "local"
        run([str(bin_path), "git", str(tmp), "init", str(local_repo)])
        (local_repo / "foo-bar.txt").write_text("alpha\n")
        (local_repo / "foo").mkdir()
        (local_repo / "foo" / "baz.txt").write_text("beta\n")
        run([str(bin_path), "git", str(local_repo), "config", "user.name", "YamOS Tester"])
        run([str(bin_path), "git", str(local_repo), "config", "user.email", "test@yamos.local"])
        run([str(bin_path), "git", str(local_repo), "add", "."])
        run([str(bin_path), "git", str(local_repo), "commit", "-m", "initial native commit"])
        (local_repo / "foo" / "baz.txt").write_text("beta v2\n")
        run([str(bin_path), "git", str(local_repo), "add", "foo/baz.txt"])
        run([str(bin_path), "git", str(local_repo), "commit", "-m", "second commit"])
        fsck = run(["git", "fsck", "--full"], cwd=local_repo)
        assert fsck.returncode == 0
        st = run(["git", "status", "--porcelain"], cwd=local_repo)
        assert st.stdout.strip() == "", f"expected clean status, got: {st.stdout!r}"
        lg = run(["git", "log", "--oneline"], cwd=local_repo)
        assert "second commit" in lg.stdout and "initial native commit" in lg.stdout
        print("[PASS] YamGit local repo passes real git fsck --full, status, log")

        # 4. Path traversal tree checkout block
        run([str(bin_path), "malicious-tree", str(local_repo / ".git")])
        assert not Path("/tmp/yam-never-write/escape.txt").exists()

        # 5. Real delta-packed bare repo (`git gc --aggressive`)
        seed = tmp / "seed"
        bare = tmp / "demo.git"
        run(["git", "init", "--initial-branch=main", str(seed)])
        run(["git", "config", "user.name", "Upstream"], cwd=seed)
        run(["git", "config", "user.email", "up@example.com"], cwd=seed)
        base_txt = "\n".join(f"line {i}: YamOS native git delta pack test" for i in range(400)) + "\n"
        (seed / "big.txt").write_text(base_txt)
        (seed / "README.md").write_text("# Demo\n")
        run(["git", "add", "."], cwd=seed)
        run(["git", "commit", "-m", "v1"], cwd=seed)
        (seed / "big.txt").write_text(base_txt + "delta line A\n")
        run(["git", "commit", "-am", "v2"], cwd=seed)
        (seed / "big.txt").write_text(base_txt + "delta line A\ndelta line B\n")
        run(["git", "commit", "-am", "v3"], cwd=seed)
        run(["git", "clone", "--bare", str(seed), str(bare)])
        run(["git", "gc", "--aggressive", "--prune=now"], cwd=bare)
        packs = list((bare / "objects" / "pack").glob("*.pack"))
        assert packs, "expected packfile"
        unpack_gd = tmp / "unpack_test" / ".git"
        (unpack_gd / "objects").mkdir(parents=True)
        run([str(bin_path), "unpack", str(unpack_gd), str(packs[0])])
        objs = run(["git", "rev-list", "--objects", "--all"], cwd=bare).stdout.splitlines()
        for line in objs:
            oid = line.split()[0]
            assert (unpack_gd / "objects" / oid[:2] / oid[2:]).exists(), f"missing {oid}"
        print(f"[PASS] unpacked delta packfile ({len(objs)} objects verified)")

        # 6. OpenSSH Ed25519 keygen parity with Python cryptography
        key_p = tmp / "id_ed25519"
        publine = run([str(bin_path), "keygen", str(key_p), "tester@yamos"]).stdout.strip()
        loaded = serialization.load_ssh_private_key(key_p.read_bytes(), password=None)
        pub_raw = loaded.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        assert publine.startswith("ssh-ed25519 ")
        assert publine == (tmp / "id_ed25519.pub").read_text().strip()
        print("[PASS] openssh-key-v1 Ed25519 keygen verified by cryptography")

        # 7. Live loopback SSHv2 (ChaCha20-Poly1305) + Git clone/commit/push/pull
        host_key = ed25519.Ed25519PrivateKey.generate()
        srv = MiniSSHGitServer(host_key, {pub_raw}, {"/demo.git": bare, "demo.git": bare})
        kh_p = tmp / "known_hosts"
        try:
            # Strict must reject unknown host key
            r_unk = run([str(bin_path), "ssh-exec", "127.0.0.1", str(srv.port), "git",
                         str(key_p), str(kh_p), "0", "echo SHOULD_FAIL"], check=False)
            assert r_unk.returncode != 0, "strict mode must reject unknown host key"
            print("[PASS] SSH strict mode rejected unknown host key")

            # accept-new TOFU + exec
            r_ok = run([str(bin_path), "ssh-exec", "127.0.0.1", str(srv.port), "git",
                        str(key_p), str(kh_p), "1", "echo YAMSSH_OK"])
            assert "YAMSSH_OK" in r_ok.stdout
            print("[PASS] SSH accept-new + Ed25519 auth + exec (chacha20-poly1305)")

            # Git clone over SSH
            env = os.environ.copy()
            env["YAM_TEST_KEY"] = str(key_p)
            env["YAM_TEST_KH"] = str(kh_p)
            env["YAM_TEST_HK"] = "0"
            cloned = tmp / "cloned_ssh"
            run([str(bin_path), "git", str(tmp), "clone",
                 f"ssh://git@127.0.0.1:{srv.port}/demo.git", str(cloned)], env=env)
            assert (cloned / "README.md").read_text() == "# Demo\n"
            assert "delta line B" in (cloned / "big.txt").read_text()
            run([str(bin_path), "git", str(cloned), "config", "user.name", "YamOS"], env=env)
            run([str(bin_path), "git", str(cloned), "config", "user.email", "yamos@local"], env=env)
            (cloned / "from_yamos.txt").write_text("native ssh push!\n")
            run([str(bin_path), "git", str(cloned), "add", "from_yamos.txt"], env=env)
            run([str(bin_path), "git", str(cloned), "commit", "-m", "yamos ssh push"], env=env)
            rp = run([str(bin_path), "git", str(cloned), "push", "origin", "main"], env=env, check=False)
            assert rp.returncode == 0, f"ssh push failed: out={rp.stdout!r} err={rp.stderr!r}"
            run(["git", "fsck", "--full"], cwd=bare)
            blog = run(["git", "log", "-1", "--oneline", "main"], cwd=bare).stdout
            assert "yamos ssh push" in blog
            print("[PASS] YamGit SSH clone -> commit -> push verified by host git fsck")

            # Host pushes new commit -> YamGit pull fast-forward
            host_wt = tmp / "host_wt"
            run(["git", "clone", str(bare), str(host_wt)])
            run(["git", "config", "user.name", "Host"], cwd=host_wt)
            run(["git", "config", "user.email", "host@local"], cwd=host_wt)
            (host_wt / "from_host.txt").write_text("upstream pull ok\n")
            run(["git", "add", "from_host.txt"], cwd=host_wt)
            run(["git", "commit", "-m", "host update"], cwd=host_wt)
            run(["git", "push", "origin", "main"], cwd=host_wt)
            run([str(bin_path), "git", str(cloned), "pull", "origin", "main"], env=env)
            assert (cloned / "from_host.txt").read_text() == "upstream pull ok\n"
            print("[PASS] YamGit SSH pull fast-forward verified")
        finally:
            srv.close()

        # 8. MITM host-key mismatch must ALWAYS abort (even with accept-new!)
        mitm_key = ed25519.Ed25519PrivateKey.generate()
        mitm = MiniSSHGitServer(mitm_key, {pub_raw}, {"/demo.git": bare},
                                cipher_offer="aes256-gcm@openssh.com")
        try:
            r_mitm = run([str(bin_path), "ssh-exec", "127.0.0.1", str(srv.port), "git",
                          str(key_p), str(kh_p), "1", "echo FAIL"], check=False)
            # Also connect directly to mitm port with pre-seeded wrong key for that port
            run([str(bin_path), "ssh-exec", "127.0.0.1", str(mitm.port), "git",
                 str(key_p), str(tmp / "kh_mitm"), "1", "echo AES_GCM_OK"])
            # Overwrite kh_mitm with wrong key -> must reject MITM
            wrong_pub = base64.b64encode(
                _s_str(b"ssh-ed25519") + _s_str(host_key.public_key().public_bytes(
                    serialization.Encoding.Raw, serialization.PublicFormat.Raw))
            ).decode()
            (tmp / "kh_mitm").write_text(f"[127.0.0.1]:{mitm.port} ssh-ed25519 {wrong_pub}\n")
            r_m2 = run([str(bin_path), "ssh-exec", "127.0.0.1", str(mitm.port), "git",
                        str(key_p), str(tmp / "kh_mitm"), "1", "echo SHOULD_BLOCK"], check=False)
            assert r_m2.returncode != 0 and "IDENTIFICATION HAS CHANGED" in r_m2.stderr
            print("[PASS] SSH AES-256-GCM OK + MITM host-key mismatch hard-rejected")
        finally:
            mitm.close()

        # 9. HTTPS Smart Git with TLS CA verification (fail-closed + clone/commit/push)
        ca_p, cert_p, skey_p = make_test_tls_cert(tmp)
        httpd, hport = start_https_git_server(bare, cert_p, skey_p, "yamos:tok123")
        try:
            env = os.environ.copy()
            env["YAM_TEST_CA"] = "/etc/ssl/certs/ISRG_Root_X1.pem"
            r_bad = run([str(bin_path), "git", str(tmp), "clone",
                         f"https://yamos:tok123@127.0.0.1:{hport}/demo.git", str(tmp / "bad_https")],
                        env=env, check=False)
            assert r_bad.returncode != 0, "untrusted TLS cert must fail closed"
            print("[PASS] HTTPS untrusted cert rejected (fail-closed)")

            env["YAM_TEST_CA"] = str(ca_p)
            hclone = tmp / "cloned_https"
            run([str(bin_path), "git", str(tmp), "clone",
                 f"https://yamos:tok123@127.0.0.1:{hport}/demo.git", str(hclone)], env=env)
            assert (hclone / "from_host.txt").read_text() == "upstream pull ok\n"
            run([str(bin_path), "git", str(hclone), "config", "user.name", "YamOS HTTPS"], env=env)
            run([str(bin_path), "git", str(hclone), "config", "user.email", "https@yamos.local"], env=env)
            (hclone / "from_https.txt").write_text("native https push!\n")
            run([str(bin_path), "git", str(hclone), "add", "from_https.txt"], env=env)
            run([str(bin_path), "git", str(hclone), "commit", "-m", "yamos https push"], env=env)
            run([str(bin_path), "git", str(hclone), "push", "origin", "main"], env=env)
            run(["git", "fsck", "--full"], cwd=bare)
            blog2 = run(["git", "log", "-1", "--oneline", "main"], cwd=bare).stdout
            assert "yamos https push" in blog2
            print("[PASS] YamGit HTTPS clone -> commit -> push verified by host git fsck")
        finally:
            httpd.shutdown()

    print("[RESULT] ALL native YamGit & outbound YamSSH host unit/interop checks PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
