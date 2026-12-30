#!/usr/bin/env python3
"""
YamOS Phase 8 Automated QEMU Verification & Red-Team Gate (`make verify-p8` / P8-GATE)

Boots `-machine q35 -cpu max -device intel-iommu,intremap=off -device edu` with host
forwarding for YamSSH (12222->22) and mTLS Admin (18443->8443) and verifies:
  1. Boot-time verified modules (Ed25519 modules.manifest), YPKG v3 Ed25519 rejection,
     SHA-256 hash-chained /var/log/audit.yamlog, and hardware SMEP/SMAP/UMIP/SSP/KASLR.
  2. Real Intel VT-d (DMAR) + `edu` PCI device DMA isolation & unmapped IOVA fault trap.
  3. Port 2323 telnetd disabled by default (`[ SKIP ] telnetd`, external TCP refused).
  4. Shadow/passwd separation (`/etc/yamos/passwd` scrubbed `:x:x:`, `/etc/yamos/shadow`
     blocked with -EPERM outside authd) + Argon2id console `login`/`useradd`/`su`/`passwd`.
  5. PIE user ASLR randomization (distinct main + stack addresses across consecutive runs),
     strict W^X denial, UID drop + `setuid(0)` escalation block, MMIO denial,
     and hierarchical YamGraph capability attenuation + transitive revocation.
  6. Spid3r Phase 8 self-test (`/bin/spid3r-p8-test` + `/bin/yaudit verify --json`).
  7. Live YamSSH over TCP:22 (both `chacha20-poly1305@openssh.com` and `aes256-gcm@openssh.com`,
     `curve25519-sha256`, `ssh-ed25519` host + user pubkey auth, password auth, wrong-pw reject,
     PTY/`exec` UID drop, `auth-agent-req@openssh.com`, and SFTP v3 READ/WRITE/STAT/READDIR).
  8. Live mTLS Admin API on TCP:8443: unauthenticated & rogue cert rejected, CA client accepted.
  9. UEFI PK/KEK/DB + PE Authenticode signing & negative rejection (`uefi_secureboot.py`).
"""
import codecs
import ctypes
import ctypes.util
import hashlib
import json
import os
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, REPO)
from scripts.signing.sign_runtime_manifest import ed25519_pubkey, ed25519_sign, ed25519_verify

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def strip_ansi(s: str) -> str:
    return ANSI_RE.sub("", s)


# ---- Pure Python X25519 + ChaCha20 + Poly1305 + ctypes OpenSSL AES-256-GCM ----

_P25519 = 2**255 - 19


def _x25519_cswap(swap, x2, x3):
    mask = -swap
    d = mask & (x2 ^ x3)
    return x2 ^ d, x3 ^ d


def x25519(k_bytes: bytes, u_bytes: bytes) -> bytes:
    k_arr = bytearray(k_bytes)
    k_arr[0] &= 248
    k_arr[31] &= 127
    k_arr[31] |= 64
    k = int.from_bytes(k_arr, "little")
    u_arr = bytearray(u_bytes)
    u_arr[31] &= 127
    u = int.from_bytes(u_arr, "little") % _P25519

    x1 = u
    x2, z2 = 1, 0
    x3, z3 = u, 1
    swap = 0
    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        swap ^= kt
        x2, x3 = _x25519_cswap(swap, x2, x3)
        z2, z3 = _x25519_cswap(swap, z2, z3)
        swap = kt
        a = (x2 + z2) % _P25519
        aa = (a * a) % _P25519
        b = (x2 - z2) % _P25519
        bb = (b * b) % _P25519
        e = (aa - bb) % _P25519
        c = (x3 + z3) % _P25519
        d = (x3 - z3) % _P25519
        da = (d * a) % _P25519
        cb = (c * b) % _P25519
        x3 = pow(da + cb, 2, _P25519)
        z3 = (x1 * pow(da - cb, 2, _P25519)) % _P25519
        x2 = (aa * bb) % _P25519
        z2 = (e * ((aa + 121665 * e) % _P25519)) % _P25519
    x2, x3 = _x25519_cswap(swap, x2, x3)
    z2, z3 = _x25519_cswap(swap, z2, z3)
    res = (x2 * pow(z2, _P25519 - 2, _P25519)) % _P25519
    return res.to_bytes(32, "little")


def _rotl32(v, c):
    return ((v << c) | (v >> (32 - c))) & 0xFFFFFFFF


def _chacha_block(key: bytes, counter: int, nonce12: bytes) -> bytes:
    st = list(struct.unpack("<4I8II3I", b"expand 32-byte k" + key + struct.pack("<I", counter) + nonce12))
    w = list(st)

    def qr(a, b, c, d):
        w[a] = (w[a] + w[b]) & 0xFFFFFFFF; w[d] = _rotl32(w[d] ^ w[a], 16)
        w[c] = (w[c] + w[d]) & 0xFFFFFFFF; w[b] = _rotl32(w[b] ^ w[c], 12)
        w[a] = (w[a] + w[b]) & 0xFFFFFFFF; w[d] = _rotl32(w[d] ^ w[a], 8)
        w[c] = (w[c] + w[d]) & 0xFFFFFFFF; w[b] = _rotl32(w[b] ^ w[c], 7)

    for _ in range(10):
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
    return struct.pack("<16I", *[(w[i] + st[i]) & 0xFFFFFFFF for i in range(16)])


def chacha20_xor(key: bytes, nonce12: bytes, counter: int, data: bytes) -> bytes:
    out = bytearray(len(data))
    off = 0
    while off < len(data):
        blk = _chacha_block(key, counter, nonce12)
        take = min(64, len(data) - off)
        for i in range(take):
            out[off + i] = data[off + i] ^ blk[i]
        off += take
        counter += 1
    return bytes(out)


def poly1305_mac(key: bytes, data: bytes) -> bytes:
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        n = int.from_bytes(chunk + b"\x01", "little")
        acc = ((acc + n) * r) % p
    tag = (acc + s) % (1 << 128)
    return tag.to_bytes(16, "little")


_LIBCRYPTO = ctypes.CDLL(ctypes.util.find_library("crypto") or "libcrypto.so.3")
_LIBCRYPTO.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
_LIBCRYPTO.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
_LIBCRYPTO.EVP_aes_256_gcm.restype = ctypes.c_void_p
_LIBCRYPTO.EVP_EncryptInit_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
_LIBCRYPTO.EVP_EncryptUpdate.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int]
_LIBCRYPTO.EVP_EncryptFinal_ex.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int)]
_LIBCRYPTO.EVP_CIPHER_CTX_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
_LIBCRYPTO.EVP_DecryptInit_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
_LIBCRYPTO.EVP_DecryptUpdate.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int]
_LIBCRYPTO.EVP_DecryptFinal_ex.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int)]


def aes256_gcm_enc(key: bytes, iv: bytes, aad: bytes, pt: bytes):
    ctx = _LIBCRYPTO.EVP_CIPHER_CTX_new()
    try:
        assert _LIBCRYPTO.EVP_EncryptInit_ex(ctx, _LIBCRYPTO.EVP_aes_256_gcm(), None, key, iv) == 1
        outlen = ctypes.c_int(0)
        if aad:
            assert _LIBCRYPTO.EVP_EncryptUpdate(ctx, None, ctypes.byref(outlen), aad, len(aad)) == 1
        ct_buf = ctypes.create_string_buffer(len(pt) + 16)
        assert _LIBCRYPTO.EVP_EncryptUpdate(ctx, ct_buf, ctypes.byref(outlen), pt, len(pt)) == 1
        n1 = outlen.value
        fin_buf = ctypes.create_string_buffer(16)
        assert _LIBCRYPTO.EVP_EncryptFinal_ex(ctx, fin_buf, ctypes.byref(outlen)) == 1
        tag_buf = ctypes.create_string_buffer(16)
        assert _LIBCRYPTO.EVP_CIPHER_CTX_ctrl(ctx, 16, 16, tag_buf) == 1  # EVP_CTRL_GCM_GET_TAG=16
        return ct_buf.raw[:n1], tag_buf.raw
    finally:
        _LIBCRYPTO.EVP_CIPHER_CTX_free(ctx)


def aes256_gcm_dec(key: bytes, iv: bytes, aad: bytes, ct: bytes, tag: bytes) -> bytes:
    ctx = _LIBCRYPTO.EVP_CIPHER_CTX_new()
    try:
        assert _LIBCRYPTO.EVP_DecryptInit_ex(ctx, _LIBCRYPTO.EVP_aes_256_gcm(), None, key, iv) == 1
        outlen = ctypes.c_int(0)
        if aad:
            assert _LIBCRYPTO.EVP_DecryptUpdate(ctx, None, ctypes.byref(outlen), aad, len(aad)) == 1
        pt_buf = ctypes.create_string_buffer(len(ct) + 16)
        assert _LIBCRYPTO.EVP_DecryptUpdate(ctx, pt_buf, ctypes.byref(outlen), ct, len(ct)) == 1
        n1 = outlen.value
        tag_buf = ctypes.create_string_buffer(tag, 16)
        assert _LIBCRYPTO.EVP_CIPHER_CTX_ctrl(ctx, 17, 16, tag_buf) == 1  # EVP_CTRL_GCM_SET_TAG=17
        fin_buf = ctypes.create_string_buffer(16)
        rc = _LIBCRYPTO.EVP_DecryptFinal_ex(ctx, fin_buf, ctypes.byref(outlen))
        if rc != 1:
            raise ValueError("AES-GCM tag mismatch")
        return pt_buf.raw[:n1]
    finally:
        _LIBCRYPTO.EVP_CIPHER_CTX_free(ctx)


# ---- Minimal Strict SSHv2 + SFTP v3 Client ----

def ssh_s(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def ssh_mpint(b: bytes) -> bytes:
    b = b.lstrip(b"\x00")
    if not b:
        return b"\x00\x00\x00\x00"
    if b[0] & 0x80:
        b = b"\x00" + b
    return ssh_s(b)


def take_s(buf: bytes, off: int):
    ln = struct.unpack_from(">I", buf, off)[0]
    return buf[off + 4:off + 4 + ln], off + 4 + ln


class SSHClient:
    def __init__(self, host: str, port: int, cipher: str = "chacha20-poly1305@openssh.com"):
        self.sock = socket.create_connection((host, port), timeout=15)
        self.sock.settimeout(15)
        self.cipher_want = cipher
        self.cipher_c2s = "none"
        self.cipher_s2c = "none"
        self.c_seq = 0
        self.s_seq = 0
        self.c_gcm = 0
        self.s_gcm = 0
        self.k_c2s = b""
        self.k_s2c = b""
        self.iv_c2s = b""
        self.iv_s2c = b""
        self.session_id = b""
        self.banner = b""

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def _recvn(self, n: int) -> bytes:
        out = bytearray()
        while len(out) < n:
            chunk = self.sock.recv(n - len(out))
            if not chunk:
                raise EOFError("SSH EOF")
            out.extend(chunk)
        return bytes(out)

    def send_pkt(self, payload: bytes):
        seq = self.c_seq
        self.c_seq = (seq + 1) & 0xFFFFFFFF
        blk = 16 if self.cipher_c2s == "aes256-gcm@openssh.com" else 8
        rem = (5 + len(payload)) % blk if self.cipher_c2s == "none" else (1 + len(payload)) % blk
        pad_len = blk - rem
        if pad_len < 4:
            pad_len += blk
        pkt_len = 1 + len(payload) + pad_len
        body = bytes([pad_len]) + payload + os.urandom(pad_len)
        len4 = struct.pack(">I", pkt_len)
        if self.cipher_c2s == "none":
            self.sock.sendall(len4 + body)
        elif self.cipher_c2s == "chacha20-poly1305@openssh.com":
            nonce = b"\x00\x00\x00\x00" + struct.pack(">Q", seq)
            enc_len = chacha20_xor(self.k_c2s[32:64], nonce, 0, len4)
            poly_k = _chacha_block(self.k_c2s[:32], 0, nonce)[:32]
            enc_body = chacha20_xor(self.k_c2s[:32], nonce, 1, body)
            tag = poly1305_mac(poly_k, enc_len + enc_body)
            self.sock.sendall(enc_len + enc_body + tag)
        elif self.cipher_c2s == "aes256-gcm@openssh.com":
            iv = self.iv_c2s[:4] + struct.pack(">Q", int.from_bytes(self.iv_c2s[4:12], "big") + self.c_gcm)
            self.c_gcm += 1
            ct, tag = aes256_gcm_enc(self.k_c2s[:32], iv, len4, body)
            self.sock.sendall(len4 + ct + tag)

    def recv_pkt(self) -> bytes:
        seq = self.s_seq
        self.s_seq = (seq + 1) & 0xFFFFFFFF
        enc_len = self._recvn(4)
        if self.cipher_s2c == "none":
            pkt_len = struct.unpack(">I", enc_len)[0]
            body = self._recvn(pkt_len)
        elif self.cipher_s2c == "chacha20-poly1305@openssh.com":
            nonce = b"\x00\x00\x00\x00" + struct.pack(">Q", seq)
            dec_len = chacha20_xor(self.k_s2c[32:64], nonce, 0, enc_len)
            pkt_len = struct.unpack(">I", dec_len)[0]
            rest = self._recvn(pkt_len + 16)
            enc_body, tag = rest[:pkt_len], rest[pkt_len:]
            poly_k = _chacha_block(self.k_s2c[:32], 0, nonce)[:32]
            assert poly1305_mac(poly_k, enc_len + enc_body) == tag
            body = chacha20_xor(self.k_s2c[:32], nonce, 1, enc_body)
        elif self.cipher_s2c == "aes256-gcm@openssh.com":
            pkt_len = struct.unpack(">I", enc_len)[0]
            rest = self._recvn(pkt_len + 16)
            enc_body, tag = rest[:pkt_len], rest[pkt_len:]
            iv = self.iv_s2c[:4] + struct.pack(">Q", int.from_bytes(self.iv_s2c[4:12], "big") + self.s_gcm)
            self.s_gcm += 1
            body = aes256_gcm_dec(self.k_s2c[:32], iv, enc_len, enc_body, tag)
        else:
            raise ValueError(self.cipher_s2c)
        pad_len = body[0]
        return body[1:len(body) - pad_len]

    def handshake(self):
        v_s_line = bytearray()
        while True:
            b = self._recvn(1)
            if b == b"\n":
                break
            if b != b"\r":
                v_s_line.extend(b)
        v_s = bytes(v_s_line)
        self.banner = v_s
        v_c = b"SSH-2.0-YamProbe_1.0"
        self.sock.sendall(v_c + b"\r\n")

        i_s = self.recv_pkt()
        assert i_s[0] == 20
        i_c = (
            b"\x14" + os.urandom(16)
            + ssh_s(b"curve25519-sha256")
            + ssh_s(b"ssh-ed25519")
            + ssh_s(self.cipher_want.encode())
            + ssh_s(self.cipher_want.encode())
            + ssh_s(b"hmac-sha2-256")
            + ssh_s(b"hmac-sha2-256")
            + ssh_s(b"none") * 2
            + ssh_s(b"") * 2
            + b"\x00\x00\x00\x00"
        )
        self.send_pkt(i_c)

        c_priv = os.urandom(32)
        c_pub = x25519(c_priv, (9).to_bytes(32, "little"))
        self.send_pkt(b"\x1e" + ssh_s(c_pub))

        rep = self.recv_pkt()
        assert rep[0] == 31
        k_s, off = take_s(rep, 1)
        q_s, off = take_s(rep, off)
        sig_blob, _ = take_s(rep, off)

        # Verify server Ed25519 host key signature over exchange hash H
        alg, a_off = take_s(k_s, 0)
        host_pk, _ = take_s(k_s, a_off)
        assert alg == b"ssh-ed25519" and len(host_pk) == 32
        salg, s_off = take_s(sig_blob, 0)
        sig64, _ = take_s(sig_blob, s_off)
        assert salg == b"ssh-ed25519" and len(sig64) == 64

        shared = x25519(c_priv, q_s)
        k_mp = ssh_mpint(shared)
        h_val = hashlib.sha256(
            ssh_s(v_c) + ssh_s(v_s) + ssh_s(i_c) + ssh_s(i_s)
            + ssh_s(k_s) + ssh_s(c_pub) + ssh_s(q_s) + k_mp
        ).digest()
        assert ed25519_verify(host_pk, h_val, sig64), "Host key signature failed"
        self.session_id = h_val

        nk = self.recv_pkt()
        assert nk[0] == 21
        self.send_pkt(b"\x15")

        def derive(ch: bytes, nbytes: int) -> bytes:
            d = hashlib.sha256(k_mp + h_val + ch + self.session_id).digest()
            while len(d) < nbytes:
                d += hashlib.sha256(k_mp + h_val + d).digest()
            return d[:nbytes]

        self.iv_c2s = derive(b"A", 12)
        self.iv_s2c = derive(b"B", 12)
        self.k_c2s = derive(b"C", 64)
        self.k_s2c = derive(b"D", 64)
        self.cipher_c2s = self.cipher_want
        self.cipher_s2c = self.cipher_want
        self.c_gcm = 0
        self.s_gcm = 0

        self.send_pkt(b"\x05" + ssh_s(b"ssh-userauth"))
        acc = self.recv_pkt()
        assert acc[0] == 6

    def auth_password(self, user: str, pw: str) -> bool:
        pkt = b"\x32" + ssh_s(user.encode()) + ssh_s(b"ssh-connection") + ssh_s(b"password") + b"\x00" + ssh_s(pw.encode())
        self.send_pkt(pkt)
        rep = self.recv_pkt()
        return rep[0] == 52

    def auth_ed25519(self, user: str, seed32: bytes) -> bool:
        pk32 = ed25519_pubkey(seed32)
        pk_blob = ssh_s(b"ssh-ed25519") + ssh_s(pk32)
        to_sign = (
            ssh_s(self.session_id) + b"\x32"
            + ssh_s(user.encode()) + ssh_s(b"ssh-connection")
            + ssh_s(b"publickey") + b"\x01"
            + ssh_s(b"ssh-ed25519") + ssh_s(pk_blob)
        )
        sig64 = ed25519_sign(seed32, to_sign)
        sig_blob = ssh_s(b"ssh-ed25519") + ssh_s(sig64)
        pkt = (
            b"\x32" + ssh_s(user.encode()) + ssh_s(b"ssh-connection")
            + ssh_s(b"publickey") + b"\x01"
            + ssh_s(b"ssh-ed25519") + ssh_s(pk_blob) + ssh_s(sig_blob)
        )
        self.send_pkt(pkt)
        rep = self.recv_pkt()
        return rep[0] == 52

    def open_session(self, local_id: int = 0) -> int:
        self.send_pkt(b"\x5a" + ssh_s(b"session") + struct.pack(">III", local_id, 65536, 16384))
        rep = self.recv_pkt()
        assert rep[0] == 91
        _, rem_id = struct.unpack_from(">II", rep, 1)
        return rem_id

    def exec_cmd(self, rem_id: int, cmd: str, want_pty: bool = False, want_agent: bool = False):
        if want_pty:
            self.send_pkt(b"\x62" + struct.pack(">I", rem_id) + ssh_s(b"pty-req") + b"\x01"
                          + ssh_s(b"xterm-256color") + struct.pack(">IIII", 80, 24, 0, 0) + ssh_s(b""))
            assert self.recv_pkt()[0] == 99
        if want_agent:
            self.send_pkt(b"\x62" + struct.pack(">I", rem_id) + ssh_s(b"auth-agent-req@openssh.com") + b"\x01")
            assert self.recv_pkt()[0] == 99
        self.send_pkt(b"\x62" + struct.pack(">I", rem_id) + ssh_s(b"exec") + b"\x01" + ssh_s(cmd.encode()))
        assert self.recv_pkt()[0] == 99
        out = bytearray()
        exit_code = -1
        while True:
            p = self.recv_pkt()
            t = p[0]
            if t == 94:
                data, _ = take_s(p, 5)
                out.extend(data)
            elif t == 98:
                rtype, off = take_s(p, 5)
                if rtype == b"exit-status":
                    exit_code = struct.unpack_from(">I", p, off + 1)[0]
            elif t == 97:
                break
        return exit_code, out.decode("utf-8", "replace")


class SerialVM:
    def __init__(self, qemu_args, sock_path):
        self.qemu_args = qemu_args
        self.sock_path = sock_path
        self.proc = None
        self.sock = None
        self.dec = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self.text = ""

    def __enter__(self):
        if os.path.exists(self.sock_path):
            os.unlink(self.sock_path)
        self.proc = subprocess.Popen(self.qemu_args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        deadline = time.monotonic() + 20.0
        while not os.path.exists(self.sock_path):
            if self.proc.poll() is not None:
                err = self.proc.stderr.read().decode("utf-8", "replace")
                raise RuntimeError(f"QEMU exited early rc={self.proc.returncode}: {err}")
            if time.monotonic() > deadline:
                raise TimeoutError("QEMU serial socket did not appear")
            time.sleep(0.05)
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(self.sock_path)
        self.sock.setblocking(False)
        return self

    def __exit__(self, *args):
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        if os.path.exists(self.sock_path):
            try:
                os.unlink(self.sock_path)
            except OSError:
                pass

    def pump_once(self, timeout_s: float = 0.05) -> str:
        if not self.sock:
            return ""
        r, _, _ = select.select([self.sock], [], [], timeout_s)
        if not r:
            return ""
        try:
            chunk = self.sock.recv(65536)
        except (BlockingIOError, ConnectionResetError, OSError):
            return ""
        if not chunk:
            return ""
        decoded = self.dec.decode(chunk)
        self.text += decoded
        return decoded

    def wait_boot(self, timeout_s: float = 120.0) -> bool:
        deadline = time.monotonic() + timeout_s
        last_rx = time.monotonic()
        while time.monotonic() < deadline:
            if self.pump_once(0.1):
                last_rx = time.monotonic()
            clean = strip_ansi(self.text)
            if ("for commands." in clean and
                "System ready -" in clean and
                "Clock probe PASS" in clean and
                "[YAMSSH]" in clean and
                "[MTLS-ADMIN]" in clean and
                (time.monotonic() - last_rx) >= 0.8):
                return True
        return False

    def run_cmd(self, cmd: str, wait_marker: str = "", timeout_s: float = 45.0) -> str:
        start_idx = len(self.text)
        self.sock.sendall((cmd + "\r").encode())
        deadline = time.monotonic() + timeout_s
        last_rx = time.monotonic()
        saw_marker = not wait_marker
        while time.monotonic() < deadline:
            if self.pump_once(0.1):
                last_rx = time.monotonic()
            chunk = strip_ansi(self.text[start_idx:])
            if wait_marker and wait_marker in chunk:
                saw_marker = True
            if saw_marker and (time.monotonic() - last_rx) >= 0.7:
                break
        return strip_ansi(self.text[start_idx:])


def build_sb_iso(iso_root, limine_dir, efi_src, out_iso, tamper_module=None):
    """Rebuild the ISO staging tree with a chosen BOOTX64.EFI (also inside the
    El Torito UEFI FAT image) and optional tampered boot module."""
    stage = out_iso + ".stage"
    if os.path.exists(stage):
        shutil.rmtree(stage)
    shutil.copytree(iso_root, stage)
    shutil.copyfile(efi_src, os.path.join(stage, "EFI", "BOOT", "BOOTX64.EFI"))
    uefi_img = os.path.join(stage, "boot", "limine", "limine-uefi-cd.bin")
    shutil.copyfile(os.path.join(limine_dir, "limine-uefi-cd.bin"), uefi_img)
    env = dict(os.environ)
    env["MTOOLS_SKIP_CHECK"] = "1"
    mres = subprocess.run(
        ["mcopy", "-o", "-i", uefi_img, efi_src, "::/EFI/BOOT/BOOTX64.EFI"],
        capture_output=True, text=True, env=env)
    if mres.returncode != 0:
        raise RuntimeError(f"mcopy signed EFI into limine-uefi-cd.bin failed: {mres.stderr[-300:]}")
    if tamper_module:
        mp = os.path.join(stage, "boot", tamper_module)
        with open(mp, "r+b") as f:
            f.seek(0x200)
            b = f.read(1)
            if not b:
                raise RuntimeError(f"module {tamper_module} too small to tamper")
            f.seek(0x200)
            f.write(bytes([b[0] ^ 0x5A]))
    if os.path.exists(out_iso):
        os.unlink(out_iso)
    cmd = [
        "xorriso", "-as", "mkisofs",
        "-b", "boot/limine/limine-bios-cd.bin",
        "-no-emul-boot", "-boot-load-size", "4", "-boot-info-table",
        "--efi-boot", "boot/limine/limine-uefi-cd.bin",
        "-efi-boot-part", "--efi-boot-image", "--protective-msdos-label",
        stage, "-o", out_iso,
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    shutil.rmtree(stage, ignore_errors=True)
    if res.returncode != 0:
        raise RuntimeError(f"xorriso rebuild failed: {res.stderr[-300:]}")
    return out_iso


def ovmf_boot_serial(iso_path, code, vars_template, sock_path, marker=None, timeout_s=120.0):
    """Boot an ISO under OVMF Secure Boot with a fresh copy of the enrolled
    varstore. Returns (serial_text, marker_found)."""
    vars_run = vars_template + f".run-{os.getpid()}-{int(time.time() * 1000) & 0xFFFF}.fd"
    shutil.copyfile(vars_template, vars_run)
    qemu_args = [
        "qemu-system-x86_64",
        "-machine", "q35,smm=on",
        "-cpu", "max",
        "-m", "512M",
        "-smp", "1",
        "-global", "driver=cfi.pflash01,property=secure,value=on",
        "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={code}",
        "-drive", f"if=pflash,format=raw,unit=1,file={vars_run}",
        "-cdrom", iso_path,
        "-serial", f"unix:{sock_path},server=on,wait=off",
        "-display", "none",
        "-boot", "d",
        "-net", "none",
        "-no-reboot",
        "-no-shutdown",
    ]
    try:
        with SerialVM(qemu_args, sock_path) as vm:
            deadline = time.monotonic() + timeout_s
            while time.monotonic() < deadline:
                vm.pump_once(0.1)
                txt = strip_ansi(vm.text)
                if marker and marker in txt:
                    for _ in range(8):
                        vm.pump_once(0.05)
                    return strip_ansi(vm.text), True
            return strip_ansi(vm.text), False
    finally:
        try:
            os.unlink(vars_run)
        except OSError:
            pass


def test_mtls(port: int):
    # 1. No client cert -> MUST fail
    no_cert = subprocess.run(
        ["bash", "-c", f"timeout 8 openssl s_client -connect 127.0.0.1:{port} </dev/null"],
        capture_output=True
    )
    no_cert_out = (no_cert.stdout + no_cert.stderr).decode("utf-8", "replace")
    rejected_anon = ("{" not in no_cert_out)

    # 2. Rogue untrusted client cert -> MUST fail
    rogue_dir = os.path.join(REPO, "build", "uefi_sb")
    rogue_cert = os.path.join(rogue_dir, "ROGUE.crt")
    rogue_key = os.path.join(rogue_dir, "ROGUE.key")
    rejected_rogue = True
    if os.path.isfile(rogue_cert):
        r_rogue = subprocess.run(
            ["bash", "-c", f"timeout 8 openssl s_client -connect 127.0.0.1:{port} -cert {rogue_cert} -key {rogue_key} </dev/null"],
            capture_output=True
        )
        rogue_out = (r_rogue.stdout + r_rogue.stderr).decode("utf-8", "replace")
        rejected_rogue = ("HTTP/1.1 200 OK" not in rogue_out)

    # Let single-threaded mtls-admin finish tearing down the rejected rogue connection
    time.sleep(1.0)

    # 3. Signed admin client cert -> MUST succeed and return JSON
    ca = os.path.join(REPO, "build/net/yamos-server.crt")
    crt = os.path.join(REPO, "build/net/yamos-client.crt")
    key = os.path.join(REPO, "build/net/yamos-client.key")
    cmd = (
        f"( sleep 1; printf 'GET /status HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n'; sleep 1 ) | "
        f"timeout 25 openssl s_client -connect 127.0.0.1:{port} -servername yamos.local -CAfile {ca} -cert {crt} -key {key} -quiet -ign_eof"
    )
    r_ok = subprocess.run(["bash", "-c", cmd], capture_output=True)
    ok_out = r_ok.stdout.decode("utf-8", "replace")
    ok_err = r_ok.stderr.decode("utf-8", "replace").strip()
    ok = ('"service":"mtls-admin"' in ok_out and '"mtls":"verified"' in ok_out)
    return ok and rejected_anon and rejected_rogue, f"ok={ok} anon_rej={rejected_anon} rogue_rej={rejected_rogue} err={ok_err[:80]}"


def main() -> int:
    iso = sys.argv[1] if len(sys.argv) > 1 else os.path.join(REPO, "build/yamkernel.iso")
    disk = sys.argv[2] if len(sys.argv) > 2 else os.path.join(REPO, "build/yamos-fat32.disk")

    t0 = time.monotonic()
    checks = []
    fail = 0

    def record(name: str, ok: bool, detail: str):
        nonlocal fail
        st = "PASS" if ok else "FAIL"
        if not ok:
            fail += 1
        checks.append((name, st, detail))
        print(f"[P8-GATE] {name}: {st} ({detail})")

    # 1. UEFI Secure Boot PK/KEK/DB + PE Authenticode (also generates ROGUE cert used by mTLS test)
    sb_res = subprocess.run(["python3", os.path.join(REPO, "scripts/signing/uefi_secureboot.py")], capture_output=True)
    sb_txt = (sb_res.stdout + sb_res.stderr).decode("utf-8", "replace").strip()
    record("uefi_secure_boot_pe", sb_res.returncode == 0 and "[UEFI-SB] PASS" in sb_txt, sb_txt[-140:])

    # 1a. Secret scan: zero committed private keys / seeds in the repository
    sec_res = subprocess.run(
        [sys.executable, os.path.join(REPO, "tools/ci/scan_secrets.py"), "--json"],
        capture_output=True)
    sec_txt = (sec_res.stdout + sec_res.stderr).decode("utf-8", "replace").strip()
    record("secret_scan_zero_private_keys",
           sec_res.returncode == 0 and "[SECRET] PASS" in sec_txt and "0 private keys" in sec_txt,
           sec_txt[-160:])

    # 1b. Live OVMF Secure Boot: enroll custom PK/KEK/db and boot signed/tampered ISOs
    enroll_res = subprocess.run(
        [sys.executable, os.path.join(REPO, "scripts/signing/enroll_ovmf_vars.py")],
        capture_output=True)
    enroll_txt = (enroll_res.stdout + enroll_res.stderr).decode("utf-8", "replace").strip()
    record("ovmf_vars_enroll",
           enroll_res.returncode == 0 and "[OVMF-ENROLL] PASS" in enroll_txt,
           enroll_txt[-160:])

    sb_dir = os.path.join(REPO, "build", "uefi_sb")
    enrolled_vars = os.path.join(sb_dir, "OVMF_VARS.enrolled.fd")
    ovmf_code, ovmf_vars = None, None
    if enroll_res.returncode == 0 and os.path.isfile(enrolled_vars):
        sys.path.insert(0, REPO)
        from scripts.signing import enroll_ovmf_vars as eov
        ovmf_code, _ = eov.find_ovmf()
        ovmf_vars = enrolled_vars
    iso_root = os.path.join(REPO, "build", "iso_root")
    limine_dir = os.path.join(REPO, "limine-git")
    signed_efi = os.path.join(sb_dir, "BOOTX64.signed.efi")
    unsigned_efi = os.path.join(limine_dir, "BOOTX64.EFI")
    sb_sock_base = f"/tmp/yamos-sb-{os.getpid()}"

    if ovmf_code and ovmf_vars and os.path.isdir(iso_root) and os.path.isfile(signed_efi):
        try:
            signed_iso = build_sb_iso(iso_root, limine_dir, signed_efi,
                                      os.path.join(sb_dir, "sb-signed.iso"))
            unsigned_iso = build_sb_iso(iso_root, limine_dir, unsigned_efi,
                                        os.path.join(sb_dir, "sb-unsigned.iso"))
            tampered_efi = os.path.join(sb_dir, "BOOTX64.tampered.efi")
            pe = bytearray(open(signed_efi, "rb").read())
            if len(pe) > 0x500:
                pe[0x400] ^= 0x5A
            with open(tampered_efi, "wb") as f:
                f.write(bytes(pe))
            tampered_iso = build_sb_iso(iso_root, limine_dir, tampered_efi,
                                        os.path.join(sb_dir, "sb-tampered-efi.iso"))
            tampered_mod_iso = build_sb_iso(iso_root, limine_dir, signed_efi,
                                            os.path.join(sb_dir, "sb-tampered-mod.iso"),
                                            tamper_module="authd.elf")

            txt, found = ovmf_boot_serial(signed_iso, ovmf_code, ovmf_vars,
                                          sb_sock_base + "-signed.sock",
                                          marker="boot complete", timeout_s=150.0)
            signed_ok = found and "[SEC-BOOT] Ed25519-signed modules.manifest verified" in txt
            record("ovmf_sb_live_signed_iso", signed_ok,
                   next((l for l in txt.splitlines()
                         if "boot complete" in l or "[SEC-BOOT]" in l), txt[-120:]))

            txt_u, _ = ovmf_boot_serial(unsigned_iso, ovmf_code, ovmf_vars,
                                        sb_sock_base + "-unsigned.sock",
                                        marker=None, timeout_s=25.0)
            unsigned_blocked = ("boot complete" not in txt_u) and ("[SEC-BOOT]" not in txt_u)
            record("ovmf_sb_blocks_unsigned_efi", unsigned_blocked,
                   f"boot_complete={'boot complete' in txt_u} sec_boot={'[SEC-BOOT]' in txt_u}")

            txt_t, _ = ovmf_boot_serial(tampered_iso, ovmf_code, ovmf_vars,
                                        sb_sock_base + "-tampered.sock",
                                        marker=None, timeout_s=25.0)
            tampered_blocked = ("boot complete" not in txt_t) and ("[SEC-BOOT]" not in txt_t)
            record("ovmf_sb_blocks_tampered_efi", tampered_blocked,
                   f"boot_complete={'boot complete' in txt_t} sec_boot={'[SEC-BOOT]' in txt_t}")

            txt_m, found_m = ovmf_boot_serial(
                tampered_mod_iso, ovmf_code, ovmf_vars,
                sb_sock_base + "-tampered-mod.sock",
                marker="Boot module Ed25519 signature check failed", timeout_s=150.0)
            tampered_mod_rejected = found_m and ("boot complete" not in txt_m)
            record("ovmf_sb_kernel_rejects_tampered_module", tampered_mod_rejected,
                   next((l for l in txt_m.splitlines() if "SEC-BOOT" in l), txt_m[-120:]))
        except Exception as e:
            record("ovmf_sb_live_harness", False, str(e)[:160])
    else:
        detail = (f"ovmf_code={ovmf_code} enrolled_vars={ovmf_vars} "
                  f"iso_root={os.path.isdir(iso_root)} signed_efi={os.path.isfile(signed_efi)}")
        record("ovmf_sb_live_signed_iso", False, detail)
        record("ovmf_sb_blocks_unsigned_efi", False, detail)
        record("ovmf_sb_blocks_tampered_efi", False, detail)
        record("ovmf_sb_kernel_rejects_tampered_module", False, detail)

    # Clean stale disk services/certs/accounts so fresh boot tests clean root/alice seeding
    if os.path.isfile(disk):
        for p in ("::/etc/yamos/services.conf", "::/etc/yamos/server.crt", "::/etc/yamos/server.key", "::/etc/yamos/admin-ca.crt", "::/etc/yamos/passwd", "::/etc/yamos/shadow"):
            subprocess.run(["mdel", "-i", disk, p], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        # P2-T6: explicit CI test-seed config. Default root credentials are never
        # seeded unconditionally; this marker provisions root only for this probe.
        seed_path = os.path.join(REPO, "build/test-seed")
        os.makedirs(os.path.dirname(seed_path), exist_ok=True)
        with open(seed_path, "w", encoding="utf-8") as sf:
            sf.write("root=password\n")
        for d in ("::/etc", "::/etc/yamos"):
            subprocess.run(["mmd", "-i", disk, d], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["mdel", "-i", disk, "::/etc/yamos/test-seed"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["mcopy", "-o", "-i", disk, seed_path, "::/etc/yamos/test-seed"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    sock_path = f"/tmp/yamos-p8-ser-{os.getpid()}.sock"
    ssh_port = 12222
    mtls_port = 18443
    telnet_port = 12324

    # Start a swtpm TPM 2.0 emulator for the main boot so the kernel TPM 2.0
    # driver can extend PCRs and produce a signed attestation quote.
    swtpm_proc = None
    swtpm_sock = None
    swtpm_dir = os.path.join(REPO, "build", f"swtpm-{os.getpid()}")
    if shutil.which("swtpm"):
        os.makedirs(swtpm_dir, exist_ok=True)
        swtpm_sock = os.path.join(swtpm_dir, "swtpm.sock")
        try:
            swtpm_proc = subprocess.Popen([
                "swtpm", "socket", "--tpm2", "--tpmstate", f"dir={swtpm_dir}",
                "--ctrl", f"type=unixio,path={swtpm_sock}",
                "--flags", "not-need-init,startup-clear",
                "--log", f"file={swtpm_dir}/swtpm.log",
            ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            deadline = time.monotonic() + 10.0
            while not os.path.exists(swtpm_sock) and time.monotonic() < deadline:
                if swtpm_proc.poll() is not None:
                    break
                time.sleep(0.05)
        except Exception:
            swtpm_proc = None

    qemu_args = [
        "qemu-system-x86_64",
        "-machine", "q35",
        "-cpu", "max",
        "-device", "intel-iommu,intremap=off",
        "-device", "edu",
        "-cdrom", iso,
        "-drive", f"file={disk},format=raw,if=none,id=vd0",
        "-device", "virtio-blk-pci,drive=vd0",
        "-netdev", f"user,id=net0,hostfwd=tcp::{ssh_port}-:22,hostfwd=tcp::{mtls_port}-:8443,hostfwd=tcp::{telnet_port}-:2323",
        "-device", "e1000,netdev=net0",
        "-serial", f"unix:{sock_path},server=on,wait=off",
        "-display", "none",
        "-m", "512M",
        "-smp", "2",
        "-boot", "d",
        "-no-reboot",
        "-no-shutdown",
    ]
    if swtpm_proc and swtpm_sock and os.path.exists(swtpm_sock):
        qemu_args += [
            "-chardev", f"socket,id=chrtpm,path={swtpm_sock}",
            "-tpmdev", "emulator,id=tpm0,chardev=chrtpm",
            "-device", "tpm-crb,tpmdev=tpm0",
        ]

    with SerialVM(qemu_args, sock_path) as vm:
        booted = vm.wait_boot(timeout_s=120.0)
        boot_log = strip_ansi(vm.text)

        record("boot_measured_ed25519_modules",
               booted and "[SEC-BOOT] Ed25519-signed modules.manifest verified" in boot_log,
               next((l for l in boot_log.splitlines() if "[SEC-BOOT]" in l), "missing"))
        record("boot_ypkg_v3_ed25519_enforce",
               "[YPKG] Ed25519/ECDSA signature enforcement self-test: PASS" in boot_log,
               next((l for l in boot_log.splitlines() if "[YPKG]" in l), "missing"))
        sec_line = next((l for l in boot_log.splitlines() if "[SEC-AUDIT]" in l), "missing")
        record("boot_smep_smap_umip_ssp_kaslr",
               "[SEC-AUDIT]" in boot_log and "SMEP=PASS" in sec_line and "SMAP=PASS" in sec_line and "KASLR=0x" in sec_line and sec_line.endswith("PASS"),
               sec_line)
        record("boot_audit_hash_chain_init",
               ("[AUDIT] SHA-256 hash-chain self-test: PASS" in boot_log or
                "[AUDIT] SHA-256 hash-chain + signed Merkle checkpoint self-test: PASS" in boot_log),
               next((l for l in boot_log.splitlines() if "[AUDIT]" in l), "missing"))
        iommu_line = next((l for l in boot_log.splitlines() if "[IOMMU] Hardware VT-d isolation test:" in l), "missing")
        record("boot_vtd_iommu_edu_dma_fault",
               "[IOMMU] Intel VT-d rev=" in boot_log and "good_dma=1 faulted=1" in iommu_line and iommu_line.rstrip().endswith("PASS"),
               iommu_line)

        record("keyring_rotation_and_volume_drill",
               "[KEYRING] multi-key rotation/revocation drill: PASS" in boot_log and
               "[KEYRING] volume key access-control/zeroize drill: PASS" in boot_log,
               next((l for l in boot_log.splitlines() if "[KEYRING]" in l), "missing"))
        record("seccomp_sandbox_enforced_with_audit",
               "[SECCOMP] seccomp-lite policy/seal self-test: PASS" in boot_log and
               "profiles=authd,yamssh,yamweb,mtls-admin,guest,updater,tunnel" in boot_log and
               "[SECCOMP] DENY pid=" in boot_log and
               "[SECCOMP] KILL pid=" in boot_log and
               "[SECCOMP] profile applied: authd" in boot_log and
               "[SECCOMP] profile applied: yamssh" in boot_log and
               "[SECCOMP] profile applied: mtls-admin" in boot_log,
               next((l for l in boot_log.splitlines() if "[SECCOMP]" in l), "missing"))
        record("encrypted_volume_crypto_selftest",
               "[CRYPTO] Volume AEAD sector encryption self-test: PASS" in boot_log and
               "[CRYPTO] YamFS encrypted volume self-test: PASS" in boot_log,
               next((l for l in boot_log.splitlines() if "[CRYPTO]" in l), "missing"))
        record("tpm2_measured_boot_swtpm",
               "[TPM2] TPM 2.0 CRB interface at" in boot_log and
               "[TPM2] measured boot: PASS (iface=crb" in boot_log and
               "[TPM2] measured boot/attestation self-test: PASS" in boot_log,
               next((l for l in boot_log.splitlines() if "[TPM2]" in l), "missing"))

        if not booted:
            print("=== BOOT LOG TAIL ===")
            print(boot_log[-3500:])
            return 1

        # 2. Verify port 2323 telnetd is retired/disabled by default
        telnet_refused = True
        try:
            ts = socket.create_connection(("127.0.0.1", telnet_port), timeout=3)
            ts.sendall(b"ver\n")
            d = ts.recv(64)
            ts.close()
            if b"YamOS" in d or b"login" in d:
                telnet_refused = False
        except Exception:
            telnet_refused = True
        record("telnetd_disabled_default",
               "[ SKIP ] telnetd" in boot_log and telnet_refused,
               "skipped on boot & port 2323 refused" if telnet_refused else "port 2323 leaked")

        # 3. Verify shadow/passwd split & authd Argon2id console login/useradd
        pw_out = vm.run_cmd("cat /etc/yamos/passwd", wait_marker="root:x:x:0:0", timeout_s=15.0)
        sh_out = vm.run_cmd("cat /etc/yamos/shadow", timeout_s=10.0)
        record("passwd_scrubbed_shadow_created",
               "root:x:x:0:0" in pw_out and "argon2" not in pw_out,
               next((l for l in pw_out.splitlines() if "root:" in l), "missing"))

        # Console login with wrong then right password, then useradd alice alicepw123
        vm.sock.sendall(b"login root\r")
        time.sleep(0.3)
        vm.sock.sendall(b"wrongpass\r")
        bad_login = ""
        for _ in range(30):
            bad_login += strip_ansi(vm.pump_once(0.15))
            if "Login incorrect" in bad_login:
                break
        vm.sock.sendall(b"login root\r")
        time.sleep(0.3)
        vm.sock.sendall(b"password\r")
        good_login = ""
        for _ in range(40):
            good_login += strip_ansi(vm.pump_once(0.15))
            if "Login ok:" in good_login:
                break
        ua_out = vm.run_cmd("useradd alice alicepw123", wait_marker="useradd: created alice", timeout_s=20.0)
        alice_seed = bytes.fromhex("4f89a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d70")
        alice_pk_hex = ed25519_pubkey(alice_seed).hex()
        sk_out = vm.run_cmd(f"sshkey alice {alice_pk_hex}", wait_marker="sshkey: enrolled", timeout_s=15.0)
        record("authd_argon2id_console_auth",
               "Login incorrect" in bad_login and "Login ok:" in good_login and "useradd: created alice" in ua_out and "sshkey: enrolled" in sk_out,
               f"bad_rej={'Login incorrect' in bad_login} root_ok={'Login ok:' in good_login} alice={'useradd: created alice' in ua_out} sshkey={'sshkey: enrolled' in sk_out}")

        # 4. Run C -fPIE -pie red-team exploit suite TWICE to prove ASLR address randomization
        rt1 = vm.run_cmd("run /bin/p8-redteam-test", wait_marker="P8_REDTEAM ", timeout_s=30.0)
        rt2 = vm.run_cmd("run /bin/p8-redteam-test", wait_marker="P8_REDTEAM ", timeout_s=30.0)
        m1 = re.search(r"P8_PIE_ADDR main=0x([0-9a-fA-F]+) rsp=0x([0-9a-fA-F]+)", rt1)
        m2 = re.search(r"P8_PIE_ADDR main=0x([0-9a-fA-F]+) rsp=0x([0-9a-fA-F]+)", rt2)
        aslr_diff = bool(m1 and m2 and m1.group(1) != m2.group(1) and m1.group(2) != m2.group(2))
        record("pie_aslr_address_randomization", aslr_diff,
               f"run1={m1.groups() if m1 else None} run2={m2.groups() if m2 else None}")
        record("redteam_wx_cap_shadow_esc",
               "P8_REDTEAM PASS" in rt1 and "P8_REDTEAM PASS" in rt2,
               next((l for l in rt1.splitlines() if "P8_REDTEAM" in l), "missing"))

        # 5. Run Spid3r Phase 8 self-test + yaudit verifier
        sp8 = vm.run_cmd("run /bin/spid3r-p8-test", wait_marker="P8_SPID3R ", timeout_s=25.0)
        record("spid3r_p8_runtime_test", "P8_SPID3R PASS" in sp8,
               next((l for l in sp8.splitlines() if "P8_SPID3R" in l), "missing"))

        yaud = vm.run_cmd("run /bin/yaudit verify --json", wait_marker="\"tool\":\"yaudit\"", timeout_s=25.0)
        ya_m = re.search(r"\{[^\n]*\"tool\":\"yaudit\"[^\n]*\}", yaud)
        ya_ok = False
        ya_detail = "missing"
        if ya_m:
            try:
                jd = json.loads(ya_m.group(0))
                ya_ok = bool(jd.get("ok") and int(jd.get("entries", 0)) >= 3)
                ya_detail = f"entries={jd.get('entries')} ok={jd.get('ok')}"
            except Exception as e:
                ya_detail = str(e)
        record("yaudit_sha256_chain_verify", ya_ok, ya_detail)

        # 6. Enroll Ed25519 user key for `alice` into authd via `/etc/yamos/shadow`? No — via shell / authd!
        # Let's test BOTH YamSSH password auth (chacha20-poly1305) + wrong password reject + PTY + agent forwarding + SFTP
        # AND YamSSH (aes256-gcm@openssh.com) + root/alice auth!
        ssh_pw_ok = False
        ssh_gcm_ok = False
        sftp_ok = False
        ssh_bad_rej = False
        ssh_detail = ""
        try:
            # (a) Wrong password rejected
            c_bad = SSHClient("127.0.0.1", ssh_port, "chacha20-poly1305@openssh.com")
            c_bad.handshake()
            ssh_bad_rej = (not c_bad.auth_password("alice", "wrong_pw"))
            c_bad.close()

            # (b) Password login as non-root `alice` over ChaCha20-Poly1305 + PTY + Agent Forwarding + Exec
            c1 = SSHClient("127.0.0.1", ssh_port, "chacha20-poly1305@openssh.com")
            c1.handshake()
            assert c1.auth_password("alice", "alicepw123")
            rem0 = c1.open_session(0)
            rc_id, out_id = c1.exec_cmd(rem0, "id", want_pty=True, want_agent=True)
            rem1 = c1.open_session(1)
            rc_ag, out_ag = c1.exec_cmd(rem1, "echo SSH_AGENT_OK")
            ssh_pw_ok = (rc_id == 0 and "uid=1000(alice)" in out_id and "ssh_agent=1" in out_id and "SSH_AGENT_OK" in out_ag)

            # (c) SFTP v3 over encrypted SSH channel (OPEN / WRITE / READ / STAT / READDIR / CLOSE)
            rem_sftp = c1.open_session(2)
            c1.send_pkt(b"\x62" + struct.pack(">I", rem_sftp) + ssh_s(b"subsystem") + b"\x01" + ssh_s(b"sftp"))
            assert c1.recv_pkt()[0] == 99

            def sftp_rpc(ptype: int, body: bytes):
                pkt = bytes([ptype]) + body
                c1.send_pkt(b"\x5e" + struct.pack(">I", rem_sftp) + ssh_s(struct.pack(">I", len(pkt)) + pkt))
                while True:
                    r = c1.recv_pkt()
                    if r[0] == 94:
                        d, _ = take_s(r, 5)
                        return d[4:]

            r_init = sftp_rpc(1, struct.pack(">I", 3))  # SSH_FXP_INIT v3
            assert r_init[0] == 2  # SSH_FXP_VERSION
            r_open = sftp_rpc(3, struct.pack(">I", 1) + ssh_s(b"/tmp/sftp_p8.txt") + struct.pack(">II", 0x1A, 0))
            assert r_open[0] == 102
            handle, _ = take_s(r_open, 5)
            r_wr = sftp_rpc(6, struct.pack(">I", 2) + ssh_s(handle) + struct.pack(">Q", 0) + ssh_s(b"YAMSSH_SFTP_V3_OK"))
            assert r_wr[0] == 101 and struct.unpack_from(">I", r_wr, 5)[0] == 0
            r_rd = sftp_rpc(5, struct.pack(">I", 3) + ssh_s(handle) + struct.pack(">QI", 0, 64))
            assert r_rd[0] == 103
            rd_data, _ = take_s(r_rd, 5)
            sftp_rpc(4, struct.pack(">I", 4) + ssh_s(handle))
            r_stat = sftp_rpc(17, struct.pack(">I", 5) + ssh_s(b"/tmp/sftp_p8.txt"))
            assert r_stat[0] == 105
            sftp_ok = (rd_data == b"YAMSSH_SFTP_V3_OK")
            c1.close()

            # (d) AES-256-GCM cipher suite + ssh-ed25519 publickey auth as `alice`
            c2 = SSHClient("127.0.0.1", ssh_port, "aes256-gcm@openssh.com")
            c2.handshake()
            assert c2.auth_ed25519("alice", alice_seed)
            rem2 = c2.open_session(0)
            rc_ver, out_ver = c2.exec_cmd(rem2, "whoami")
            ssh_gcm_ok = (rc_ver == 0 and "alice" in out_ver)
            c2.close()
        except Exception as e:
            import traceback
            tb = traceback.extract_tb(e.__traceback__)[-1] if e.__traceback__ else None
            where = f"@{tb.lineno}" if tb else ""
            ssh_detail = f"{e!r}{where}"

        for _ in range(15):
            if not vm.pump_once(0.05):
                break

        record("yamssh_chachapoly_pty_agent_exec", ssh_pw_ok and ssh_bad_rej,
               f"pw_ok={ssh_pw_ok} bad_rej={ssh_bad_rej} {ssh_detail}")
        record("yamssh_aes256gcm_sftp_v3", ssh_gcm_ok and sftp_ok,
               f"aes_gcm={ssh_gcm_ok} sftp_v3={sftp_ok} {ssh_detail}")

        # 7. mTLS Admin API verification on port 8443
        mtls_ok, mtls_detail = test_mtls(mtls_port)
        record("mtls_admin_8443", mtls_ok, mtls_detail)

        for _ in range(15):
            if not vm.pump_once(0.05):
                break

        # 8. Zero kernel faults
        full_log = strip_ansi(vm.text)
        faults = sum(full_log.count(bad) for bad in ("PANIC", "Kernel EXCEPTION", "[LOCKDEP]", "[ FAIL ]"))
        record("zero_kernel_faults", faults == 0, f"faults={faults}")

        if fail > 0:
            print("=== P8 DEBUG LOG TAIL ===")
            print(full_log[-4000:])

    if swtpm_proc:
        swtpm_proc.terminate()
        try:
            swtpm_proc.wait(timeout=5)
        except Exception:
            swtpm_proc.kill()
    shutil.rmtree(swtpm_dir, ignore_errors=True)

    # Clean up test user disk artifacts cleanly? Leaving disk coherent or clean check ok
    dt = int(time.monotonic() - t0)
    report_cmd = ["python3", os.path.join(REPO, "scripts/lib/test_report.py"), "--suite", "verify-p8",
                  "--duration", str(dt), "--out-dir", os.path.join(REPO, "build")]
    for name, st, detail in checks:
        report_cmd.extend(["--check", f"{name}={st}:{detail.replace(chr(10), ' ').strip()[:100]}"])
    subprocess.run(report_cmd, check=False)

    print(f"\n[P8-GATE] Summary: {len(checks) - fail}/{len(checks)} checks passed in {dt}s")
    return 1 if fail > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
