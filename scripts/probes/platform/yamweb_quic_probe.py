#!/usr/bin/env python3
"""Durable QEMU verification gate for YamWeb HTTP/3 & QUIC v1 transport.

Tests all RFC 9000/9001/9002/9114 production capabilities live against QEMU:
  1. udp_hardening_and_small_initial_drop (< 1200B Initial dropped silently)
  2. quic_stateless_retry_token_defense (RFC 9001 §5.8 Retry tag + forged reject)
  3. quic_tls13_h3_handshake_and_sni (X25519, ALPN=h3, cert + CertificateVerify + Finished)
  4. h3_unified_pipeline_vhost_rewrite_waf_cache_lb (rewrite, WAF 403, cache MISS/HIT, LB proxy)
  5. quic_0rtt_early_data_and_anti_replay (NewSessionTicket 0-RTT GET + replay rejected)
  6. quic_loss_detection_retransmit_and_rtt (withheld ACK triggers PTO retransmit + RTT sample)
  7. https_altsvc_and_cert_hotswap (Alt-Svc on HTTPS H1/H2, absent on HTTP, live /__admin/sni cert swap)
  8. quic_telemetry_metrics_and_admin_api (/metrics yamweb_quic_* + /api/admin/quic/status auth)
"""
import argparse
import hashlib
import hmac
import http.server
import json
import os
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa, x25519
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import NameOID

V1_INIT_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
RETRY_KEY = bytes.fromhex("be0c690b9f66575a1d766b54e368c84e")
RETRY_NONCE = bytes.fromhex("461599d35d632bf2239825bb")


def pick_free_port(udp=False):
    st = socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
    with socket.socket(socket.AF_INET, st) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def vi_put(v):
    if v < (1 << 6):
        return bytes([v])
    if v < (1 << 14):
        return struct.pack("!H", 0x4000 | v)
    if v < (1 << 30):
        return struct.pack("!I", 0x80000000 | v)
    return struct.pack("!Q", 0xC000000000000000 | v)


def vi_get(b, pos=0):
    n = 1 << (b[pos] >> 6)
    v = b[pos] & 0x3F
    for i in range(1, n):
        v = (v << 8) | b[pos + i]
    return v, pos + n


def hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand_label(secret, label, ctx, length):
    lbl = b"tls13 " + label.encode("ascii")
    info = struct.pack("!H", length) + bytes([len(lbl)]) + lbl + bytes([len(ctx)]) + ctx
    out = b""
    prev = b""
    ctr = 1
    while len(out) < length:
        prev = hmac.new(secret, prev + info + bytes([ctr]), hashlib.sha256).digest()
        out += prev
        ctr += 1
    return out[:length]


def derive_secret(secret, label, transcript_hash):
    return hkdf_expand_label(secret, label, transcript_hash, 32)


def derive_quic_keys(traffic_secret):
    return (
        hkdf_expand_label(traffic_secret, "quic key", b"", 16),
        hkdf_expand_label(traffic_secret, "quic iv", b"", 12),
        hkdf_expand_label(traffic_secret, "quic hp", b"", 16),
    )


def aes_ecb_encrypt(key, sample):
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return enc.update(sample) + enc.finalize()


def quic_nonce(iv, pn):
    nb = pn.to_bytes(8, "big")
    out = bytearray(iv)
    for i in range(8):
        out[4 + i] ^= nb[i]
    return bytes(out)


def seal_long(ptype_bits, dcid, scid, pn, keys, payload, token=b"", pad_to=0):
    key, iv, hp = keys
    pn_len = 2
    pt = bytearray(payload)
    while len(pt) < 4:
        pt.append(0)
    hdr = bytearray()
    hdr.append(0xC0 | ptype_bits | (pn_len - 1))
    hdr += b"\x00\x00\x00\x01"
    hdr.append(len(dcid)); hdr += dcid
    hdr.append(len(scid)); hdr += scid
    if ptype_bits == 0x00:
        hdr += vi_put(len(token)) + token
    base_len = len(hdr) + 2 + pn_len + len(pt) + 16
    if pad_to and base_len < pad_to:
        extra = pad_to - base_len
        pt.extend(b"\x00" * extra)
    plen = pn_len + len(pt) + 16
    # Use 2-byte varint length consistently
    hdr += struct.pack("!H", 0x4000 | plen)
    pn_off = len(hdr)
    hdr += struct.pack("!H", pn)
    ct = AESGCM(key).encrypt(quic_nonce(iv, pn), bytes(pt), bytes(hdr))
    out = bytearray(hdr) + ct
    mask = aes_ecb_encrypt(hp, bytes(out[pn_off + 4:pn_off + 20]))
    out[0] ^= mask[0] & 0x0F
    out[pn_off] ^= mask[1]
    out[pn_off + 1] ^= mask[2]
    return bytes(out)


def seal_short(dcid, pn, keys, payload):
    key, iv, hp = keys
    pn_len = 2
    pt = bytearray(payload)
    while len(pt) < 4:
        pt.append(0)
    hdr = bytearray([0x40 | (pn_len - 1)]) + dcid + struct.pack("!H", pn)
    pn_off = 1 + len(dcid)
    ct = AESGCM(key).encrypt(quic_nonce(iv, pn), bytes(pt), bytes(hdr))
    out = bytearray(hdr) + ct
    mask = aes_ecb_encrypt(hp, bytes(out[pn_off + 4:pn_off + 20]))
    out[0] ^= mask[0] & 0x1F
    out[pn_off] ^= mask[1]
    out[pn_off + 1] ^= mask[2]
    return bytes(out)


def open_pkt(buf, keys, dcid_len=8):
    key, iv, hp = keys
    is_long = (buf[0] & 0x80) != 0
    if is_long:
        p = 5
        dl = buf[p]; p += 1 + dl
        sl = buf[p]; p += 1 + sl
        ltype = (buf[0] >> 4) & 0x03
        if ltype == 0:
            tl, p = vi_get(buf, p)
            p += tl
        plen, p = vi_get(buf, p)
        pn_off = p
        end = pn_off + plen
    else:
        pn_off = 1 + dcid_len
        end = len(buf)
    mask = aes_ecb_encrypt(hp, buf[pn_off + 4:pn_off + 20])
    hdr0 = buf[0] ^ (mask[0] & (0x0F if is_long else 0x1F))
    pn_len = (hdr0 & 0x03) + 1
    hdr = bytearray(buf[:pn_off + pn_len])
    hdr[0] = hdr0
    pn = 0
    for i in range(pn_len):
        pb = buf[pn_off + i] ^ mask[1 + i]
        hdr[pn_off + i] = pb
        pn = (pn << 8) | pb
    ct = buf[pn_off + pn_len:end]
    pt = AESGCM(key).decrypt(quic_nonce(iv, pn), ct, bytes(hdr))
    return pn, pt


def parse_retry(pkt, odcid):
    if len(pkt) < 7 + 16 or (pkt[0] & 0xF0) != 0xF0:
        return None
    if pkt[1:5] != b"\x00\x00\x00\x01":
        return None
    p = 5
    dl = pkt[p]; p += 1
    dcid = pkt[p:p + dl]; p += dl
    sl = pkt[p]; p += 1
    scid = pkt[p:p + sl]; p += sl
    token = pkt[p:-16]
    got_tag = pkt[-16:]
    aad = bytes([len(odcid)]) + odcid + pkt[:-16]
    expect_tag = AESGCM(RETRY_KEY).encrypt(RETRY_NONCE, b"", aad)
    return {"dcid": dcid, "scid": scid, "token": token, "tag_ok": got_tag == expect_tag}


def build_client_hello(sni, pub32, cli_rand, psk_ticket=None):
    exts = bytearray()
    # SNI
    sb = sni.encode("ascii")
    sni_body = struct.pack("!B", 0) + struct.pack("!H", len(sb)) + sb
    sni_ext = struct.pack("!H", len(sni_body)) + sni_body
    exts += struct.pack("!HH", 0x0000, len(sni_ext)) + sni_ext
    # supported_versions (TLS 1.3)
    exts += struct.pack("!HHBH", 0x002B, 3, 2, 0x0304)
    # ALPN h3
    alpn_body = b"\x02h3"
    alpn_ext = struct.pack("!H", len(alpn_body)) + alpn_body
    exts += struct.pack("!HH", 0x0010, len(alpn_ext)) + alpn_ext
    # key_share (X25519)
    ks_entry = struct.pack("!HH", 0x001D, 32) + pub32
    ks_ext = struct.pack("!H", len(ks_entry)) + ks_entry
    exts += struct.pack("!HH", 0x0033, len(ks_ext)) + ks_ext
    if psk_ticket is not None:
        exts += struct.pack("!HH", 0x002A, 0)  # early_data
        ident = struct.pack("!H", len(psk_ticket)) + psk_ticket + struct.pack("!I", 0)
        binders = struct.pack("!HB", 33, 32) + (b"\x00" * 32)
        psk_body = struct.pack("!H", len(ident)) + ident + struct.pack("!H", len(binders)) + binders
        exts += struct.pack("!HH", 0x0029, len(psk_body)) + psk_body
    body = b"\x03\x03" + cli_rand + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00"
    body += struct.pack("!H", len(exts)) + exts
    return b"\x01" + len(body).to_bytes(3, "big") + body


def qpack_enc_kv(k, v):
    kb = k.lower().encode("ascii")
    vb = v.encode("utf-8")
    out = bytearray()
    if len(kb) < 7:
        out.append(0x20 | len(kb))
    else:
        out.append(0x27)
        rem = len(kb) - 7
        while rem >= 127:
            out.append(0xFF); rem -= 127
        out.append(rem)
    out += kb
    if len(vb) < 127:
        out.append(len(vb))
    else:
        out.append(0x7F)
        rem = len(vb) - 127
        while rem >= 127:
            out.append(0xFF); rem -= 127
        out.append(rem)
    out += vb
    return bytes(out)


def h3_encode_req(method, authority, path, headers=None, body=b""):
    qp = bytearray(b"\x00\x00")
    qp += qpack_enc_kv(":method", method)
    qp += qpack_enc_kv(":scheme", "https")
    qp += qpack_enc_kv(":authority", authority)
    qp += qpack_enc_kv(":path", path)
    if headers:
        for k, v in headers.items():
            qp += qpack_enc_kv(k, v)
    out = vi_put(0x01) + vi_put(len(qp)) + bytes(qp)
    if body:
        out += vi_put(0x00) + vi_put(len(body)) + body
    return out


def q_read_pref_int(b, pos, bits):
    mask = (1 << bits) - 1
    v = b[pos] & mask
    pos += 1
    if v < mask:
        return v, pos
    m = 0
    while pos < len(b):
        c = b[pos]; pos += 1
        v += (c & 0x7F) << m
        if (c & 0x80) == 0:
            return v, pos
        m += 7
    return v, pos


def h3_decode_resp(buf):
    pos = 0
    hdrs = {}
    body = bytearray()
    while pos < len(buf):
        ft, pos = vi_get(buf, pos)
        fl, pos = vi_get(buf, pos)
        fp = buf[pos:pos + fl]
        pos += fl
        if ft == 0x01 and len(fp) >= 2:
            qi = 2
            while qi < len(fp):
                b0 = fp[qi]
                if (b0 & 0xE0) == 0x20:
                    nl, qi = q_read_pref_int(fp, qi, 3)
                    k = fp[qi:qi + nl].decode("latin1"); qi += nl
                    vl, qi = q_read_pref_int(fp, qi, 7)
                    v = fp[qi:qi + vl].decode("latin1"); qi += vl
                    hdrs[k.lower()] = v
                else:
                    break
        elif ft == 0x00:
            body.extend(fp)
    return int(hdrs.get(":status", "0")), hdrs, bytes(body)


def verify_cert_verify(cert_der, th_cv, sig_alg, sig):
    cert = x509.load_der_x509_certificate(cert_der)
    pub = cert.public_key()
    msg = (b" " * 64) + b"TLS 1.3, server CertificateVerify\x00" + th_cv
    if sig_alg == 0x0403:
        pub.verify(sig, msg, ec.ECDSA(hashes.SHA256()))
    elif sig_alg == 0x0804:
        pub.verify(sig, msg, asym_padding.PSS(
            mgf=asym_padding.MGF1(hashes.SHA256()),
            salt_length=32), hashes.SHA256())
    else:
        raise ValueError(f"unsupported sig_alg 0x{sig_alg:04x}")
    return cert


class QuicClient:
    def __init__(self, host, port):
        self.addr = (host, port)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(3.0)
        self.dcid = os.urandom(8)
        self.scid = os.urandom(8)
        self.srv_scid = None
        self.init_tx = None
        self.init_rx = None
        self.hs_tx = None
        self.hs_rx = None
        self.ap_tx = None
        self.ap_rx = None
        self.zrtt_tx = None
        self.res_master = None
        self.ticket = None
        self.cert = None
        self.cert_der = b""
        self.pn_init = 0
        self.pn_hs = 0
        self.pn_ap = 0
        self.pn_0rtt = 0
        self.settings_seen = False

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass

    def _derive_init(self, dcid):
        sec = hkdf_extract(V1_INIT_SALT, dcid)
        self.init_tx = derive_quic_keys(hkdf_expand_label(sec, "client in", b"", 32))
        self.init_rx = derive_quic_keys(hkdf_expand_label(sec, "server in", b"", 32))

    def send_initial_ch(self, sni, token=b"", psk_ticket=None, psk_bytes=None, cli_rand=None):
        if cli_rand is None:
            cli_rand = os.urandom(32)
        self.cli_rand = cli_rand
        self.priv = x25519.X25519PrivateKey.generate()
        pub = self.priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.ch = build_client_hello(sni, pub, cli_rand, psk_ticket=psk_ticket)
        self._derive_init(self.dcid)
        if psk_bytes is not None:
            zeros = b"\x00" * 32
            early = hkdf_extract(zeros, psk_bytes)
            ch_h = hashlib.sha256(self.ch).digest()
            self.zrtt_tx = derive_quic_keys(derive_secret(early, "c e traffic", ch_h))
        crypto = b"\x06" + vi_put(0) + vi_put(len(self.ch)) + self.ch
        pkt = seal_long(0x00, self.dcid, self.scid, self.pn_init, self.init_tx, crypto, token=token, pad_to=1200)
        self.pn_init += 1
        self.sock.sendto(pkt, self.addr)
        return pkt

    def send_0rtt_req(self, method, authority, path):
        h3 = h3_encode_req(method, authority, path)
        sf = bytes([0x08 | 0x04 | 0x02 | 0x01]) + vi_put(0) + vi_put(0) + vi_put(len(h3)) + h3
        pkt = seal_long(0x10, self.dcid, self.scid, self.pn_0rtt, self.zrtt_tx, sf)
        self.pn_0rtt += 1
        self.sock.sendto(pkt, self.addr)
        return pkt

    def handshake(self, sni, token=b"", psk_ticket=None, psk_bytes=None, cli_rand=None, timeout=6.0):
        self.send_initial_ch(sni, token=token, psk_ticket=psk_ticket, psk_bytes=psk_bytes, cli_rand=cli_rand)
        sh_buf = bytearray()
        hs_buf = bytearray()
        dl = time.monotonic() + timeout
        sh_done = False
        while time.monotonic() < dl:
            try:
                dat, _ = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            if (dat[0] & 0xF0) == 0xF0:
                return {"retry": parse_retry(dat, self.dcid)}
            is_long = (dat[0] & 0x80) != 0
            if is_long:
                lt = (dat[0] >> 4) & 0x03
                if lt == 0:
                    # Extract server SCID from Initial header
                    p = 5
                    dl2 = dat[p]; p += 1 + dl2
                    sl2 = dat[p]; self.srv_scid = dat[p + 1:p + 1 + sl2]
                    _, pt = open_pkt(dat, self.init_rx)
                    # parse CRYPTO frames
                    fp = 0
                    while fp < len(pt):
                        ft = pt[fp]; fp += 1
                        if ft == 0x00 or ft == 0x01:
                            continue
                        if ft == 0x02:
                            _, fp = vi_get(pt, fp); _, fp = vi_get(pt, fp)
                            rc, fp = vi_get(pt, fp); _, fp = vi_get(pt, fp)
                            continue
                        if ft == 0x06:
                            off, fp = vi_get(pt, fp); cl, fp = vi_get(pt, fp)
                            if off + cl > len(sh_buf):
                                sh_buf.extend(b"\x00" * (off + cl - len(sh_buf)))
                            sh_buf[off:off + cl] = pt[fp:fp + cl]
                            fp += cl
                            continue
                        break
                    if not sh_done and len(sh_buf) >= 4:
                        ml = int.from_bytes(sh_buf[1:4], "big")
                        if len(sh_buf) >= 4 + ml:
                            self.sh = bytes(sh_buf[:4 + ml])
                            # extract server x25519 key share
                            sp = 4 + 2 + 32
                            sl = self.sh[sp]; sp += 1 + sl + 2 + 1
                            el = struct.unpack("!H", self.sh[sp:sp + 2])[0]; sp += 2
                            ee = sp + el
                            srv_pub = None
                            while sp + 4 <= ee:
                                et, ekl = struct.unpack("!HH", self.sh[sp:sp + 4]); sp += 4
                                if et == 0x0033:
                                    grp, kl = struct.unpack("!HH", self.sh[sp:sp + 4])
                                    if grp == 0x001D and kl == 32:
                                        srv_pub = self.sh[sp + 4:sp + 36]
                                sp += ekl
                            shared = self.priv.exchange(x25519.X25519PublicKey.from_public_bytes(srv_pub))
                            zeros = b"\x00" * 32
                            emp = hashlib.sha256(b"").digest()
                            early = hkdf_extract(zeros, psk_bytes if psk_bytes else zeros)
                            d1 = derive_secret(early, "derived", emp)
                            hs_sec = hkdf_extract(d1, shared)
                            chsh = hashlib.sha256(self.ch + self.sh).digest()
                            self.c_hs_sec = derive_secret(hs_sec, "c hs traffic", chsh)
                            self.s_hs_sec = derive_secret(hs_sec, "s hs traffic", chsh)
                            self.hs_tx = derive_quic_keys(self.c_hs_sec)
                            self.hs_rx = derive_quic_keys(self.s_hs_sec)
                            d2 = derive_secret(hs_sec, "derived", emp)
                            self.master = hkdf_extract(d2, zeros)
                            sh_done = True
                elif lt == 2 and sh_done:
                    _, pt = open_pkt(dat, self.hs_rx)
                    fp = 0
                    while fp < len(pt):
                        ft = pt[fp]; fp += 1
                        if ft == 0x00 or ft == 0x01:
                            continue
                        if ft == 0x06:
                            off, fp = vi_get(pt, fp); cl, fp = vi_get(pt, fp)
                            if off + cl > len(hs_buf):
                                hs_buf.extend(b"\x00" * (off + cl - len(hs_buf)))
                            hs_buf[off:off + cl] = pt[fp:fp + cl]
                            fp += cl
                            continue
                        break
                    # Check if EE + Cert + CV + Finished all arrived
                    msgs = []
                    mp = 0
                    while mp + 4 <= len(hs_buf):
                        mt = hs_buf[mp]
                        ml = int.from_bytes(hs_buf[mp + 1:mp + 4], "big")
                        if mp + 4 + ml > len(hs_buf):
                            break
                        msgs.append((mt, bytes(hs_buf[mp:mp + 4 + ml])))
                        mp += 4 + ml
                    types = [m[0] for m in msgs]
                    if 0x08 in types and 0x0B in types and 0x0F in types and 0x14 in types:
                        ee_m, c_m, cv_m, fin_m = msgs[0][1], msgs[1][1], msgs[2][1], msgs[3][1]
                        # Verify CertificateVerify signature
                        th_cv = hashlib.sha256(self.ch + self.sh + ee_m + c_m).digest()
                        clen = int.from_bytes(c_m[8:11], "big")
                        self.cert_der = c_m[11:11 + clen]
                        sig_alg, slen = struct.unpack("!HH", cv_m[4:8])
                        sig = cv_m[8:8 + slen]
                        self.cert = verify_cert_verify(self.cert_der, th_cv, sig_alg, sig)
                        # Verify Server Finished
                        th_fin = hashlib.sha256(self.ch + self.sh + ee_m + c_m + cv_m).digest()
                        fk = hkdf_expand_label(self.s_hs_sec, "finished", b"", 32)
                        expect_fin = hmac.new(fk, th_fin, hashlib.sha256).digest()
                        if fin_m[4:36] != expect_fin:
                            raise RuntimeError("server Finished MAC mismatch")
                        th_sfin = hashlib.sha256(self.ch + self.sh + ee_m + c_m + cv_m + fin_m).digest()
                        c_ap = derive_secret(self.master, "c ap traffic", th_sfin)
                        s_ap = derive_secret(self.master, "s ap traffic", th_sfin)
                        self.ap_tx = derive_quic_keys(c_ap)
                        self.ap_rx = derive_quic_keys(s_ap)
                        # Send Client Finished
                        c_fk = hkdf_expand_label(self.c_hs_sec, "finished", b"", 32)
                        c_vd = hmac.new(c_fk, th_sfin, hashlib.sha256).digest()
                        c_fin = b"\x14\x00\x00\x20" + c_vd
                        th_cfin = hashlib.sha256(self.ch + self.sh + ee_m + c_m + cv_m + fin_m + c_fin).digest()
                        self.res_master = derive_secret(self.master, "res master", th_cfin)
                        cf = b"\x06" + vi_put(0) + vi_put(len(c_fin)) + c_fin
                        cpkt = seal_long(0x20, self.srv_scid, self.scid, self.pn_hs, self.hs_tx, cf)
                        self.pn_hs += 1
                        self.sock.sendto(cpkt, self.addr)
                        # Drain SETTINGS + NewSessionTicket
                        self._drain_post_hs(timeout=2.0)
                        return {"ok": True, "scid": self.srv_scid, "cert": self.cert, "ticket": self.ticket}
        raise TimeoutError("QUIC handshake timed out")

    def _drain_post_hs(self, timeout=2.0):
        dl = time.monotonic() + timeout
        while time.monotonic() < dl and not (self.settings_seen and self.ticket):
            try:
                dat, _ = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            if (dat[0] & 0x80) != 0:
                continue
            try:
                _, pt = open_pkt(dat, self.ap_rx, dcid_len=len(self.scid))
            except Exception:
                continue
            fp = 0
            while fp < len(pt):
                ft = pt[fp]; fp += 1
                if ft in (0x00, 0x01):
                    continue
                if ft == 0x06:
                    _, fp = vi_get(pt, fp); cl, fp = vi_get(pt, fp)
                    msg = pt[fp:fp + cl]; fp += cl
                    if len(msg) > 16 and msg[0] == 0x04:
                        nl = msg[12]
                        nonce = msg[13:13 + nl]
                        tl = struct.unpack("!H", msg[13 + nl:15 + nl])[0]
                        blob = msg[15 + nl:15 + nl + tl]
                        psk = hkdf_expand_label(self.res_master, "resumption", nonce, 32)
                        self.ticket = (nonce, blob, psk)
                    continue
                if (ft & 0xF8) == 0x08:
                    sid, fp = vi_get(pt, fp)
                    if ft & 0x04:
                        _, fp = vi_get(pt, fp)
                    if ft & 0x02:
                        sl, fp = vi_get(pt, fp)
                    else:
                        sl = len(pt) - fp
                    if sid == 3 and sl >= 2 and pt[fp] == 0x00:
                        self.settings_seen = True
                    fp += sl
                    continue
                break

    def send_ack(self, largest_pn):
        f = b"\x02" + vi_put(largest_pn) + vi_put(0) + vi_put(0) + vi_put(0)
        pkt = seal_short(self.srv_scid, self.pn_ap, self.ap_tx, f)
        self.pn_ap += 1
        self.sock.sendto(pkt, self.addr)

    def h3_request(self, sid, method, authority, path, headers=None, body=b"",
                   send_ack=True, expect_retx=False, timeout=8.0):
        h3 = h3_encode_req(method, authority, path, headers=headers, body=body)
        sf = bytes([0x08 | 0x04 | 0x02 | 0x01]) + vi_put(sid) + vi_put(0) + vi_put(len(h3)) + h3
        pkt = seal_short(self.srv_scid, self.pn_ap, self.ap_tx, sf)
        self.pn_ap += 1
        self.sock.sendto(pkt, self.addr)
        return self.h3_recv(sid, send_ack=send_ack, expect_retx=expect_retx, timeout=timeout)

    def h3_recv(self, sid, send_ack=True, expect_retx=False, timeout=8.0):
        buf = bytearray()
        rx_pns = []
        dl = time.monotonic() + timeout
        got_fin = False
        while time.monotonic() < dl:
            try:
                dat, _ = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            if (dat[0] & 0x80) != 0:
                continue
            try:
                pn, pt = open_pkt(dat, self.ap_rx, dcid_len=len(self.scid))
            except Exception:
                continue
            fp = 0
            while fp < len(pt):
                ft = pt[fp]; fp += 1
                if ft in (0x00, 0x01):
                    continue
                if ft == 0x02:
                    _, fp = vi_get(pt, fp); _, fp = vi_get(pt, fp)
                    rc, fp = vi_get(pt, fp); _, fp = vi_get(pt, fp)
                    continue
                if ft == 0x06:
                    _, fp = vi_get(pt, fp); cl, fp = vi_get(pt, fp)
                    msg = pt[fp:fp + cl]; fp += cl
                    if len(msg) > 16 and msg[0] == 0x04:
                        nl = msg[12]
                        nonce = msg[13:13 + nl]
                        tl = struct.unpack("!H", msg[13 + nl:15 + nl])[0]
                        blob = msg[15 + nl:15 + nl + tl]
                        psk = hkdf_expand_label(self.res_master, "resumption", nonce, 32)
                        self.ticket = (nonce, blob, psk)
                    continue
                if (ft & 0xF8) == 0x08:
                    rsid, fp = vi_get(pt, fp)
                    off = 0
                    if ft & 0x04:
                        off, fp = vi_get(pt, fp)
                    if ft & 0x02:
                        sl, fp = vi_get(pt, fp)
                    else:
                        sl = len(pt) - fp
                    data = pt[fp:fp + sl]; fp += sl
                    if rsid == sid:
                        rx_pns.append(pn)
                        if off + len(data) > len(buf):
                            buf.extend(b"\x00" * (off + len(data) - len(buf)))
                        buf[off:off + len(data)] = data
                        if ft & 0x01:
                            got_fin = True
                    continue
                break
            if got_fin and not expect_retx:
                if send_ack and rx_pns:
                    self.send_ack(max(rx_pns))
                st, hdrs, bdy = h3_decode_resp(bytes(buf))
                return st, hdrs, bdy, rx_pns
            if got_fin and expect_retx and len(set(rx_pns)) >= 2:
                if send_ack and rx_pns:
                    self.send_ack(max(rx_pns))
                st, hdrs, bdy = h3_decode_resp(bytes(buf))
                return st, hdrs, bdy, rx_pns
        if got_fin:
            if send_ack and rx_pns:
                self.send_ack(max(rx_pns))
            st, hdrs, bdy = h3_decode_resp(bytes(buf))
            return st, hdrs, bdy, rx_pns
        raise TimeoutError(f"H3 response timeout on stream {sid}")


class SerialPump:
    def __init__(self, path):
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.s.connect(path)
        self.s.settimeout(0.2)
        self.buf = bytearray()
        self.lock = threading.Lock()
        self.stop = False
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while not self.stop:
            try:
                d = self.s.recv(4096)
                if not d:
                    break
                with self.lock:
                    self.buf.extend(d)
            except socket.timeout:
                pass
            except OSError:
                break

    def text(self):
        with self.lock:
            return self.buf.decode("utf-8", "replace")

    def run_cmd(self, cmd, timeout=8.0):
        start = len(self.text())
        try:
            self.s.sendall((cmd + "\n").encode("utf-8"))
        except OSError:
            return ""
        dl = time.monotonic() + timeout
        while time.monotonic() < dl:
            t = self.text()[start:]
            if "yam@kernel ~ %" in t:
                return t
            time.sleep(0.15)
        return self.text()[start:]

    def close(self):
        self.stop = True
        try:
            self.s.close()
        except Exception:
            pass


def http_req(port, method, path, body=None, headers=None, timeout=10.0, use_tls=False):
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        if isinstance(body, (dict, list)):
            data = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        elif isinstance(body, str):
            data = body.encode("utf-8")
        else:
            data = body
    req = urllib.request.Request(
        f"{'https' if use_tls else 'http'}://127.0.0.1:{port}{path}",
        data=data, headers=hdrs, method=method,
    )
    ctx = None
    if use_tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read().decode("utf-8", "replace")


def gen_self_signed(cn, crt_path, key_path):
    key = ec.generate_private_key(ec.SECP256R1())
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(subj).issuer_name(subj)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - __import__("datetime").timedelta(days=1))
            .not_valid_after(now + __import__("datetime").timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
            .sign(key, hashes.SHA256()))
    with open(crt_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM,
                                  serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    return cert.fingerprint(hashes.SHA256()).hex()


def start_backend(port):
    hits = {"n": 0}
    lock = threading.Lock()
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass
        def do_GET(self):
            with lock:
                hits["n"] += 1
                cnt = hits["n"]
            body = json.dumps({"backend": "h3-lb-ok", "path": self.path, "hit": cnt}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "public, s-maxage=60")
            self.end_headers()
            self.wfile.write(body)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, hits


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("iso", nargs="?", default="build/yamkernel.iso")
    ap.add_argument("disk", nargs="?", default="build/yamos-fat32.disk")
    ap.add_argument("--timeout", type=float, default=150.0)
    args = ap.parse_args()

    http_port = pick_free_port()
    web_port = pick_free_port()
    https_port = pick_free_port()
    quic_port = pick_free_port(udp=True)
    be_port = pick_free_port()

    be_srv, be_hits = start_backend(be_port)
    tmp = tempfile.mkdtemp(prefix="yamos-quic-")
    scratch = os.path.join(tmp, "disk.img")
    shutil.copy2(args.disk, scratch)
    ser_sock = os.path.join(tmp, "serial.sock")

    # Seed vhost + rotated cert + Admin password
    rot_crt = os.path.join(tmp, "rot.crt")
    rot_key = os.path.join(tmp, "rot.key")
    rot_fp = gen_self_signed("h3-rotated.corp.local", rot_crt, rot_key)

    site_toml = os.path.join(tmp, "h3.toml")
    with open(site_toml, "w") as f:
        f.write(
            f'host = "h3.corp.local"\n'
            f'upstream = "10.0.2.2:{be_port}"\n'
            f'waf = "on"\n'
            f'proxy_cache = "on"\n'
            f'proxy_cache_zone = "h3zone"\n'
            f'proxy_cache_default_ttl_s = "60"\n'
            f'[[rewrite]]\n'
            f'pattern = "/old/*"\n'
            f'target = "/new/$1"\n'
            f'[[location]]\n'
            f'match = "/api/"\n'
            f'upstream = "10.0.2.2:{be_port}"\n'
            f'[[location]]\n'
            f'match = "/new/"\n'
            f'upstream = "10.0.2.2:{be_port}"\n'
            f'[[location]]\n'
            f'match = "/cached/"\n'
            f'upstream = "10.0.2.2:{be_port}"\n'
            f'proxy_cache = "on"\n'
            f'proxy_cache_zone = "h3zone"\n'
            f'proxy_cache_default_ttl_s = "60"\n'
        )
    svc_f = os.path.join(tmp, "services.conf")
    with open(svc_f, "w", encoding="utf-8", newline="\n") as f:
        f.write("# schema=yamos.config/v1\nyamweb=1\n")
    seed_f = os.path.join(tmp, "test-seed")
    with open(seed_f, "w") as f:
        f.write("root=RootPass123!\n")

    for cmd in [
        ["mdel", "-i", scratch, "::/etc/yamos/services.conf"],
        ["mdel", "-i", scratch, "::/etc/yamos/passwd"],
        ["mdel", "-i", scratch, "::/etc/yamos/shadow"],
        ["mdel", "-i", scratch, "::/etc/yamos/test-seed"],
        ["mmd", "-i", scratch, "::/etc/yamos/sites"],
        ["mmd", "-i", scratch, "::/etc/yamos/certs"],
    ]:
        subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["mcopy", "-o", "-i", scratch, svc_f, "::/etc/yamos/services.conf"], check=True)
    subprocess.run(["mcopy", "-o", "-i", scratch, seed_f, "::/etc/yamos/test-seed"], check=True)
    subprocess.run(["mcopy", "-o", "-i", scratch, site_toml, "::/etc/yamos/sites/h3.toml"], check=True)
    subprocess.run(["mcopy", "-o", "-i", scratch, rot_crt, "::/etc/yamos/certs/rot.crt"], check=True)
    subprocess.run(["mcopy", "-o", "-i", scratch, rot_key, "::/etc/yamos/certs/rot.key"], check=True)

    qemu_cmd = [
        "qemu-system-x86_64", "-machine", "q35", "-cpu", "max", "-smp", "2", "-m", "512M",
        "-cdrom", args.iso,
        "-drive", f"file={scratch},format=raw,if=none,id=vd0",
        "-device", "virtio-blk-pci,drive=vd0",
        "-netdev", (
            f"user,id=net0,"
            f"hostfwd=tcp::{http_port}-:80,"
            f"hostfwd=tcp::{web_port}-:8080,"
            f"hostfwd=tcp::{https_port}-:443,"
            f"hostfwd=udp::{quic_port}-:443"
        ),
        "-device", "virtio-net-pci,netdev=net0",
        "-display", "none",
        "-serial", f"unix:{ser_sock},server=on,wait=off",
        "-boot", "d", "-no-reboot", "-no-shutdown",
    ]
    proc = subprocess.Popen(qemu_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    checks = []

    def check(name, ok, detail=""):
        checks.append((name, bool(ok)))
        print(f"[QUIC-PROBE] {'PASS' if ok else 'FAIL'} {name}" + (f" ({detail})" if detail else ""), flush=True)

    try:
        dl = time.monotonic() + 20.0
        while time.monotonic() < dl and not os.path.exists(ser_sock):
            time.sleep(0.1)
        ser = SerialPump(ser_sock)
        dl = time.monotonic() + args.timeout
        while time.monotonic() < dl:
            if "System ready" in ser.text():
                time.sleep(2.0)
                break
            time.sleep(0.3)

        ready = False
        for _ in range(60):
            try:
                st, _, b = http_req(web_port, "GET", "/__admin/quic", timeout=5.0)
                if st == 200 and '"ok":true' in b:
                    ready = True
                    break
            except Exception:
                pass
            time.sleep(0.5)
        if not ready:
            print("[QUIC-PROBE] serial tail:\n" + ser.text()[-2500:], flush=True)
            raise RuntimeError("yamweb quic endpoint did not become ready")

        # 1. udp_hardening_and_small_initial_drop
        us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        us.settimeout(0.8)
        small_init = bytes([0xC0, 0, 0, 0, 1, 8]) + os.urandom(8) + bytes([8]) + os.urandom(8) + bytes(60)
        us.sendto(small_init, ("127.0.0.1", quic_port))
        got_reply = False
        try:
            _ = us.recvfrom(2048)
            got_reply = True
        except socket.timeout:
            pass
        us.close()
        time.sleep(0.3)
        _, _, qb1 = http_req(web_port, "GET", "/__admin/quic")
        qj1 = json.loads(qb1)
        dp_out = ser.run_cmd("cat /proc/net_datapath")
        yfw_qd = 0
        for tok in dp_out.split():
            if tok.startswith("quic_initial_drops="):
                try:
                    yfw_qd = int(tok.split("=", 1)[1])
                except Exception:
                    pass
        app_qd = qj1.get("small_initial_drops", 0)
        check("udp_hardening_and_small_initial_drop",
              not got_reply and (app_qd >= 1 or yfw_qd >= 1),
              f"reply={got_reply} yfw_drops={yfw_qd} app_drops={app_qd}")

        # 2. quic_stateless_retry_token_defense
        http_req(web_port, "POST", "/__admin/quic/config", {"require_retry": True})
        qc_r = QuicClient("127.0.0.1", quic_port)
        rres = qc_r.handshake("h3.corp.local", timeout=5.0)
        retry_ok = "retry" in rres and rres["retry"] is not None and rres["retry"]["tag_ok"]
        bad_tok_ok = False
        real_tok_ok = False
        if retry_ok:
            tok = rres["retry"]["token"]
            qc_bad = QuicClient("127.0.0.1", quic_port)
            bad_tok = bytearray(tok); bad_tok[-1] ^= 0xFF
            qc_bad.send_initial_ch("h3.corp.local", token=bytes(bad_tok))
            qc_bad.sock.settimeout(0.7)
            try:
                _ = qc_bad.sock.recvfrom(2048)
            except socket.timeout:
                bad_tok_ok = True
            qc_bad.close()
            qc_good = QuicClient("127.0.0.1", quic_port)
            gr = qc_good.handshake("h3.corp.local", token=tok, timeout=6.0)
            real_tok_ok = bool(gr.get("ok"))
            qc_good.close()
        qc_r.close()
        http_req(web_port, "POST", "/__admin/quic/config", {"require_retry": False})
        _, _, qb2 = http_req(web_port, "GET", "/__admin/quic")
        qj2 = json.loads(qb2)
        check("quic_stateless_retry_token_defense",
              retry_ok and bad_tok_ok and real_tok_ok and qj2.get("retry_sent", 0) >= 1 and qj2.get("retry_rejected", 0) >= 1,
              f"tag_ok={retry_ok} bad_rej={bad_tok_ok} real_ok={real_tok_ok} sent={qj2.get('retry_sent')} rej={qj2.get('retry_rejected')}")

        # 3. quic_tls13_h3_handshake_and_sni
        qc = QuicClient("127.0.0.1", quic_port)
        hs = qc.handshake("h3.corp.local", timeout=6.0)
        scid0 = hs["scid"][0]
        check("quic_tls13_h3_handshake_and_sni",
              hs.get("ok") and (scid0 & 0xF0) == 0xA0 and qc.settings_seen and qc.ticket is not None,
              f"scid0=0x{scid0:02x} settings={qc.settings_seen} ticket={qc.ticket is not None}")

        # 4. h3_unified_pipeline_vhost_rewrite_waf_cache_lb
        st_rw, hdr_rw, b_rw, _ = qc.h3_request(0, "GET", "h3.corp.local", "/old/item")
        st_waf, _, b_waf, _ = qc.h3_request(4, "GET", "h3.corp.local", "/api/x?q=union%20select%201")
        st_c1, h_c1, b_c1, _ = qc.h3_request(8, "GET", "h3.corp.local", "/cached/doc")
        st_c2, h_c2, b_c2, _ = qc.h3_request(12, "GET", "h3.corp.local", "/cached/doc")
        check("h3_unified_pipeline_vhost_rewrite_waf_cache_lb",
              st_rw == 200 and "h3-lb-ok" in b_rw.decode("utf-8", "replace") and "/new/item" in b_rw.decode("utf-8", "replace")
              and st_waf == 403
              and st_c1 == 200 and st_c2 == 200
              and h_c1.get("x-cache-status") == "MISS" and h_c2.get("x-cache-status") == "HIT",
              f"rw={st_rw} waf={st_waf} c1={st_c1}:{h_c1.get('x-cache-status')} c2={st_c2}:{h_c2.get('x-cache-status')} h1keys={sorted(h_c1.keys())}")

        # 5. quic_0rtt_early_data_and_anti_replay
        t_nonce, t_blob, t_psk = qc.ticket
        fixed_rand = os.urandom(32)
        qc0 = QuicClient("127.0.0.1", quic_port)
        qc0.send_initial_ch("h3.corp.local", psk_ticket=t_blob, psk_bytes=t_psk, cli_rand=fixed_rand)
        qc0.send_0rtt_req("GET", "h3.corp.local", "/api/early")
        time.sleep(0.3)
        # Replay exact same ClientHello (same cli_rand & ticket) with fresh DCID
        qcr = QuicClient("127.0.0.1", quic_port)
        qcr.send_initial_ch("h3.corp.local", psk_ticket=t_blob, psk_bytes=t_psk, cli_rand=fixed_rand)
        qcr.send_0rtt_req("GET", "h3.corp.local", "/api/replay")
        time.sleep(0.3)
        qc0.close(); qcr.close()
        _, _, qb5 = http_req(web_port, "GET", "/__admin/quic")
        qj5 = json.loads(qb5)
        check("quic_0rtt_early_data_and_anti_replay",
              qj5.get("zero_rtt_accepted", 0) >= 1 and qj5.get("zero_rtt_rejected", 0) >= 1,
              f"accepted={qj5.get('zero_rtt_accepted')} rejected={qj5.get('zero_rtt_rejected')}")

        # 6. quic_loss_detection_retransmit_and_rtt
        st_l, _, _, pns_l = qc.h3_request(16, "GET", "h3.corp.local", "/api/loss",
                                          send_ack=True, expect_retx=True, timeout=6.0)
        time.sleep(0.2)
        _, _, qb6 = http_req(web_port, "GET", "/__admin/quic")
        qj6 = json.loads(qb6)
        check("quic_loss_detection_retransmit_and_rtt",
              st_l == 200 and len(set(pns_l)) >= 2 and qj6.get("packets_retransmitted", 0) >= 1 and qj6.get("rtt_count", 0) >= 1,
              f"st={st_l} pns={pns_l} retx={qj6.get('packets_retransmitted')} rtt_cnt={qj6.get('rtt_count')}")
        qc.close()

        # 7. https_altsvc_and_cert_hotswap
        st_h1, hh_h1, _ = http_req(https_port, "GET", "/status", use_tls=True)
        st_pl, hh_pl, _ = http_req(web_port, "GET", "/status", use_tls=False)
        sw_st, _, sw_b = http_req(web_port, "POST", "/__admin/sni", {
            "host": "h3-rotated.corp.local",
            "cert_path": "/etc/yamos/certs/rot.crt",
            "key_path": "/etc/yamos/certs/rot.key",
        })
        time.sleep(0.4)
        qc_rot = QuicClient("127.0.0.1", quic_port)
        hs_rot = qc_rot.handshake("h3-rotated.corp.local", timeout=6.0)
        got_fp = hs_rot["cert"].fingerprint(hashes.SHA256()).hex()
        qc_rot.close()
        check("https_altsvc_and_cert_hotswap",
              st_h1 == 200 and 'h3=":443"' in hh_h1.get("alt-svc", "")
              and "alt-svc" not in hh_pl
              and sw_st == 200 and got_fp == rot_fp,
              f"alt_svc={hh_h1.get('alt-svc')} plain_alt={'alt-svc' in hh_pl} sw={sw_st} fp_match={got_fp==rot_fp}")

        # 8. quic_telemetry_metrics_and_admin_api
        _, _, mtxt = http_req(web_port, "GET", "/metrics")
        un_st, _, _ = http_req(http_port, "GET", "/api/admin/quic/status")
        lg_st, lg_h, lg_b = http_req(http_port, "POST", "/api/admin/login",
                                     {"user": "root", "password": "RootPass123!"})
        cookie = lg_h.get("set-cookie", "").split(";", 1)[0]
        ad_st, _, ad_b = http_req(http_port, "GET", "/api/admin/quic/status", headers={"Cookie": cookie})
        m_ok = ("yamweb_quic_handshakes_total " in mtxt
                and 'yamweb_quic_rtt_ms_bucket{le="100"}' in mtxt
                and "yamweb_quic_zero_rtt_accepted_total " in mtxt)
        check("quic_telemetry_metrics_and_admin_api",
              m_ok and un_st == 401 and lg_st == 200 and ad_st == 200 and '"ok":true' in ad_b,
              f"m_ok={m_ok} un={un_st} lg={lg_st} ad={ad_st}")

    finally:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        ser.close()
        be_srv.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)

    passed = sum(1 for _, ok in checks if ok)
    print(f"[QUIC-PROBE] RESULT: {passed}/{len(checks)} passed", flush=True)
    raise SystemExit(0 if passed == len(checks) else 1)


if __name__ == "__main__":
    main()
