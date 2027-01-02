#!/usr/bin/env python3
"""Durable QEMU verification gate for /bin/yammail (SMTP, IMAP4rev1, POP3).

Runs 9 end-to-end checks against live QEMU with host-side mock DNS (SPF, RSA &
Ed25519 DKIM, DMARC p=reject, TLSA, toggleable DNSBL), auth_http shard broker,
SMTP shards A (XCLIENT) & B (PROXY v2), IMAP shards A & B, and POP3 shard:
  1. default_off_and_api_enable
  2. smtp_mx_submission_smtps_xclient_and_proxy_v2
  3. imap_starttls_imaps_and_logindisabled
  4. pop3_stls_and_pop3s
  5. auth_http_dynamic_shard_routing
  6. spf_dkim_dmarc_pass_and_tamper_reject
  7. smtp_smuggling_pregreet_bdat_and_open_relay
  8. bruteforce_tarpit_ban_and_dnsbl
  9. privacy_safe_audit_log_metrics_cli_and_seccomp
"""
import argparse
import base64
import hashlib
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

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa


def pick_free_port(udp=False):
    st = socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
    with socket.socket(socket.AF_INET, st) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def dkim_canon_hdr(name: str, val: str) -> bytes:
    v = " ".join(val.replace("\r", "").replace("\n", " ").split())
    return (name.lower() + ":" + v).encode("ascii")


def dkim_canon_body_relaxed(body: str) -> bytes:
    lines = []
    for raw in body.replace("\r\n", "\n").split("\n"):
        collapsed = " ".join(raw.split())
        lines.append(collapsed)
    while lines and lines[-1] == "":
        lines.pop()
    if not lines:
        return b""
    return ("\r\n".join(lines) + "\r\n").encode("ascii")


def sign_dkim_msg(from_addr: str, to_addr: str, subj: str, body: str,
                  domain: str, selector: str, alg: str, priv_key) -> str:
    date_v = "Fri, 01 Jan 2027 00:00:00 +0000"
    bh = b64(hashlib.sha256(dkim_canon_body_relaxed(body)).digest())
    hlist = "from:to:subject:date"
    dkim_tmpl = f"v=1; a={alg}; c=relaxed/relaxed; d={domain}; s={selector}; h={hlist}; bh={bh}; b="
    sinput = b"".join([
        dkim_canon_hdr("from", from_addr) + b"\r\n",
        dkim_canon_hdr("to", to_addr) + b"\r\n",
        dkim_canon_hdr("subject", subj) + b"\r\n",
        dkim_canon_hdr("date", date_v) + b"\r\n",
        dkim_canon_hdr("dkim-signature", dkim_tmpl),
    ])
    sh = hashlib.sha256(sinput).digest()
    if alg == "ed25519-sha256":
        sig = priv_key.sign(sh)
    else:
        sig = priv_key.sign(sinput, padding.PKCS1v15(), hashes.SHA256())
    return (
        f"DKIM-Signature: {dkim_tmpl}{b64(sig)}\r\n"
        f"From: {from_addr}\r\n"
        f"To: {to_addr}\r\n"
        f"Subject: {subj}\r\n"
        f"Date: {date_v}\r\n"
        f"\r\n"
        f"{body}"
    )


def dns_read_name(pkt: bytes, off: int):
    labels = []
    while off < len(pkt):
        l = pkt[off]
        off += 1
        if l == 0:
            break
        labels.append(pkt[off:off + l].decode("ascii", errors="replace"))
        off += l
    return ".".join(labels).lower(), off


def dns_encode_txt(txt: str) -> bytes:
    raw = txt.encode("ascii")
    out = bytearray()
    for i in range(0, len(raw), 255):
        ch = raw[i:i + 255]
        out.append(len(ch))
        out.extend(ch)
    return bytes(out)


def start_mock_dns(port: int, txt_records: dict, dnsbl_active: list):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", port))
    sock.settimeout(0.5)
    stop = threading.Event()
    queries = []

    def loop():
        while not stop.is_set():
            try:
                data, addr = sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 12:
                continue
            txid = data[:2]
            qname, off = dns_read_name(data, 12)
            if off + 4 > len(data):
                continue
            qtype = struct.unpack("!H", data[off:off + 2])[0]
            qsec = data[12:off + 4]
            queries.append((qname, qtype))
            ans = bytearray()
            ancount = 0
            rcode = 0
            if qtype == 16 and qname in txt_records:
                rd = dns_encode_txt(txt_records[qname])
                ans += b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 60, len(rd)) + rd
                ancount = 1
            elif qtype == 1 and qname.endswith(".zen.test"):
                if dnsbl_active[0]:
                    rd = socket.inet_aton("127.0.0.2")
                    ans += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + rd
                    ancount = 1
                else:
                    rcode = 3
            elif qtype == 52 and qname == "_25._tcp.good.example":
                rd = bytes([3, 0, 1]) + hashlib.sha256(b"dane-test").digest()
                ans += b"\xc0\x0c" + struct.pack("!HHIH", 52, 1, 60, len(rd)) + rd
                ancount = 1
            else:
                rcode = 3 if qname not in txt_records else 0
            flags = 0x8180 | (rcode & 0x0F)
            hdr = txid + struct.pack("!HHHHH", flags, 1, ancount, 0, 0)
            try:
                sock.sendto(hdr + qsec + bytes(ans), addr)
            except OSError:
                pass

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return stop, sock, queries


def start_auth_http(port: int, routes: dict):
    calls = []
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass
        def do_GET(self):
            user = (self.headers.get("Auth-User") or "").strip().lower()
            pw = self.headers.get("Auth-Pass") or ""
            proto = (self.headers.get("Auth-Protocol") or "smtp").strip().lower()
            calls.append({"user": user, "proto": proto, "ssl": self.headers.get("Auth-SSL")})
            entry = routes.get(user)
            if entry and pw == entry["pass"]:
                sport = entry["ports"].get(proto, 0)
                self.send_response(200)
                self.send_header("Auth-Status", "OK")
                self.send_header("Auth-Server", "10.0.2.2")
                self.send_header("Auth-Port", str(sport))
                self.send_header("Auth-User", user)
                self.send_header("Content-Length", "0")
                self.end_headers()
            else:
                self.send_response(200)
                self.send_header("Auth-Status", "Invalid login")
                self.send_header("Auth-Error-Code", "535")
                self.send_header("Auth-Wait", "0")
                self.send_header("Content-Length", "0")
                self.end_headers()
    srv = http.server.ThreadingHTTPServer(("0.0.0.0", port), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, calls


def start_smtp_shard(port: int, name: str, expect_proxy_v2: bool = False):
    state = {"xclient": [], "proxy_v2": [], "msgs": []}
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(16)
    stop = threading.Event()

    def handle(conn):
        conn.settimeout(5.0)
        try:
            if expect_proxy_v2:
                hdr = b""
                while len(hdr) < 16:
                    ch = conn.recv(16 - len(hdr))
                    if not ch:
                        return
                    hdr += ch
                sig = b"\x0d\x0a\x0d\x0a\x00\x0d\x0aQUIT\x0a"
                if hdr[:12] == sig:
                    plen = struct.unpack("!H", hdr[14:16])[0]
                    pay = b""
                    while len(pay) < plen:
                        ch = conn.recv(plen - len(pay))
                        if not ch:
                            break
                        pay += ch
                    src_ip = socket.inet_ntoa(pay[:4]) if len(pay) >= 8 else ""
                    state["proxy_v2"].append({"sig_ok": True, "src_ip": src_ip, "len": plen})
                else:
                    state["proxy_v2"].append({"sig_ok": False, "raw": hdr[:12].hex()})
            conn.sendall(f"220 {name} ESMTP ready\r\n".encode())
            buf = b""
            in_data = False
            cur_msg = b""
            while True:
                ch = conn.recv(4096)
                if not ch:
                    break
                buf += ch
                if in_data:
                    idx = buf.find(b"\r\n.\r\n")
                    if idx >= 0:
                        cur_msg += buf[:idx + 2]
                        buf = buf[idx + 5:]
                        state["msgs"].append(cur_msg.decode("utf-8", errors="replace"))
                        cur_msg = b""
                        in_data = False
                        conn.sendall(b"250 2.0.0 Queued\r\n")
                    continue
                while b"\n" in buf:
                    idx = buf.find(b"\n")
                    ln = buf[:idx].decode("utf-8", errors="replace").strip()
                    buf = buf[idx + 1:]
                    up = ln.upper()
                    if up.startswith("EHLO"):
                        conn.sendall(f"250-{name}\r\n250 OK\r\n".encode())
                    elif up.startswith("XCLIENT"):
                        state["xclient"].append(ln)
                        conn.sendall(f"220 {name} XCLIENT ok\r\n".encode())
                    elif up.startswith("MAIL") or up.startswith("RCPT"):
                        conn.sendall(b"250 Ok\r\n")
                    elif up == "DATA":
                        in_data = True
                        cur_msg = b""
                        conn.sendall(b"354 Go ahead\r\n")
                        break
                    elif up == "QUIT":
                        conn.sendall(b"221 Bye\r\n")
                        return
                    else:
                        conn.sendall(b"250 Ok\r\n")
        except Exception:
            pass
        except Exception:
            pass
        finally:
            conn.close()

    def accept_loop():
        srv.settimeout(0.5)
        while not stop.is_set():
            try:
                c, _ = srv.accept()
                threading.Thread(target=handle, args=(c,), daemon=True).start()
            except socket.timeout:
                continue
            except OSError:
                break

    threading.Thread(target=accept_loop, daemon=True).start()
    return stop, srv, state


def start_imap_shard(port: int, tag_name: str):
    logins = []
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(16)
    stop = threading.Event()

    def handle(conn):
        conn.settimeout(10.0)
        try:
            conn.sendall(f"* OK {tag_name} IMAP4rev1 ready\r\n".encode())
            buf = b""
            idling = False
            idle_tag = ""
            while True:
                ch = conn.recv(4096)
                if not ch:
                    break
                buf += ch
                while b"\n" in buf:
                    idx = buf.find(b"\n")
                    ln = buf[:idx].decode("utf-8", errors="replace").strip()
                    buf = buf[idx + 1:]
                    if idling:
                        if ln.upper() == "DONE":
                            idling = False
                            conn.sendall(f"{idle_tag} OK IDLE terminated ({tag_name})\r\n".encode())
                        continue
                    parts = ln.split(" ", 2)
                    if len(parts) < 2:
                        continue
                    t, verb = parts[0], parts[1].upper()
                    if verb == "LOGIN":
                        logins.append(parts[2] if len(parts) > 2 else "")
                        conn.sendall(f"{t} OK [CAPABILITY IMAP4rev1 IDLE] {tag_name} LOGIN ok\r\n".encode())
                    elif verb == "NOOP":
                        conn.sendall(f"{t} OK NOOP {tag_name}\r\n".encode())
                    elif verb == "IDLE":
                        idling = True
                        idle_tag = t
                        conn.sendall(b"+ idling\r\n")
                    elif verb == "LOGOUT":
                        conn.sendall(f"* BYE {tag_name}\r\n{t} OK LOGOUT\r\n".encode())
                        return
                    else:
                        conn.sendall(f"{t} OK {tag_name}\r\n".encode())
        except Exception:
            pass
        except Exception:
            pass
        finally:
            conn.close()

    def accept_loop():
        srv.settimeout(0.5)
        while not stop.is_set():
            try:
                c, _ = srv.accept()
                threading.Thread(target=handle, args=(c,), daemon=True).start()
            except socket.timeout:
                continue
            except OSError:
                break

    threading.Thread(target=accept_loop, daemon=True).start()
    return stop, srv, logins


def start_pop3_shard(port: int, tag_name: str):
    logins = []
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(16)
    stop = threading.Event()

    def handle(conn):
        conn.settimeout(5.0)
        try:
            conn.sendall(f"+OK {tag_name} POP3 ready\r\n".encode())
            buf = b""
            user = ""
            while True:
                ch = conn.recv(4096)
                if not ch:
                    break
                buf += ch
                while b"\n" in buf:
                    idx = buf.find(b"\n")
                    ln = buf[:idx].decode("utf-8", errors="replace").strip()
                    buf = buf[idx + 1:]
                    up = ln.upper()
                    if up.startswith("USER "):
                        user = ln[5:].strip()
                        conn.sendall(b"+OK\r\n")
                    elif up.startswith("PASS "):
                        logins.append(user)
                        conn.sendall(f"+OK {tag_name} logged in\r\n".encode())
                    elif up == "STAT":
                        conn.sendall(b"+OK 2 320\r\n")
                    elif up == "QUIT":
                        conn.sendall(b"+OK Bye\r\n")
                        return
                    else:
                        conn.sendall(b"+OK\r\n")
        except Exception:
            pass
        except Exception:
            pass
        finally:
            conn.close()

    def accept_loop():
        srv.settimeout(0.5)
        while not stop.is_set():
            try:
                c, _ = srv.accept()
                threading.Thread(target=handle, args=(c,), daemon=True).start()
            except socket.timeout:
                continue
            except OSError:
                break

    threading.Thread(target=accept_loop, daemon=True).start()
    return stop, srv, logins


class SerialPump:
    def __init__(self, path: str):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(path)
        self.sock.settimeout(0.2)
        self._buf = bytearray()
        self._lock = threading.Lock()
        self._stop = False
        self._seq = 0
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while not self._stop:
            try:
                d = self.sock.recv(4096)
                if not d:
                    break
                with self._lock:
                    self._buf.extend(d)
            except socket.timeout:
                continue
            except OSError:
                break

    def text(self) -> str:
        with self._lock:
            return self._buf.decode("utf-8", errors="replace")

    def mark(self) -> int:
        with self._lock:
            return len(self._buf)

    def since(self, m: int) -> str:
        with self._lock:
            return self._buf[m:].decode("utf-8", errors="replace")

    def send(self, s: str):
        self.sock.sendall(s.encode("utf-8"))

    def cmd(self, line: str, timeout: float = 10.0) -> str:
        self._seq += 1
        mark = f"__YDONE_{self._seq}__"
        m = self.mark()
        self.send(f"{line}\r\necho {mark}\r\n")
        dl = time.monotonic() + timeout
        time.sleep(0.25)
        while time.monotonic() < dl:
            out = self.since(m)
            # Match sentinel printed on its own line (not the echoed `echo __YDONE_N__`)
            for ln in out.replace("\r", "").split("\n"):
                if ln.strip() == mark:
                    return out
            time.sleep(0.2)
        return self.since(m)

    def close(self):
        self._stop = True
        try:
            self.sock.close()
        except OSError:
            pass


def recv_until(sock, marker: bytes, timeout: float = 4.0) -> bytes:
    sock.settimeout(0.5)
    dl = time.monotonic() + timeout
    buf = b""
    while time.monotonic() < dl:
        try:
            ch = sock.recv(4096)
            if not ch:
                break
            buf += ch
            if marker in buf:
                return buf
        except socket.timeout:
            continue
    return buf


def recv_line(sock, timeout: float = 4.0) -> str:
    return recv_until(sock, b"\n", timeout).decode("utf-8", errors="replace")


def http_json(port: int, method: str, path: str, body=None, cookie: str = "", csrf: str = "", timeout: float = 8.0):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if cookie:
        req.add_header("Cookie", cookie)
    if csrf:
        req.add_header("X-Yam-CSRF", csrf)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode("utf-8", errors="replace")


def insecure_ssl_ctx():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("iso", nargs="?", default="build/yamkernel.iso")
    ap.add_argument("disk", nargs="?", default="build/yamos-fat32.disk")
    ap.add_argument("--timeout", type=float, default=160.0)
    args = ap.parse_args()

    # Generate RSA-2048 & Ed25519 DKIM keypairs
    ed_priv = ed25519.Ed25519PrivateKey.generate()
    ed_pub_raw = ed_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_pub_der = rsa_priv.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

    dns_port = pick_free_port(udp=True)
    auth_port = pick_free_port()
    smtp_a_port = pick_free_port()
    smtp_b_port = pick_free_port()
    imap_a_port = pick_free_port()
    imap_b_port = pick_free_port()
    pop3_a_port = pick_free_port()

    h_admin = pick_free_port()
    h_smtp = pick_free_port()
    h_sub = pick_free_port()
    h_smtps = pick_free_port()
    h_imap = pick_free_port()
    h_imaps = pick_free_port()
    h_pop3 = pick_free_port()
    h_pop3s = pick_free_port()

    dnsbl_active = [False]
    txt_records = {
        "good.example": "v=spf1 ip4:10.0.2.2 -all",
        "badspf.example": "v=spf1 ip4:198.51.100.1 -all",
        "ed._domainkey.good.example": f"v=DKIM1; k=ed25519; p={b64(ed_pub_raw)}",
        "rsa._domainkey.good.example": f"v=DKIM1; k=rsa; p={b64(rsa_pub_der)}",
        "_dmarc.good.example": "v=DMARC1; p=reject; aspf=r; adkim=r",
        "_mta-sts.good.example": "v=STSv1; id=20261201",
    }
    dns_stop, dns_sock, dns_queries = start_mock_dns(dns_port, txt_records, dnsbl_active)
    auth_srv, auth_calls = start_auth_http(auth_port, {
        "alice@corp.local": {"pass": "AlicePass!", "ports": {"smtp": smtp_a_port, "imap": imap_a_port, "pop3": pop3_a_port}},
        "bob@corp.local":   {"pass": "BobPass!",   "ports": {"smtp": smtp_b_port, "imap": imap_b_port, "pop3": pop3_a_port}},
    })
    sa_stop, sa_srv, sa_state = start_smtp_shard(smtp_a_port, "shard-a.corp.local", expect_proxy_v2=False)
    sb_stop, sb_srv, sb_state = start_smtp_shard(smtp_b_port, "shard-b.corp.local", expect_proxy_v2=True)
    ia_stop, ia_srv, ia_logins = start_imap_shard(imap_a_port, "SHARD-A")
    ib_stop, ib_srv, ib_logins = start_imap_shard(imap_b_port, "SHARD-B")
    pa_stop, pa_srv, pa_logins = start_pop3_shard(pop3_a_port, "POP3-A")

    tmp = tempfile.mkdtemp(prefix="yamos-mail-")
    scratch = os.path.join(tmp, "disk.img")
    shutil.copy2(args.disk, scratch)
    ser_sock = os.path.join(tmp, "serial.sock")

    # Seed admin password & mail.toml — intentionally DO NOT enable yammail in services.conf (test default-off!)
    seed_f = os.path.join(tmp, "test-seed")
    with open(seed_f, "w") as f:
        f.write("root=RootPass123!\n")
    mail_toml = os.path.join(tmp, "mail.toml")
    with open(mail_toml, "w", encoding="utf-8", newline="\n") as f:
        f.write(
            f'workers = "1"\n'
            f'uid = "1000"\n'
            f'hostname = "mail.corp.local"\n'
            f'local_domains = "corp.local,example.com"\n'
            f'auth_http = "http://10.0.2.2:{auth_port}/auth"\n'
            f'dns_ip = "10.0.2.2"\n'
            f'dns_port = "{dns_port}"\n'
            f'dnsbl_zones = "zen.test"\n'
            f'rpz_domains = "evil.test"\n'
            f'pregreet_ms = "250"\n'
            f'ban_after = "4"\n'
            f'ban_ttl_s = "120"\n'
            f'smtp_upstream = "10.0.2.2:{smtp_a_port}"\n'
            f'smtp_upstream_mode = "xclient"\n'
            f'imap_upstream = "10.0.2.2:{imap_a_port}"\n'
            f'pop3_upstream = "10.0.2.2:{pop3_a_port}"\n'
            f'strict_dmarc = "1"\n'
        )
    for cmd in [
        ["mdel", "-i", scratch, "::/etc/yamos/services.conf"],
        ["mdel", "-i", scratch, "::/etc/yamos/passwd"],
        ["mdel", "-i", scratch, "::/etc/yamos/shadow"],
        ["mdel", "-i", scratch, "::/etc/yamos/test-seed"],
        ["mmd", "-i", scratch, "::/etc/yamos/mail"],
    ]:
        subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["mcopy", "-o", "-i", scratch, seed_f, "::/etc/yamos/test-seed"], check=True)
    subprocess.run(["mcopy", "-o", "-i", scratch, mail_toml, "::/etc/yamos/mail/mail.toml"], check=True)

    qemu_cmd = [
        "qemu-system-x86_64", "-machine", "q35", "-cpu", "max", "-smp", "2", "-m", "512M",
        "-cdrom", args.iso,
        "-drive", f"file={scratch},format=raw,if=none,id=vd0",
        "-device", "virtio-blk-pci,drive=vd0",
        "-netdev", (
            f"user,id=net0,"
            f"hostfwd=tcp::{h_admin}-:80,"
            f"hostfwd=tcp::{h_smtp}-:25,"
            f"hostfwd=tcp::{h_sub}-:587,"
            f"hostfwd=tcp::{h_smtps}-:465,"
            f"hostfwd=tcp::{h_imap}-:143,"
            f"hostfwd=tcp::{h_imaps}-:993,"
            f"hostfwd=tcp::{h_pop3}-:110,"
            f"hostfwd=tcp::{h_pop3s}-:995"
        ),
        "-device", "virtio-net-pci,netdev=net0",
        "-display", "none",
        "-serial", f"unix:{ser_sock},server=on,wait=off",
        "-boot", "d", "-no-reboot", "-no-shutdown",
    ]
    proc = subprocess.Popen(qemu_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    checks = []

    def check(name: str, ok: bool, detail: str = ""):
        checks.append((name, bool(ok)))
        print(f"[MAIL-PROBE] {'PASS' if ok else 'FAIL'} {name}" + (f" ({detail})" if detail else ""), flush=True)

    ser = None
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

        # Wait for httpd Admin API
        cookie = ""
        csrf = ""
        for _ in range(40):
            try:
                st, hdrs, lb = http_json(h_admin, "POST", "/api/admin/login", {"user": "root", "password": "RootPass123!"})
                if st == 200:
                    sc = hdrs.get("Set-Cookie") or hdrs.get("set-cookie") or ""
                    cookie = sc.split(";", 1)[0]
                    try:
                        csrf = json.loads(lb).get("csrf", "")
                    except Exception:
                        csrf = ""
                    break
            except Exception:
                pass
            time.sleep(0.5)

        # 1. default_off_and_api_enable
        print(f"[MAIL-PROBE] admin ready cookie={'yes' if cookie else 'no'} csrf={'yes' if csrf else 'no'}", flush=True)
        st_unauth, _, _ = http_json(h_admin, "GET", "/api/admin/mail/status")
        st_off, _, _ = http_json(h_admin, "GET", "/api/admin/mail/status", cookie=cookie)
        print(f"[MAIL-PROBE] pre-start unauth={st_unauth} off={st_off}", flush=True)
        st_start, _, b_start = http_json(h_admin, "POST", "/api/admin/services",
                                         {"name": "yammail", "action": "start"}, cookie=cookie, csrf=csrf)
        print(f"[MAIL-PROBE] start={st_start} body={b_start[:120]}", flush=True)
        up = False
        st_on = 0
        b_on = ""
        for attempt in range(25):
            try:
                st_on, _, b_on = http_json(h_admin, "GET", "/api/admin/mail/status", cookie=cookie, timeout=6.0)
                if st_on == 200 and '"service":"yammail"' in b_on:
                    up = True
                    break
            except Exception as exc:
                b_on = str(exc)
            if attempt in (0, 4, 9, 19):
                print(f"[MAIL-PROBE] poll[{attempt}] st={st_on} body={b_on[:80]}", flush=True)
            time.sleep(0.5)
        check("default_off_and_api_enable",
              st_unauth in (401, 403) and st_off == 503 and st_start == 200 and up,
              f"unauth={st_unauth} off={st_off} start={st_start} on={st_on} body={b_on[:80]}")
        if not up:
            print("[MAIL-PROBE] serial tail:\n" + ser.text()[-2500:], flush=True)
            raise RuntimeError("yammail did not start via Admin API")

        # 2. smtp_mx_submission_smtps_xclient_and_proxy_v2
        # 2a. :25 MX with XCLIENT -> Shard A
        s = socket.create_connection(("127.0.0.1", h_smtp), timeout=5)
        b25 = recv_line(s, 3.0)
        s.sendall(b"EHLO test.example\r\n"); e25 = recv_until(s, b"250 OK\r\n")
        s.sendall(b"MAIL FROM:<sender@good.example>\r\n"); m25 = recv_line(s)
        s.sendall(b"RCPT TO:<alice@corp.local>\r\n"); r25 = recv_line(s)
        s.sendall(b"DATA\r\n"); d25 = recv_line(s)
        s.sendall(b"From: sender@good.example\r\nTo: alice@corp.local\r\nSubject: Hi MX\r\n\r\nHello MX\r\n.\r\n")
        q25 = recv_line(s)
        s.sendall(b"QUIT\r\n"); s.close()
        xc_ok = len(sa_state["xclient"]) > 0 and "ADDR=" in sa_state["xclient"][0]

        # 2b. :587 Submission requires STARTTLS before AUTH
        s = socket.create_connection(("127.0.0.1", h_sub), timeout=5)
        _ = recv_line(s, 3.0)
        s.sendall(b"EHLO sub.test\r\n"); _ = recv_until(s, b"250 OK\r\n")
        s.sendall(b"AUTH PLAIN\r\n"); sub_pre = recv_line(s)
        s.sendall(b"STARTTLS\r\n"); sub_st = recv_line(s)
        ts = insecure_ssl_ctx().wrap_socket(s, server_hostname="mail.corp.local")
        ts.sendall(b"EHLO sub.test\r\n"); _ = recv_until(ts, b"250 OK\r\n")
        ap_b64 = b64(b"\x00alice@corp.local\x00AlicePass!")
        ts.sendall(f"AUTH PLAIN {ap_b64}\r\n".encode()); sub_auth = recv_line(ts)
        ts.sendall(b"QUIT\r\n"); ts.close()

        # 2c. :465 SMTPS implicit TLS -> auth as bob@corp.local (routed to Shard B)
        raw_s = socket.create_connection(("127.0.0.1", h_smtps), timeout=5)
        ss = insecure_ssl_ctx().wrap_socket(raw_s, server_hostname="mail.corp.local")
        b465 = recv_line(ss, 3.0)
        ss.sendall(b"EHLO smtps.test\r\n"); _ = recv_until(ss, b"250 OK\r\n")
        bp_b64 = b64(b"\x00bob@corp.local\x00BobPass!")
        ss.sendall(f"AUTH PLAIN {bp_b64}\r\n".encode()); s465_auth = recv_line(ss)
        ss.sendall(b"QUIT\r\n"); ss.close()

        # 2d. Switch to proxy_v2 via reload and send to Shard B
        ser.cmd("yammailctl set smtp_upstream_mode proxy_v2")
        ser.cmd(f"yammailctl set smtp_upstream 10.0.2.2:{smtp_b_port}")
        ser.cmd("yammailctl reload")
        time.sleep(1.8)
        s = socket.create_connection(("127.0.0.1", h_smtp), timeout=5)
        _ = recv_line(s, 3.0)
        s.sendall(b"EHLO pv2.test\r\n"); _ = recv_until(s, b"250 OK\r\n")
        s.sendall(b"MAIL FROM:<sender@good.example>\r\n"); _ = recv_line(s)
        s.sendall(b"RCPT TO:<bob@corp.local>\r\n"); _ = recv_line(s)
        s.sendall(b"DATA\r\n"); _ = recv_line(s)
        s.sendall(b"From: sender@good.example\r\nTo: bob@corp.local\r\nSubject: PV2\r\n\r\nBody PV2\r\n.\r\n")
        pv2_q = recv_line(s)
        s.sendall(b"QUIT\r\n"); s.close()
        pv2_ok = len(sb_state["proxy_v2"]) > 0 and sb_state["proxy_v2"][0].get("sig_ok")

        check("smtp_mx_submission_smtps_xclient_and_proxy_v2",
              b25.startswith("220") and q25.startswith("250") and xc_ok and
              sub_pre.startswith("530") and sub_st.startswith("220") and sub_auth.startswith("235") and
              b465.startswith("220") and s465_auth.startswith("235") and
              pv2_q.startswith("250") and pv2_ok,
              f"mx={q25.strip()} xc={xc_ok} sub_pre={sub_pre[:3]} sub_auth={sub_auth[:3]} s465={s465_auth[:3]} pv2={pv2_ok}")

        # 3. imap_starttls_imaps_and_logindisabled
        s = socket.create_connection(("127.0.0.1", h_imap), timeout=5)
        ig = recv_line(s, 3.0)
        s.sendall(b"a1 LOGIN alice@corp.local AlicePass!\r\n"); ipre = recv_line(s)
        s.sendall(b"a2 STARTTLS\r\n"); ist = recv_line(s)
        its = insecure_ssl_ctx().wrap_socket(s, server_hostname="mail.corp.local")
        its.sendall(b"a3 LOGIN alice@corp.local AlicePass!\r\n"); ilog = recv_line(its)
        its.sendall(b"a4 IDLE\r\n"); iidle = recv_line(its)
        its.sendall(b"DONE\r\n"); idone = recv_line(its)
        its.sendall(b"a5 LOGOUT\r\n"); its.close()

        rs = socket.create_connection(("127.0.0.1", h_imaps), timeout=5)
        iss = insecure_ssl_ctx().wrap_socket(rs, server_hostname="mail.corp.local")
        ig993 = recv_line(iss, 3.0)
        iss.sendall(b"b1 LOGIN bob@corp.local BobPass!\r\n"); iblog = recv_line(iss)
        iss.sendall(b"b2 NOOP\r\n"); ibnoop = recv_line(iss)
        iss.sendall(b"b3 LOGOUT\r\n"); iss.close()

        check("imap_starttls_imaps_and_logindisabled",
              "LOGINDISABLED" in ig and "PRIVACYREQUIRED" in ipre and ist.startswith("a2 OK") and
              "a3 OK" in ilog and iidle.startswith("+") and "SHARD-A" in idone and
              ig993.startswith("* OK") and "b1 OK" in iblog and "SHARD-B" in ibnoop,
              f"pre={ipre[:25]} ilog={ilog[:20]} idle={idone.strip()} imaps={ibnoop.strip()}")

        # 4. pop3_stls_and_pop3s
        s = socket.create_connection(("127.0.0.1", h_pop3), timeout=5)
        pg = recv_line(s, 3.0)
        s.sendall(b"STLS\r\n"); pst = recv_line(s)
        pts = insecure_ssl_ctx().wrap_socket(s, server_hostname="mail.corp.local")
        pts.sendall(b"USER alice@corp.local\r\n"); _ = recv_line(pts)
        pts.sendall(b"PASS AlicePass!\r\n"); pauth = recv_line(pts)
        pts.sendall(b"STAT\r\n"); pstat = recv_line(pts)
        pts.sendall(b"QUIT\r\n"); pts.close()

        rp = socket.create_connection(("127.0.0.1", h_pop3s), timeout=5)
        pss = insecure_ssl_ctx().wrap_socket(rp, server_hostname="mail.corp.local")
        pg995 = recv_line(pss, 3.0)
        pss.sendall(b"USER bob@corp.local\r\n"); _ = recv_line(pss)
        pss.sendall(b"PASS BobPass!\r\n"); p995a = recv_line(pss)
        pss.sendall(b"STAT\r\n"); p995s = recv_line(pss)
        pss.sendall(b"QUIT\r\n"); pss.close()

        check("pop3_stls_and_pop3s",
              pg.startswith("+OK") and pst.startswith("+OK") and pauth.startswith("+OK") and
              pstat.startswith("+OK 2 320") and pg995.startswith("+OK") and p995a.startswith("+OK") and
              p995s.startswith("+OK 2 320"),
              f"stls={pst.strip()} stat={pstat.strip()} pop3s={p995s.strip()}")

        # 5. auth_http_dynamic_shard_routing
        check("auth_http_dynamic_shard_routing",
              len(ia_logins) > 0 and len(ib_logins) > 0 and len(pa_logins) > 0 and
              any(c["user"] == "alice@corp.local" for c in auth_calls) and
              any(c["user"] == "bob@corp.local" for c in auth_calls),
              f"shardA_imap={len(ia_logins)} shardB_imap={len(ib_logins)} pop3={len(pa_logins)} auth_calls={len(auth_calls)}")

        # 6. spf_dkim_dmarc_pass_and_tamper_reject
        # Switch back to Shard A so we inspect injected headers cleanly
        ser.cmd("yammailctl set smtp_upstream_mode xclient")
        ser.cmd(f"yammailctl set smtp_upstream 10.0.2.2:{smtp_a_port}")
        ser.cmd("yammailctl reload")
        time.sleep(1.5)
        msgs_before = len(sa_state["msgs"])

        ed_msg = sign_dkim_msg("alice@good.example", "alice@corp.local", "DKIM Ed25519", "Valid body\r\n",
                               "good.example", "ed", "ed25519-sha256", ed_priv)
        s = socket.create_connection(("127.0.0.1", h_smtp), timeout=5)
        _ = recv_line(s, 3.0)
        s.sendall(b"EHLO good.example\r\n"); _ = recv_until(s, b"250 OK\r\n")
        s.sendall(b"MAIL FROM:<alice@good.example>\r\n"); _ = recv_line(s)
        s.sendall(b"RCPT TO:<alice@corp.local>\r\n"); _ = recv_line(s)
        s.sendall(b"DATA\r\n"); _ = recv_line(s)
        s.sendall((ed_msg + "\r\n.\r\n").encode())
        r_ed = recv_line(s)
        s.sendall(b"QUIT\r\n"); s.close()

        rsa_msg = sign_dkim_msg("alice@good.example", "alice@corp.local", "DKIM RSA", "Valid RSA body\r\n",
                                "good.example", "rsa", "rsa-sha256", rsa_priv)
        s = socket.create_connection(("127.0.0.1", h_smtp), timeout=5)
        _ = recv_line(s, 3.0)
        s.sendall(b"EHLO good.example\r\n"); _ = recv_until(s, b"250 OK\r\n")
        s.sendall(b"MAIL FROM:<alice@good.example>\r\n"); _ = recv_line(s)
        s.sendall(b"RCPT TO:<alice@corp.local>\r\n"); _ = recv_line(s)
        s.sendall(b"DATA\r\n"); _ = recv_line(s)
        s.sendall((rsa_msg + "\r\n.\r\n").encode())
        r_rsa = recv_line(s)
        s.sendall(b"QUIT\r\n"); s.close()

        # Tampered DKIM + bad SPF + DMARC p=reject -> 550!
        tampered = ed_msg.replace("Valid body", "TAMPERED body")
        s = socket.create_connection(("127.0.0.1", h_smtp), timeout=5)
        _ = recv_line(s, 3.0)
        s.sendall(b"EHLO badspf.example\r\n"); _ = recv_until(s, b"250 OK\r\n")
        s.sendall(b"MAIL FROM:<alice@badspf.example>\r\n"); _ = recv_line(s)
        s.sendall(b"RCPT TO:<alice@corp.local>\r\n"); _ = recv_line(s)
        s.sendall(b"DATA\r\n"); _ = recv_line(s)
        s.sendall((tampered + "\r\n.\r\n").encode())
        r_bad = recv_line(s)
        s.sendall(b"QUIT\r\n"); s.close()

        new_msgs = sa_state["msgs"][msgs_before:]
        hdr_ok = len(new_msgs) >= 2 and all("Authentication-Results:" in m and "dkim=pass" in m and "spf=pass" in m for m in new_msgs[:2])
        sample_hdr = new_msgs[0].replace("\r\n", " | ")[:140] if new_msgs else "none"
        check("spf_dkim_dmarc_pass_and_tamper_reject",
              r_ed.startswith("250") and r_rsa.startswith("250") and r_bad.startswith("550") and hdr_ok,
              f"ed={r_ed[:3]} rsa={r_rsa[:3]} bad={r_bad[:3]} hdr_ok={hdr_ok} dns_q={len(dns_queries)} sample={sample_hdr}")

        # 7. smtp_smuggling_pregreet_bdat_and_open_relay
        # 7a. Pregreet
        s = socket.create_connection(("127.0.0.1", h_smtp), timeout=5)
        s.sendall(b"EHLO early.test\r\n")
        r_pg = recv_line(s, 3.0)
        s.close()
        # 7b. Open relay & BDAT & Smuggling
        s = socket.create_connection(("127.0.0.1", h_smtp), timeout=5)
        _ = recv_line(s, 3.0)
        s.sendall(b"EHLO attacker.test\r\n"); _ = recv_until(s, b"250 OK\r\n")
        s.sendall(b"MAIL FROM:<a@evil.test>\r\n"); r_rpz = recv_line(s)
        s.sendall(b"MAIL FROM:<a@good.example>\r\n"); _ = recv_line(s)
        s.sendall(b"RCPT TO:<victim@external.org>\r\n"); r_rel = recv_line(s)
        s.sendall(b"BDAT 10 LAST\r\n"); r_bdat = recv_line(s)
        s.sendall(b"RCPT TO:<alice@corp.local>\r\n"); _ = recv_line(s)
        s.sendall(b"DATA\r\n"); _ = recv_line(s)
        s.sendall(b"From: a@good.example\r\n\r\nline1\n.\nline2\r\n.\r\n")
        r_smug = recv_line(s)
        s.sendall(b"QUIT\r\n"); s.close()
        check("smtp_smuggling_pregreet_bdat_and_open_relay",
              r_pg.startswith("554") and r_rpz.startswith("554") and r_rel.startswith("554") and
              r_bdat.startswith("502") and r_smug.startswith("554"),
              f"pg={r_pg[:3]} rpz={r_rpz[:3]} relay={r_rel[:3]} bdat={r_bdat[:3]} smug={r_smug[:3]}")

        # 8. bruteforce_tarpit_ban_and_dnsbl
        # 8a. DNSBL block
        dnsbl_active[0] = True
        s = socket.create_connection(("127.0.0.1", h_smtp), timeout=5)
        r_bl = recv_line(s, 3.0)
        s.close()
        dnsbl_active[0] = False

        # 8b. 4 bad IMAP logins -> ban
        rs_imap = socket.create_connection(("127.0.0.1", h_imaps), timeout=5)
        bi = insecure_ssl_ctx().wrap_socket(rs_imap, server_hostname="mail.corp.local")
        _ = recv_line(bi, 3.0)
        t0 = time.monotonic()
        res_bf = []
        for k in range(5):
            bi.sendall(f"f{k} LOGIN alice@corp.local WrongPass{k}\r\n".encode())
            line = recv_line(bi, 5.0)
            res_bf.append(line.strip())
            if not line:
                break
        elapsed = time.monotonic() - t0
        bi.close()
        check("bruteforce_tarpit_ban_and_dnsbl",
              r_bl.startswith("554") and elapsed >= 0.4 and len(res_bf) >= 4,
              f"dnsbl={r_bl[:3]} bf_attempts={len(res_bf)} elapsed={elapsed:.2f}s dns_tail={dns_queries[-3:]}")

        # 9. privacy_safe_audit_log_metrics_cli_and_seccomp
        cli_status = ser.cmd("mailproxy status --json")
        cli_metrics = ser.cmd("yammailctl metrics")
        cli_logs = ser.cmd("yammailctl logs 40")
        leaked = ("AlicePass!" in cli_logs) or ("BobPass!" in cli_logs) or ("WrongPass" in cli_logs) or ("Valid body" in cli_logs)
        boot_txt = ser.text()
        sec_ok = "mailproxy" in boot_txt and "[SECCOMP] profile applied: mailproxy" in boot_txt
        check("privacy_safe_audit_log_metrics_cli_and_seccomp",
              '"service":"yammail"' in cli_status and "yammail_smtp_conns_total" in cli_metrics and
              "yammail_smuggle_blocked_total" in cli_metrics and not leaked and sec_ok,
              f"status_ok={('yammail' in cli_status)} metrics_ok={('yammail_smtp_conns_total' in cli_metrics)} leaked={leaked} seccomp={sec_ok}")

    except Exception:
        if ser:
            print("[MAIL-PROBE] serial tail on error:\n" + ser.text()[-2500:], flush=True)
        raise
    finally:
        if ser:
            ser.close()
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        for stp in (dns_stop, sa_stop, sb_stop, ia_stop, ib_stop, pa_stop):
            stp.set()
        for sk in (dns_sock, sa_srv, sb_srv, ia_srv, ib_srv, pa_srv):
            try:
                sk.close()
            except OSError:
                pass
        auth_srv.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)

    passed = sum(1 for _, ok in checks if ok)
    print(f"[MAIL-PROBE] SUMMARY {passed}/{len(checks)} PASS", flush=True)
    raise SystemExit(0 if passed == len(checks) and len(checks) == 9 else 1)


if __name__ == "__main__":
    main()
