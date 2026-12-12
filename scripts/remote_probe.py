#!/usr/bin/env python3
"""Phase 7 gate: drive the remote console (TCP 2323) and the status server.

Boots YamOS with QEMU user-mode networking and two host forwards
(host 2323 -> guest 2323, host 8080 -> guest 80), waits for the console REPL on
the serial socket, then talks to the guest the way a remote operator would.

The serial socket is drained by a background thread for the whole run. Reading
it only between phases (the old behaviour) silently dropped kernel trace lines
that were emitted while the probe was busy doing HTTP, which made the transcript
lie about ordering. Every byte the guest prints is now kept, and the transcript
is dumped in order with phase markers.

usage: remote_probe.py LOGFILE [--cmd "line"]... [--pre "console command"]...
"""
import argparse
import codecs
import os
import re
import socket
import subprocess
import sys
import threading
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROMPT_RE = re.compile(r"[#$%] $")


class SerialLog:
    """Continuously drains the QEMU serial socket into one growing transcript."""

    def __init__(self, path):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(path)
        self.sock.settimeout(0.2)
        self.dec = codecs.getincrementaldecoder("utf-8")("replace")
        self.lock = threading.Lock()
        self.text = ""
        self.marks = []          # (offset, label)
        self._stop = False
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        while not self._stop:
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout:
                continue
            except OSError:
                break
            if not chunk:
                break
            with self.lock:
                self.text += self.dec.decode(chunk)

    def snapshot(self):
        with self.lock:
            return self.text

    def mark(self, label):
        with self.lock:
            self.marks.append((len(self.text), label))

    def send(self, data):
        if isinstance(data, str):
            data = data.encode()
        self.sock.sendall(data)

    def at_prompt(self):
        tail = self.snapshot().rstrip()
        return bool(PROMPT_RE.search(tail)) and tail.endswith(("#", "%", "$"))

    def wait_prompt(self, timeout=60.0):
        end = time.time() + timeout
        while time.time() < end:
            if self.at_prompt():
                return True
            time.sleep(0.15)
        return self.at_prompt()

    def run(self, cmd, settle=0.5, timeout=30.0):
        """Send a console command and wait for the next prompt."""
        self.send(cmd + "\r")
        time.sleep(settle)
        return self.wait_prompt(timeout)

    def close(self):
        self._stop = True
        try:
            self.sock.close()
        except Exception:
            pass


def drain(sock, seconds=6.0, quiet=0.4):
    """Read until `quiet` seconds pass with no data, or `seconds` elapse."""
    sock.settimeout(0.2)
    buf = b""
    end = time.time() + seconds
    last = time.time()
    while time.time() < end:
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            if buf and (time.time() - last) >= quiet:
                break
            continue
        if not chunk:
            break
        buf += chunk
        last = time.time()
    return buf.decode("utf-8", "replace")


def recv_all(sock, total_timeout=6.0):
    sock.settimeout(0.5)
    buf = b""
    end = time.time() + total_timeout
    while time.time() < end:
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            if buf:
                break
            continue
        if not chunk:
            break
        buf += chunk
    return buf.decode("utf-8", "replace")


def http_get(port, path, timeout=6.0):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(("GET %s HTTP/1.0\r\nHost: yamos\r\nUser-Agent: remote_probe\r\n\r\n"
               % path).encode())
    body = recv_all(s, timeout)
    s.close()
    return body


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("logfile")
    ap.add_argument("--disk", default=os.path.join(REPO, "build/yamos-fat32.disk"))
    ap.add_argument("--iso", default=os.path.join(REPO, "build/yamkernel.iso"))
    ap.add_argument("--http-port", type=int, default=8080)
    ap.add_argument("--telnet-port", type=int, default=2323)
    ap.add_argument("--boot-timeout", type=float, default=90.0)
    ap.add_argument("--cmd", action="append", default=[])
    ap.add_argument("--pre", action="append", default=[],
                    help="console command to run over serial before the remote phase")
    args = ap.parse_args()

    ser_path = "/tmp/yamos-ser.sock"
    if os.path.exists(ser_path):
        os.unlink(ser_path)

    qemu = [
        "qemu-system-x86_64",
        "-cdrom", args.iso,
        "-drive", "file=%s,format=raw,if=none,id=vd0" % args.disk,
        "-device", "virtio-blk-pci,drive=vd0,disable-modern=on",
        "-serial", "unix:%s,server=on,wait=off" % ser_path,
        "-display", "none",
        "-netdev", "user,id=net0,hostfwd=tcp::%d-:2323,hostfwd=tcp::%d-:80"
                   % (args.telnet_port, args.http_port),
        "-device", "e1000,netdev=net0",
        "-m", "256M",
        "-smp", "2",
        "-boot", "d",
        "-no-reboot",
        "-no-shutdown",
    ]
    proc = subprocess.Popen(qemu, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    t_launch = time.time()

    log = []
    def say(s):
        log.append(s)
        sys.stdout.write(s + "\n")

    ser = None
    try:
        deadline = time.time() + 10
        while not os.path.exists(ser_path) and time.time() < deadline:
            time.sleep(0.1)
        ser = SerialLog(ser_path)
        ser.mark("boot")

        end = time.time() + args.boot_timeout
        while time.time() < end:
            # Same anchor as console_probe.py: a phrase unique to the REPL
            # banner in shell_start(), not the version string (the kernel banner
            # prints that too, earlier, before the boot probes).
            if "for commands." in ser.snapshot() and ser.at_prompt():
                break
            time.sleep(0.15)
        say("[probe] console banner seen: %s"
            % ("yes" if "for commands." in ser.snapshot() else "NO"))

        # Give dhcpd + the two new services time to reach their steady state.
        time.sleep(3)

        ser.mark("sanity")
        ser.run("ip addr")

        for cmd in args.pre:
            ser.mark("pre: " + cmd)
            ser.run(cmd, settle=0.8)

        ser.mark("netstat-before")
        ser.run("netstat")

        # ---- Stage B: status server ----
        for path in ("/status", "/", "/nope"):
            ser.mark("GET " + path)
            try:
                resp = http_get(args.http_port, path)
                head = resp.split("\r\n\r\n", 1)[0]
                body = resp.split("\r\n\r\n", 1)[1] if "\r\n\r\n" in resp else ""
                say("\n===== GET %s =====" % path)
                say(head.strip() or "(empty)")
                say("----- body -----")
                say(body.rstrip() or "(empty)")
                if path == "/status":
                    m = re.search(r"uptime_ms:\s+(\d+)", body)
                    wall = time.time() - t_launch
                    if m:
                        ms = int(m.group(1))
                        ratio = (ms / 1000.0) / wall if wall > 0 else 0.0
                        verdict = "OK" if 0.80 <= ratio <= 1.10 else "SUSPECT"
                        say("----- clock check -----")
                        say("uptime_ms=%d  wall=%.1fs  ratio=%.3f  %s"
                            % (ms, wall, ratio, verdict))
                    else:
                        say("----- clock check ----- FAILED: no uptime_ms")
            except Exception as e:
                say("\n===== GET %s ===== FAILED: %s" % (path, e))

        ser.mark("netstat-after")
        ser.run("netstat")

        # ---- Stage A: remote console ----
        ser.mark("telnet")
        try:
            t = socket.create_connection(("127.0.0.1", args.telnet_port), timeout=5)
            say("\n===== telnet session =====")
            say("--- banner/prompt ---")
            say(drain(t, 6.0).rstrip() or "(nothing)")
            for cmd in (args.cmd or ["whoami", "uptime", "service list"]):
                t.sendall((cmd + "\r").encode())
                say("\n--- $ %s ---" % cmd)
                say(drain(t, 8.0).rstrip() or "(nothing)")
            t.close()
            say("\n[telnet] closed")
        except Exception as e:
            say("\n===== telnet ===== FAILED: %s" % e)

        time.sleep(2)
        ser.run("netstat")

    finally:
        time.sleep(0.5)
        text = ser.snapshot() if ser else ""
        marks = ser.marks if ser else []
        if ser:
            ser.close()
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

    # Full serial transcript with phase markers, in order. This is the ground
    # truth for ordering: kernel trace lines and shell output interleaved.
    say("\n===== full serial transcript (marked) =====")
    bounds = marks + [(len(text), "END")]
    for i in range(len(bounds) - 1):
        off, label = bounds[i]
        end_off = bounds[i + 1][0]
        chunk = text[off:end_off]
        if not chunk.strip():
            continue
        say("\n----[ %s ]----" % label)
        say(chunk.rstrip())

    with open(args.logfile, "w", encoding="utf-8") as f:
        f.write("\n".join(log) + "\n")


if __name__ == "__main__":
    main()
