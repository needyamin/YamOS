#!/usr/bin/env python3
"""Drive the YamOS console over COM1 and capture the transcript.

Boots QEMU with a unix-socket serial port, waits for the shell prompt, then
sends each command and waits for the next prompt before continuing. Used for
the server-pivot gates.

usage: console_probe.py LOGFILE [--disk IMG] [--iso ISO] [--cmd "a b"]...
"""
import argparse
import codecs
import os
import re
import socket
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
PROMPT_RE = re.compile(r"[#$%] $")


class Serial:
    def __init__(self, sock):
        self.sock = sock
        self.text = ""
        # Decode incrementally: a multi-byte char can straddle two reads.
        self.dec = codecs.getincrementaldecoder("utf-8")("replace")

    def pump(self, seconds=0.3):
        end = time.time() + seconds
        got = False
        while time.time() < end:
            try:
                self.sock.settimeout(0.2)
                chunk = self.sock.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            self.text += self.dec.decode(chunk)
            got = True
        return got

    def wait_for(self, predicate, timeout):
        """Accumulate until predicate(self.text) or timeout."""
        end = time.time() + timeout
        while time.time() < end:
            if predicate(self.text):
                return True
            self.pump(0.2)
        return predicate(self.text)

    def at_prompt(self):
        tail = self.text.rstrip()
        return bool(PROMPT_RE.search(tail)) and tail.endswith(("#", "%", "$"))

    def wait_prompt(self, timeout=60.0, quiet=0.6):
        """Wait until output has settled and the last line is a shell prompt."""
        end = time.time() + timeout
        last = time.time()
        while time.time() < end:
            before = len(self.text)
            self.pump(0.2)
            if len(self.text) != before:
                last = time.time()
                continue
            if (time.time() - last) >= quiet and self.at_prompt():
                return True
        return self.at_prompt()

    def wait_quiet(self, quiet=1.0, timeout=15.0):
        """Accumulate until no new bytes arrive for `quiet` seconds."""
        end = time.time() + timeout
        last = time.time()
        while time.time() < end:
            before = len(self.text)
            self.pump(0.2)
            if len(self.text) != before:
                last = time.time()
            elif (time.time() - last) > quiet:
                return True
        return False

    def send(self, line):
        self.sock.sendall((line + "\r").encode())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("logfile")
    ap.add_argument("--disk", default=os.path.join(REPO, "build/yamos-fat32.disk"))
    ap.add_argument("--iso", default=os.path.join(REPO, "build/yamkernel.iso"))
    ap.add_argument("--cmd", action="append", default=[])
    ap.add_argument("--boot-timeout", type=float, default=60.0)
    # Per-command settle budget. Network commands (ypkg update/install) do a
    # TLS handshake plus a full download, which can take far longer than the
    # interactive default on an emulated CPU.
    ap.add_argument("--settle", type=float, default=8.0)
    ap.add_argument("--quiet", type=float, default=0.5)
    # Extra QEMU arguments, e.g. --qemu-arg "-d" --qemu-arg "int,guest_errors"
    # --qemu-arg "-D" --qemu-arg "/tmp/qemu.log" to capture faults.
    ap.add_argument("--qemu-arg", action="append", default=[])
    args = ap.parse_args()

    sock_path = "/tmp/yamos-ser.sock"
    if os.path.exists(sock_path):
        os.unlink(sock_path)

    qemu = [
        "qemu-system-x86_64",
        "-cdrom", args.iso,
        "-drive", "file=%s,format=raw,if=none,id=vd0" % args.disk,
        "-device", "virtio-blk-pci,drive=vd0",
        "-serial", "unix:%s,server=on,wait=off" % sock_path,
        "-display", "none",
        "-m", "256M",
        "-smp", "2",
        "-boot", "d",
        "-no-reboot",
        "-no-shutdown",
    ]
    qemu.extend(args.qemu_arg)
    proc = subprocess.Popen(qemu, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    deadline = time.time() + 10
    while not os.path.exists(sock_path) and time.time() < deadline:
        time.sleep(0.1)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sock_path)
    ser = Serial(s)

    # The console banner is emitted before PID 1 runs the boot probes, so it is
    # not a "ready" signal. The REPL banner in shell_start() is the last thing
    # printed before the first prompt - wait for that, then for a settled prompt.
    # Anchor on a phrase from that banner, not on the version string: the kernel
    # banner prints the version too (earlier, before the probes), and a version
    # number changes. This phrase is unique to shell_start().
    ser.wait_for(lambda t: "for commands." in t, args.boot_timeout)
    ser.wait_prompt(args.boot_timeout)

    for cmd in args.cmd:
        ser.send(cmd)
        # A password prompt ends in ": " and never prints a prompt suffix, so a
        # short settle is the only signal available there.
        ser.wait_prompt(timeout=args.settle)
        ser.wait_quiet(quiet=args.quiet, timeout=args.settle)

    s.close()
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()

    with open(args.logfile, "w", encoding="utf-8") as f:
        f.write(ser.text)
    sys.stdout.write(ser.text)


if __name__ == "__main__":
    main()
