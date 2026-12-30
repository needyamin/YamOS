#!/usr/bin/env python3
"""Prove the PS/2 keyboard delivers an interrupt, by typing through QEMU's monitor.

verify-log boots the kernel and asserts the services came up, but it can never
prove an interrupt arrived: nothing presses a key, so a routed-but-silent IRQ1
and a working keyboard look identical in that log. This probe presses keys.

`sendkey` injects into the emulated PS/2 keyboard, which raises IRQ1. For the
character to appear on the serial console the whole chain has to work:

    sendkey -> 8042 -> IRQ1 -> IO-APIC (GSI from the MADT override table)
            -> vector 33 -> keyboard_isr -> ring buffer -> shell -> COM1

Break any link and the monitor reports the key was sent while the guest stays
silent, which is exactly the failure this probe exists to catch.

usage: irq_probe.py LOGFILE [--iso ISO] [--disk IMG] [--keys ver] [--boot-timeout N]
"""
import argparse
import codecs
import os
import re
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))))
from scripts.lib.test_report import write_reports

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
PROMPT_RE = re.compile(r"[#$%] $")


class Serial:
    def __init__(self, sock):
        self.sock = sock
        self.text = ""
        self.dec = codecs.getincrementaldecoder("utf-8")("replace")

    def pump(self, seconds=0.3):
        end = time.time() + seconds
        while time.time() < end:
            try:
                self.sock.settimeout(0.2)
                chunk = self.sock.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            self.text += self.dec.decode(chunk)

    def wait_for(self, predicate, timeout):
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


class Monitor:
    """Just enough of the HMP socket to send commands and read the banner."""

    def __init__(self, sock):
        self.sock = sock
        self.text = ""
        self.drain(0.5)

    def drain(self, seconds=0.3):
        end = time.time() + seconds
        while time.time() < end:
            try:
                self.sock.settimeout(0.2)
                chunk = self.sock.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            self.text += chunk.decode("utf-8", "replace")

    def cmd(self, line):
        self.sock.sendall((line + "\n").encode())
        self.drain(0.25)


def connect(path, deadline_s=10.0):
    deadline = time.time() + deadline_s
    while not os.path.exists(path) and time.time() < deadline:
        time.sleep(0.1)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(path)
    return s


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("logfile")
    ap.add_argument("--disk", default=os.path.join(REPO, "build/yamos-fat32.disk"))
    ap.add_argument("--iso", default=os.path.join(REPO, "build/yamkernel.iso"))
    ap.add_argument("--keys", default="ver",
                    help="characters to type with sendkey, then Enter")
    ap.add_argument("--expect", default="YamOS v",
                    help="string that must appear on the serial console")
    ap.add_argument("--boot-timeout", type=float, default=60.0)
    args = ap.parse_args()

    ser_path = "/tmp/yamos-irq-ser.sock"
    mon_path = "/tmp/yamos-irq-mon.sock"
    for p in (ser_path, mon_path):
        if os.path.exists(p):
            os.unlink(p)

    qemu = [
        "qemu-system-x86_64",
        "-cdrom", args.iso,
        "-drive", "file=%s,format=raw,if=none,id=vd0" % args.disk,
        "-device", "virtio-blk-pci,drive=vd0",
        "-serial", "unix:%s,server=on,wait=off" % ser_path,
        "-monitor", "unix:%s,server=on,wait=off" % mon_path,
        "-display", "none",
        "-m", "256M",
        "-smp", "2",
        "-boot", "d",
        "-no-reboot",
        "-no-shutdown",
    ]
    t0 = time.monotonic()
    proc = subprocess.Popen(qemu, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    ok = False
    reason = ""
    log_text = ""
    try:
        ser = Serial(connect(ser_path))
        # Anchor on a phrase unique to shell_start(), not the version string.
        # Then wait for output to go quiet rather than for "the text ends with a
        # prompt": the service table keeps printing after the first prompt, so a
        # strict prompt check races the boot and fails for the wrong reason.
        if not ser.wait_for(lambda t: "for commands." in t, args.boot_timeout):
            reason = "shell never reached its banner"
        else:
            end = time.time() + args.boot_timeout
            last = time.time()
            while time.time() < end:
                n = len(ser.text)
                ser.pump(0.2)
                if len(ser.text) != n:
                    last = time.time()
                elif (time.time() - last) > 1.5:
                    break

            mon = Monitor(connect(mon_path))
            before = len(ser.text)
            for ch in args.keys:
                mon.cmd("sendkey %s" % ch)
                time.sleep(0.15)
            mon.cmd("sendkey ret")

            # The keystrokes have to come back as console output. Wait for the
            # expected string rather than a fixed delay: a delivered keystroke
            # is fast, an undelivered one never arrives at all.
            end = time.time() + 8.0
            while time.time() < end:
                ser.pump(0.2)
                if args.expect in ser.text[before:]:
                    break

            typed = ser.text[before:]
            if args.expect in typed:
                ok = True
            else:
                reason = ("keystrokes did not reach the shell (no %r in the "
                          "console after sendkey)" % args.expect)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        log_text = ser.text if "ser" in dir() else ""
        with open(args.logfile, "w", encoding="utf-8") as f:
            f.write(log_text)

    bad_hits = [b for b in ("PANIC", "Kernel EXCEPTION", "[ FAIL ]") if b in log_text]
    if bad_hits and ok:
        ok = False
        reason = "unexpected fault markers in log: %s" % ", ".join(bad_hits)

    checks = [
        {"name": "irq1_sendkey_echo", "passed": ok and not bad_hits, "detail": reason or "ok"},
        {"name": "irq_no_faults", "passed": not bad_hits, "detail": ", ".join(bad_hits) if bad_hits else "ok"},
    ]
    write_reports("verify-irq", checks, time.monotonic() - t0, os.path.join(REPO, "build"))

    print("[IRQ-PROBE] typed %r via sendkey" % args.keys)
    if ok:
        print("[IRQ-PROBE] console echoed the command: PASS")
        return 0
    print("[IRQ-PROBE] %s: FAIL" % reason)
    return 1


if __name__ == "__main__":
    sys.exit(main())
