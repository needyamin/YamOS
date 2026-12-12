#!/usr/bin/env python3
"""Verify that `shutdown` really enters ACPI S5, by letting QEMU exit.

scripts/console_probe.py boots with -no-shutdown, so a guest power-off there
only stops execution - the transcript ends and QEMU stays alive, which is
indistinguishable from a hang. This probe boots without -no-shutdown and
asserts on the QEMU process actually exiting after the shutdown command.

usage: shutdown_probe.py [--iso ISO] [--disk IMG] [--timeout SECONDS]
exit: 0 = QEMU exited (S5 worked), 1 = still running, 2 = setup error
"""
import argparse
import os
import socket
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iso", default=os.path.join(REPO, "build/yamkernel.iso"))
    ap.add_argument("--disk", default=os.path.join(REPO, "build/yamos-fat32.disk"))
    ap.add_argument("--boot-timeout", type=float, default=90.0)
    ap.add_argument("--timeout", type=float, default=45.0)
    ap.add_argument("--log", default=os.path.join(REPO, "build/shutdown.log"))
    args = ap.parse_args()

    sock_path = "/tmp/yamos-off.sock"
    if os.path.exists(sock_path):
        os.unlink(sock_path)

    # No -no-shutdown here: the point is to observe the process leaving.
    qemu = [
        "qemu-system-x86_64",
        "-cdrom", args.iso,
        "-drive", "file=%s,format=raw,if=none,id=vd0" % args.disk,
        "-device", "virtio-blk-pci,drive=vd0,disable-modern=on",
        "-serial", "unix:%s,server=on,wait=off" % sock_path,
        "-display", "none",
        "-m", "256M",
        "-smp", "2",
        "-boot", "d",
    ]
    proc = subprocess.Popen(qemu, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    deadline = time.time() + 10
    while not os.path.exists(sock_path) and time.time() < deadline:
        time.sleep(0.1)

    text = ""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sock_path)
    s.settimeout(0.2)

    def pump(seconds):
        nonlocal text
        end = time.time() + seconds
        while time.time() < end:
            try:
                chunk = s.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            text += chunk.decode("utf-8", "replace")

    # Wait for the REPL banner, same anchor console_probe.py uses.
    boot_end = time.time() + args.boot_timeout
    while time.time() < boot_end and "for commands." not in text:
        pump(0.3)
    if "for commands." not in text:
        print("[shutdown_probe] FAILED: console never reached the REPL")
        proc.kill()
        return 2

    # Let the prompt settle so the command is not eaten by boot output.
    pump(1.5)

    print("[shutdown_probe] sending 'shutdown'")
    s.sendall(b"shutdown\r")

    off_end = time.time() + args.timeout
    while time.time() < off_end:
        if proc.poll() is not None:
            break
        pump(0.3)

    rc = proc.poll()
    try:
        s.close()
    except OSError:
        pass

    with open(args.log, "w", encoding="utf-8") as f:
        f.write(text)

    acpi = [ln for ln in text.splitlines() if "[ACPI]" in ln]
    print("[shutdown_probe] ACPI lines seen:")
    for ln in acpi[-4:]:
        print("   " + ln.strip())

    if rc is not None:
        print("[shutdown_probe] PASS: QEMU exited (rc=%s) after S5" % rc)
        return 0

    print("[shutdown_probe] FAILED: QEMU still running after %.0fs" % args.timeout)
    proc.kill()
    return 1


if __name__ == "__main__":
    sys.exit(main())
