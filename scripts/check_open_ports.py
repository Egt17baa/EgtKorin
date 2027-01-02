#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Fails if the app has a listening port with everything on, read from the kernel's tables on a booted emulator.

check_no_listeners.py looks for the ways of writing it in the code; this looks at the result, whatever the code is.
The app, already installed, is opened and its modules, its filter and its checker are turned on from its own screens;
where the phone has a camera, the app is allowed to use it and has to have it open before the look begins. Then
/proc/net/{tcp,tcp6,udp,udp6} are read every second: red is a TCP socket in LISTEN, or a UDP one without a peer that
stays from one reading to the next, of the app's uid or of an isolated process (the analyzer's uids, which may have no
network at all). Last, a port is opened on purpose with the app's uid: if this check does not see it, it is blind, and
red. So is a table that cannot be read, or the filter, the watch of files or the camera not on at the end, for then the
look does not count; then what Android says of the app's notifications and the app's last log lines are printed.
Standard library only.
Usage: check_open_ports.py --package PACKAGE [--seconds N]
"""
import argparse
import contextlib
import re
import subprocess
import sys
import tempfile

import e2e_faults
from device_ui import Device, DeviceError, strings, told

TABLES = ("tcp", "tcp6", "udp", "udp6")
LISTEN, UNCONNECTED = "0A", "07"
ISOLATED = range(90000, 100000)
CONTROL_PORT = 47391
READ = "for t in %s; do echo \"== $t\"; cat /proc/net/$t; done" % " ".join(TABLES)
ROW = re.compile(r"\s*\d+: [0-9A-F]+:([0-9A-F]{4}) [0-9A-F]+:[0-9A-F]{4} ([0-9A-F]{2}) \S+ \S+ \S+\s+(\d+)\s+\d+ (\d+)\b")
LABELS = ("module_antivirus", "files_tab", "files_consent_confirm", "check_title", "check_qr_scan",
          "watch_filter_notification_suffix", "watch_notification_text")


def parse(said):
    """{(table, port, uid, inode)} of the sockets of [said] that a stranger could send to."""
    found, seen, table, headed = set(), [], None, False
    for line in said.splitlines():
        if line.startswith("== "):
            if table is not None and not headed:
                break
            table, headed = line[3:], False
            seen.append(table)
        elif not line.strip():
            continue
        elif not headed:
            if "local_address" not in line:
                break
            headed = True
        else:
            match = ROW.match(line)
            if match is None:
                raise DeviceError("/proc/net/%s has a row that cannot be read" % table)
            port, state, uid, inode = match.groups()
            if state == (LISTEN if table.startswith("tcp") else UNCONNECTED):
                found.add((table, int(port, 16), int(uid), int(inode)))
    if tuple(seen) != TABLES or not headed:
        raise DeviceError("the tables of /proc/net cannot be read: %s" % " ".join(said.split())[:200])
    return found


def open_ports(readings, uid):
    """[(table, port, uid)] open for the app in [readings]: a UDP one only if two readings in a row have it."""
    found = set()
    for before, now in zip([set()] + readings, readings):
        for socket in now:
            if (socket[2] == uid or socket[2] in ISOLATED) and (socket[0].startswith("tcp") or socket in before):
                found.add(socket[:3])
    return sorted(found)


def read(device):
    """One reading, as root where the image lets the shell be it, else as the shell."""
    try:
        return parse(device.shell("su 0 sh -c '%s'" % READ, check=False))
    except DeviceError:
        return parse(device.shell(READ, check=False))


# How a command of Android's own shell gets the app's uid: the first one only on a debuggable app, the second only on an
# image whose shell may be root.
WAYS = ("run-as", "su")


@contextlib.contextmanager
def port_on_purpose(device, uid, port, way):
    """A listening port with the app's uid while the block runs; what it gives says what the command printed."""
    who = "run-as " + device.package if way == "run-as" else "su %d" % uid
    with tempfile.TemporaryFile() as said:
        opened = subprocess.Popen(device.adb + ["shell", "%s timeout 60 toybox nc -l -p %d" % (who, port)],
                                  stdin=subprocess.PIPE, stdout=said, stderr=subprocess.STDOUT)

        def answer():
            said.seek(0)
            return said.read(300).decode("utf-8", "replace").strip() or "nothing"
        try:
            yield answer
        finally:
            opened.kill()
            opened.wait()
            opened.stdin.close()
            device.shell("su 0 toybox pkill -f 'nc -l -p %d'" % port, check=False)


def seen_on_purpose(device, uid, control, said):
    """True when a port opened on purpose is seen, in one of the [WAYS]; else [said] gets what each one printed."""
    for way in WAYS:
        with control(uid, CONTROL_PORT, way) as answer:
            for _ in range(15):
                device.sleep(1)
                if {("tcp", CONTROL_PORT, uid), ("tcp6", CONTROL_PORT, uid)} & set(open_ports([read(device)], uid)):
                    return True
            said.append("%s said: %s" % (way, answer()))
    return False


def camera(device):
    """(how many cameras the phone has, whether the app has one open), as Android's camera service says."""
    said = device.shell("dumpsys media.camera", check=False)
    cameras = re.search(r"Number of camera devices: *(\d+)", said)
    if cameras is None:
        raise DeviceError("the camera service cannot be read: %s" % " ".join(said.split())[:200])
    mine = re.search(r"Client Package Name: %s(?![.\w])" % re.escape(device.package), said, re.I)
    return int(cameras[1]), mine is not None


def watching(device):
    """Whether a notification of the app says that it watches Downloads, from the filter's service or from its own."""
    texts = strings()
    signs = (texts["watch_filter_notification_suffix"], texts["watch_notification_text"])
    return any(line.startswith(signs) for said in device.notifications() for line in said.split("\n"))


def what_is_off(device, cameras):
    """What everything_on turned on and is not on now; the camera only counts on a phone that has [cameras]."""
    on = {"the filter": device.filter_active((strings()["filter_active"],)),
          "the file watch": watching(device) or device.sleep(5) or watching(device),  # A moment's pause is no end.
          "the camera": not cameras or camera(device)[1]}
    return [what for what, is_on in on.items() if not is_on]


def everything_on(device):
    """The app's modules, its filter and its checker on, from its own screens, as a person turns them on.
    How many cameras the phone has."""
    texts = strings()
    device.allow_notifications()
    device.shell("pm grant %s android.permission.CAMERA" % device.package)
    device.shell("svc power stayon true")
    device.open_app()
    device.turn_on(texts["module_antivirus"])
    device.turn_on(texts["files_tab"], also=(texts["files_consent_confirm"],))
    device.turn_filter_on()
    device.wait("the file watch on", lambda: watching(device))
    device.tap_text(texts["check_title"])
    device.tap_text(texts["check_qr_scan"])
    cameras, _ = camera(device)
    if cameras:
        device.wait("the camera open in the app", lambda: camera(device)[1])
    print("the camera: open in the app" if cameras
          else "::notice::open ports: this phone has no camera, so none was looked at: not proved here")
    return cameras


def permission(device):
    """What Android says of the app's leave to post notifications."""
    said = device.shell("dumpsys package " + device.package, check=False)
    return [line for line in said.splitlines() if "POST_NOTIFICATIONS: " in line]


def records(device):
    """The app's own records in Android's list of notifications."""
    parts = re.split(r"(?m)^(?=\s*NotificationRecord\()", device.shell("dumpsys notification --noredact", check=False))
    return [line for part in parts if "pkg=%s " % device.package in part.split("\n", 1)[0] for line in part.splitlines()[:60]]


def last_lines(device):
    """The last lines of the log that the app's processes wrote, or that name it."""
    lines = device.run("logcat", "-d", "-b", "main", "-b", "system", "-b", "crash", "-b", "events", timeout=180).splitlines()
    pids = set(map(str, e2e_faults.app_pids(e2e_faults.Patterns(device.package), lines)))
    return [line for line in lines if device.package in line or (line.split() + [""] * 3)[2] in pids][-200:]


def screen(device):
    """What is on the screen, or what uiautomator said instead."""
    return [told(device.nodes()) or device.saw]


def explain(device):
    """For the log of a red: what may say why something is not on. It never hides the red."""
    for what, read_it in (("the screen now", screen), ("leave to post notifications", permission),
                          ("notifications of the app", records), ("last lines of the app's log", last_lines)):
        try:
            print("--- %s\n%s" % (what, "\n".join(read_it(device)) or "none"))
        except DeviceError as e:
            print("--- %s: cannot be read: %s" % (what, e))


def judge(device, seconds, what_is_off, control):
    errors = []
    try:
        uid, readings = device.uid(), []
        for _ in range(seconds):
            readings.append(read(device))
            device.sleep(1)
        errors += ["port %d of %s is open (uid %d)" % (port, table, who) for table, port, who in open_ports(readings, uid)]
        off = what_is_off()
        if off:
            errors.append("this look does not count: %s was not on at its end; read now: %s"
                          % (" and ".join(off), device.filter_state()))
            explain(device)
        said = []
        if not seen_on_purpose(device, uid, control, said):
            errors.append("a port opened on purpose with the app's uid was not seen: this check is blind (%s)" % "; ".join(said))
    except DeviceError as e:
        errors.append(str(e))
    for error in errors:
        print("::error::open ports: %s" % error)
    if not errors:
        print("ok: no open port of the app in %d readings with everything on; the one opened on purpose was seen" % seconds)
    return 1 if errors else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--package", required=True)
    parser.add_argument("--seconds", type=int, default=30)
    args = parser.parse_args(argv)
    if args.seconds < 2:
        parser.error("--seconds must be at least 2")
    device = Device(args.package)
    try:
        cameras = everything_on(device)
    except DeviceError as e:
        print("::error::open ports: not everything could be turned on: %s" % e)
        explain(device)
        return 1
    return judge(device, args.seconds, lambda: what_is_off(device, cameras),
                 lambda uid, port, way: port_on_purpose(device, uid, port, way))


if __name__ == "__main__":
    sys.exit(main())
