#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Tests for check_open_ports.py and for the emulator step that runs it, with a stand-in for the device. The tables
of sockets are the kernel's own where the test can open a port itself (/proc/net of this machine)."""
import contextlib
import io
import os
import socket
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_open_ports as cp  # noqa: E402
import device_ui  # noqa: E402
from test_device_ui import Phone  # noqa: E402
from test_smoke_foreign_anr import smoke  # noqa: E402

UID = 10234
HEAD = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"


def row(port, state="0A", uid=UID, remote="00000000:0000", inode=777, address="0100007F"):
    return ("   0: %s:%04X %s %s 00000000:00000000 00:00000000 00000000 %5d        0 %d 1 0000000000000000 100 0 0 10 0"
            % (address, port, remote, state, uid, inode))


def dump(**rows):
    return "".join("== %s\n%s\n%s" % (t, HEAD, "".join(r + "\n" for r in rows.get(t, ()))) for t in cp.TABLES)


class Tables(unittest.TestCase):
    def test_a_listening_port_of_the_app_is_found_in_either_table(self):
        for table in ("tcp", "tcp6"):
            found = cp.open_ports([cp.parse(dump(**{table: [row(8080)]}))], UID)
            self.assertEqual([(table, 8080, UID)], found)

    def test_what_is_not_a_port_of_the_app_is_not(self):
        calm = dump(tcp=[row(53, uid=0), row(40000, state="01", remote="0A0B0C0D:0035")],
                    udp=[row(40001, state="01", remote="0A0B0C0D:0035"), row(5353, state="07", uid=1020)])
        self.assertEqual([], cp.open_ports([cp.parse(calm)] * 3, UID))

    def test_a_port_of_an_isolated_process_is_found(self):
        self.assertEqual([("tcp", 99, 99012)], cp.open_ports([cp.parse(dump(tcp=[row(99, uid=99012)]))], UID))

    def test_an_unconnected_udp_port_that_stays_is_found_and_a_passing_one_is_not(self):
        bound = cp.parse(dump(udp=[row(5000, state="07")]))
        other = cp.parse(dump(udp=[row(5000, state="07", inode=778)]))
        calm = cp.parse(dump())
        self.assertEqual([("udp", 5000, UID)], cp.open_ports([calm, bound, bound], UID))
        self.assertEqual([], cp.open_ports([bound, calm, bound, other], UID))

    def test_a_table_that_cannot_be_read_is_an_error(self):
        good = dump(tcp=[row(1)])
        for bad in ("", "cat: /proc/net/tcp: Permission denied", good.replace("== udp6\n" + HEAD, "== udp6\n"),
                    good.replace("== tcp6", "== x"), dump(tcp=["garbage"]), dump(udp=[row(1).replace(":0001", ":zz")])):
            with self.assertRaises(device_ui.DeviceError):
                cp.parse(bad)

    def test_the_tables_of_a_real_kernel(self):
        # A machine without IPv6 has no tables of it: then they are empty here.
        def read():
            return cp.parse("".join("== %s\n%s" % (t, Path("/proc/net", t).read_text()
                                                   if Path("/proc/net", t).exists() else HEAD + "\n") for t in cp.TABLES))
        with socket.socket() as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            tcp.bind(("127.0.0.1", 0))
            udp.bind(("127.0.0.1", 0))
            ports = {("tcp", tcp.getsockname()[1], os.getuid()), ("udp", udp.getsockname()[1], os.getuid())}
            self.assertEqual({p for p in ports if p[0] == "udp"}, ports & set(cp.open_ports([read(), read()], os.getuid())))
            tcp.listen()
            self.assertTrue(ports <= set(cp.open_ports([read(), read()], os.getuid())))
        self.assertFalse(ports & set(cp.open_ports([read(), read()], os.getuid())))


class FakeDevice:
    """The phone: its tables, and a port that opens when the check opens one on purpose."""

    def __init__(self, tables, control=cp.WAYS, off=()):
        self.tables, self.control, self.off, self.opened = tables, control, off, False

    def uid(self):
        return UID

    def shell(self, command, **kw):
        if command.startswith("dumpsys "):
            return ""
        assert "/proc/net" in command, command
        text = self.tables
        if self.opened in self.control:
            text = text.replace("== tcp6", row(cp.CONTROL_PORT) + "\n== tcp6")
        return text

    def sleep(self, seconds):
        pass

    saw = "nothing"

    def nodes(self):
        return []

    def what_is_off(self):
        return list(self.off)

    package = "com.example.app"

    def run(self, *args, **kw):
        return ""

    def filter_state(self):
        return "«Partial filter», tunnel: yes"

    @contextlib.contextmanager
    def port_on_purpose(self, uid, port, way):
        self.opened = way
        yield lambda: "nc: not here"
        self.opened = False


def judge(device):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        rc = cp.judge(device, seconds=3, what_is_off=device.what_is_off, control=device.port_on_purpose)
    return rc, out.getvalue()


class Judge(unittest.TestCase):
    def test_no_port_and_the_one_opened_on_purpose_seen_is_green(self):
        self.assertEqual(0, judge(FakeDevice(dump()))[0])

    def test_a_port_is_red_and_named(self):
        rc, said = judge(FakeDevice(dump(tcp=[row(8080)])))
        self.assertEqual(1, rc)
        self.assertIn("8080", said)

    def test_a_port_on_purpose_that_is_not_seen_is_red(self):
        rc, said = judge(FakeDevice(dump(), control=()))
        self.assertEqual(1, rc)
        self.assertIn("blind", said)
        self.assertEqual(len(cp.WAYS), said.count("nc: not here"))

    def test_one_way_to_open_it_is_enough(self):
        for way in ("run-as", "su"):
            self.assertEqual(0, judge(FakeDevice(dump(), control=(way,)))[0], way)

    def test_something_off_while_looking_is_red(self):
        for what in ("the camera", "the filter", "the file watch"):
            rc, said = judge(FakeDevice(dump(), off=[what]))
            self.assertEqual(1, rc, what)
            self.assertIn("this look does not count: %s was not on at its end" % what, said)
            self.assertIn("«Partial filter», tunnel: yes", said)
            self.assertNotIn("ok:", said)

    def test_tables_that_cannot_be_read_are_red(self):
        self.assertEqual(1, judge(FakeDevice("Permission denied"))[0])


class App(Phone):
    """The phone of test_device_ui.py, with what a red prints of the app."""

    def run(self, *args, timeout=60, check=True):
        said = {"dumpsys package com.example.app": "  runtime permissions:\n"
                "    android.permission.POST_NOTIFICATIONS: granted=false, flags=[ USER_FIXED ]\n    other: granted=true\n",
                "dumpsys notification --noredact": "    NotificationRecord(0x1: pkg=android id=2)\n      android.text=String (Another)\n"
                "    NotificationRecord(0x2: pkg=com.example.app id=1)\n      android.text=String (Starting\nIt also)\n"}
        if args[0] == "logcat":
            return ("01-01 05:00:01.000 600 700 I ActivityManager: Start proc 4242:com.example.app/u0a200 for top-activity\n"
                    "01-01 05:00:02.000 4242 4250 W EgtKorin: the filter did not start\n"
                    "01-01 05:00:02.000 999 999 W Other: nothing of it\n")
        return said.get(args[1]) or super().run(*args, timeout=timeout, check=check)


class WhatARedSays(unittest.TestCase):
    def main(self, phone):
        out = io.StringIO()
        with mock.patch.object(cp, "Device", lambda package: phone), contextlib.redirect_stdout(out):
            code = cp.main(["--package", "com.example.app", "--seconds", "2"])
        return code, out.getvalue()

    def test_the_notifications_are_allowed_before_anything_is_turned_on(self):
        phone = App()
        with self.assertRaises(device_ui.DeviceError):
            cp.everything_on(phone)
        self.assertIn("POST_NOTIFICATIONS", phone.calls[0])

    def test_something_that_cannot_be_turned_on_is_red_and_says_what_is_there(self):
        code, said = self.main(App(filter_works=False))
        self.assertEqual(1, code)
        self.assertIn("::error::open ports: not everything could be turned on", said)
        for line in ("POST_NOTIFICATIONS: granted=false, flags=[ USER_FIXED ]", "pkg=com.example.app id=1", "Starting",
                     "EgtKorin: the filter did not start", "--- the screen now\n"):
            self.assertIn(line, said)
        self.assertIn("«Protection»", said.split("--- the screen now\n")[1].split("\n")[0])
        for line in ("Another", "nothing of it", "other: granted"):
            self.assertNotIn(line, said)

    def test_what_cannot_be_read_does_not_hide_the_red(self):
        phone = App()

        def gone(*args, **kw):
            raise device_ui.DeviceError("adb shell: no device")
        phone.run = gone
        code, said = self.main(phone)
        self.assertEqual(1, code)
        self.assertIn("::error::open ports: not everything could be turned on: adb shell: no device", said)
        self.assertIn("cannot be read: adb shell: no device", said)

    def test_a_filter_that_falls_while_looking_says_it_too(self):
        phone = App()
        phone.uid, phone.shell = lambda: UID, lambda command, **kw: dump() if "== $t" in command else ""
        said = []
        with mock.patch.object(cp, "explain", said.append), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(1, cp.judge(phone, 2, lambda: ["the filter"], lambda *a: contextlib.nullcontext(lambda: "")))
        self.assertEqual([phone], said)


class Everything(Phone):
    """A phone whose buttons are all there, with [cameras]; the scanner of the app opens one if [opens]."""

    def __init__(self, cameras, opens=True, service=True, watches=True):
        super().__init__()
        self.cameras, self.opens, self.service, self.watches, self.done = cameras, opens, service, watches, []

    def turn_on(self, label, also=(), limit=90):
        self.done.append(label)

    def turn_filter_on(self, limit=120):
        self.done.append("filter")

    def tap_text(self, label, limit=60):
        self.done.append(label)

    def run(self, *args, timeout=60, check=True):
        if args[1].startswith("dumpsys notification"):
            texts = device_ui.strings()
            second = "\n" + texts["watch_filter_notification_suffix"] if self.watches else ""
            return "   android.text=String (%s%s)\n" % (texts["filter_active"], second)
        if args[1] != "dumpsys media.camera":
            return super().run(*args, timeout=timeout, check=check)
        allowed = any("android.permission.CAMERA" in c for c in self.calls)
        scanning = device_ui.strings()["check_qr_scan"] in self.done
        who = "com.example.app" if self.opens and allowed and scanning else "com.example.app.other"
        said = "Number of camera devices: %d\n Client Package Name: %s\n" % (self.cameras, who)
        return said if self.service else "Can't find service: media.camera"


class Camera(unittest.TestCase):
    def on(self, phone):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cp.everything_on(phone)
        return out.getvalue()

    def test_the_camera_has_to_be_open_in_the_app_before_the_look(self):
        self.assertIn("open in the app", self.on(Everything(1)))
        with self.assertRaises(device_ui.DeviceError) as red:
            self.on(Everything(1, opens=False))
        self.assertIn("the camera open in the app", str(red.exception))

    def test_the_file_watch_has_to_be_on_before_the_look(self):
        with self.assertRaises(device_ui.DeviceError) as red:
            self.on(Everything(1, watches=False))
        self.assertIn("the file watch on", str(red.exception))

    def test_what_went_off_meanwhile_is_named(self):
        phone = Everything(1)
        self.on(phone)
        with mock.patch.object(phone, "filter_active", lambda words: True):
            self.assertEqual([], cp.what_is_off(phone, 1))
            phone.watches = False
            self.assertEqual(["the file watch"], cp.what_is_off(phone, 1))
            phone.watches, phone.opens = True, False
            self.assertEqual(["the camera"], cp.what_is_off(phone, 1))
            self.assertEqual([], cp.what_is_off(phone, 0))
        with mock.patch.object(phone, "filter_active", lambda words: False):
            self.assertEqual(["the filter"], cp.what_is_off(phone, 0))

    def test_the_screen_does_not_go_off_with_the_camera(self):
        phone = Everything(1)
        self.on(phone)
        self.assertIn("svc power stayon true", phone.calls)

    def test_a_phone_without_a_camera_says_that_none_was_looked_at(self):
        self.assertIn("::notice::open ports: this phone has no camera, so none was looked at", self.on(Everything(0, opens=False)))

    def test_a_camera_service_that_cannot_be_read_is_an_error(self):
        with self.assertRaises(device_ui.DeviceError):
            self.on(Everything(1, service=False))


class Step(unittest.TestCase):
    def test_every_emulator_runs_it_last_and_its_red_is_a_failed_check(self):
        script = smoke()
        at = script.index("scripts/check_open_ports.py")
        self.assertEqual(1, script.count("scripts/check_open_ports.py"))
        self.assertIn('|| fail_check "no open port with everything on"', script[at:at + 200])
        self.assertLess(script.index('require_passed WorkProfileTest'), at)
        # The last window of faults is read after it: a crash with everything on is red too.
        self.assertIn('faults_verdict "$step_before" "" push', script[at:])


class Screens(unittest.TestCase):
    XML = ("UI hierchary dumped to: x\n<?xml version='1.0'?><hierarchy rotation=\"0\"><node text=\"\" bounds=\"[0,0][1080,2400]\">"
           "<node text=\"\" checkable=\"true\" checked=\"false\" enabled=\"true\" bounds=\"[10,20][30,60]\">"
           "<node text=\"Protection\" bounds=\"[10,20][20,60]\"/></node>"
           "<node text=\"\" content-desc=\"Files: Off\" checkable=\"true\" checked=\"true\" bounds=\"[0,0][4,4]\"/>"
           "<node text=\"\" content-desc=\"Protection status: on\" bounds=\"[0,0][4,4]\"/></node></hierarchy>")

    def test_a_switch_is_found_by_its_label(self):
        nodes = device_ui.parse(self.XML)
        self.assertEqual((10, 20, 30, 60), device_ui.switch(nodes, "Protection").bounds)
        self.assertTrue(device_ui.switch(nodes, "Files").checked)
        self.assertIsNone(device_ui.switch(nodes, "Apps"))

    def test_a_dump_that_is_none_has_no_nodes(self):
        for bad in ("", "ERROR: could not get idle state.", "<hierarchy><node", self.XML.replace("</node></hierarchy>", "</hierarchy>")):
            self.assertEqual([], device_ui.parse(bad))

    def test_the_labels_it_taps_are_in_the_app(self):
        texts = device_ui.strings()
        for name in cp.LABELS + ("protection_switch", "filter_active", "filter_active_partial", "watch_filter_notification_suffix"):
            self.assertTrue(texts.get(name), name)


if __name__ == "__main__":
    unittest.main()
