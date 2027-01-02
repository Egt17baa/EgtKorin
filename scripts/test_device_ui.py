#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Tests for device_ui.py: the protection switch turned on through the VPN question, on a stand-in for the phone."""
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import device_ui  # noqa: E402

SCREEN = '<hierarchy><node bounds="[0,0][1000,2000]">%s</node></hierarchy>'
SWITCH = ('<node checkable="true" checked="%s" enabled="true" bounds="[0,500][1000,600]">'
          '<node text="Protection" bounds="[0,500][500,600]"/></node>')
QUESTION = '<node package="com.android.vpndialogs" resource-id="android:id/button1" text="OK" bounds="[600,1500][800,1600]"/>'
FILLER = '<node text="above" bounds="[0,0][1000,100]"/>'

NOTICE = ('<node text="Before you turn on the filter" bounds="[100,300][980,400]"/>'
          '<node text="Not now" bounds="[100,1650][400,1750]"/>'
          '<node text="Turn on the filter" bounds="[550,1650][950,1750]"/>')


class Phone(device_ui.Device):
    """Home with the switch below the fold; a tap on it asks for the VPN; OK turns the filter on. With [notice], the
    app first says where the queries go, and only its own button goes on to the VPN."""

    def __init__(self, filter_works=True, asks=True, notice=False):
        super().__init__("com.example.app", clock=self.time, sleep=self.pass_time)
        self.now, self.scrolled, self.question, self.on, self.calls = 0, False, False, False, []
        self.filter_works, self.asks, self.notice, self.telling = filter_works, asks, notice, False

    def time(self):
        return self.now

    def pass_time(self, seconds):
        self.now += seconds

    def run(self, *args, timeout=60, check=True):
        command = args[1]
        self.calls.append(command)
        self.now += 1
        if command.startswith("cat " + device_ui.DUMP):
            if self.telling:
                return SCREEN % NOTICE
            if self.question:
                return SCREEN % QUESTION
            return SCREEN % (SWITCH % ("true" if self.on else "false") if self.scrolled else FILLER)
        if command.startswith("input swipe"):
            self.scrolled = True
        tap = re.fullmatch(r"input tap (\d+) (\d+)", command)
        if tap and self.telling:
            if (int(tap[1]), int(tap[2])) == (750, 1700):
                self.notice, self.question, self.on = False, self.asks, not self.asks
            self.telling = False
        elif tap and self.scrolled and tap[2] == "550" and self.notice:
            self.telling = True
        elif tap and self.question:
            self.question, self.on = False, (int(tap[1]), int(tap[2])) == (700, 1550)
        elif tap and self.scrolled and tap[2] == "550":
            self.question, self.on = self.asks, not self.asks
        up = self.on and self.filter_works
        if command.startswith("dumpsys notification"):
            return "   android.text=String (%s)\n" % ("DNS filter on. More" if up else "Starting the DNS filter…")
        if command.startswith("dumpsys activity"):
            return "  * ServiceRecord{1 u0 x/.filter.EgtKorinVpnService}\n    isForeground=true\n" if self.on else ""
        if command == "cat /proc/net/dev":
            return "  lo: 1\n  tun0: 1\n" if up else "  lo: 1\n"
        return ""


class FilterOn(unittest.TestCase):
    def test_a_filter_that_does_not_come_says_what_was_read(self):
        with self.assertRaises(device_ui.DeviceError) as red:
            Phone(filter_works=False).turn_filter_on()
        self.assertIn("«Starting the DNS filter…», its service in the foreground: yes, tunnel: no", str(red.exception))

    def test_the_filter_is_turned_on_through_the_question(self):
        for asks in (True, False):
            phone = Phone(asks=asks)
            phone.turn_filter_on()
            self.assertTrue(phone.on)

    def test_the_first_time_the_notice_of_the_app_is_accepted(self):
        for asks in (True, False):
            phone = Phone(asks=asks, notice=True)
            phone.turn_filter_on()
            self.assertTrue(phone.on)
            self.assertFalse(phone.notice)

    def test_a_filter_that_never_works_is_an_error(self):
        with self.assertRaises(device_ui.DeviceError):
            Phone(filter_works=False).turn_filter_on()

    def test_each_sign_is_needed(self):
        words = ("DNS filter on",)
        for command, other in (("dumpsys notification --noredact", "android.text=String (DNS filter on soon) x"),
                               ("dumpsys activity services com.example.app", "  * ServiceRecord{1 x/.Other}\n isForeground=true"),
                               ("cat /proc/net/dev", "  eth0: 1")):
            phone = Phone(asks=False)
            phone.on = True
            self.assertTrue(phone.filter_active(words))
            real = phone.run
            phone.run = lambda *a, c=command, o=other, r=real, **kw: o if a[1] == c else r(*a, **kw)
            self.assertFalse(phone.filter_active(words), command)

    def test_a_notification_of_two_lines_is_read(self):
        # While the filter hosts the file watch, its notification says so on a second line.
        texts = device_ui.strings()
        said = ("    NotificationRecord(0x1: pkg=com.example.app user=UserHandle{0} id=1)\n"
                "                android.title=String (EgtKorin)\n"
                "                android.text=String (%s\n%s)\n"
                "                android.showWhen=Boolean (false)\n"
                "    NotificationRecord(0x2: pkg=android user=UserHandle{0} id=2)\n"
                "                android.text=String (Tap (twice) to change.)\n"
                "                android.showWhen=Boolean (true)\n"
                % (texts["filter_active"], texts["watch_filter_notification_suffix"]))
        phone = Phone(asks=False)
        phone.on = True
        real = phone.run
        phone.run = lambda *a, **kw: said if a[1].startswith("dumpsys notification") else real(*a, **kw)
        self.assertEqual([texts["filter_active"] + "\n" + texts["watch_filter_notification_suffix"],
                          "Tap (twice) to change."], phone.notifications())
        self.assertTrue(phone.filter_active((texts["filter_active"],)))
        self.assertIn("«%s %s»" % (texts["filter_active"], texts["watch_filter_notification_suffix"]), phone.filter_state())

    def test_a_text_without_an_end_is_not_read_into_the_next_one(self):
        phone = Phone()
        phone.run = lambda *a, **kw: ("  android.text=String (cut\n  android.title=String (x)\n"
                                      "  android.text=String (whole)\n")
        self.assertEqual(["whole"], phone.notifications())

    def test_notifications_are_allowed_for_the_app_or_it_is_an_error(self):
        phone = Phone()
        phone.allow_notifications()
        self.assertEqual(["pm grant com.example.app android.permission.POST_NOTIFICATIONS"], phone.calls)
        with self.assertRaises(device_ui.DeviceError):
            device_ui.Device("x", adb=["false"]).allow_notifications()

    def test_a_card_that_leads_to_another_screen_is_tapped_by_its_label(self):
        # The app writes such a card's label with a mark after it: taken here from the app's own source.
        card = (device_ui.ROOT / "android/app/src/main/kotlin/io/github/egt17baa/egtkorin/ui/Components.kt").read_text("utf-8")
        written = re.findall(r'Text\("(\$label[^"]+)"', card)
        self.assertEqual(1, len(written))
        label = device_ui.strings()["check_title"]
        for text, there in ((written[0].replace("$label", label), True), (label + " or more", False)):
            phone = Phone()
            real = phone.run
            screen = SCREEN % ('<node text="%s" bounds="[0,300][1000,400]"/>' % text)
            phone.run = lambda *a, s=screen, r=real, **kw: s if a[1].startswith("cat " + device_ui.DUMP) else r(*a, **kw)
            if there:
                phone.tap_text(label)
                self.assertEqual("input tap 500 350", phone.calls[-1])
            else:
                with self.assertRaises(device_ui.DeviceError):
                    phone.tap_text(label)

    def test_a_command_that_fails_or_never_ends_is_an_error(self):
        for adb in (["false"], ["/nowhere/adb"], ["sleep"]):
            with self.assertRaises(device_ui.DeviceError):
                device_ui.Device("x", adb=adb).run("5", timeout=0.2)


if __name__ == "__main__":
    unittest.main()
