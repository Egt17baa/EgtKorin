#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""The app driven from outside on a booted emulator: adb, and its screens read with uiautomator and tapped as a person
does. No instrumentation, so it works on a release build too (R8, not debuggable). The labels are read from the app's
own strings.xml (English, the emulators' language). Every adb command has a limit; whatever is not reached within its
time raises DeviceError. Standard library only.
"""
import re
import subprocess
import time
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STRINGS = ROOT / "android" / "app" / "src" / "main" / "res" / "values" / "strings.xml"
DUMP = "/data/local/tmp/egtkorin-ui.xml"
VPN_OK = "android:id/button1"
ALLOW = "permission_allow_button"
# What the app writes after the label of a card that leads to another screen.
LEADS = "  ›"
# The text of a notification in `dumpsys notification`: of one line or more, up to the next of its fields.
TEXT = re.compile(r"android\.text=\w+ \(((?:(?!\n\s*android\.)[\s\S])*?)\)[ \t]*$", re.M)


class DeviceError(Exception):
    """What was expected of the device did not happen."""


def strings(path=STRINGS):
    """{name: text} of the app's strings, with Android's escapes undone."""
    found = {}
    for node in ET.parse(path).getroot().iter("string"):
        text = "".join(node.itertext())
        found[node.get("name")] = re.sub(r"\\(['\"@?\\])", r"\1", text).replace("\\n", "\n")
    return found


class Node:
    """One node of a screen: what uiautomator says of it, its parent and its children."""

    def __init__(self, element, parent=None):
        self.parent = parent
        self.text = element.get("text") or ""
        self.desc = element.get("content-desc") or ""
        self.id = element.get("resource-id") or ""
        self.package = element.get("package") or ""
        self.checkable = element.get("checkable") == "true"
        self.checked = element.get("checked") == "true"
        self.enabled = element.get("enabled") != "false"
        numbers = [int(n) for n in re.findall(r"-?\d+", element.get("bounds") or "")]
        self.bounds = tuple(numbers) if len(numbers) == 4 else (0, 0, 0, 0)
        self.children = [Node(child, self) for child in element.findall("node")]

    def walk(self):
        yield self
        for child in self.children:
            yield from child.walk()

    def says(self, label):
        """True when its text is [label] (or [label] with the mark of a card that leads to another screen), or its
        description is [label] alone or as «label: status»."""
        return label in (self.text, self.desc) or self.text == label + LEADS or self.desc.startswith(label + ": ")


def parse(xml):
    """The nodes of a uiautomator dump, top first; [] when it is none."""
    start, end = xml.find("<hierarchy"), xml.rfind("</hierarchy>")
    if start < 0 or end < 0:
        return []
    try:
        root = ET.fromstring(xml[start:end + len("</hierarchy>")])
    except ET.ParseError:
        return []
    return [node for top in root.findall("node") for node in Node(top).walk()]


def told(nodes):
    """What a screen says, for the message of a red: each text with where it is and, if it can be on, whether it is."""
    return " | ".join("«%s» [%d,%d][%d,%d]" % ((" ".join((n.text or n.desc).split())[:80],) + n.bounds)
                      + (" on" if n.checked else " off" if n.checkable else "") + ("" if n.enabled else " disabled")
                      for n in nodes if n.text or n.desc or n.checkable)[:3000]


def switch(nodes, label):
    """The checkable node that says [label], itself or in something inside it; None without one."""
    return next((n for n in nodes if n.checkable and any(c.says(label) for c in n.walk())), None)


class Device:
    def __init__(self, package, adb=("adb",), clock=time.monotonic, sleep=time.sleep):
        self.package, self.adb, self.clock, self.sleep = package, list(adb), clock, sleep
        self.saw, self.tapped = None, None  # What the last look read; where and when the last tap was.

    def run(self, *args, timeout=60, check=True):
        """What `adb ARGS` printed (stdout and stderr)."""
        try:
            done = subprocess.run(self.adb + list(args), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  stdin=subprocess.DEVNULL, timeout=timeout)
        except (subprocess.TimeoutExpired, OSError) as e:
            raise DeviceError("adb %s: %s" % (args[0], type(e).__name__)) from None
        said = done.stdout.decode("utf-8", "replace").replace("\r", "")
        if check and done.returncode != 0:
            raise DeviceError("adb %s ended with %d: %s" % (" ".join(args)[:80], done.returncode, said.strip()[-300:]))
        return said

    def shell(self, command, **kw):
        return self.run("shell", command, **kw)

    def wait(self, what, ready, limit=60, every=1):
        """The first true answer of [ready], asked until [limit] seconds have passed. An error says what was seen last,
        if [ready] looks at the screen."""
        self.saw = None
        end = self.clock() + limit
        while True:
            answer = ready()
            if answer:
                return answer
            if self.clock() >= end:
                raise DeviceError("not within %d s: %s%s" % (limit, what, self.seen_last()))
            self.sleep(every)

    def seen_last(self):
        if self.saw is None:
            return ""
        x, y, at = self.tapped or (0, 0, None)
        tap = "nothing tapped" if at is None else "last tap at %d,%d, %d s before" % (x, y, self.clock() - at)
        return "; seen last (%s): %s" % (tap, self.saw)

    def uid(self):
        said = self.shell("cmd package list packages -U " + self.package)
        found = re.findall(r"^package:%s uid:(\d+)" % re.escape(self.package), said, re.M)
        if len(found) != 1:
            raise DeviceError("no single uid of the app: %s" % said.strip()[:200])
        return int(found[0])

    def nodes(self):
        """The screen now; [] when uiautomator could not read it (it moves, or a window is opening)."""
        said = self.shell("rm -f %s; uiautomator dump %s" % (DUMP, DUMP), check=False)
        nodes = parse(self.shell("cat " + DUMP, check=False))
        self.saw = told(nodes) if nodes else "nothing that uiautomator could read: " + " ".join(said.split())[:300]
        return nodes

    def tap(self, node):
        left, top, right, bottom = node.bounds
        if right <= left or bottom <= top:
            raise DeviceError("nothing to tap: «%s» has no size" % (node.text or node.desc or node.id))
        x, y = (left + right) // 2, (top + bottom) // 2
        self.shell("input tap %d %d" % (x, y))
        self.tapped = (x, y, self.clock())

    def in_reach(self, node, screen, before):
        """True when [node] can be tapped where it is: its middle is well inside the [screen], or it does not move any
        further. Else it is scrolled towards the middle. What hardly shows above a bar is not tapped there: part of what
        Android says of it lies outside the page, and a tap on that does nothing. [before]: where it was in the last
        look, kept here from one to the next."""
        _, _, width, height = screen.bounds
        middle = (node.bounds[1] + node.bounds[3]) // 2
        if height // 5 <= middle <= height * 7 // 10 or before == [node.bounds]:
            before.clear()
            return True
        before[:] = [node.bounds]
        half = max(height // 16, min(abs(middle - height * 9 // 20), height * 7 // 20) // 2)
        ends = (height // 2 + half, height // 2 - half)
        start, end = ends if middle > height // 2 else reversed(ends)
        self.shell("input swipe %d %d %d %d 1000" % (width // 2, start, width // 2, end))  # Slow: it stops where it is left.
        return False

    def find(self, what, pick, limit=60, scroll=True, reach=False):
        """The first thing [pick] takes of a screen's nodes, scrolling down and then back up while it is not there. With
        [reach], only once it can be tapped where it is."""
        state, before = {"last": None, "up": False}, []

        def look():
            nodes = self.nodes()
            found = pick(nodes)
            if found is None and scroll and nodes:
                seen = [(n.text, n.desc, n.bounds) for n in nodes]
                if seen == state["last"]:
                    state["up"] = not state["up"]
                state["last"] = seen
                _, _, width, height = nodes[0].bounds
                ends = (height * 3 // 4, height * 2 // 5)
                start, end = reversed(ends) if state["up"] else ends
                self.shell("input swipe %d %d %d %d 400" % (width // 2, start, width // 2, end))
            return None if found is not None and reach and not self.in_reach(found, nodes[0], before) else found
        return self.wait(what, look, limit)

    def tap_text(self, label, limit=60):
        self.tap(self.find(label, lambda nodes: next((n for n in nodes if n.says(label) and n.enabled), None), limit,
                           reach=True))

    def allow_notifications(self):
        """The app may post notifications, as a person who says yes: without that the filter's own one is not there."""
        self.shell("pm grant %s android.permission.POST_NOTIFICATIONS" % self.package)

    def open_app(self):
        self.shell("input keyevent KEYCODE_WAKEUP; wm dismiss-keyguard")
        self.shell("am start -W -n %s/io.github.egt17baa.egtkorin.MainActivity" % self.package)

    def turn_on(self, label, also=(), limit=90):
        """The switch [label] on, with what Android or the app asks on the way ([also]: labels of its own buttons). It is
        tapped again only after 10 s without an answer: a second tap on one that takes a while would turn it off."""
        def asked(node):
            return (node.id == VPN_OK and node.package == "com.android.vpndialogs" or node.id.endswith(ALLOW)
                    or node.text in also)
        tapped, before = [], []

        def on():
            nodes = self.nodes()
            question = next((n for n in nodes if asked(n) and n.enabled), None)
            if question is not None:
                self.tap(question)
                return False
            there = switch(nodes, label)
            if there is None:
                return self.find(label, lambda n: switch(n, label) or next((x for x in n if asked(x)), None)) is None
            if there.checked:
                return True
            waited = not tapped or self.clock() - tapped[-1] >= 10
            if there.enabled and len(tapped) < 3 and waited and self.in_reach(there, nodes[0], before):
                self.tap(there)
                tapped.append(self.clock())
            return False
        self.wait("the switch «%s» on" % label, on, limit)

    def foreground(self, service):
        """True when [service] of the app runs in the foreground."""
        inside = False
        for line in self.shell("dumpsys activity services " + self.package).splitlines():
            if "* ServiceRecord{" in line:
                inside = service in line
            elif inside and "isForeground=true" in line:
                return True
        return False

    def tunnel(self):
        """True when the device has a tunnel up: the filter's (it is the only VPN there)."""
        return re.search(r"^\s*tun\d+:", self.shell("cat /proc/net/dev"), re.M) is not None

    def notifications(self):
        """The texts of the notifications that are up."""
        return TEXT.findall(self.shell("dumpsys notification --noredact"))

    def filter_active(self, words):
        """The filter's own notification says it filters, its service is in the foreground and its tunnel is up."""
        return any(t.startswith(tuple(words)) for t in self.notifications()) \
            and self.foreground("EgtKorinVpnService") and self.tunnel()

    def filter_state(self):
        """What [filter_active] reads, in words, for the message of a red."""
        return "notifications %s, its service in the foreground: %s, tunnel: %s" % (
            " ".join("«%s»" % " ".join(t.split())[:120] for t in self.notifications()[:8]) or "none",
            "yes" if self.foreground("EgtKorinVpnService") else "no", "yes" if self.tunnel() else "no")

    def turn_filter_on(self, limit=120):
        """Protection on from the home screen, the app's notice of the first time and the VPN accepted, and the filter
        active."""
        texts = strings()
        self.open_app()
        self.turn_on(texts["protection_switch"], also=(texts["filter_first_start_confirm"],), limit=limit)
        words = (texts["filter_active"], texts["filter_active_partial"])
        try:
            self.wait("the filter active", lambda: self.filter_active(words), limit)
        except DeviceError as e:
            raise DeviceError("%s; read now: %s" % (e, self.filter_state())) from None
