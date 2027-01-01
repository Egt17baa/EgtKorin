#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Runs the APK that R8 has been through, as a person would: what only breaks there is seen here, not on a phone.

On a booted emulator, with no instrumentation: installs the signed APK, turns the protection on, accepts the VPN and waits
for the filter to be active; shares a made-up document with an entry named as Office's macros, which only the engine can
tell, and an image with a made-up QR, and waits for the answer that is right for each; then the filter has to be still
active, with no crash, fatal signal, ANR or unexplained death of any of the app's processes in the log since the start.
Anything that does not happen in its time is red, and so is a log that does not tell of the app. Standard library only.

Usage: check_release_runs.py --package PACKAGE --apk FILE
"""
import argparse
import contextlib
import io
import re
import sys
import tempfile
import zipfile
from pathlib import Path

import e2e_faults
import qr_image
from device_ui import Device, DeviceError, strings

SHARE = "io.github.egt17baa.egtkorin.ui.files.ShareActivity"
LABELS = ("files_finding_office_macro", "check_share_image_read_qr", "check_content_read")
BUFFERS = ("-b", "main", "-b", "system", "-b", "crash", "-b", "events")


def document():
    """A made-up document that the app calls a risk: it has the entry of Office's macros, with a sentence in it."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as made:
        for name, text in (("[Content_Types].xml", "<Types/>"), ("word/document.xml", "<w:document/>"),
                           ("word/vbaProject.bin", "EgtKorin: not a real macro")):
            made.writestr(zipfile.ZipInfo(name), text)
    return out.getvalue()


def put(device, name, data, folder, collection):
    """The `content://` address of a new file of the phone's shared storage."""
    with tempfile.TemporaryDirectory() as tmp:
        local = Path(tmp) / name
        local.write_bytes(data)
        device.run("push", str(local), "/sdcard/%s/%s" % (folder, name))
    device.shell("am broadcast -a android.intent.action.MEDIA_SCANNER_SCAN_FILE -d file:///sdcard/%s/%s" % (folder, name),
                 check=False)

    def row():
        said = device.shell("content query --uri content://media/external/%s --projection _id --where \"_display_name='%s'\""
                            % (collection, name), check=False)
        found = re.search(r"^Row: 0 _id=(\d+)$", said, re.M)
        return found and "content://media/external/%s/%s" % (collection, found[1])
    return device.wait("%s in the media store" % name, row)


def share(device, uri, kind):
    """The address shared with the app, which may read it and nothing else. Android gives that leave for an intent's own
    address, so it goes there too; the app only reads the stream."""
    said = device.shell("am start -W -a android.intent.action.SEND -t %s -d %s --eu android.intent.extra.STREAM %s"
                        " --grant-read-uri-permission -n %s/%s" % (kind, uri, uri, device.package, SHARE))
    if "Error" in said or "Exception" in said:
        raise DeviceError("the share was refused: %s" % said.strip()[:300])


def shown(device, text, limit=120):
    """[text] on the screen. The app may write more around it: marks of direction, the name of an entry."""
    device.find("«%s» on the screen" % text, lambda nodes: next((n for n in nodes if text in n.text), None), limit)


def faults(device):
    """Why the app's processes did not end well: [] if they did. From the whole log since it was cleared."""
    lines = device.run("logcat", "-d", *BUFFERS, timeout=180).splitlines()
    if device.package not in e2e_faults.app_pids(e2e_faults.Patterns(device.package), lines).values():
        return ["the log does not tell of the app's start: nothing can be said of its crashes"]
    verdict, report = e2e_faults.classify_window(device.package, "push", lines, lines, True, False)
    return [] if verdict == e2e_faults.GREEN else report


@contextlib.contextmanager
def step(name):
    """Whatever goes wrong inside says in which step."""
    try:
        yield
    except DeviceError as e:
        raise DeviceError("%s: %s" % (name, e)) from None
    print("done: " + name)


def steps(device, apk, texts):
    with step("install"):
        device.run("install", "-r", str(apk), timeout=300)
        device.shell("pm grant %s android.permission.POST_NOTIFICATIONS" % device.package)
        for size in (("-G", "16M"), ("-c",)):
            device.run("logcat", *BUFFERS, *size)
    with step("filter on"):
        device.turn_filter_on()
    with step("file shared"):
        share(device, put(device, "egtkorin-r8.docx", document(), "Download", "file"), "application/octet-stream")
    with step("file analysed"):
        shown(device, texts["files_finding_office_macro"])
    with step("image shared"):
        share(device, put(device, "egtkorin-r8.png", qr_image.png(), "Pictures", "images/media"), "image/png")
    with step("QR read"):
        device.tap_text(texts["check_share_image_read_qr"])
        shown(device, texts["check_content_read"])
        shown(device, qr_image.LINK)
    with step("filter still on"):
        if not device.filter_active((texts["filter_active"], texts["filter_active_partial"])):
            raise DeviceError("the filter did not stay active; read now: " + device.filter_state())


def explain(device):
    """For the log of a red: what can be read on the screen, and the files that Android lets somebody read."""
    seen = " | ".join(n.text or n.desc for n in device.nodes() if n.text or n.desc)
    print("on the screen: %s" % (seen[:3000] or "nothing that uiautomator can read"))
    held = [l.strip() for l in device.shell("dumpsys activity permissions", check=False).splitlines() if "content://" in l]
    print("leave to read: %s" % ("; ".join(held)[:1000] or "none given"))


def check(device, apk):
    errors = []
    try:
        try:
            steps(device, apk, strings())
        except DeviceError as e:
            errors.append(str(e))
            explain(device)
        errors += faults(device)
    except DeviceError as e:
        errors.append(str(e))
    for error in errors:
        print("::error::the APK as published: %s" % error)
    if not errors:
        print("ok: installed, filter active, a file analysed, a QR read, and no crash")
    return 1 if errors else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--package", required=True)
    parser.add_argument("--apk", required=True, type=Path)
    args = parser.parse_args(argv)
    return check(Device(args.package), args.apk)


if __name__ == "__main__":
    sys.exit(main())
