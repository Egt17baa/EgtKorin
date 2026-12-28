#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""The value a package name and the SHA-1 of a signing certificate have in the list `stalkerware`
(docs/formats.md, «Valor de una pareja de paquete y certificado»): the same as korin-core's
`package_certificate_value`. SHA-1 is what the source gives: here it is an identifier, never a proof of integrity.
Standard library only."""
import hashlib
import re

PREFIX = "egtkorin-package-certificate-v1"
MAX_PACKAGE = 255
_PACKAGE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+")
_SHA1 = re.compile(r"[0-9A-Fa-f]{40}")


def is_package(package):
    return len(package) <= MAX_PACKAGE and _PACKAGE.fullmatch(package) is not None


def value(package, sha1_hex):
    """The 64 lowercase hex digits of the pair, or None if the package name or the 40 hex digits are not valid."""
    if not is_package(package) or not _SHA1.fullmatch(sha1_hex):
        return None
    return hashlib.sha256("\n".join((PREFIX, package, sha1_hex.lower())).encode("ascii")).hexdigest()
