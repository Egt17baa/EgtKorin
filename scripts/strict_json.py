#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""JSON read as korin (serde_json) reads it, at the JSON level only (decisions-7 §18.4, §20.1).

Python's json module accepts what korin refuses: a UTF-8 BOM (on bytes), a repeated key (the last one wins), NaN and
Infinity, a number too large for a double (1e400 reads as inf, a 400-digit integer as an int; serde_json refuses
both: «number out of range»), a lone surrogate from a \\u escape or from CESU-encoded bytes, and `true`/`false`, which
compare equal to 1/0. loads() refuses all of these, so a script never reads a document korin would refuse, or reads it another way.

load_manifest() is the read for a lists manifest: its format has no boolean anywhere, so `true` can never stand
for a number. The manifest's field rules are korin's alone (`korin manifest verify`): nothing here checks them.
Standard library only.
"""
import json
import math


def _unique_keys(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("repeated key %r" % key)
        out[key] = value
    return out


def _not_json(name):
    raise ValueError("%s is not JSON" % name)


def _check(value, allow_bool):
    """Every string, keys included, is valid Unicode; every number fits a double, as serde_json reads it (an
    integer beyond u64 becomes an f64 there); no boolean unless allowed. ValueError otherwise."""
    if isinstance(value, bool):
        if not allow_bool:
            raise ValueError("boolean where none is allowed")
    elif isinstance(value, int):
        try:
            float(value)
        except OverflowError:
            raise ValueError("number out of range")
    elif isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("number out of range")
    elif isinstance(value, str):
        value.encode("utf-8")  # UnicodeEncodeError (a ValueError) on a lone surrogate
    elif isinstance(value, dict):
        for k, v in value.items():
            _check(k, allow_bool)
            _check(v, allow_bool)
    elif isinstance(value, list):
        for v in value:
            _check(v, allow_bool)


def loads(data, allow_bool=True):
    """`data` (bytes: strict UTF-8; or str) as JSON, or ValueError (UnicodeDecodeError and JSONDecodeError are
    ValueErrors): no BOM, no repeated key, no NaN or Infinity, no number out of a double's range, no lone surrogate,
    no trailing data."""
    text = bytes(data).decode("utf-8") if isinstance(data, (bytes, bytearray)) else data
    if text.startswith("\ufeff"):
        raise ValueError("UTF-8 BOM")
    doc = json.loads(text, object_pairs_hook=_unique_keys, parse_constant=_not_json)
    _check(doc, allow_bool)
    return doc


def load_manifest(data):
    """A lists manifest (bytes or str) at the JSON level, as loads() with no boolean anywhere. ValueError."""
    return loads(data, allow_bool=False)
