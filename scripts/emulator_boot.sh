#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
# The emulator's start, and nothing else, is tried a second time. Each emulator step writes its mark as the first thing
# it does on a device that has started; this reads it when that step ended red:
#   - with the mark, the device had started and something failed on it: red, with no second try;
#   - without it, nothing was run on a device: said in a warning and in the summary, and `again=true` for the one retry.
# Usage: scripts/emulator_boot.sh <mark> <name of the step>
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <mark> <name of the step>" >&2
  exit 2
fi
if [ -e "$1" ]; then
  echo "::error::$2: red on an emulator that had started (its own step says why); not tried again"
  exit 1
fi
echo "::warning::$2: the emulator did not start, so nothing ran on it; its start is tried once more"
echo "- $2: the emulator did not start at the first try; tried once more" >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
echo "again=true" >> "$GITHUB_OUTPUT"
