#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
# The sum of a file that goes from one job of a workflow to another one. The job that makes it prints it and gives it as
# an output of the job; the one that gets the file compares with that output before anything else.
# Usage: scripts/artifact_sum.sh <file>            prints its SHA-256
#        scripts/artifact_sum.sh <file> <sha256>   fails unless it is that one
set -euo pipefail

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
  echo "usage: $0 <file> [<sha256>]" >&2
  exit 2
fi
if [ ! -f "$1" ] || [ -L "$1" ]; then
  echo "::error::not a file: $1" >&2
  exit 1
fi
sum="$(sha256sum < "$1" | cut -d' ' -f1)"
if [ "$#" -eq 2 ] && [ "$sum" != "$2" ]; then
  echo "::error::${1##*/} is not the one that the other job made" >&2
  exit 1
fi
echo "$sum"
