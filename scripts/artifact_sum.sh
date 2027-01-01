#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
# The sum of a file that goes from one job of a workflow to another one. The job that makes it prints it and gives it as
# an output of the job; the one that gets the file compares with that output before anything else.
# Of a folder, the sum of the list of its files, each with its sum and its name: one more, one less or another one is not
# the same. Only files may be in it, with names of letters, digits, ".", "_" and "-".
# Usage: scripts/artifact_sum.sh <file or folder>            prints its SHA-256
#        scripts/artifact_sum.sh <file or folder> <sha256>   fails unless it is that one
set -euo pipefail

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
  echo "usage: $0 <file or folder> [<sha256>]" >&2
  exit 2
fi
if [ -d "$1" ] && [ ! -L "${1%/}" ]; then
  export LC_ALL=C
  shopt -s dotglob nullglob
  list=""
  for f in "${1%/}"/*; do
    if [ ! -f "$f" ] || [ -L "$f" ] || ! [[ ${f##*/} =~ ^[A-Za-z0-9._-]+$ ]]; then
      echo "::error::something that is not a file with a plain name in $1" >&2
      exit 1
    fi
    list+="$(sha256sum < "$f" | cut -d' ' -f1)  ${f##*/}"$'\n'
  done
  if [ -z "$list" ]; then echo "::error::nothing in $1" >&2; exit 1; fi
  sum="$(printf '%s' "$list" | sha256sum | cut -d' ' -f1)"
elif [ ! -f "$1" ] || [ -L "$1" ]; then
  echo "::error::not a file: $1" >&2
  exit 1
else
  sum="$(sha256sum < "$1" | cut -d' ' -f1)"
fi
if [ "$#" -eq 2 ] && [ "$sum" != "$2" ]; then
  echo "::error::$(basename "$1") is not the one that the other job made" >&2
  exit 1
fi
echo "$sum"
