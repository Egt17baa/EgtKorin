#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
# Installs the JDK pinned in android/sdk-versions.properties (jdk, jdkUrl, jdkSha256) in <dir>/jdk: it downloads it,
# checks its SHA-256 and only then unpacks and runs it. In a workflow, the next steps get it in JAVA_HOME and in PATH
# (and in JAVA_HOME_21_X64, which the runner sets to its own JDK). If anything fails, nothing is left to use.
# Usage: scripts/jdk.sh <dir>   (prints JAVA_HOME=<dir>/jdk)
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "usage: $0 <dir>" >&2
  exit 2
fi
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
props="$root/android/sdk-versions.properties"
prop() {
  local v
  v="$(grep -E "^$1=" "$props" | head -n1 | cut -d= -f2-)"
  if [ -z "$v" ]; then echo "$1 is missing in $props" >&2; exit 1; fi
  printf '%s' "$v"
}
version="$(prop jdk)"
url="$(prop jdkUrl)"
sha256="$(prop jdkSha256)"

mkdir -p "$1"
dir="$(cd "$1" && pwd)"
if [ -e "$dir/jdk" ]; then echo "$dir/jdk is already there" >&2; exit 1; fi
# In <dir>, so that the last step is a rename.
tmp="$(mktemp -d "$dir/.jdk.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "$tmp/jdk.tar.gz" "$url"
echo "$sha256  $tmp/jdk.tar.gz" | sha256sum -c - >&2 \
  || { echo "the SHA-256 of the JDK does not match; stopping" >&2; exit 1; }
mkdir "$tmp/x"
tar -xzf "$tmp/jdk.tar.gz" -C "$tmp/x" --no-same-owner
shopt -s nullglob dotglob
top=("$tmp/x"/*)
if [ "${#top[@]}" -ne 1 ] || [ ! -x "${top[0]}/bin/java" ]; then echo "unexpected shape of the JDK archive" >&2; exit 1; fi
# The version that the archive itself says: the url and the sum could both be of another one.
says="$("${top[0]}/bin/java" -version 2>&1)"
case "$says" in
  *"(build $version-LTS)"* | *"(build $version)"*) ;;
  *) echo "the JDK is not $version" >&2; exit 1 ;;
esac
mv "${top[0]}" "$dir/jdk"
if [ -n "${GITHUB_ENV:-}" ]; then
  printf 'JAVA_HOME=%s\nJAVA_HOME_21_X64=%s\n' "$dir/jdk" "$dir/jdk" >> "$GITHUB_ENV"
  echo "$dir/jdk/bin" >> "$GITHUB_PATH"
fi
echo "JAVA_HOME=$dir/jdk"
