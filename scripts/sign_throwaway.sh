#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
# Signs APKs (v2 + v3, no v1) with one key created here and deleted before it ends, whatever the end, and checks each:
# one signer, that key's certificate; the release fingerprint gate rejects it; 16 KB alignment. No secret is used.
# All the APKs of one call carry the same key, so one installs over another.
# Usage: BUILD_TOOLS=<dir> sign_throwaway.sh <out dir> <unsigned.apk>=<name.apk>...
set -euo pipefail
umask 077
[ "$#" -ge 2 ] || { echo "usage: sign_throwaway.sh <out dir> <unsigned.apk>=<name.apk>..." >&2; exit 2; }
out="$1"; shift
here="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
KS_PASS="$(openssl rand -hex 24)"
echo "::add-mask::$KS_PASS"
export KS_PASS
keytool -genkeypair -keystore "$tmp/key.p12" -storetype PKCS12 -keyalg EC -groupname secp256r1 -validity 30 \
  -alias throwaway -dname "CN=EgtKorin prueba (throwaway)" -storepass:env KS_PASS -keypass:env KS_PASS
keytool -exportcert -keystore "$tmp/key.p12" -alias throwaway -storepass:env KS_PASS -file "$tmp/cert.der"
[ -s "$tmp/cert.der" ] || { echo "::error::no throwaway certificate"; exit 1; }
fp="$(sha256sum "$tmp/cert.der" | cut -d' ' -f1)"
echo "throwaway certificate SHA-256: $fp"
mkdir -p "$out"
for pair in "$@"; do
  apk="$out/${pair#*=}"
  "$BUILD_TOOLS/apksigner" sign --ks "$tmp/key.p12" --ks-type PKCS12 --ks-key-alias throwaway \
    --ks-pass env:KS_PASS --key-pass env:KS_PASS \
    --v1-signing-enabled false --v2-signing-enabled true --v3-signing-enabled true --v4-signing-enabled false \
    --out "$apk" "${pair%%=*}"
  python3 "$here/check_apk_cert.py" --apksigner "$BUILD_TOOLS/apksigner" --expected "$fp" "$apk"
  if python3 "$here/check_apk_cert.py" --apksigner "$BUILD_TOOLS/apksigner" "$apk" 2>/dev/null; then
    echo "::error::the release fingerprint gate accepted the throwaway key"
    exit 1
  fi
  "$BUILD_TOOLS/zipalign" -c -P 16 -v 4 "$apk" > /dev/null || { echo "::error::$apk: zip alignment check (16 KB) failed"; exit 1; }
  "$BUILD_TOOLS/apksigner" verify --print-certs "$apk"
done
