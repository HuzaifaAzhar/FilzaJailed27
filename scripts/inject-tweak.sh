#!/usr/bin/env bash
#
# inject-tweak.sh — re-inject the FilzaApplySandboxExt tweak into a Filza .ipa.
#
# Works on an already-jailed IPA (one that has an older tweak injected): it
# STRIPS the previously-injected tweak (load command + dylib file) and then
# injects the freshly built one. Also works on a stock IPA (nothing to strip).
#
# Usage:
#   scripts/inject-tweak.sh <input.ipa> <tweak.dylib> <output.ipa>
#
# Requirements: bash, unzip, zip, ldid, python3 with LIEF (pip3 install lief),
# and scripts/machosurgery.py next to this script.
#
# Notes (verify on-device — not yet tested end-to-end):
#   * "Injected" tweaks are the .dylib files that sit directly in the .app
#     bundle root (next to the executable); frameworks in Frameworks/ are left
#     untouched. Every such top-level .dylib and its load command is stripped.
#   * The main executable's entitlements are read before surgery and re-applied
#     when fake-signing, so they are not lost.
#   * If `otool -L <tweak.dylib>` lists libsubstrate/CydiaSubstrate, the dylib
#     will not load on a non-jailbroken device as-is; bundle a substrate shim or
#     build without that dependency.
#   * Final sideload signing (real cert) is done by Sideloadly/AltStore.
set -euo pipefail

IN_IPA="${1:?input ipa path required}"
DYLIB="${2:?tweak dylib path required}"
OUT_IPA="${3:?output ipa path required}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DYLIB_NAME="FilzaApplySandboxExt.dylib"

# Absolute paths (we cd into a temp dir later).
IN_IPA="$(cd "$(dirname "$IN_IPA")" && pwd)/$(basename "$IN_IPA")"
DYLIB="$(cd "$(dirname "$DYLIB")" && pwd)/$(basename "$DYLIB")"
mkdir -p "$(dirname "$OUT_IPA")"
OUT_IPA="$(cd "$(dirname "$OUT_IPA")" && pwd)/$(basename "$OUT_IPA")"

command -v ldid  >/dev/null || { echo "ldid not found";  exit 1; }
command -v unzip >/dev/null || { echo "unzip not found"; exit 1; }
command -v zip   >/dev/null || { echo "zip not found";   exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "==> Unpacking $IN_IPA"
unzip -q "$IN_IPA" -d "$WORK"

APP="$(find "$WORK/Payload" -maxdepth 1 -type d -name '*.app' | head -n1)"
[ -n "$APP" ] || { echo "No .app in Payload/"; exit 1; }
echo "==> App bundle: $(basename "$APP")"

EXEC_NAME="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$APP/Info.plist")"
EXEC="$APP/$EXEC_NAME"
[ -f "$EXEC" ] || { echo "Executable $EXEC_NAME not found"; exit 1; }
echo "==> Main executable: $EXEC_NAME"

# Previously-injected tweaks = .dylib files directly in the .app root.
OLD_DYLIBS=()
while IFS= read -r line; do OLD_DYLIBS+=("$line"); done < <(cd "$APP" && ls -1 *.dylib 2>/dev/null || true)
if [ "${#OLD_DYLIBS[@]}" -gt 0 ]; then
    echo "==> Stripping previously-injected dylibs: ${OLD_DYLIBS[*]}"
else
    echo "==> No previously-injected dylibs found (stock IPA)"
fi

# Preserve the executable's entitlements before rewriting the Mach-O.
ENT="$WORK/entitlements.plist"
if ldid -e "$EXEC" > "$ENT" 2>/dev/null && [ -s "$ENT" ]; then
    echo "==> Captured existing entitlements"
else
    rm -f "$ENT"
    echo "==> No entitlements captured"
fi

echo "==> Mach-O surgery (strip old load commands + add new)"
python3 "$SCRIPT_DIR/machosurgery.py" "$EXEC" "$DYLIB_NAME" "${OLD_DYLIBS[@]}"

echo "==> Removing old tweak dylib files"
for d in "${OLD_DYLIBS[@]}"; do rm -f "$APP/$d"; done

echo "==> Installing fresh tweak dylib"
cp "$DYLIB" "$APP/$DYLIB_NAME"
ldid -S "$APP/$DYLIB_NAME"

echo "==> Tweak dylib link dependencies (check for substrate!):"
otool -L "$APP/$DYLIB_NAME" || true

echo "==> Fake-signing the patched executable"
if [ -f "$ENT" ]; then ldid "-S$ENT" "$EXEC"; else ldid -S "$EXEC"; fi

echo "==> Repacking $OUT_IPA"
rm -f "$OUT_IPA"
( cd "$WORK" && zip -qry "$OUT_IPA" Payload )

echo "==> Done: $OUT_IPA"
