#!/usr/bin/env bash
#
# inject-tweak.sh — inject the FilzaApplySandboxExt tweak dylib into a stock
# Filza .ipa and repackage it as a jailed (sideload-ready) .ipa.
#
# Usage:
#   scripts/inject-tweak.sh <base.ipa> <tweak.dylib> <output.ipa>
#
# Notes / assumptions (verify on-device — this script is not tested in CI yet):
#   * The tweak's constructor (TweakInit, __attribute__((constructor))) runs on
#     load, so a plain LC_LOAD_DYLIB injection is enough; no MobileSubstrate
#     bootstrap is added here.
#   * If `otool -L <tweak.dylib>` lists libsubstrate / CydiaSubstrate, the dylib
#     will NOT load on a non-jailbroken device as-is. In that case bundle a
#     substrate shim (e.g. ElleKit) into the .app and add a matching load
#     command, or build the tweak without the substrate dependency.
#   * Final signing for sideload (real dev cert) is done by Sideloadly/AltStore
#     on install; here the Mach-O is only fake-signed with ldid so its structure
#     is valid.
set -euo pipefail

BASE_IPA="${1:?base ipa path required}"
DYLIB="${2:?tweak dylib path required}"
OUT_IPA="${3:?output ipa path required}"

# Resolve inputs to absolute paths (the script cd's into a temp dir later).
BASE_IPA="$(cd "$(dirname "$BASE_IPA")" && pwd)/$(basename "$BASE_IPA")"
DYLIB="$(cd "$(dirname "$DYLIB")" && pwd)/$(basename "$DYLIB")"
mkdir -p "$(dirname "$OUT_IPA")"
OUT_IPA="$(cd "$(dirname "$OUT_IPA")" && pwd)/$(basename "$OUT_IPA")"

DYLIB_NAME="FilzaApplySandboxExt.dylib"

command -v ldid        >/dev/null || { echo "ldid not found";        exit 1; }
command -v insert_dylib >/dev/null || { echo "insert_dylib not found"; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "==> Unpacking $BASE_IPA"
unzip -q "$BASE_IPA" -d "$WORK"

APP="$(find "$WORK/Payload" -maxdepth 1 -type d -name '*.app' | head -n1)"
[ -n "$APP" ] || { echo "No .app in Payload/"; exit 1; }
echo "==> App bundle: $(basename "$APP")"

# Resolve the main executable from Info.plist (CFBundleExecutable).
EXEC_NAME="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$APP/Info.plist")"
EXEC="$APP/$EXEC_NAME"
[ -f "$EXEC" ] || { echo "Executable $EXEC_NAME not found"; exit 1; }
echo "==> Main executable: $EXEC_NAME"

echo "==> Copying tweak into bundle"
cp "$DYLIB" "$APP/$DYLIB_NAME"
ldid -S "$APP/$DYLIB_NAME"

echo "==> Tweak dylib link dependencies (check for substrate!):"
otool -L "$APP/$DYLIB_NAME" || true

if otool -l "$EXEC" | grep -q "$DYLIB_NAME"; then
    echo "==> Load command already present, skipping insert_dylib"
else
    echo "==> Adding LC_LOAD_DYLIB -> @executable_path/$DYLIB_NAME"
    insert_dylib --strip-codesig --inplace --all-yes \
        "@executable_path/$DYLIB_NAME" "$EXEC"
fi

echo "==> Fake-signing the patched executable"
ldid -S "$EXEC"

echo "==> Repacking $OUT_IPA"
rm -f "$OUT_IPA"
( cd "$WORK" && zip -qry "$OUT_IPA" Payload )

echo "==> Done: $OUT_IPA"
