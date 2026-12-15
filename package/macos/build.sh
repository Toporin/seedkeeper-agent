#!/bin/bash
# macOS build: "Seedkeeper Agent.app" (both programs in Contents/MacOS), signed and notarized when
# MACOS_SIGN_IDENTITY is set (CI release builds, see .github/workflows/build.yml), in a DMG.
# Modelled on Satochip-Utils' package/Build-Mac.sh.
set -e
cd "$(dirname "$0")/../.."
rm -Rf build dist

python3 -m venv .build-venv
source .build-venv/bin/activate
python -m pip install --upgrade pip
# cryptography >= 49 has no Intel macOS wheels; a source build links Homebrew's OpenSSL, which fails to load
if [ "$(uname -m)" = "x86_64" ]; then
    python -m pip install --only-binary=cryptography "cryptography<49"
fi
python -m pip install --only-binary=cryptography ".[gui,sync]" "pyinstaller>=6.10,<7" pillow "dmgbuild==2.0.0"
python package/make_icons.py
python -m PyInstaller --noconfirm package/seedkeeper_agent.spec

APP="dist/Seedkeeper Agent.app"
VERSION=$(python -c "import seedkeeper_agent; print(seedkeeper_agent.__version__)")
ARCH=$(uname -m)
DMG="dist/Seedkeeper-Agent-$VERSION-macos-$ARCH.dmg"
"$APP/Contents/MacOS/seedkeeper-agent" print-manifest firefox --path /x >/dev/null  # smoke test
"$APP/Contents/MacOS/seedkeeper-agent" self-test  # optional parts bundled (Nostr sync, Qt, card, data files)

notarize() {
    xcrun notarytool submit "$1" --key notary_key.p8 --key-id "$MACOS_NOTARY_KEY_ID" \
        --issuer "$MACOS_NOTARY_ISSUER_ID" --wait --output-format json | tee notary_submit.json
    STATUS=$(python -c "import json; print(json.load(open('notary_submit.json')).get('status', ''))" || true)
    if [ "$STATUS" != "Accepted" ]; then
        ID=$(python -c "import json; print(json.load(open('notary_submit.json'))['id'])" || true)
        echo "ERROR: notarization of $1 failed (status: ${STATUS:-submission error})"
        [ -n "$ID" ] && xcrun notarytool log "$ID" --key notary_key.p8 --key-id "$MACOS_NOTARY_KEY_ID" \
            --issuer "$MACOS_NOTARY_ISSUER_ID" || true
        exit 1
    fi
    rm -f notary_submit.json
}

staple() {
    for attempt in 1 2 3 4 5; do
        xcrun stapler staple -v "$1" && return 0
        echo "Stapling $1 failed (attempt $attempt/5); retrying in 20s..."
        sleep 20
    done
    return 1
}

if [ -n "$MACOS_SIGN_IDENTITY" ]; then
    ENTITLEMENTS=package/macos/entitlements.plist
    # Inside-out: every nested Mach-O file (by content: the bundled Python library has no extension)
    find "$APP/Contents" -type f -print0 | while IFS= read -r -d '' f; do
        if file "$f" | grep -q Mach-O; then
            codesign -f --timestamp --options runtime --sign "$MACOS_SIGN_IDENTITY" "$f"
        fi
    done
    # Both programs run the bundled Python: same entitlements
    for exe in seedkeeper-shim seedkeeper-agent; do
        codesign -f --timestamp --options runtime --entitlements "$ENTITLEMENTS" --sign "$MACOS_SIGN_IDENTITY" \
            "$APP/Contents/MacOS/$exe"
    done
    codesign -f --timestamp --options runtime --entitlements "$ENTITLEMENTS" --sign "$MACOS_SIGN_IDENTITY" "$APP"
    codesign --verify --deep --strict --verbose=2 "$APP"
    echo "$MACOS_NOTARY_KEY" | base64 --decode -o notary_key.p8
    ditto -c -k --sequesterRsrc --keepParent "$APP" dist/app.zip
    notarize dist/app.zip
    staple "$APP"
    rm -f dist/app.zip
fi

python -m dmgbuild -s package/macos/dmg_settings.py -D app="$APP" "Seedkeeper Agent" "$DMG"

if [ -n "$MACOS_SIGN_IDENTITY" ]; then
    codesign -f --timestamp --sign "$MACOS_SIGN_IDENTITY" "$DMG"
    notarize "$DMG"
    staple "$DMG"
    rm -f notary_key.p8
fi
rm -Rf "dist/seedkeeper-agent"
ls -l dist
