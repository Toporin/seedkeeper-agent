#!/bin/bash
# Linux build (Ubuntu 22.04: glibc 2.35 baseline, see GLIBC_MIN below): PyInstaller folder, then .deb and .rpm (nfpm) and an AppImage
# (appimagetool, static runtime: no libfuse2 needed), and SHA256SUMS.
# Needs: python3-venv, libpcsclite-dev, swig, libxcb-cursor0 (bundled for Qt's xcb plugin), binutils (objdump), nfpm,
# appimagetool.
set -e
cd "$(dirname "$0")/../.."
rm -Rf build dist

python3 -m venv .build-venv
source .build-venv/bin/activate
python -m pip install --upgrade pip
python -m pip install ".[gui,sync]" "pyinstaller>=6.10,<7" pillow
python package/make_icons.py
python -m PyInstaller --noconfirm package/seedkeeper_agent.spec

export VERSION=$(python -c "import seedkeeper_agent; print(seedkeeper_agent.__version__)")
export MAINTAINER="${MAINTAINER:-Satochip <support@satochip.io>}"
AGENT=dist/seedkeeper-agent/seedkeeper-agent
"$AGENT" self-test  # optional parts bundled (Nostr sync, Qt, card, data files)

# System-wide manifests of the packages: they start the shim installed in /opt
mkdir -p build/linux
"$AGENT" print-manifest chromium --path /opt/seedkeeper-agent/seedkeeper-shim > build/linux/chromium.json
"$AGENT" print-manifest firefox --path /opt/seedkeeper-agent/seedkeeper-shim > build/linux/firefox.json
if grep -q '"allowed_origins": \[\]' build/linux/chromium.json; then
    echo "WARNING: no Chromium extension ID in constants.EXTENSION_IDS: the packages only work with Firefox"
fi

# Oldest glibc the packages run on: the newest symbol version needed by the bundled binaries (libpython from the build
# system, Qt's manylinux wheels...). The .deb and .rpm depend on it, and the AppImage checks it before starting.
GLIBC_MIN=$(find dist/seedkeeper-agent -type f \( -name '*.so*' -o -perm -u+x \) -exec objdump -T {} + 2>/dev/null \
    | grep -o 'GLIBC_[0-9][0-9.]*' | sed 's/^GLIBC_//' | sort -uV | tail -1)
if [ -z "$GLIBC_MIN" ]; then
    echo "ERROR: cannot find the glibc version needed by dist/seedkeeper-agent (objdump missing?)" >&2
    exit 1
fi
echo "The packages need glibc $GLIBC_MIN or newer"

sed "s/@GLIBC_MIN@/$GLIBC_MIN/g" package/linux/nfpm.yaml > build/linux/nfpm.yaml
nfpm package -p deb -f build/linux/nfpm.yaml -t dist/
nfpm package -p rpm -f build/linux/nfpm.yaml -t dist/

# AppImage: the whole folder in usr/lib/seedkeeper-agent, AppRun starts the agent (or acts as the shim)
APPDIR=build/AppDir
mkdir -p "$APPDIR/usr/lib"
cp -a dist/seedkeeper-agent "$APPDIR/usr/lib/seedkeeper-agent"
sed "s/@GLIBC_MIN@/$GLIBC_MIN/g" package/linux/AppRun > "$APPDIR/AppRun"
chmod 755 "$APPDIR/AppRun"
cp package/linux/appimage.desktop "$APPDIR/seedkeeper-agent.desktop"
cp package/icons/seedkeeper-agent-256.png "$APPDIR/seedkeeper-agent.png"
ARCH=x86_64 APPIMAGE_EXTRACT_AND_RUN=1 appimagetool "$APPDIR" "dist/Seedkeeper-Agent-$VERSION-x86_64.AppImage"

rm -Rf dist/seedkeeper-agent
(cd dist && sha256sum -- * > SHA256SUMS)
ls -l dist
