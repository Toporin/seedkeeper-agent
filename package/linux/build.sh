#!/bin/bash
# Linux build (Ubuntu 22.04: glibc 2.35 baseline): PyInstaller folder, then .deb and .rpm (nfpm) and an AppImage
# (appimagetool, static runtime: no libfuse2 needed), and SHA256SUMS.
# Needs: python3-venv, libpcsclite-dev, swig, libxcb-cursor0 (bundled for Qt's xcb plugin), nfpm, appimagetool.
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

# System-wide manifests of the packages: they start the shim installed in /opt
mkdir -p build/linux
"$AGENT" print-manifest chromium --path /opt/seedkeeper-agent/seedkeeper-shim > build/linux/chromium.json
"$AGENT" print-manifest firefox --path /opt/seedkeeper-agent/seedkeeper-shim > build/linux/firefox.json
if grep -q '"allowed_origins": \[\]' build/linux/chromium.json; then
    echo "WARNING: no Chromium extension ID in constants.EXTENSION_IDS: the packages only work with Firefox"
fi

nfpm package -p deb -f package/linux/nfpm.yaml -t dist/
nfpm package -p rpm -f package/linux/nfpm.yaml -t dist/

# AppImage: the whole folder in usr/lib/seedkeeper-agent, AppRun starts the agent (or acts as the shim)
APPDIR=build/AppDir
mkdir -p "$APPDIR/usr/lib"
cp -a dist/seedkeeper-agent "$APPDIR/usr/lib/seedkeeper-agent"
cp package/linux/AppRun "$APPDIR/AppRun"
cp package/linux/appimage.desktop "$APPDIR/seedkeeper-agent.desktop"
cp package/icons/seedkeeper-agent-256.png "$APPDIR/seedkeeper-agent.png"
ARCH=x86_64 APPIMAGE_EXTRACT_AND_RUN=1 appimagetool "$APPDIR" "dist/Seedkeeper-Agent-$VERSION-x86_64.AppImage"

rm -Rf dist/seedkeeper-agent
(cd dist && sha256sum -- * > SHA256SUMS)
ls -l dist
