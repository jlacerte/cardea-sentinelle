#! /bin/bash

# SPDX-FileCopyrightText: 2026 Nextcloud Sentinel Project
# SPDX-License-Identifier: GPL-2.0-or-later

# Starts a Dev AppImage in an empty home that holds the configuration of an
# official client, and checks that it stays alive, uses its own folder and leaves
# the official one alone.
#
# Usage: smoke-test-appimage.sh <nextclouddev-*.AppImage>

set -euo pipefail

APPIMAGE=$(realpath "${1:?Usage: $0 <AppImage>}")
chmod a+x "$APPIMAGE"

HOME=$(mktemp -d)
export HOME
export XDG_CONFIG_HOME="$HOME/.config" XDG_DATA_HOME="$HOME/.local/share" XDG_CACHE_HOME="$HOME/.cache"
export XDG_RUNTIME_DIR="$HOME/run"
mkdir -p "$XDG_RUNTIME_DIR" "$XDG_CONFIG_HOME/Nextcloud" "$XDG_CONFIG_HOME/autostart"
chmod 700 "$XDG_RUNTIME_DIR"

printf '[General]\nclientVersion=3.0.0\nofficial=untouched\n' > "$XDG_CONFIG_HOME/Nextcloud/nextcloud.cfg"
printf '[Desktop Entry]\nExec=/usr/bin/nextcloud --background\n' > "$XDG_CONFIG_HOME/autostart/Nextcloud.desktop"

fingerprint() {
    (cd "$XDG_CONFIG_HOME" && find Nextcloud autostart/Nextcloud.desktop -type f -exec sha256sum {} + | sort)
}
before=$(fingerprint)

echo "== Version"
# The AppImage only ships the xcb platform plugin, so even --version needs a display.
timeout --kill-after=10 60 xvfb-run -a "$APPIMAGE" --version

echo "== Start for 20 seconds"
status=0
timeout --kill-after=10 20 xvfb-run -a dbus-run-session -- "$APPIMAGE" --logfile "$HOME/client.log" || status=$?
tail -n 40 "$HOME/client.log" || true
# 124: still running when timeout stopped it, which is what we want
if [ "$status" -ne 124 ]; then
    echo "::error::The client stopped by itself (exit code $status)"
    exit 1
fi

echo "== Files written"
find "$XDG_CONFIG_HOME" "$XDG_DATA_HOME" -type f 2>/dev/null || true

if [ ! -f "$XDG_CONFIG_HOME/NextcloudDev/nextclouddev.cfg" ]; then
    echo "::error::No NextcloudDev/nextclouddev.cfg: is this really the Dev variant?"
    exit 1
fi
if [ "$before" != "$(fingerprint)" ]; then
    echo "::error::The configuration of the official client was modified"
    exit 1
fi
echo "The Dev AppImage starts and leaves the official configuration alone"
