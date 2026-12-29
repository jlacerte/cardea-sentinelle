#!/bin/bash

# SPDX-FileCopyrightText: 2026 Justin Lacerte and Cardea contributors
# SPDX-License-Identifier: GPL-2.0-or-later

# For a disposable Mac (CI): installs the disk image of package-dev.sh, starts the
# client next to a made-up configuration of the official one, and checks that it
# stays alive, loads nothing from outside its bundle and macOS, and leaves the
# official files alone. It refuses to run where a real configuration exists.
#
# Usage: smoke-test-dev.sh <.dmg>

set -euo pipefail

DMG=${1:?Usage: $0 <.dmg>}
APP=/Applications/NextcloudDev.app
OFFICIAL="$HOME/Library/Preferences/Nextcloud"
DEV="$HOME/Library/Preferences/NextcloudDev"
AGENTS="$HOME/Library/LaunchAgents"
OFFICIAL_AGENT="$AGENTS/com.nextcloud.desktopclient.plist"
LOG=$(mktemp)

for path in "$APP" "$OFFICIAL" "$DEV" "$OFFICIAL_AGENT"; do
    if [ -e "$path" ]; then
        echo "::error::$path exists: this check is only for a disposable machine"
        exit 1
    fi
done

mkdir -p "$OFFICIAL" "$AGENTS"
printf '[General]\nclientVersion=3.0.0\nofficial=untouched\n' > "$OFFICIAL/nextcloud.cfg"
printf '<plist version="1.0"><dict><key>Label</key><string>com.nextcloud.desktopclient</string></dict></plist>\n' > "$OFFICIAL_AGENT"
fingerprint() { find "$OFFICIAL" "$OFFICIAL_AGENT" -type f -exec shasum -a 256 {} + | sort; }
before=$(fingerprint)

MOUNT=$(mktemp -d)
hdiutil attach "$DMG" -nobrowse -readonly -mountpoint "$MOUNT"
ditto "$MOUNT/NextcloudDev.app" "$APP"
python3 -I "$MOUNT/simulate-ransomware.py" --help > /dev/null
hdiutil detach "$MOUNT"
codesign --verify --deep --strict "$APP"

echo "== Start for 25 seconds"
"$APP/Contents/MacOS/NextcloudDev" --logfile "$LOG" &
pid=$!
sleep 25
problems=0
if kill -0 "$pid" 2> /dev/null; then
    foreign=$(lsof -p "$pid" -Fn | sed -n 's/^n//p' | grep -E '\.(dylib|so)$|\.framework/' | grep -vE "^($APP|/System|/usr/lib|/Library/Apple)/" | sort -u || true)
    if [ -n "$foreign" ]; then
        echo "::error::Loaded from outside the package: $foreign"
        problems=1
    fi
    kill -9 "$pid"
    wait "$pid" || true
else
    status=0
    wait "$pid" || status=$?
    echo "::error::The client stopped by itself (exit code $status)"
    problems=1
fi

echo "== Client log"
tail -n 40 "$LOG" || true
echo "== Files written"
find "$DEV" "$OFFICIAL" "$AGENTS" -type f || true

if [ ! -f "$DEV/nextclouddev.cfg" ]; then
    echo "::error::No $DEV/nextclouddev.cfg: is this really the Dev variant?"
    problems=1
fi
if [ "$before" != "$(fingerprint)" ]; then
    echo "::error::The configuration or the login item of the official client was modified"
    problems=1
fi
[ "$problems" -eq 0 ] || exit 1
echo "The package starts and leaves the official client alone"
