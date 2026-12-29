#!/bin/bash

# SPDX-FileCopyrightText: 2026 Justin Lacerte and Cardea contributors
# SPDX-License-Identifier: GPL-2.0-or-later

# Puts the Dev variant built by Craft in a disk image that runs on a Mac without
# Craft or Qt. The app is only signed ad hoc: enough for Apple Silicon to run it,
# but not for Gatekeeper, which asks for a confirmation (see GUIDE-INSTALL-MAC.md).
#
# Usage: package-dev.sh <Craft prefix> <new .dmg>

set -euo pipefail

PREFIX=${1:?Usage: $0 <Craft prefix> <new .dmg>}
DMG=${2:?Usage: $0 <Craft prefix> <new .dmg>}
REPO=$(cd "$(dirname "$0")/../.." && pwd)
SOURCE="$PREFIX/NextcloudDev.app"

if [ ! -d "$SOURCE" ]; then
    echo "::error::$SOURCE not found. Built with devMode=True?"
    find "$PREFIX" -maxdepth 6 -name '*.app' -type d
    exit 1
fi

STAGING=$(mktemp -d)
trap 'rm -rf "$STAGING"' EXIT
APP="$STAGING/NextcloudDev.app"
ditto "$SOURCE" "$APP"
find "$APP" -name '*.dSYM' -prune -exec rm -rf {} +
# Database drivers the client does not use, with libraries that are not in the bundle
find "$APP/Contents/PlugIns/sqldrivers" -type f ! -name 'libqsqlite.dylib' -delete

# The nc:// links and the virtual file type belong to the official client
PLIST="$APP/Contents/Info.plist"
for key in CFBundleURLTypes CFBundleDocumentTypes UTExportedTypeDeclarations; do
    /usr/libexec/PlistBuddy -c "Delete :$key" "$PLIST"
done

problems=0
identifier=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$PLIST")
if [[ "$identifier" == com.nextcloud.* ]]; then
    echo "::error::The bundle has the identifier of the official client: $identifier"
    problems=1
fi
if ! ls "$APP"/Contents/Resources/Translations/client_fr.qm > /dev/null; then
    echo "::error::The translations are missing"
    problems=1
fi
if [ -e "$APP/Contents/PlugIns/FinderSyncExt.appex" ]; then
    echo "::error::The Finder extension should not be in this package"
    problems=1
fi

echo "== Libraries referenced outside the bundle"
while IFS= read -r file; do
    file -b "$file" | grep -q Mach-O || continue
    outside=$(otool -L "$file" | tail -n +2 | awk '{print $1}' | grep -vE '^(@|/System/|/usr/lib/)' || true)
    # The first entry of a library is its own name, which does not matter
    own=$(otool -D "$file" | tail -n +2)
    outside=$(grep -vxF "${own:-none}" <<< "$outside" || true)
    if [ -n "$outside" ]; then
        echo "::error::${file#"$APP/"} needs $outside"
        problems=1
    fi
done < <(find "$APP" -type f)
[ "$problems" -eq 0 ] || exit 1

codesign --force --deep --sign - "$APP"
codesign --verify --deep --strict --verbose=2 "$APP"

cp "$REPO/test/scripts/simulate-ransomware.py" "$REPO/COPYING" "$STAGING/"
ln -s /Applications "$STAGING/Applications"
hdiutil create -volname "NextcloudDev" -srcfolder "$STAGING" -format UDZO "$DMG"
ls -lh "$DMG"
