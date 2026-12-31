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

libraries() { # path of every library that a file loads, except its own name and macOS
    local own
    own=$(otool -D "$1" | tail -n +2)
    otool -L "$1" | tail -n +2 | awk '{print $1}' | grep -vxF "${own:-none}" | grep -vE '^(/System/|/usr/lib/)' || true
}
binaries() { # the helper apps keep the paths that macdeployqt gave them
    find "$APP" -type f ! -path '*/Helpers/*' -print0 | xargs -0 file | grep -v '(for architecture' | grep 'Mach-O' | sed 's/:[[:space:]]*Mach-O.*//'
}

# macdeployqt leaves out the libraries that are referenced by name only (libvpx), and
# CMake installs a second copy of the client's own libraries, tied to the build machine.
echo "== Load every library from Contents/Frameworks"
FRAMEWORKS="$APP/Contents/Frameworks"
for library in sync _csync; do
    ls "$FRAMEWORKS/libnextclouddev$library".0.dylib
done
find "$APP/Contents/MacOS" -name 'libnextclouddev*.dylib' -delete
# The rpath of the running program is valid for every library that it loads
for program in NextcloudDev nextclouddevcmd; do
    if ! grep -q 'path @executable_path/../Frameworks ' <<< "$(otool -l "$APP/Contents/MacOS/$program")"; then
        install_name_tool -add_rpath @executable_path/../Frameworks "$APP/Contents/MacOS/$program"
    fi
done
copied=1
while [ "$copied" -eq 1 ]; do
    copied=0
    while IFS= read -r file; do
        while IFS= read -r library; do
            # Paths relative to the bundle (@...) stay: some libraries have no room for longer ones
            if [ -z "$library" ] || [[ "$library" == @* ]]; then
                continue
            fi
            name=$(basename "$library")
            if [ ! -e "$FRAMEWORKS/$name" ] && [ -e "$PREFIX/lib/$name" ]; then
                echo "Adding $name for ${file#"$APP/"}"
                cp -L "$PREFIX/lib/$name" "$FRAMEWORKS/$name"
                chmod u+w "$FRAMEWORKS/$name"
                copied=1
            fi
            if [ -e "$FRAMEWORKS/$name" ]; then
                install_name_tool -change "$library" "@rpath/$name" "$file"
            fi
        done <<< "$(libraries "$file")"
    done <<< "$(binaries)"
done

echo "== Libraries still missing"
while IFS= read -r file; do
    while IFS= read -r library; do
        case "$library" in
            ''|@*.framework/*|@rpath/libswift*) continue ;; # Swift comes with macOS
            @executable_path/*) [ ! -e "$APP/Contents/MacOS/${library#@executable_path/}" ] || continue ;;
            @rpath/*) [ ! -e "$FRAMEWORKS/${library#@rpath/}" ] || continue ;;
            @loader_path/*) [ ! -e "$(dirname "$file")/${library#@loader_path/}" ] || continue ;;
        esac
        echo "::error::${file#"$APP/"} needs $library"
        problems=1
    done <<< "$(libraries "$file")"
done <<< "$(binaries)"
otool -L "$APP/Contents/MacOS/NextcloudDev"
[ "$problems" -eq 0 ] || exit 1

codesign --force --deep --sign - "$APP"
codesign --verify --deep --strict --verbose=2 "$APP"

cp "$REPO/test/scripts/simulate-ransomware.py" "$REPO/COPYING" "$STAGING/"
ln -s /Applications "$STAGING/Applications"
hdiutil create -volname "NextcloudDev" -srcfolder "$STAGING" -format UDZO "$DMG"
ls -lh "$DMG"
