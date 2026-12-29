# Nextcloud Sentinel Edition - Kill Switch Module
#
# SPDX-FileCopyrightText: 2026 Nextcloud Sentinel Project
# SPDX-License-Identifier: GPL-2.0-or-later

set(KILLSWITCH_SOURCES
    killswitchmanager.cpp
    killswitchmanager.h
    killswitchanalysisjob.cpp
    killswitchanalysisjob.h
    canaryfiles.cpp
    canaryfiles.h
    eventcursor.h
    threatdetector.h
    threatlogger.cpp
    threatlogger.h

    # Detectors
    detectors/massdeletedetector.cpp
    detectors/massdeletedetector.h
    detectors/entropydetector.cpp
    detectors/entropydetector.h
    detectors/canarydetector.cpp
    detectors/canarydetector.h
    detectors/emptiedfiledetector.cpp
    detectors/emptiedfiledetector.h
    detectors/base64detector.cpp
    detectors/base64detector.h
    detectors/patterndetector.cpp
    detectors/patterndetector.h
    detectors/formatsignaturedetector.cpp
    detectors/formatsignaturedetector.h

    # Actions
    actions/syncaction.h
    actions/backupaction.cpp
    actions/backupaction.h
)

# Add to parent scope for libsync
set(KILLSWITCH_SOURCES ${KILLSWITCH_SOURCES} PARENT_SCOPE)
