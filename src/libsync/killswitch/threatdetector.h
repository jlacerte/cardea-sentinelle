/*
 * Nextcloud Sentinel Edition - Threat Detector Base Class
 *
 * SPDX-FileCopyrightText: 2026 Nextcloud Sentinel Project
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#pragma once

#include "killswitchmanager.h"
#include <QString>
#include <QVector>

namespace OCC {

class SyncFileItem;

/**
 * @brief Abstract base class for threat detectors
 *
 * Subclasses implement specific detection strategies:
 * - MassDeleteDetector: Detects bulk deletions (rm -rf accidents, ransomware cleanup)
 * - EntropyDetector: Detects encrypted files via Shannon entropy analysis
 * - CanaryDetector: Detects modifications to honeypot/canary files
 * - EmptiedFileDetector: Detects existing files cut down to 0 bytes
 * - Base64Detector: Detects existing files whose content was replaced by base64
 * - PatternDetector: Detects ransomware extensions (.locked, .encrypted, ransom notes)
 *
 * analyze() is called from the sync thread, one item at a time, and does not
 * have to be thread-safe. readContent() is the exception, see there.
 */
class OWNCLOUDSYNC_EXPORT ThreatDetector
{
public:
    virtual ~ThreatDetector() = default;

    /**
     * @brief Get the detector's name
     */
    virtual QString name() const = 0;

    /**
     * @brief Analyze a sync item and recent events for threats
     * @param item The current sync item being processed
     * @param recentEvents List of recent events in the time window
     * @param context Where the item lives on disk (see AnalysisContext)
     * @return ThreatInfo with level None if no threat detected
     */
    virtual ThreatInfo analyze(const SyncFileItem &item,
                               const QVector<struct KillSwitchManager::Event> &recentEvents,
                               const AnalysisContext &context) = 0;

    /**
     * @brief Read what analyze() needs to know about the item's file
     *
     * Runs in a worker thread, possibly while analyze() runs on another item,
     * so that slow disks do not freeze the interface. It must therefore not
     * change the detector nor use anything analyze() changes. analyze() gets the
     * result back through AnalysisContext::contentFor(), and does the reading
     * itself when there is none.
     *
     * @return Whatever the detector wants to keep, empty when the file does not matter
     */
    virtual std::any readContent(const SyncFileItem &item, const AnalysisContext &context) const
    {
        Q_UNUSED(item)
        Q_UNUSED(context)
        return {};
    }

    /**
     * @brief Convenience overload without on-disk context (unit tests, in-memory checks)
     */
    ThreatInfo analyze(const SyncFileItem &item,
                       const QVector<struct KillSwitchManager::Event> &recentEvents)
    {
        return analyze(item, recentEvents, AnalysisContext());
    }

    /**
     * @brief Forget the hits a detector counts in its own time window
     *
     * Called by KillSwitchManager::reset() so that a reset after a false
     * positive starts from zero. The default detector keeps no such state.
     */
    virtual void reset() {}

    /**
     * @brief Check if the detector is enabled
     */
    bool isEnabled() const { return m_enabled; }

    /**
     * @brief Enable or disable the detector
     */
    void setEnabled(bool enabled) { m_enabled = enabled; }

protected:
    bool m_enabled = true;
};

} // namespace OCC
