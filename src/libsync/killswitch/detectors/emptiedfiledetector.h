/*
 * Nextcloud Sentinel Edition - Emptied File Detector
 *
 * SPDX-FileCopyrightText: 2026 Nextcloud Sentinel Project
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#pragma once

#include "../threatdetector.h"

#include <QSet>

namespace OCC {

/**
 * @brief Detects a wiper that cuts existing files down to 0 bytes
 *
 * The files keep their names and there is nothing left to read, so neither the
 * names nor the contents tell anything (Anubis, wipe mode).
 *
 * Only a file that had content at the last sync and has none now counts. New
 * empty files, downloads and conflicts (the server version is kept) do not.
 * One emptied file is normal use, so it takes several different files within
 * the time window of the Kill Switch.
 */
class OWNCLOUDSYNC_EXPORT EmptiedFileDetector : public ThreatDetector
{
public:
    QString name() const override { return QStringLiteral("EmptiedFileDetector"); }

    using ThreatDetector::analyze;
    ThreatInfo analyze(const SyncFileItem &item,
                       const QVector<struct KillSwitchManager::Event> &recentEvents,
                       const AnalysisContext &context) override;

    /// Whether the file is still empty: a program may have been busy saving it
    std::any readContent(const SyncFileItem &item, const AnalysisContext &context) const override;

    void reset() override;

    /**
     * @brief Number of emptied files needed for a High threat (twice that for Critical). Default: 5.
     */
    void setThreshold(int count) { m_threshold = qMax(1, count); }
    int threshold() const { return m_threshold; }

private:
    struct Hit {
        QString path;
        QDateTime timestamp;
    };

    /// Forget the hits that left the event window
    void expireHits(const QVector<struct KillSwitchManager::Event> &recentEvents);

    // A finding names at most this many files, see MassDeleteDetector
    static constexpr int MAX_LISTED_FILES = 100;

    int m_threshold = 5;
    QVector<Hit> m_hits; ///< Oldest first
    QSet<QString> m_hitPaths; ///< Same files as m_hits
};

} // namespace OCC
