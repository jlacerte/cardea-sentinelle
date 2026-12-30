/*
 * Nextcloud Sentinel Edition - Mass Delete Detector
 *
 * SPDX-FileCopyrightText: 2026 Nextcloud Sentinel Project
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#pragma once

#include "../eventcursor.h"
#include "../threatdetector.h"
#include <QSet>

namespace OCC {

/**
 * @brief Detects mass file deletion patterns
 *
 * This detector monitors for suspicious bulk deletion activity that could
 * indicate a "rm -rf" accident or ransomware clearing files before encryption.
 *
 * Detection criteria:
 * - Number of deletions exceeding threshold in time window
 * - Sustained deletion rate (files per second) once a minimum number of
 *   deletions has been seen over at least one second
 * - Deletion of entire directory trees
 *
 * Whitelisted directories (not counted as suspicious):
 * - node_modules, build, dist, .git, __pycache__, .cache
 * - These are commonly bulk-deleted during development
 */
class OWNCLOUDSYNC_EXPORT MassDeleteDetector : public ThreatDetector
{
public:
    MassDeleteDetector();

    QString name() const override { return QStringLiteral("MassDeleteDetector"); }

    using ThreatDetector::analyze;
    ThreatInfo analyze(const SyncFileItem &item,
                       const QVector<struct KillSwitchManager::Event> &recentEvents,
                       const AnalysisContext &context) override;

    void reset() override { m_cursor.reset(); }

    // Configuration
    void setThreshold(int count) { m_threshold = qMax(1, count); }
    int threshold() const { return m_threshold; }
    void setRateLimit(double filesPerSecond) { m_rateLimit = filesPerSecond; }

    /**
     * @brief Add a directory pattern to the whitelist
     * @param pattern Directory name to ignore (e.g., "node_modules", ".git")
     *
     * Files inside whitelisted directories are not counted toward the
     * deletion threshold. This prevents false positives from common
     * development operations like `rm -rf node_modules`.
     */
    void addWhitelistedDirectory(const QString &pattern);

    /**
     * @brief Check if a path is inside a whitelisted directory
     */
    bool isWhitelisted(const QString &path) const;

    /**
     * @brief Detect if deletions form a complete directory tree
     * @param paths List of deleted file paths
     * @return Common parent directory if tree deletion detected, empty otherwise
     *
     * Tree deletion is detected when:
     * - All deletions share a common parent directory
     * - The parent itself is also being deleted
     */
    QString detectTreeDeletion(const QStringList &paths) const;

private:
    void initializeWhitelist();

    /// Add the events not seen yet to m_deletions, or start over when old ones expired
    void countDeletions(const QVector<struct KillSwitchManager::Event> &recentEvents);

    int m_threshold = 10;         // Number of deletions to trigger
    double m_rateLimit = 5.0;     // Max deletions per second before alert
    QSet<QString> m_whitelistedDirs; // Directories to ignore

    // The rate rule needs a minimum amount of evidence: a sync run hands us
    // its items within a few milliseconds, so "2 files in 1 ms" is not a
    // 2000 files/s attack.
    static constexpr qint64 MIN_RATE_WINDOW_MS = 1000;

    // A finding names at most this many files (or the threshold, if larger):
    // in Audit mode there is one finding per deletion, and each one listing
    // all the deletions before it would fill the memory and the threat log.
    static constexpr int MAX_LISTED_FILES = 100;

    /// Running totals over the event window, whitelisted directories excluded
    struct Deletions {
        QStringList paths;
        QString commonParent;
        QDateTime oldest;
        QDateTime newest;
        int whitelisted = 0;
    };
    Deletions m_deletions;
    EventCursor m_cursor;
    QString m_lastTreeRoot; ///< Last tree logged, to log it once and not for each file
};

} // namespace OCC
