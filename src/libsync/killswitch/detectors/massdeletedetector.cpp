/*
 * Nextcloud Sentinel Edition - Mass Delete Detector Implementation
 *
 * SPDX-FileCopyrightText: 2026 Nextcloud Sentinel Project
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "massdeletedetector.h"
#include "syncfileitem.h"

#include <QFileInfo>
#include <QLoggingCategory>

namespace OCC {

Q_LOGGING_CATEGORY(lcMassDeleteDetector, "nextcloud.sync.killswitch.massdelete", QtInfoMsg)

namespace {
/// Directory of a path, or the path itself at the top level
QString parentOf(const QString &path)
{
    const auto lastSlash = path.lastIndexOf(QLatin1Char('/'));
    return lastSlash > 0 ? path.left(lastSlash) : path;
}

/// Shorten parent until it also contains path; empty when they have nothing in common
void narrowToCommonParent(QString &parent, const QString &path)
{
    while (!parent.isEmpty() && !path.startsWith(parent)) {
        const auto lastSlash = parent.lastIndexOf(QLatin1Char('/'));
        parent = lastSlash > 0 ? parent.left(lastSlash) : QString();
    }
}
}

MassDeleteDetector::MassDeleteDetector()
{
    initializeWhitelist();
}

void MassDeleteDetector::initializeWhitelist()
{
    // Common directories that are safely bulk-deleted during development
    m_whitelistedDirs = {
        // JavaScript/Node.js
        QStringLiteral("node_modules"),
        QStringLiteral(".npm"),
        QStringLiteral(".yarn"),
        QStringLiteral(".pnpm-store"),

        // Build outputs
        QStringLiteral("build"),
        QStringLiteral("dist"),
        QStringLiteral("out"),
        QStringLiteral("target"),
        QStringLiteral("bin"),
        QStringLiteral("obj"),

        // Version control
        QStringLiteral(".git"),
        QStringLiteral(".svn"),
        QStringLiteral(".hg"),

        // Python
        QStringLiteral("__pycache__"),
        QStringLiteral(".pytest_cache"),
        QStringLiteral(".mypy_cache"),
        QStringLiteral(".tox"),
        QStringLiteral("venv"),
        QStringLiteral(".venv"),
        QStringLiteral("env"),

        // IDE/Editor
        QStringLiteral(".idea"),
        QStringLiteral(".vscode"),
        QStringLiteral(".vs"),

        // Package managers
        QStringLiteral("vendor"),
        QStringLiteral("packages"),

        // Caches
        QStringLiteral(".cache"),
        QStringLiteral(".gradle"),
        QStringLiteral(".m2"),

        // Temp
        QStringLiteral("tmp"),
        QStringLiteral("temp"),
    };

    qCInfo(lcMassDeleteDetector) << "Initialized with" << m_whitelistedDirs.size()
                                  << "whitelisted directories";
}

void MassDeleteDetector::addWhitelistedDirectory(const QString &pattern)
{
    m_whitelistedDirs.insert(pattern.toLower());
    m_cursor.reset();
    qCInfo(lcMassDeleteDetector) << "Added whitelisted directory:" << pattern;
}

bool MassDeleteDetector::isWhitelisted(const QString &path) const
{
    // Split path into components and check each directory
    const QStringList parts = path.split(QLatin1Char('/'), Qt::SkipEmptyParts);

    for (const QString &part : parts) {
        if (m_whitelistedDirs.contains(part.toLower())) {
            return true;
        }
    }

    return false;
}

void MassDeleteDetector::countDeletions(const QVector<struct KillSwitchManager::Event> &recentEvents)
{
    const int firstNew = m_cursor.advance(recentEvents);
    if (firstNew == 0) {
        m_deletions = Deletions();
    }

    for (int i = firstNew; i < recentEvents.size(); ++i) {
        const auto &event = recentEvents.at(i);
        if (event.type != QStringLiteral("DELETE")) {
            continue;
        }
        if (isWhitelisted(event.path)) {
            m_deletions.whitelisted++;
            continue; // Don't count whitelisted paths
        }

        if (m_deletions.paths.isEmpty()) {
            m_deletions.commonParent = parentOf(event.path);
        } else {
            narrowToCommonParent(m_deletions.commonParent, event.path);
        }
        m_deletions.paths.append(event.path);

        if (!m_deletions.oldest.isValid() || event.timestamp < m_deletions.oldest) {
            m_deletions.oldest = event.timestamp;
        }
        if (!m_deletions.newest.isValid() || event.timestamp > m_deletions.newest) {
            m_deletions.newest = event.timestamp;
        }
    }
}

QString MassDeleteDetector::detectTreeDeletion(const QStringList &paths) const
{
    if (paths.isEmpty()) {
        return QString();
    }

    // Find common prefix (directory) for all paths
    QString commonPrefix = parentOf(paths.first());
    for (const QString &path : paths) {
        narrowToCommonParent(commonPrefix, path);
    }

    // Check if common prefix is non-trivial (at least one directory deep)
    if (commonPrefix.isEmpty() || commonPrefix.count(QLatin1Char('/')) < 1) {
        return QString();
    }

    // Check if the directory itself is being deleted (not just contents)
    bool dirBeingDeleted = false;
    for (const QString &path : paths) {
        if (path == commonPrefix || path.endsWith(QLatin1Char('/'))) {
            dirBeingDeleted = true;
            break;
        }
    }

    // If we have many files under same directory, it's likely a tree deletion
    if (paths.size() >= 5) {
        return commonPrefix;
    }

    return dirBeingDeleted ? commonPrefix : QString();
}

ThreatInfo MassDeleteDetector::analyze(const SyncFileItem &item,
                                        const QVector<struct KillSwitchManager::Event> &recentEvents,
                                        const AnalysisContext &context)
{
    ThreatInfo result;
    result.level = ThreatLevel::None;
    result.detectorName = name();

    if (!m_enabled) {
        return result;
    }

    // Only interested in deletions
    if (item._instruction != CSYNC_INSTRUCTION_REMOVE) {
        return result;
    }

    // Count recent deletions (excluding whitelisted directories)
    countDeletions(recentEvents);
    const int deleteCount = static_cast<int>(m_deletions.paths.size());
    const QDateTime &oldestDelete = m_deletions.oldest;
    const QDateTime &newestDelete = m_deletions.newest;

    // The most recent ones; the description has the total
    const int listed = qMin(deleteCount, qMax(MAX_LISTED_FILES, m_threshold));
    for (int i = deleteCount - listed; i < deleteCount; ++i) {
        result.affectedFiles.append(context.localPath(m_deletions.paths.at(i)));
    }

    // Log whitelisted skips for debugging
    if (m_deletions.whitelisted > 0) {
        qCDebug(lcMassDeleteDetector) << "Skipped" << m_deletions.whitelisted
                                       << "deletions in whitelisted directories";
    }

    // Check for tree deletion pattern. From 5 files on, the common parent is
    // all it takes, and that one is kept up to date file by file.
    QString treeRoot;
    if (deleteCount < 5) {
        treeRoot = detectTreeDeletion(m_deletions.paths);
    } else if (m_deletions.commonParent.contains(QLatin1Char('/'))) {
        treeRoot = m_deletions.commonParent;
    }
    if (treeRoot != m_lastTreeRoot) {
        m_lastTreeRoot = treeRoot;
        if (!treeRoot.isEmpty()) {
            qCInfo(lcMassDeleteDetector) << "Detected tree deletion:" << treeRoot;
        }
    }

    // Calculate deletion rate. Only meaningful once we have seen a minimum
    // number of deletions spread over at least MIN_RATE_WINDOW_MS: all items
    // of one sync run are analyzed within milliseconds of each other, which
    // would otherwise turn any two deletions into a "high deletion rate".
    double rate = 0.0;
    const int minDeletesForRate = qMax(3, m_threshold / 2);
    if (deleteCount >= minDeletesForRate && oldestDelete.isValid() && newestDelete.isValid()) {
        qint64 msElapsed = oldestDelete.msecsTo(newestDelete);
        if (msElapsed >= MIN_RATE_WINDOW_MS) {
            rate = (deleteCount * 1000.0) / msElapsed; // files per second
        }
    }

    // Evaluate threat level
    if (deleteCount >= m_threshold * 2) {
        result.level = ThreatLevel::Critical;
        if (!treeRoot.isEmpty()) {
            result.description = QStringLiteral("Critical: Tree deletion of '%1' (%2 files)")
                                     .arg(treeRoot)
                                     .arg(deleteCount);
        } else {
            result.description = QStringLiteral("Critical: %1 files deleted (threshold: %2)")
                                     .arg(deleteCount)
                                     .arg(m_threshold);
        }
    } else if (deleteCount >= m_threshold) {
        result.level = ThreatLevel::High;
        result.description = QStringLiteral("High: %1 files deleted, approaching critical threshold")
                                 .arg(deleteCount);
    } else if (rate > m_rateLimit) {
        result.level = ThreatLevel::High;
        result.description = QStringLiteral("High deletion rate: %1 files/sec (limit: %2)")
                                 .arg(rate, 0, 'f', 1)
                                 .arg(m_rateLimit, 0, 'f', 1);
    } else if (deleteCount >= m_threshold * 0.5) {
        result.level = ThreatLevel::Medium;
        result.description = QStringLiteral("Medium: %1 files deleted in short window")
                                 .arg(deleteCount);
    }

    return result;
}

} // namespace OCC
