/*
 * Nextcloud Sentinel Edition - Emptied File Detector Implementation
 *
 * SPDX-FileCopyrightText: 2026 Nextcloud Sentinel Project
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "emptiedfiledetector.h"
#include "syncfileitem.h"

#include <QFileInfo>

namespace OCC {

namespace {

/// Files that programs empty all the time
bool isRoutinelyEmptied(const QString &path)
{
    static const QSet<QString> extensions = {
        QStringLiteral("log"),
        QStringLiteral("tmp"),
        QStringLiteral("temp"),
        QStringLiteral("lock"),
        QStringLiteral("lck"),
        QStringLiteral("pid"),
        QStringLiteral("cache"),
    };
    return extensions.contains(QFileInfo(path).suffix().toLower());
}

bool wasEmptied(const SyncFileItem &item)
{
    return item._instruction == CSYNC_INSTRUCTION_SYNC
        && item._direction == SyncFileItem::Up
        && item._type == ItemTypeFile
        && item._size == 0
        && item._previousSize > 0
        && !isRoutinelyEmptied(item._file);
}

bool isStillEmpty(const QString &localPath)
{
    const QFileInfo info(localPath);
    // One that is gone by now was not filled again either
    return !info.exists() || info.size() == 0;
}

} // namespace

std::any EmptiedFileDetector::readContent(const SyncFileItem &item, const AnalysisContext &context) const
{
    if (!wasEmptied(item)) {
        return {};
    }
    return isStillEmpty(context.localPath(item._file));
}

ThreatInfo EmptiedFileDetector::analyze(const SyncFileItem &item,
                                         const QVector<struct KillSwitchManager::Event> &recentEvents,
                                         const AnalysisContext &context)
{
    ThreatInfo result;
    result.detectorName = name();

    if (!m_enabled || !wasEmptied(item)) {
        return result;
    }

    const QString localPath = context.localPath(item._file);
    const bool *alreadyRead = context.contentFor<bool>(this);
    if (!(alreadyRead ? *alreadyRead : isStillEmpty(localPath))) {
        return result;
    }

    expireHits(recentEvents);
    if (!m_hitPaths.contains(localPath)) {
        m_hitPaths.insert(localPath);
        m_hits.append({localPath, QDateTime::currentDateTime()});
    }

    const int hits = static_cast<int>(m_hits.size());
    if (hits >= m_threshold * 2) {
        result.level = ThreatLevel::Critical;
    } else if (hits >= m_threshold) {
        result.level = ThreatLevel::High;
    } else if (hits > m_threshold / 2) {
        result.level = ThreatLevel::Medium;
    } else {
        return result;
    }

    result.description = QStringLiteral("%1 existing files were emptied (0 bytes) in a short time, last one: %2")
                             .arg(hits)
                             .arg(item._file);
    for (int i = qMax(0, hits - MAX_LISTED_FILES); i < hits; ++i) {
        result.affectedFiles.append(m_hits.at(i).path);
    }
    return result;
}

void EmptiedFileDetector::reset()
{
    m_hits.clear();
    m_hitPaths.clear();
}

void EmptiedFileDetector::expireHits(const QVector<struct KillSwitchManager::Event> &recentEvents)
{
    // The manager owns the window: it knows the user's setting, and keeps
    // every event while the items of one run are analyzed.
    if (recentEvents.isEmpty()) {
        return;
    }
    const QDateTime windowStart = recentEvents.constFirst().timestamp;
    while (!m_hits.isEmpty() && m_hits.constFirst().timestamp < windowStart) {
        m_hitPaths.remove(m_hits.constFirst().path);
        m_hits.removeFirst();
    }
}

} // namespace OCC
