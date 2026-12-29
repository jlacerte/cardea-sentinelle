/*
 * Nextcloud Sentinel Edition - Base64 Detector
 *
 * SPDX-FileCopyrightText: 2026 Nextcloud Sentinel Project
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#pragma once

#include "../threatdetector.h"

#include <QSet>

namespace OCC
{

/**
 * @brief Detects existing files whose whole content was replaced by base64
 *
 * An encryptor that writes its result as base64 gets past the other content
 * checks: it is valid text, and its entropy stays at 6 bits/byte, far from the
 * 7.5 the EntropyDetector looks for. But random data in base64 is easy to tell
 * from everything people write: only 64 different characters, all about equally
 * frequent, and no spaces.
 *
 * Only files that already had content count, not new ones: a folder of base64
 * files that is copied into the sync folder is not an attack. Files that merely
 * contain base64 (mails, web pages or SVG images with embedded pictures, keys
 * with a BEGIN line) do not match, because they do not start with it.
 *
 * - A photo, an Office document or another format with a known signature can
 *   never be base64: High on the first file.
 * - A text file or an unknown format can: it takes several different files
 *   within the time window of the Kill Switch.
 *
 * The idea of combining the entropy with the alphabet comes from RansomWhere?
 * (Objective-See); no code was taken from it.
 */
class OWNCLOUDSYNC_EXPORT Base64Detector : public ThreatDetector
{
public:
    QString name() const override
    {
        return QStringLiteral("Base64Detector");
    }

    using ThreatDetector::analyze;
    ThreatInfo analyze(const SyncFileItem &item, const QVector<struct KillSwitchManager::Event> &recentEvents, const AnalysisContext &context) override;

    std::any readContent(const SyncFileItem &item, const AnalysisContext &context) const override;

    void reset() override;

    /**
     * @brief Whether the whole file looks like random data in base64
     *
     * Reads at most three blocks of BLOCK_SIZE: start, middle and end. Accepts
     * the standard and the URL-safe alphabet, line breaks, and UTF-16 (what
     * Windows PowerShell writes by default).
     */
    static bool isBase64File(const QString &localPath);

    /**
     * @brief Number of text or unknown files needed for a High threat (twice that for Critical). Default: 5.
     */
    void setThreshold(int count)
    {
        m_threshold = qMax(1, count);
    }
    int threshold() const
    {
        return m_threshold;
    }

    static constexpr int BLOCK_SIZE = 4096;
    /// With fewer characters, chance alone decides how even their distribution is
    static constexpr int MIN_CHARACTERS = 256;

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
