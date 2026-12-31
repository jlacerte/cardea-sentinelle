/*
 * Nextcloud Sentinel Edition - Base64 Detector Implementation
 *
 * SPDX-FileCopyrightText: 2026 Nextcloud Sentinel Project
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "base64detector.h"
#include "entropydetector.h"
#include "formatsignaturedetector.h"
#include "syncfileitem.h"

#include <QFile>
#include <QFileInfo>

#include <cmath>

namespace OCC
{

namespace
{

/// Files that are base64 by design, without a header that says so
bool isUsuallyBase64(const QString &path)
{
    static const QSet<QString> extensions = {
        QStringLiteral("b64"),
        QStringLiteral("base64"),
        // Encrypted or signed on purpose
        QStringLiteral("enc"),
        QStringLiteral("aes"),
        QStringLiteral("gpg"),
        QStringLiteral("pgp"),
        QStringLiteral("asc"),
        QStringLiteral("sig"),
        QStringLiteral("p7b"),
        QStringLiteral("p7c"),
        QStringLiteral("p7m"),
        QStringLiteral("p7s"),
        // Certificates, licenses and tokens
        QStringLiteral("cer"),
        QStringLiteral("crt"),
        QStringLiteral("der"),
        QStringLiteral("pem"),
        QStringLiteral("p12"),
        QStringLiteral("pfx"),
        QStringLiteral("jwt"),
        QStringLiteral("token"),
        QStringLiteral("lic"),
        QStringLiteral("license"),
        // Saved games of RPG Maker, several are written at once
        QStringLiteral("rpgsave"),
    };
    return extensions.contains(QFileInfo(path).suffix().toLower());
}

/// Whether the item overwrites content that existed at the last sync
bool wasRewritten(const SyncFileItem &item)
{
    return item._instruction == CSYNC_INSTRUCTION_SYNC && item._direction == SyncFileItem::Up && item._type == ItemTypeFile && item._size > 0
        && item._previousSize > 0 && !isUsuallyBase64(item._file);
}

/// Whether the format cannot be base64: it has a signature, and it is not text
bool isBinaryFormat(const QString &path)
{
    return FormatSignatureDetector::hasKnownSignature(path) && !FormatSignatureDetector::isTextExtension(path);
}

bool isBase64Character(char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '-' || c == '_' || c == '=';
}

/// UTF-16 to Latin-1. The block must start at an even offset. Empty if other characters occur.
QByteArray fromUtf16(const QByteArray &block, bool bigEndian)
{
    QByteArray text;
    text.reserve(block.size() / 2);
    for (qsizetype i = 0; i + 1 < block.size(); i += 2) {
        if (block.at(bigEndian ? i : i + 1) != '\0') {
            return {};
        }
        text.append(block.at(bigEndian ? i + 1 : i));
    }
    return text;
}

bool isRandomBase64(const QByteArray &text)
{
    QByteArray characters;
    characters.reserve(text.size());
    for (const char c : text) {
        if (isBase64Character(c)) {
            characters.append(c);
        } else if (c != '\n' && c != '\r') {
            return false;
        }
    }
    if (characters.size() < Base64Detector::MIN_CHARACTERS) {
        return false;
    }
    // Encoders break lines after 64 or 76 characters. Shorter lines are a
    // list of something, for example of identifiers or passwords.
    if ((text.size() - characters.size()) * 20 > text.size()) {
        return false;
    }
    // Entropy of n random characters out of 64 (Miller-Madow correction). The
    // measured one stays within 0.15 of it; words and numbers are far below.
    const double expected = 6.0 - 63.0 / (2.0 * std::log(2.0) * static_cast<double>(characters.size()));
    return EntropyDetector::calculateEntropy(characters) > expected - 0.15;
}

} // namespace

bool Base64Detector::isBase64File(const QString &localPath)
{
    QFile file(localPath);
    if (!file.open(QIODevice::ReadOnly)) {
        return false;
    }

    QByteArray start = file.read(BLOCK_SIZE);
    const bool littleEndian = start.startsWith("\xFF\xFE");
    const bool bigEndian = start.startsWith("\xFE\xFF");
    const bool utf16 = littleEndian || bigEndian;
    if (utf16) {
        start.remove(0, 2);
    } else if (start.startsWith("\xEF\xBB\xBF")) {
        start.remove(0, 3);
    }
    const auto looksRandom = [&](const QByteArray &block) {
        return isRandomBase64(utf16 ? fromUtf16(block, bigEndian) : block);
    };
    if (!looksRandom(start)) {
        return false; // Nearly every file ends here
    }

    const qint64 size = file.size();
    if (size <= BLOCK_SIZE) {
        return true;
    }
    // Even offsets, for UTF-16. In a small file the blocks overlap.
    for (const qint64 offset : {(size - BLOCK_SIZE) / 2, size - BLOCK_SIZE}) {
        if (!file.seek(offset & ~qint64(1)) || !looksRandom(file.read(BLOCK_SIZE))) {
            return false;
        }
    }
    return true;
}

std::any Base64Detector::readContent(const SyncFileItem &item, const AnalysisContext &context) const
{
    if (!wasRewritten(item)) {
        return {};
    }
    return isBase64File(context.localPath(item._file));
}

ThreatInfo Base64Detector::analyze(const SyncFileItem &item, const QVector<struct KillSwitchManager::Event> &recentEvents, const AnalysisContext &context)
{
    ThreatInfo result;
    result.detectorName = name();

    if (!m_enabled || !wasRewritten(item)) {
        return result;
    }

    const QString localPath = context.localPath(item._file);
    const bool *alreadyRead = context.contentFor<bool>(this);
    if (!(alreadyRead ? *alreadyRead : isBase64File(localPath))) {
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
    } else if (hits >= m_threshold || isBinaryFormat(item._file)) {
        result.level = ThreatLevel::High;
    } else if (hits > m_threshold / 2) {
        result.level = ThreatLevel::Medium;
    } else {
        return result;
    }

    result.description = QStringLiteral(
                             "The content of %1 was replaced by base64 text, which can hide encrypted data "
                             "(%2 such files in a short time)")
                             .arg(item._file)
                             .arg(hits);
    for (int i = qMax(0, hits - MAX_LISTED_FILES); i < hits; ++i) {
        result.affectedFiles.append(m_hits.at(i).path);
    }
    return result;
}

void Base64Detector::reset()
{
    m_hits.clear();
    m_hitPaths.clear();
}

void Base64Detector::expireHits(const QVector<struct KillSwitchManager::Event> &recentEvents)
{
    // The manager owns the window, see EmptiedFileDetector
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
