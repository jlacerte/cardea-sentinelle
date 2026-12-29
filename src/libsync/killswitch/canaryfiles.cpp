/*
 * Nextcloud Sentinel Edition - Automatic Canary Files Implementation
 *
 * SPDX-FileCopyrightText: 2026 Nextcloud Sentinel Project
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "canaryfiles.h"

#include "common/filesystembase.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QLoggingCategory>
#include <QSaveFile>
#include <algorithm>
#include <utility>

namespace OCC {

Q_LOGGING_CATEGORY(lcCanaryFiles, "nextcloud.sync.killswitch.canaryfiles", QtInfoMsg)

namespace {

enum class State {
    Intact,
    Missing,
    Modified,
    Unknown ///< Cannot be read right now, for example locked by a virus scanner
};

State stateOf(const QString &path)
{
    const QFileInfo info(path);
    if (!info.exists() && !info.isSymLink()) {
        return State::Missing;
    }
    QFile file(path);
    if (info.isDir() || !file.open(QIODevice::ReadOnly)) {
        return State::Unknown;
    }
    const QByteArray expected = CanaryFiles::expectedContent(info.fileName());
    const QByteArray content = file.read(expected.size() + 1);
    if (file.error() != QFileDevice::NoError) {
        return State::Unknown;
    }
    return content == expected ? State::Intact : State::Modified;
}

bool create(const QString &path)
{
    // Remove first: if somebody put a link there, its target must stay as it is
    if ((QFile::exists(path) || QFileInfo(path).isSymLink()) && !QFile::remove(path)) {
        qCWarning(lcCanaryFiles) << "Could not replace the canary file" << path;
        return false;
    }
    // All or nothing: a half-written canary would look like an attack
    const QByteArray content = CanaryFiles::expectedContent(QFileInfo(path).fileName());
    QSaveFile file(path);
    if (!file.open(QIODevice::WriteOnly) || file.write(content) != content.size() || !file.commit()) {
        qCWarning(lcCanaryFiles) << "Could not create the canary file" << path << file.errorString();
        return false;
    }
    FileSystem::setFileHidden(path, true);
    return true;
}

/// What is left of a canary that was renamed to "<canary>.<something>"
QStringList renamedCopies(const QString &path)
{
    const QFileInfo info(path);
    QStringList result;
    const auto copies = info.dir().entryInfoList({info.fileName() + QStringLiteral(".*")}, QDir::Files | QDir::Hidden | QDir::System);
    for (const QFileInfo &copy : copies) {
        result.append(copy.filePath());
    }
    return result;
}

QStringList canariesInSubfolders(const QString &root)
{
    // Without QDir::Hidden: hidden folders belong to programs
    const auto folders = QDir(root).entryInfoList(QDir::Dirs | QDir::NoDotAndDotDot | QDir::NoSymLinks, QDir::Name);
    QStringList result;
    for (const QFileInfo &folder : folders) {
        if (result.size() >= CanaryFiles::MAX_SUBFOLDERS) {
            break;
        }
        const QDir dir(folder.filePath());
        if (dir.exists(QStringLiteral(".git"))) {
            continue; // Would show up as an untracked file
        }
        result.append(dir.filePath(CanaryFiles::subfolderName()));
    }
    return result;
}

QStringList canariesInRoot(const QString &root)
{
    QStringList result;
    const auto names = CanaryFiles::rootNames();
    for (const QString &name : names) {
        result.append(QDir(root).filePath(name));
    }
    return result;
}

} // namespace

QString CanaryFiles::namePrefix()
{
    // Keep in sync with _csync_excluded_common()
    return QStringLiteral(".cardea-sentinelle-ne-pas-modifier");
}

QStringList CanaryFiles::rootNames()
{
    return {subfolderName(), namePrefix() + QStringLiteral(".txt")};
}

QString CanaryFiles::subfolderName()
{
    // Every family looks for documents
    return namePrefix() + QStringLiteral(".doc");
}

QByteArray CanaryFiles::expectedContent(const QString &fileName)
{
    // Changing a single byte here makes the canaries of every existing
    // installation look modified: accept the old content too if you do.
    const bool richText = fileName.endsWith(QStringLiteral(".doc"));
    const QByteArray newLine = richText ? QByteArrayLiteral("\\par\r\n") : QByteArrayLiteral("\r\n");
    const QString lines[] = {
        QStringLiteral("CARDEA SENTINELLE"),
        QString(),
        QStringLiteral("Ne modifiez pas et ne supprimez pas ce fichier."),
        QStringLiteral("C'est un fichier pi\u00e8ge : il ne sert qu'\u00e0 rep\u00e9rer un ransomware."),
        QStringLiteral("S'il change, la synchronisation est mise en pause pour prot\u00e9ger vos fichiers."),
        QStringLiteral("Il reste sur cet ordinateur et n'est jamais envoy\u00e9 au serveur."),
        QStringLiteral("Pour ne plus en avoir : Param\u00e8tres > Kill Switch."),
        QString(),
        QStringLiteral("Do not change or delete this file."),
        QStringLiteral("It is a decoy that only serves to detect ransomware."),
        QStringLiteral("If it changes, synchronization is paused to protect your files."),
        QStringLiteral("It stays on this computer and is never sent to the server."),
        QStringLiteral("To get rid of these files: Settings > Kill Switch."),
        QString(),
    };

    // Word and LibreOffice open RTF whatever the extension
    QByteArray content = richText ? QByteArrayLiteral("{\\rtf1\\ansi\\ansicpg1252\\deff0{\\fonttbl{\\f0 Arial;}}\\f0\\fs22\r\n")
                                  : QByteArrayLiteral("\xEF\xBB\xBF");
    for (const QString &line : lines) {
        if (richText) {
            for (const QChar c : line) {
                content += c.unicode() < 0x80 ? QByteArray(1, c.toLatin1()) : "\\'" + QByteArray(1, c.toLatin1()).toHex();
            }
        } else {
            content += line.toUtf8();
        }
        content += newLine;
    }
    // Some families skip very small files
    for (int i = 1; content.size() < 8 * 1024; ++i) {
        content += "Cardea Sentinelle - " + QByteArray::number(i) + newLine;
    }
    if (richText) {
        content += "}";
    }
    return content;
}

CanaryFiles::Report CanaryFiles::check(const QString &root, bool rootWasComplete, OnDamage onDamage)
{
    Report report;
    if (root.isEmpty() || !QFileInfo(root).isDir()) {
        return report;
    }

    const QStringList inRoot = canariesInRoot(root);
    QStringList toCreate;

    const auto inspect = [&](const QString &path, bool mustExist) {
        const State state = stateOf(path);
        if (state == State::Modified) {
            report.damaged.append(path);
            toCreate.append(path);
        } else if (state == State::Missing) {
            const QStringList copies = renamedCopies(path);
            if (!copies.isEmpty()) {
                report.damaged.append(copies);
            } else if (mustExist) {
                report.damaged.append(path);
            }
            toCreate.append(path);
        }
        return state;
    };

    // One that cannot be read now was there last time, and will be checked next time
    const auto isInPlace = [rootWasComplete](State state) {
        return state == State::Intact || (state == State::Unknown && rootWasComplete);
    };

    report.rootComplete = true;
    for (const QString &path : inRoot) {
        report.rootComplete &= isInPlace(inspect(path, rootWasComplete));
    }
    const auto inSubfolders = canariesInSubfolders(root);
    for (const QString &path : inSubfolders) {
        inspect(path, false);
    }

    if (!report.damaged.isEmpty() && onDamage == OnDamage::Keep) {
        return report;
    }

    int created = 0;
    for (const QString &path : std::as_const(toCreate)) {
        created += create(path) ? 1 : 0;
    }
    if (created > 0) {
        qCInfo(lcCanaryFiles) << "Created" << created << "canary file(s) in" << root;
        report.rootComplete = std::all_of(inRoot.cbegin(), inRoot.cend(), [&](const QString &path) {
            return isInPlace(stateOf(path));
        });
    }
    return report;
}

void CanaryFiles::remove(const QString &root)
{
    const QStringList paths = canariesInRoot(root) + canariesInSubfolders(root);
    for (const QString &path : paths) {
        if (stateOf(path) == State::Intact && !QFile::remove(path)) {
            qCWarning(lcCanaryFiles) << "Could not remove the canary file" << path;
        }
    }
}

} // namespace OCC
