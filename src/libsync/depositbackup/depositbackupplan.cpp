/*
 * Nextcloud Sentinel Edition - What a deposit backup is about to send
 *
 * SPDX-FileCopyrightText: 2026 Nextcloud Sentinel Project
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "depositbackupplan.h"

#include "killswitch/detectors/formatsignaturedetector.h"
#include "killswitch/detectors/patterndetector.h"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QSet>

#include <filesystem>

namespace OCC {

namespace {

QString trPlan(const char *text)
{
    return QCoreApplication::translate("OCC::DepositBackupPlan", text);
}

class Planner
{
public:
    explicit Planner(const std::shared_ptr<std::atomic_bool> &cancel)
        : _cancel(cancel)
    {
    }

    void add(const QFileInfo &info, const QString &remotePath)
    {
        if (*_cancel) {
            return;
        }
        if (info.isSymLink() || info.isJunction()) {
            plan.skippedLinks << info.filePath();
        } else if (!info.exists()) {
            plan.unreadable.append({info.filePath(), trPlan(QT_TRANSLATE_NOOP("OCC::DepositBackupPlan", "Not found"))});
        } else if (info.isDir()) {
            addDirectory(info, remotePath);
        } else if (info.isFile()) {
            addFile(info, remotePath);
        } else {
            plan.unreadable.append({info.filePath(), trPlan(QT_TRANSLATE_NOOP("OCC::DepositBackupPlan", "Not a regular file"))});
        }
    }

    DepositBackupPlan plan;

private:
    void addDirectory(const QFileInfo &info, const QString &remotePath)
    {
        plan.directories << remotePath;

        // QDir returns an empty list for a folder it may not open. In a backup
        // that has to be an error, so ask the file system directly first.
        std::error_code error;
        const std::filesystem::directory_iterator probe(info.filesystemAbsoluteFilePath(), error);
        if (error) {
            plan.unreadable.append({info.filePath(), QString::fromLocal8Bit(error.message().c_str())});
            return;
        }

        const auto children = QDir(info.absoluteFilePath())
                                  .entryInfoList(QDir::AllEntries | QDir::Hidden | QDir::System | QDir::NoDotAndDotDot, QDir::Name);
        for (const auto &child : children) {
            add(child, remotePath + QLatin1Char('/') + child.fileName());
        }
    }

    void addFile(const QFileInfo &info, const QString &remotePath)
    {
        // Placeholder of a synced file whose content is only on the server
        if (info.fileName().endsWith(QLatin1String(".nextcloud"))) {
            plan.unreadable.append({info.filePath(),
                trPlan(QT_TRANSLATE_NOOP("OCC::DepositBackupPlan", "Not downloaded to this computer"))});
            return;
        }

        plan.files.append({info.absoluteFilePath(), remotePath, info.size()});
        plan.totalBytes += info.size();

        const auto reason = suspicion(info);
        if (!reason.isEmpty()) {
            plan.suspicious.append({info.filePath(), reason});
        }
    }

    QString suspicion(const QFileInfo &info) const
    {
        const auto name = info.fileName();
        if (_names.isRansomNote(name)) {
            return trPlan(QT_TRANSLATE_NOOP("OCC::DepositBackupPlan", "Looks like a ransom note"));
        }
        if (_names.hasRansomwareExtension(name) || _names.hasDoubleExtension(name) || _names.hasRandomExtensionAfterNormal(name)) {
            return trPlan(QT_TRANSLATE_NOOP("OCC::DepositBackupPlan", "Has an extension used by ransomware"));
        }
        const auto content = _contents.checkFile(info.absoluteFilePath(), name);
        if (content.verdict == FormatSignatureDetector::Verdict::Mismatch
            && (content.headerLooksRandom || content.tailCorrupted || content.bodyCorrupted)) {
            return trPlan(QT_TRANSLATE_NOOP("OCC::DepositBackupPlan", "Content looks encrypted or damaged"));
        }
        return {};
    }

    std::shared_ptr<std::atomic_bool> _cancel;
    PatternDetector _names;
    FormatSignatureDetector _contents;
};

/// "Docs", then "Docs (2)" for another selected folder with the same name
QString uniqueName(const QString &name, QSet<QString> &taken)
{
    auto candidate = name;
    for (int i = 2; taken.contains(candidate.toCaseFolded()); ++i) {
        candidate = QStringLiteral("%1 (%2)").arg(name).arg(i);
    }
    taken.insert(candidate.toCaseFolded());
    return candidate;
}

} // namespace

DepositBackupPlan DepositBackupPlan::create(const QStringList &sources, const std::shared_ptr<std::atomic_bool> &cancel)
{
    Planner planner(cancel);
    QSet<QString> topLevelNames;
    for (const auto &source : sources) {
        const QFileInfo info(QDir::cleanPath(source));
        // The root of a drive has no name: "D:/" becomes "D"
        auto name = info.fileName();
        if (name.isEmpty()) {
            name = info.absoluteFilePath().remove(QLatin1Char('/')).remove(QLatin1Char(':'));
        }
        if (name.isEmpty()) {
            name = QStringLiteral("root");
        }
        // Links are not followed inside a folder, but one chosen by the user is meant
        const auto target = info.canonicalFilePath();
        planner.add(target.isEmpty() ? info : QFileInfo(target), uniqueName(name, topLevelNames));
    }
    return planner.plan;
}

} // namespace OCC
