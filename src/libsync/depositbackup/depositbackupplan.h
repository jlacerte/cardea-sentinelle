/*
 * Nextcloud Sentinel Edition - What a deposit backup is about to send
 *
 * SPDX-FileCopyrightText: 2026 Nextcloud Sentinel Project
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#pragma once

#include "owncloudlib.h"

#include <QMetaType>
#include <QString>
#include <QStringList>
#include <QVector>

#include <atomic>
#include <memory>

namespace OCC {

/**
 * @brief The files of a deposit backup, listed and checked before the upload
 */
struct OWNCLOUDSYNC_EXPORT DepositBackupPlan
{
    struct File
    {
        QString localPath;
        QString remotePath; ///< Relative to the folder of this backup
        qint64 size = 0;
    };
    struct Problem
    {
        QString path;
        QString reason;
    };

    QStringList directories; ///< Remote paths, parents before children
    QVector<File> files;
    QVector<Problem> unreadable; ///< Selected, but cannot be backed up
    QVector<Problem> suspicious; ///< Part of the backup, but look encrypted
    QStringList skippedLinks; ///< Symbolic links and junctions are never followed
    qint64 totalBytes = 0;

    /**
     * @brief List the sources recursively and run the Kill Switch file checks
     *
     * Reads from the disk: call it from a worker thread. Returns early, with
     * an incomplete plan, once *cancel is true.
     */
    static DepositBackupPlan create(const QStringList &sources, const std::shared_ptr<std::atomic_bool> &cancel);
};

} // namespace OCC

Q_DECLARE_METATYPE(OCC::DepositBackupPlan)
