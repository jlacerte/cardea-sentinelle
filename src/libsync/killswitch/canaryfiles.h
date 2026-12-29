/*
 * Nextcloud Sentinel Edition - Automatic Canary Files
 *
 * SPDX-FileCopyrightText: 2026 Nextcloud Sentinel Project
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#pragma once

#include "owncloudlib.h"

#include <QByteArray>
#include <QString>
#include <QStringList>

namespace OCC {

/**
 * @brief Creates and checks the trap files of one sync folder
 *
 * Two hidden files go into the root of the sync folder and one into each of
 * its direct subfolders. Nobody has a reason to change them, so a change means
 * that something is going through all the files.
 *
 * They are never synchronized: _csync_excluded_common() excludes everything
 * that starts with namePrefix(). They therefore reach neither the server, nor
 * other devices, nor people a folder is shared with. It also means that the
 * detectors never see them as sync items. Every sync run compares them with
 * their expected content on disk instead (KillSwitchAnalysisJob).
 *
 * What counts as an attack:
 * - a canary with another content, anywhere;
 * - a canary missing from the root, once it was created there;
 * - a canary missing from a subfolder while a renamed copy is next to it
 *   ("<canary>.locked").
 * A canary that is only missing from a subfolder is created again without an
 * alarm: moving everything out of a folder, or replacing the folder by a new
 * one of the same name, is normal use.
 *
 * The functions only touch the disk, and may be called from any thread.
 */
class OWNCLOUDSYNC_EXPORT CanaryFiles
{
public:
    /// What check() does with canaries that raise an alarm
    enum class OnDamage {
        Keep, ///< Leave everything as it is
        Repair ///< Create them again
    };

    struct Report {
        /// Files that show an attack (absolute paths), empty when all is well
        QStringList damaged;
        /// Every canary of the root is in place and intact
        bool rootComplete = false;
    };

    /**
     * @brief Check the canaries, and create those that are missing
     * @param rootWasComplete The canaries of the root were in place before,
     *        so that one missing now was removed by somebody
     *
     * Creates nothing when there is an alarm and onDamage is Keep.
     */
    static Report check(const QString &root, bool rootWasComplete, OnDamage onDamage);

    /// Delete the canaries. One that was modified stays, it is not ours anymore.
    static void remove(const QString &root);

    /// Common start of all canary names
    static QString namePrefix();
    static QStringList rootNames();
    static QString subfolderName();
    static QByteArray expectedContent(const QString &fileName);

    /// Subfolders that get a canary, to bound the disk accesses of each sync run
    static constexpr int MAX_SUBFOLDERS = 100;
};

} // namespace OCC
