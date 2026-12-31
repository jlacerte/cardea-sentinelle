/*
 * Nextcloud Sentinel Edition - Deposit backup controller
 *
 * SPDX-FileCopyrightText: 2026 Nextcloud Sentinel Project
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#pragma once

#include "depositbackup/depositbackupjob.h"
#include "depositbackup/depositbackupplan.h"
#include "depositbackup/depositlink.h"

#include <QDateTime>
#include <QObject>
#include <QPointer>
#include <QStringList>

#include <atomic>
#include <functional>
#include <memory>
#include <optional>

class QNetworkAccessManager;

namespace OCC {

/**
 * @brief Runs the deposit backups the user starts by hand
 *
 * Lives as long as the application, because the settings window is destroyed
 * when it is closed and a backup has to go on without it. The link goes to
 * the configuration file and its password to the system keychain.
 */
class DepositBackupController : public QObject
{
    Q_OBJECT
public:
    enum class State {
        Idle,
        CheckingLink,
        ListingFiles,
        WaitingForConfirmation, ///< Some files look encrypted, see plan().suspicious
        Uploading
    };
    Q_ENUM(State)

    static DepositBackupController *instance();
    ~DepositBackupController() override;

    [[nodiscard]] State state() const { return _state; }
    [[nodiscard]] const DepositBackupPlan &plan() const { return _plan; }
    [[nodiscard]] const std::optional<DepositBackupResult> &lastResult() const { return _lastResult; }

    [[nodiscard]] QString link() const;
    [[nodiscard]] QStringList sources() const;
    void setSources(const QStringList &sources);
    [[nodiscard]] QDateTime lastCompleteBackup() const;

    /// Check the link, and keep it only if it is upload-only
    void saveLink(const QString &link, const QString &password);
    void forgetLink();

    void startBackup();
    /// Answer to WaitingForConfirmation
    void confirmSuspiciousFiles();
    void cancel();

signals:
    void stateChanged();
    /// passwordStored is false when the system keychain refused it: it is then lost on quit
    void linkSaved(bool passwordStored);
    void linkRejected(const QString &reason);
    void progress(int filesDone, int filesTotal, qint64 bytesDone, qint64 bytesTotal, const QString &currentFile);
    void backupFinished(const OCC::DepositBackupResult &result);

private:
    explicit DepositBackupController(QObject *parent);

    void setState(State state);
    void withPassword(const std::function<void(const QString &)> &then);
    void checkLink(const DepositLink &link, const std::function<void(const QString &problem)> &then);
    void listFiles(const DepositLink &link);
    void upload();
    void backupEnded(const DepositBackupResult &result);
    void fail(const QString &error);

    QNetworkAccessManager *_network;
    State _state = State::Idle;
    int _run = 0; ///< Tells a late keychain answer from that of the current operation
    std::optional<QString> _password; ///< Cached after the first keychain access
    std::optional<DepositLink> _activeLink;
    std::shared_ptr<std::atomic_bool> _cancelListing;
    DepositBackupPlan _plan;
    QPointer<DepositLinkCheck> _check;
    QPointer<DepositBackupJob> _job;
    std::optional<DepositBackupResult> _lastResult;
};

} // namespace OCC
