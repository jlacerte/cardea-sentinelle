/*
 * Nextcloud Sentinel Edition - Deposit backup controller
 *
 * SPDX-FileCopyrightText: 2026 Nextcloud Sentinel Project
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "depositbackupcontroller.h"

#include "configfile.h"
#include "creds/keychainchunk.h"
#include "systray.h"

#include <QCoreApplication>
#include <QFutureWatcher>
#include <QLoggingCategory>
#include <QNetworkAccessManager>
#include <QSettings>
#include <QSysInfo>
#include <QtConcurrentRun>

namespace OCC {

Q_LOGGING_CATEGORY(lcDepositBackupController, "nextcloud.gui.depositbackup", QtInfoMsg)

namespace {
const auto passwordKey = QStringLiteral("deposit-backup-link-password");
const auto linkC = QStringLiteral("link");
const auto sourcesC = QStringLiteral("sources");
const auto lastCompleteC = QStringLiteral("lastComplete");

std::unique_ptr<QSettings> settings()
{
    return ConfigFile::settingsWithGroup(QStringLiteral("DepositBackup"));
}
}

DepositBackupController *DepositBackupController::instance()
{
    static QPointer<DepositBackupController> controller;
    if (!controller) {
        controller = new DepositBackupController(qApp);
    }
    return controller;
}

DepositBackupController::DepositBackupController(QObject *parent)
    : QObject(parent)
    , _network(new QNetworkAccessManager(this))
{
}

DepositBackupController::~DepositBackupController()
{
    if (_cancelListing) {
        *_cancelListing = true;
    }
}

QString DepositBackupController::link() const
{
    return settings()->value(linkC).toString();
}

QStringList DepositBackupController::sources() const
{
    return settings()->value(sourcesC).toStringList();
}

void DepositBackupController::setSources(const QStringList &sources)
{
    settings()->setValue(sourcesC, sources);
}

QDateTime DepositBackupController::lastCompleteBackup() const
{
    return settings()->value(lastCompleteC).toDateTime();
}

void DepositBackupController::setState(State state)
{
    if (_state != state) {
        _state = state;
        emit stateChanged();
    }
}

void DepositBackupController::checkLink(const DepositLink &link, const std::function<void(const QString &)> &then)
{
    setState(State::CheckingLink);
    _check = new DepositLinkCheck(link, _network, this);
    connect(_check, &DepositLinkCheck::finished, this, [this, then](DepositLinkCheck::Verdict verdict, const QString &detail) {
        _check->deleteLater();
        _check.clear();
        switch (verdict) {
        case DepositLinkCheck::Verdict::UploadOnly:
            then({});
            break;
        case DepositLinkCheck::Verdict::CanReadBack:
            then(tr("This link opens the backup folder, so ransomware could use it to reach your backups. "
                    "In Nextcloud, set the permissions of the link to \"File drop\"."));
            break;
        case DepositLinkCheck::Verdict::Refused:
            then(tr("The server refused the link: wrong password, or the link was deleted or has expired."));
            break;
        case DepositLinkCheck::Verdict::NotADepositLink:
            then(tr("This address does not answer like a Nextcloud link: %1").arg(detail));
            break;
        case DepositLinkCheck::Verdict::Unreachable:
            then(tr("The server cannot be reached: %1").arg(detail));
            break;
        }
    });
    _check->start();
}

void DepositBackupController::saveLink(const QString &link, const QString &password)
{
    if (_state != State::Idle) {
        return;
    }
    const auto parsed = DepositLink::parse(link, password);
    if (!parsed) {
        emit linkRejected(tr("This is not a Nextcloud share link. It looks like https://cloud.example.com/s/AbCdEf123."));
        return;
    }
    checkLink(*parsed, [this, link = *parsed, run = ++_run](const QString &problem) {
        if (!problem.isEmpty()) {
            setState(State::Idle);
            emit linkRejected(problem);
            return;
        }
        settings()->setValue(linkC, link.link());
        _password = link.password();
        auto *job = new KeychainChunk::WriteJob(passwordKey, link.password().toUtf8());
        connect(job, &KeychainChunk::WriteJob::finished, this, [this, run](KeychainChunk::WriteJob *finished) {
            const bool stored = finished->error() == QKeychain::NoError;
            if (!stored) {
                qCWarning(lcDepositBackupController) << "Could not store the link password:" << finished->errorString();
            }
            if (run == _run) { // not canceled meanwhile
                setState(State::Idle);
            }
            emit linkSaved(stored);
        });
        job->start();
    });
}

void DepositBackupController::forgetLink()
{
    if (_state != State::Idle) {
        return;
    }
    settings()->remove(linkC);
    _password.reset();
    (new KeychainChunk::DeleteJob(passwordKey))->start();
    emit stateChanged();
}

void DepositBackupController::withPassword(const std::function<void(const QString &)> &then)
{
    if (_password) {
        then(*_password);
        return;
    }
    auto *job = new KeychainChunk::ReadJob(passwordKey);
    connect(job, &KeychainChunk::ReadJob::finished, this, [this, then](KeychainChunk::ReadJob *finished) {
        if (finished->error() == QKeychain::NoError) {
            _password = finished->textData();
        } else {
            qCWarning(lcDepositBackupController) << "Could not read the link password:" << finished->errorString();
        }
        // Without it, the link check tells the user what is wrong
        then(_password.value_or(QString()));
    });
    job->start();
}

void DepositBackupController::startBackup()
{
    if (_state != State::Idle) {
        return;
    }
    _lastResult.reset();
    _plan = {};
    setState(State::CheckingLink);
    withPassword([this, run = ++_run](const QString &password) {
        if (_state != State::CheckingLink || run != _run) {
            return; // canceled
        }
        const auto link = DepositLink::parse(this->link(), password);
        if (!link) {
            fail(tr("Set up the backup link first."));
            return;
        }
        // Again before each backup: the permissions may have changed on the server
        checkLink(*link, [this, link](const QString &problem) {
            if (problem.isEmpty()) {
                listFiles(*link);
            } else {
                fail(problem);
            }
        });
    });
}

void DepositBackupController::listFiles(const DepositLink &link)
{
    _activeLink = link;
    _cancelListing = std::make_shared<std::atomic_bool>(false);
    setState(State::ListingFiles);

    auto *watcher = new QFutureWatcher<DepositBackupPlan>(this);
    connect(watcher, &QFutureWatcher<DepositBackupPlan>::finished, this, [this, watcher, canceled = _cancelListing] {
        watcher->deleteLater();
        if (*canceled) {
            return;
        }
        _plan = watcher->result();
        if (_plan.files.isEmpty() && _plan.directories.isEmpty()) {
            fail(_plan.unreadable.isEmpty() ? tr("There is nothing to back up.") : tr("None of the selected files can be read."));
        } else if (!_plan.suspicious.isEmpty()) {
            setState(State::WaitingForConfirmation);
        } else {
            upload();
        }
    });
    watcher->setFuture(QtConcurrent::run(&DepositBackupPlan::create, sources(), _cancelListing));
}

void DepositBackupController::confirmSuspiciousFiles()
{
    if (_state == State::WaitingForConfirmation) {
        upload();
    }
}

void DepositBackupController::upload()
{
    const auto folder = DepositBackupJob::folderName(QDateTime::currentDateTime(), QSysInfo::machineHostName());
    _job = new DepositBackupJob(*_activeLink, _plan, folder, _network, this);
    connect(_job, &DepositBackupJob::progress, this, &DepositBackupController::progress);
    connect(_job, &DepositBackupJob::finished, this, &DepositBackupController::backupEnded);
    setState(State::Uploading);
    _job->start();
}

void DepositBackupController::cancel()
{
    switch (_state) {
    case State::Idle:
        return;
    case State::Uploading:
        _job->cancel();
        return;
    case State::ListingFiles:
        *_cancelListing = true;
        break;
    case State::CheckingLink:
    case State::WaitingForConfirmation:
        delete _check;
        break;
    }
    ++_run;
    DepositBackupResult result;
    result.outcome = DepositBackupResult::Outcome::Canceled;
    backupEnded(result);
}

void DepositBackupController::fail(const QString &error)
{
    DepositBackupResult result;
    result.outcome = DepositBackupResult::Outcome::Failed;
    result.error = error;
    result.problems = _plan.unreadable;
    backupEnded(result);
}

void DepositBackupController::backupEnded(const DepositBackupResult &result)
{
    if (_job) {
        _job->deleteLater();
        _job.clear();
    }
    _activeLink.reset();
    _lastResult = result;

    // The settings window may be closed: say how it ended, above all when it did not work
    auto *tray = Systray::instance();
    switch (result.outcome) {
    case DepositBackupResult::Outcome::Complete:
        settings()->setValue(lastCompleteC, QDateTime::currentDateTime());
        tray->showMessage(tr("Backup complete"), tr("%n file(s) saved in %1", "", result.uploadedFiles).arg(result.folder));
        break;
    case DepositBackupResult::Outcome::Incomplete:
        tray->showMessage(tr("Backup incomplete"), tr("%n item(s) could not be saved. See Settings > Backup.", "", static_cast<int>(result.problems.size())),
            QSystemTrayIcon::Warning);
        break;
    case DepositBackupResult::Outcome::Failed:
        tray->showMessage(tr("Backup failed"), result.error, QSystemTrayIcon::Warning);
        break;
    case DepositBackupResult::Outcome::Canceled:
        break;
    }

    setState(State::Idle);
    emit backupFinished(result);
}

} // namespace OCC
