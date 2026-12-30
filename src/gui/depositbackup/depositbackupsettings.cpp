/*
 * Nextcloud Sentinel Edition - Deposit backup page
 *
 * SPDX-FileCopyrightText: 2026 Nextcloud Sentinel Project
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "depositbackupsettings.h"

#include "common/utility.h"

#include <QDir>
#include <QFileDialog>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QLocale>
#include <QPlainTextEdit>
#include <QProgressBar>
#include <QPushButton>
#include <QVBoxLayout>

namespace OCC {

namespace {

constexpr int maxDetailLines = 500;

QString describe(const QVector<DepositBackupPlan::Problem> &problems)
{
    QStringList lines;
    for (const auto &problem : problems.mid(0, maxDetailLines)) {
        lines << QStringLiteral("%1: %2").arg(QDir::toNativeSeparators(problem.path), problem.reason);
    }
    if (problems.size() > maxDetailLines) {
        lines << DepositBackupSettings::tr("… and %n more", "", static_cast<int>(problems.size() - maxDetailLines));
    }
    return lines.join(QLatin1Char('\n'));
}

QLabel *wrappedLabel(const QString &text = {})
{
    auto *label = new QLabel(text);
    label->setWordWrap(true);
    label->setTextFormat(Qt::PlainText); // file names and server messages end up here
    return label;
}

} // namespace

DepositBackupSettings::DepositBackupSettings(QWidget *parent)
    : QWidget(parent)
    , _controller(DepositBackupController::instance())
{
    auto *layout = new QVBoxLayout(this);

    layout->addWidget(wrappedLabel(tr("Send a copy of your files to Nextcloud when you decide, without synchronizing them. "
                                      "This computer can only add files to the backup, never read, change or delete them, "
                                      "so ransomware on this computer cannot reach earlier backups.")));

    auto *linkBox = new QGroupBox(tr("Backup link"));
    auto *linkLayout = new QFormLayout(linkBox);
    _link = new QLineEdit;
    _link->setPlaceholderText(QStringLiteral("https://cloud.example.com/s/…"));
    _password = new QLineEdit;
    _password->setEchoMode(QLineEdit::Password);
    linkLayout->addRow(tr("Link"), _link);
    linkLayout->addRow(tr("Link password"), _password);
    _saveLink = new QPushButton(tr("Check and save"));
    _forgetLink = new QPushButton(tr("Forget"));
    auto *linkButtons = new QHBoxLayout;
    linkButtons->addWidget(_saveLink);
    linkButtons->addWidget(_forgetLink);
    linkButtons->addStretch();
    linkLayout->addRow(linkButtons);
    _linkStatus = wrappedLabel(tr("In a Nextcloud account used only for backups, share a folder by link with the \"File drop\" permission "
                                  "and a password. Never enter that account's own password on this computer."));
    linkLayout->addRow(_linkStatus);
    layout->addWidget(linkBox);

    auto *sourcesBox = new QGroupBox(tr("Files to back up"));
    auto *sourcesLayout = new QVBoxLayout(sourcesBox);
    _sources = new QListWidget;
    _sources->setSelectionMode(QAbstractItemView::ExtendedSelection);
    for (const auto &source : _controller->sources()) {
        _sources->addItem(QDir::toNativeSeparators(source));
    }
    sourcesLayout->addWidget(_sources);
    _addFiles = new QPushButton(tr("Add files…"));
    _addFolder = new QPushButton(tr("Add folder…"));
    _remove = new QPushButton(tr("Remove from list"));
    auto *sourceButtons = new QHBoxLayout;
    sourceButtons->addWidget(_addFiles);
    sourceButtons->addWidget(_addFolder);
    sourceButtons->addWidget(_remove);
    sourceButtons->addStretch();
    sourcesLayout->addLayout(sourceButtons);
    layout->addWidget(sourcesBox, 1);

    _status = wrappedLabel();
    layout->addWidget(_status);
    _progress = new QProgressBar;
    layout->addWidget(_progress);
    _details = new QPlainTextEdit;
    _details->setReadOnly(true);
    _details->setMaximumHeight(110);
    layout->addWidget(_details);

    _lastBackup = wrappedLabel();
    _start = new QPushButton(tr("Back up now"));
    _continue = new QPushButton(tr("Back up anyway"));
    _cancel = new QPushButton(tr("Cancel"));
    auto *actions = new QHBoxLayout;
    actions->addWidget(_lastBackup, 1);
    actions->addWidget(_continue);
    actions->addWidget(_cancel);
    actions->addWidget(_start);
    layout->addLayout(actions);

    connect(_saveLink, &QPushButton::clicked, this, [this] { _controller->saveLink(_link->text(), _password->text()); });
    connect(_forgetLink, &QPushButton::clicked, this, [this] {
        _controller->forgetLink();
        _link->clear();
        _password->clear();
        _linkStatus->setText(tr("The link was removed from this computer. Your backups are still on the server."));
    });
    connect(_addFiles, &QPushButton::clicked, this, [this] {
        addSources(QFileDialog::getOpenFileNames(this, tr("Choose files to back up"), QDir::homePath()));
    });
    connect(_addFolder, &QPushButton::clicked, this, [this] {
        addSources({QFileDialog::getExistingDirectory(this, tr("Choose a folder to back up"), QDir::homePath())});
    });
    connect(_remove, &QPushButton::clicked, this, [this] {
        qDeleteAll(_sources->selectedItems());
        storeSources();
    });
    connect(_start, &QPushButton::clicked, _controller, &DepositBackupController::startBackup);
    connect(_continue, &QPushButton::clicked, _controller, &DepositBackupController::confirmSuspiciousFiles);
    connect(_cancel, &QPushButton::clicked, _controller, &DepositBackupController::cancel);

    connect(_controller, &DepositBackupController::stateChanged, this, &DepositBackupSettings::refresh);
    connect(_controller, &DepositBackupController::linkSaved, this, [this](bool passwordStored) {
        _password->clear();
        _link->setText(_controller->link());
        auto text = tr("Link saved. The server confirms that it can only add files.");
        if (!_controller->link().startsWith(QLatin1String("https:"))) {
            text += QLatin1Char(' ') + tr("Careful: this address is not encrypted (http), so your files can be read on the network.");
        }
        if (!passwordStored) {
            text += QLatin1Char(' ') + tr("The system keychain did not accept the password: enter it again after restarting the application.");
        }
        _linkStatus->setText(text);
        refresh();
    });
    connect(_controller, &DepositBackupController::linkRejected, this, [this](const QString &reason) {
        _linkStatus->setText(tr("Link not saved. %1").arg(reason));
    });
    connect(_controller, &DepositBackupController::progress, this,
        [this](int filesDone, int filesTotal, qint64 bytesDone, qint64 bytesTotal, const QString &file) {
            // Per mille: the byte counts do not fit in the int range of QProgressBar
            _progress->setRange(0, 1000);
            _progress->setValue(bytesTotal > 0 ? static_cast<int>(qMin<qint64>(1000, bytesDone * 1000 / bytesTotal)) : 0);
            _status->setText(tr("Sending file %1 of %2 (%3 of %4)\n%5")
                                 .arg(QString::number(qMin(filesDone + 1, filesTotal)), QString::number(filesTotal),
                                     Utility::octetsToString(bytesDone), Utility::octetsToString(bytesTotal),
                                     QDir::toNativeSeparators(file)));
        });
    connect(_controller, &DepositBackupController::backupFinished, this, [this](const DepositBackupResult &result) {
        refresh();
        showResult(result);
    });

    _link->setText(_controller->link());
    refresh();
    if (_controller->state() == DepositBackupController::State::Idle && _controller->lastResult()) {
        showResult(*_controller->lastResult());
    }
}

QSize DepositBackupSettings::sizeHint() const
{
    return {500, 600};
}

void DepositBackupSettings::refresh()
{
    using State = DepositBackupController::State;
    const auto state = _controller->state();
    const bool idle = state == State::Idle;
    const bool hasLink = !_controller->link().isEmpty();

    for (auto *widget : {static_cast<QWidget *>(_link), static_cast<QWidget *>(_password), static_cast<QWidget *>(_saveLink),
             static_cast<QWidget *>(_sources), static_cast<QWidget *>(_addFiles), static_cast<QWidget *>(_addFolder),
             static_cast<QWidget *>(_remove)}) {
        widget->setEnabled(idle);
    }
    _forgetLink->setEnabled(idle && hasLink);
    _start->setVisible(idle);
    _start->setEnabled(hasLink && _sources->count() > 0);
    _cancel->setVisible(!idle);
    _continue->setVisible(state == State::WaitingForConfirmation);
    _progress->setVisible(!idle && state != State::WaitingForConfirmation);

    const auto last = _controller->lastCompleteBackup();
    _lastBackup->setText(last.isValid() ? tr("Last complete backup: %1").arg(QLocale().toString(last, QLocale::ShortFormat))
                                        : tr("No complete backup yet"));

    switch (state) {
    case State::Idle:
        _status->clear();
        showDetails({});
        break;
    case State::CheckingLink:
        _progress->setRange(0, 0);
        _status->setText(tr("Checking the link…"));
        showDetails({});
        break;
    case State::ListingFiles:
        _progress->setRange(0, 0);
        _status->setText(tr("Listing and checking the files…"));
        break;
    case State::WaitingForConfirmation:
        _status->setText(tr("%n file(s) look encrypted or damaged. If you do not recognize them, cancel and check this computer. "
                            "Your earlier backups are not affected.",
            "", static_cast<int>(_controller->plan().suspicious.size())));
        showDetails(describe(_controller->plan().suspicious));
        break;
    case State::Uploading:
        _progress->setRange(0, 0);
        _status->setText(tr("Sending the files…"));
        showDetails({});
        break;
    }
}

void DepositBackupSettings::showResult(const DepositBackupResult &result)
{
    using Outcome = DepositBackupResult::Outcome;
    QString text;
    switch (result.outcome) {
    case Outcome::Complete:
        text = tr("Backup complete: %n file(s) in the folder %1.", "", result.uploadedFiles).arg(result.folder);
        break;
    case Outcome::Incomplete:
        text = tr("Backup incomplete: %1 of %2 files are in the folder %3. The items below could not be saved.")
                   .arg(QString::number(result.uploadedFiles), QString::number(result.totalFiles), result.folder);
        break;
    case Outcome::Failed:
        text = tr("Backup failed. %1").arg(result.error);
        break;
    case Outcome::Canceled:
        text = tr("Backup canceled.");
        break;
    }
    if (result.uploadedFiles > 0 && (result.outcome == Outcome::Failed || result.outcome == Outcome::Canceled)) {
        text += QLatin1Char(' ') + tr("%n file(s) were already saved in %1.", "", result.uploadedFiles).arg(result.folder);
    }
    const auto links = _controller->plan().skippedLinks;
    if (!links.isEmpty()) {
        text += QLatin1Char(' ') + tr("%n symbolic link(s) skipped.", "", static_cast<int>(links.size()));
    }
    _status->setText(text);
    showDetails(describe(result.problems));
}

void DepositBackupSettings::showDetails(const QString &text)
{
    _details->setPlainText(text);
    _details->setVisible(!text.isEmpty());
}

void DepositBackupSettings::addSources(const QStringList &paths)
{
    for (const auto &path : paths) {
        const auto native = QDir::toNativeSeparators(path);
        if (!native.isEmpty() && _sources->findItems(native, Qt::MatchExactly | Qt::MatchCaseSensitive).isEmpty()) {
            _sources->addItem(native);
        }
    }
    storeSources();
}

void DepositBackupSettings::storeSources()
{
    QStringList sources;
    for (int i = 0; i < _sources->count(); ++i) {
        sources << QDir::fromNativeSeparators(_sources->item(i)->text());
    }
    _controller->setSources(sources);
    refresh();
}

} // namespace OCC
