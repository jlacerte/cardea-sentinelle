/*
 * Nextcloud Sentinel Edition - Deposit backup page
 *
 * SPDX-FileCopyrightText: 2026 Nextcloud Sentinel Project
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#pragma once

#include "depositbackupcontroller.h"

#include <QWidget>

class QLabel;
class QLineEdit;
class QListWidget;
class QPlainTextEdit;
class QProgressBar;
class QPushButton;

namespace OCC {

/**
 * @brief Settings page to set up the upload-only link and start a backup
 *
 * Only a view on DepositBackupController: it can be closed during a backup
 * and shows the current state again when reopened.
 */
class DepositBackupSettings : public QWidget
{
    Q_OBJECT
public:
    explicit DepositBackupSettings(QWidget *parent = nullptr);

    [[nodiscard]] QSize sizeHint() const override;

private:
    void refresh();
    void showResult(const DepositBackupResult &result);
    void showDetails(const QString &text);
    void addSources(const QStringList &paths);
    void storeSources();

    DepositBackupController *_controller;
    QLineEdit *_link;
    QLineEdit *_password;
    QPushButton *_saveLink;
    QPushButton *_forgetLink;
    QLabel *_linkStatus;
    QListWidget *_sources;
    QPushButton *_addFiles;
    QPushButton *_addFolder;
    QPushButton *_remove;
    QPushButton *_start;
    QPushButton *_continue;
    QPushButton *_cancel;
    QProgressBar *_progress;
    QLabel *_status;
    QPlainTextEdit *_details;
    QLabel *_lastBackup;
};

} // namespace OCC
