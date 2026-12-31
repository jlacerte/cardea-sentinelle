/*
 * Nextcloud Sentinel Edition - Upload of a deposit backup
 *
 * SPDX-FileCopyrightText: 2026 Nextcloud Sentinel Project
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#pragma once

#include "depositbackupplan.h"
#include "depositlink.h"

#include <QByteArray>
#include <QDateTime>
#include <QNetworkRequest>
#include <QObject>
#include <QPointer>

#include <functional>

class QNetworkAccessManager;
class QNetworkReply;

namespace OCC {

struct OWNCLOUDSYNC_EXPORT DepositBackupResult
{
    enum class Outcome {
        Complete, ///< Every selected file is on the server
        Incomplete, ///< Finished, but some files are missing: see problems
        Failed, ///< Stopped early by an error: see error
        Canceled
    };
    Outcome outcome = Outcome::Failed;
    QString folder; ///< Name of the folder created on the server
    int uploadedFiles = 0;
    int totalFiles = 0;
    qint64 uploadedBytes = 0;
    QVector<DepositBackupPlan::Problem> problems;
    QString error;
};

/**
 * @brief Sends a plan into a new folder of a deposit link, one file at a time
 *
 * It only ever adds: there is no comparison with, and no change to, earlier
 * backups. Nothing here can propagate a local deletion or encryption.
 */
class OWNCLOUDSYNC_EXPORT DepositBackupJob : public QObject
{
    Q_OBJECT
public:
    DepositBackupJob(const DepositLink &link, const DepositBackupPlan &plan, const QString &folder,
        QNetworkAccessManager *network, QObject *parent);

    void start();
    void cancel();

    /// Files over this size are sent in several requests
    void setChunkSize(qint64 bytes) { _chunkSize = bytes; }
    void setRetryDelay(int ms) { _retryDelayMs = ms; }

    /// Folder name for a backup started now: "2026-12-30_183000_computer"
    static QString folderName(const QDateTime &now, const QString &computer);

signals:
    void progress(int filesDone, int filesTotal, qint64 bytesDone, qint64 bytesTotal, const QString &currentFile);
    void finished(const OCC::DepositBackupResult &result);

private:
    /// A piece of a file, read and hashed in a worker thread
    struct Chunk
    {
        QByteArray data;
        QByteArray sha256;
        qint64 fileSize = 0;
        QDateTime modified;
        QString error;
    };
    using ReplyHandler = std::function<void(int status, QNetworkReply *reply, const QByteArray &body)>;

    static Chunk readChunk(const QString &path, qint64 offset, qint64 length);

    void send(const QNetworkRequest &request, const QByteArray &verb, const QByteArray &body,
        const ReplyHandler &handler, int attempt = 1);
    void nextDirectory();
    void nextFile();
    void readNext(const std::function<void(const Chunk &)> &then);
    void sendWhole(const Chunk &chunk);
    void startChunked(const Chunk &first);
    void sendChunk(const Chunk &chunk);
    void assemble();

    void fileDone();
    void fileFailed(const QString &reason);
    /// Whether the server or the link refuses everything, so going on is pointless
    static bool isFatal(int status);
    void requestFailed(int status, QNetworkReply *reply, const QByteArray &body);
    static bool arrivedIntact(QNetworkReply *reply, const Chunk &chunk);
    void finish(DepositBackupResult::Outcome outcome, const QString &error = {});
    void reportProgress(qint64 inFlight = 0);
    [[nodiscard]] QString remotePath() const;

    DepositLink _link;
    DepositBackupPlan _plan;
    QNetworkAccessManager *_network;
    QPointer<QNetworkReply> _reply;
    DepositBackupResult _result;
    qint64 _chunkSize = 20LL * 1024 * 1024;
    int _retryDelayMs = 3000;
    bool _finished = false;

    qsizetype _directory = 0;
    qsizetype _file = 0;
    // State of the current file
    qint64 _offset = 0;
    qint64 _fileSize = 0;
    qint64 _fileChunkSize = 0;
    QDateTime _modified;
    int _chunkNumber = 0;
    QString _uploadId;
};

} // namespace OCC
