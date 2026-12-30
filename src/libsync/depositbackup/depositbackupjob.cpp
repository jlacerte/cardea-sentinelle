/*
 * Nextcloud Sentinel Edition - Upload of a deposit backup
 *
 * SPDX-FileCopyrightText: 2026 Nextcloud Sentinel Project
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "depositbackupjob.h"

#include <QCryptographicHash>
#include <QFile>
#include <QFileInfo>
#include <QFutureWatcher>
#include <QLoggingCategory>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QRegularExpression>
#include <QTimer>
#include <QUuid>
#include <QtConcurrentRun>

namespace OCC {

Q_LOGGING_CATEGORY(lcDepositBackup, "nextcloud.sync.depositbackup", QtInfoMsg)

namespace {
constexpr int transferTimeoutMs = 2 * 60 * 1000; // without any byte moving
constexpr int assembleTimeoutMs = 30 * 60 * 1000; // the server joins the chunks before it answers
constexpr int maxAttempts = 3;
constexpr qint64 maxChunks = 9999; // the server stops at 10000
}

DepositBackupJob::DepositBackupJob(const DepositLink &link, const DepositBackupPlan &plan, const QString &folder,
    QNetworkAccessManager *network, QObject *parent)
    : QObject(parent)
    , _link(link)
    , _plan(plan)
    , _network(network)
{
    _result.folder = folder;
    _result.totalFiles = static_cast<int>(plan.files.size());
    _result.problems = plan.unreadable;
}

QString DepositBackupJob::folderName(const QDateTime &now, const QString &computer)
{
    static const QRegularExpression unsafe(QStringLiteral("[^A-Za-z0-9-]+"));
    auto name = computer;
    name.replace(unsafe, QStringLiteral("-"));
    const auto date = now.toString(QStringLiteral("yyyy-MM-dd_HHmmss"));
    return name.isEmpty() ? date : date + QLatin1Char('_') + name;
}

void DepositBackupJob::start()
{
    qCInfo(lcDepositBackup) << "Backing up" << _plan.files.size() << "files to" << _result.folder;
    reportProgress();
    send(_link.request(_link.fileUrl(_result.folder)), "MKCOL", {}, [this](int status, QNetworkReply *reply, const QByteArray &body) {
        if (status == 405) {
            finish(DepositBackupResult::Outcome::Failed,
                tr("This server does not accept folders through an upload-only link. Nextcloud 32 or later is needed."));
        } else if (status != 201) {
            finish(DepositBackupResult::Outcome::Failed, depositErrorText(reply, body));
        } else {
            nextDirectory();
        }
    });
}

void DepositBackupJob::cancel()
{
    finish(DepositBackupResult::Outcome::Canceled);
}

void DepositBackupJob::send(const QNetworkRequest &baseRequest, const QByteArray &verb, const QByteArray &body,
    const ReplyHandler &handler, int attempt)
{
    auto request = baseRequest;
    if (request.transferTimeout() == 0) {
        request.setTransferTimeout(transferTimeoutMs);
    }
    if (!body.isEmpty()) {
        request.setHeader(QNetworkRequest::ContentTypeHeader, QByteArrayLiteral("application/octet-stream"));
    }
    auto *reply = _network->sendCustomRequest(request, verb, body);
    reply->setParent(this);
    _reply = reply;
    if (verb == "PUT") {
        connect(reply, &QNetworkReply::uploadProgress, this, [this](qint64 sent, qint64) { reportProgress(sent); });
    }
    connect(reply, &QNetworkReply::finished, this, [=, this] {
        reply->deleteLater();
        if (_finished) {
            return;
        }
        const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        // A short network cut must not ruin a long backup. When the first try did
        // reach the server, the second one makes a numbered copy: untidy, but safe.
        if (status == 0 && attempt < maxAttempts) {
            qCWarning(lcDepositBackup) << verb << "failed, trying again:" << reply->errorString();
            QTimer::singleShot(_retryDelayMs, this, [=, this] {
                if (!_finished) {
                    send(baseRequest, verb, body, handler, attempt + 1);
                }
            });
            return;
        }
        handler(status, reply, reply->readAll());
    });
}

void DepositBackupJob::nextDirectory()
{
    if (_directory >= _plan.directories.size()) {
        nextFile();
        return;
    }
    const auto directory = _plan.directories.at(_directory);
    send(_link.request(_link.fileUrl(_result.folder + QLatin1Char('/') + directory)), "MKCOL", {},
        [this, directory](int status, QNetworkReply *reply, const QByteArray &body) {
            if (status != 201) {
                if (isFatal(status)) {
                    finish(DepositBackupResult::Outcome::Failed, depositErrorText(reply, body));
                    return;
                }
                _result.problems.append({directory, depositErrorText(reply, body)});
            }
            ++_directory;
            nextDirectory();
        });
}

QString DepositBackupJob::remotePath() const
{
    return _result.folder + QLatin1Char('/') + _plan.files.at(_file).remotePath;
}

void DepositBackupJob::nextFile()
{
    if (_file >= _plan.files.size()) {
        finish(_result.problems.isEmpty() ? DepositBackupResult::Outcome::Complete : DepositBackupResult::Outcome::Incomplete);
        return;
    }
    _offset = 0;
    _chunkNumber = 0;
    _fileChunkSize = qMax(_chunkSize, _plan.files.at(_file).size / maxChunks + 1);
    reportProgress();

    readNext([this](const Chunk &chunk) {
        _fileSize = chunk.fileSize;
        _modified = chunk.modified;
        if (_fileSize <= _fileChunkSize) {
            sendWhole(chunk);
        } else {
            startChunked(chunk);
        }
    });
}

DepositBackupJob::Chunk DepositBackupJob::readChunk(const QString &path, qint64 offset, qint64 length)
{
    Chunk chunk;
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly) || !file.seek(offset)) {
        chunk.error = file.errorString();
        return chunk;
    }
    const QFileInfo info(path);
    chunk.fileSize = info.size();
    chunk.modified = info.lastModified();
    chunk.data = file.read(length);
    if (file.error() != QFileDevice::NoError) {
        chunk.error = file.errorString();
    } else if (chunk.data.size() != qMin(length, chunk.fileSize - offset)) {
        chunk.error = tr("The file changed during the backup");
    }
    chunk.sha256 = QCryptographicHash::hash(chunk.data, QCryptographicHash::Sha256).toHex();
    return chunk;
}

void DepositBackupJob::readNext(const std::function<void(const Chunk &)> &then)
{
    auto *watcher = new QFutureWatcher<Chunk>(this);
    connect(watcher, &QFutureWatcher<Chunk>::finished, this, [this, watcher, then] {
        watcher->deleteLater();
        if (_finished) {
            return;
        }
        const auto chunk = watcher->result();
        if (!chunk.error.isEmpty()) {
            fileFailed(chunk.error);
        } else if (_offset > 0 && (chunk.fileSize != _fileSize || chunk.modified != _modified)) {
            fileFailed(tr("The file changed during the backup"));
        } else {
            then(chunk);
        }
    });
    watcher->setFuture(QtConcurrent::run(&DepositBackupJob::readChunk, _plan.files.at(_file).localPath, _offset, _fileChunkSize));
}

bool DepositBackupJob::arrivedIntact(QNetworkReply *reply, const Chunk &chunk)
{
    // The server hashes what it received. A proxy may drop the header.
    const auto received = reply->rawHeader("X-Hash-SHA256");
    return received.isEmpty() || received.toLower() == chunk.sha256;
}

void DepositBackupJob::sendWhole(const Chunk &chunk)
{
    auto request = _link.request(_link.fileUrl(remotePath()));
    request.setRawHeader("X-Hash", "sha256");
    request.setRawHeader("X-OC-Mtime", QByteArray::number(_modified.toSecsSinceEpoch()));
    send(request, "PUT", chunk.data, [this, chunk](int status, QNetworkReply *reply, const QByteArray &body) {
        if (status != 201 && status != 204) {
            requestFailed(status, reply, body);
        } else if (!arrivedIntact(reply, chunk)) {
            fileFailed(tr("The file was damaged on the way to the server"));
        } else {
            fileDone();
        }
    });
}

void DepositBackupJob::startChunked(const Chunk &first)
{
    _uploadId = QUuid::createUuid().toString(QUuid::WithoutBraces);
    auto request = _link.request(_link.uploadUrl(_uploadId));
    request.setRawHeader("Destination", _link.fileUrl(remotePath()).toEncoded());
    send(request, "MKCOL", {}, [this, first](int status, QNetworkReply *reply, const QByteArray &body) {
        if (status != 201) {
            requestFailed(status, reply, body);
        } else {
            sendChunk(first);
        }
    });
}

void DepositBackupJob::sendChunk(const Chunk &chunk)
{
    ++_chunkNumber;
    const auto name = QStringLiteral("%1").arg(_chunkNumber, 5, 10, QLatin1Char('0'));
    auto request = _link.request(_link.uploadUrl(_uploadId + QLatin1Char('/') + name));
    request.setRawHeader("Destination", _link.fileUrl(remotePath()).toEncoded());
    request.setRawHeader("OC-Total-Length", QByteArray::number(_fileSize));
    request.setRawHeader("X-Hash", "sha256");
    send(request, "PUT", chunk.data, [this, chunk](int status, QNetworkReply *reply, const QByteArray &body) {
        if (status != 201 && status != 204) {
            requestFailed(status, reply, body);
            return;
        }
        if (!arrivedIntact(reply, chunk)) {
            fileFailed(tr("The file was damaged on the way to the server"));
            return;
        }
        _offset += chunk.data.size();
        if (_offset < _fileSize) {
            readNext([this](const Chunk &next) { sendChunk(next); });
        } else {
            assemble();
        }
    });
}

void DepositBackupJob::assemble()
{
    auto request = _link.request(_link.uploadUrl(_uploadId + QStringLiteral("/.file")));
    request.setRawHeader("Destination", _link.fileUrl(remotePath()).toEncoded());
    // The server refuses to assemble a file of another size
    request.setRawHeader("OC-Total-Length", QByteArray::number(_fileSize));
    request.setRawHeader("X-OC-Mtime", QByteArray::number(_modified.toSecsSinceEpoch()));
    request.setTransferTimeout(assembleTimeoutMs);
    send(request, "MOVE", {}, [this](int status, QNetworkReply *reply, const QByteArray &body) {
        if (status != 201 && status != 204) {
            requestFailed(status, reply, body);
        } else {
            fileDone();
        }
    });
}

void DepositBackupJob::fileDone()
{
    _offset = 0;
    ++_result.uploadedFiles;
    _result.uploadedBytes += _fileSize;
    ++_file;
    nextFile();
}

void DepositBackupJob::fileFailed(const QString &reason)
{
    qCWarning(lcDepositBackup) << "Not backed up:" << _plan.files.at(_file).localPath << reason;
    _result.problems.append({_plan.files.at(_file).localPath, reason});
    ++_file;
    nextFile();
}

bool DepositBackupJob::isFatal(int status)
{
    // No answer after the retries, link revoked, maintenance mode, quota reached
    return status == 0 || status == 401 || status == 503 || status == 507;
}

void DepositBackupJob::requestFailed(int status, QNetworkReply *reply, const QByteArray &body)
{
    const auto text = depositErrorText(reply, body);
    if (isFatal(status)) {
        finish(DepositBackupResult::Outcome::Failed, status == 507 ? tr("The backup account has no space left") : text);
    } else {
        fileFailed(text);
    }
}

void DepositBackupJob::reportProgress(qint64 inFlight)
{
    emit progress(static_cast<int>(_file), _result.totalFiles, _result.uploadedBytes + _offset + inFlight, _plan.totalBytes,
        _file < _plan.files.size() ? _plan.files.at(_file).localPath : QString());
}

void DepositBackupJob::finish(DepositBackupResult::Outcome outcome, const QString &error)
{
    if (_finished) {
        return;
    }
    _finished = true;
    if (_reply) {
        _reply->abort();
    }
    _result.outcome = outcome;
    _result.error = error;
    qCInfo(lcDepositBackup) << "Backup ended:" << static_cast<int>(outcome) << _result.uploadedFiles << "of" << _result.totalFiles << error;
    emit finished(_result);
}

} // namespace OCC
