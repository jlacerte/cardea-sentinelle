/*
 * Nextcloud Sentinel Edition - Upload-only backup link
 *
 * SPDX-FileCopyrightText: 2026 Nextcloud Sentinel Project
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#pragma once

#include "owncloudlib.h"

#include <QNetworkRequest>
#include <QObject>
#include <QString>
#include <QUrl>

#include <optional>

class QNetworkAccessManager;
class QNetworkReply;

namespace OCC {

/**
 * @brief A Nextcloud public link to a folder shared as "File drop" (upload only)
 *
 * This is the only credential a deposit backup keeps on the computer. The
 * server lets its holder add files, and renames an upload whose name is taken
 * instead of replacing the existing file. Whoever steals the link, ransomware
 * included, can therefore not read, change or delete what is already there.
 */
class OWNCLOUDSYNC_EXPORT DepositLink
{
public:
    /**
     * @brief Parse a share link as copied from Nextcloud
     * (https://host[/path][/index.php]/s/TOKEN); nullopt when it is not one
     */
    static std::optional<DepositLink> parse(const QString &link, const QString &password);

    [[nodiscard]] QString link() const { return _link; }
    [[nodiscard]] QString password() const { return _password; }
    [[nodiscard]] bool isEncrypted() const { return _server.scheme() == QLatin1String("https"); }

    /// WebDAV URL of a path in the shared folder ("" is the folder itself)
    [[nodiscard]] QUrl fileUrl(const QString &path) const;
    /// WebDAV URL in the staging area for files sent in several chunks
    [[nodiscard]] QUrl uploadUrl(const QString &path) const;

    /// A request carrying the credentials of the link, and nothing of the user's accounts
    [[nodiscard]] QNetworkRequest request(const QUrl &url) const;

private:
    DepositLink() = default;
    [[nodiscard]] QUrl davUrl(const QString &area, const QString &path) const;

    QString _link;
    QString _password;
    QString _token;
    QUrl _server;
};

/// Text the server gives with an error, or the network error
OWNCLOUDSYNC_EXPORT QString depositErrorText(QNetworkReply *reply, const QByteArray &body);

/**
 * @brief Asks the server what a link allows, without uploading anything
 */
class OWNCLOUDSYNC_EXPORT DepositLinkCheck : public QObject
{
    Q_OBJECT
public:
    enum class Verdict {
        UploadOnly, ///< The only acceptable answer
        CanReadBack, ///< The link opens the folder: too many permissions for a backup
        Refused, ///< Wrong password, or the link is gone
        NotADepositLink, ///< The address answers, but not like a Nextcloud public link
        Unreachable
    };
    Q_ENUM(Verdict)

    DepositLinkCheck(const DepositLink &link, QNetworkAccessManager *network, QObject *parent);
    void start();

    /// Pure classification of the answer to a PROPFIND on the link
    static Verdict classify(int httpStatus, const QByteArray &body);

signals:
    void finished(OCC::DepositLinkCheck::Verdict verdict, const QString &detail);

private:
    DepositLink _link;
    QNetworkAccessManager *_network;
};

} // namespace OCC
