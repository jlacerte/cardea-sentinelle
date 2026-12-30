/*
 * Nextcloud Sentinel Edition - Upload-only backup link
 *
 * SPDX-FileCopyrightText: 2026 Nextcloud Sentinel Project
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "depositlink.h"

#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QRegularExpression>

namespace OCC {

namespace {
constexpr int checkTimeoutMs = 30 * 1000;
}

std::optional<DepositLink> DepositLink::parse(const QString &link, const QString &password)
{
    const QUrl url(link.trimmed(), QUrl::StrictMode);
    if (!url.isValid() || url.host().isEmpty()
        || (url.scheme() != QLatin1String("https") && url.scheme() != QLatin1String("http"))) {
        return std::nullopt;
    }

    static const QRegularExpression sharePath(QStringLiteral("^(.*?)(?:/index\\.php)?/s/([A-Za-z0-9_-]+)/?$"));
    const auto match = sharePath.match(url.path());
    if (!match.hasMatch()) {
        return std::nullopt;
    }

    DepositLink result;
    result._link = url.adjusted(QUrl::RemoveUserInfo | QUrl::RemoveQuery | QUrl::RemoveFragment).toString();
    result._password = password;
    result._token = match.captured(2);
    result._server.setScheme(url.scheme());
    result._server.setHost(url.host());
    result._server.setPort(url.port());
    result._server.setPath(match.captured(1));
    return result;
}

QUrl DepositLink::davUrl(const QString &area, const QString &path) const
{
    // Encoded by hand: '%', '#' and '?' are ordinary characters in a file name
    QString encoded = _server.path(QUrl::FullyEncoded) + QStringLiteral("/public.php/dav/") + area
        + QLatin1Char('/') + _token + QLatin1Char('/');
    encoded += QString::fromLatin1(QUrl::toPercentEncoding(path, "/"));

    QUrl url = _server;
    url.setPath(encoded, QUrl::StrictMode);
    return url;
}

QUrl DepositLink::fileUrl(const QString &path) const
{
    return davUrl(QStringLiteral("files"), path);
}

QUrl DepositLink::uploadUrl(const QString &path) const
{
    return davUrl(QStringLiteral("uploads"), path);
}

QNetworkRequest DepositLink::request(const QUrl &url) const
{
    QNetworkRequest request(url);
    request.setRawHeader("Authorization", "Basic " + QByteArray("anonymous:" + _password.toUtf8()).toBase64());
    // Public links refuse anything but GET without it
    request.setRawHeader("X-Requested-With", "XMLHttpRequest");
    // Never forward the password to the target of a redirect
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    request.setAttribute(QNetworkRequest::CookieLoadControlAttribute, QNetworkRequest::Manual);
    request.setAttribute(QNetworkRequest::CookieSaveControlAttribute, QNetworkRequest::Manual);
    request.setAttribute(QNetworkRequest::AuthenticationReuseAttribute, QNetworkRequest::Manual);
    return request;
}

QString depositErrorText(QNetworkReply *reply, const QByteArray &body)
{
    const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    if (status == 0) {
        return reply->errorString();
    }
    if (status >= 300 && status < 400) {
        return DepositLinkCheck::tr("The server redirects to %1; use that address in the link")
            .arg(reply->attribute(QNetworkRequest::RedirectionTargetAttribute).toUrl().host());
    }
    static const QRegularExpression message(QStringLiteral("<s:message>([^<]+)</s:message>"));
    const auto match = message.match(QString::fromUtf8(body.left(4096)));
    return match.hasMatch() ? QStringLiteral("%1 (HTTP %2)").arg(match.captured(1)).arg(status)
                            : QStringLiteral("HTTP %1").arg(status);
}

DepositLinkCheck::DepositLinkCheck(const DepositLink &link, QNetworkAccessManager *network, QObject *parent)
    : QObject(parent)
    , _link(link)
    , _network(network)
{
}

DepositLinkCheck::Verdict DepositLinkCheck::classify(int httpStatus, const QByteArray &body)
{
    if (httpStatus == 0) {
        return Verdict::Unreachable;
    }
    // Nextcloud answers 405 to everything but uploads on a share without read
    // permission. Any web server can answer 405, so the DAV error must be there.
    if (httpStatus == 405 && body.contains("Sabre\\DAV\\Exception\\MethodNotAllowed")) {
        return Verdict::UploadOnly;
    }
    if (httpStatus == 207) {
        return Verdict::CanReadBack;
    }
    if (httpStatus == 401 || httpStatus == 403) {
        return Verdict::Refused;
    }
    return Verdict::NotADepositLink;
}

void DepositLinkCheck::start()
{
    auto request = _link.request(_link.fileUrl({}));
    request.setRawHeader("Depth", "0");
    request.setTransferTimeout(checkTimeoutMs);
    auto *reply = _network->sendCustomRequest(request, "PROPFIND");
    reply->setParent(this);
    connect(reply, &QNetworkReply::finished, this, [this, reply] {
        reply->deleteLater();
        const auto body = reply->readAll();
        const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        emit finished(classify(status, body), depositErrorText(reply, body));
    });
}

} // namespace OCC
