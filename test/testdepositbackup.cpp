/*
 * Nextcloud Sentinel Edition - Backup through an upload-only link
 *
 * SPDX-FileCopyrightText: 2026 Nextcloud Sentinel Project
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/*
 * DropServer below copies the rules observed on Nextcloud 32, 33 and 35 for a
 * folder shared as "File drop". liveServer() runs the same backup against a
 * real server when these are set:
 *   CARDEA_DEPOSIT_LINK, CARDEA_DEPOSIT_PASSWORD
 */

#include <QtTest>
#include <QCryptographicHash>
#include <QNetworkAccessManager>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTemporaryDir>

#ifdef Q_OS_UNIX
#include <unistd.h>
#endif

#include "libsync/depositbackup/depositbackupjob.h"
#include "libsync/depositbackup/depositbackupplan.h"
#include "libsync/depositbackup/depositlink.h"

using namespace OCC;
using Outcome = DepositBackupResult::Outcome;

namespace {

const auto token = QStringLiteral("AbCdEf123");
const auto password = QStringLiteral("péché mignon");

class DropServer : public QTcpServer
{
public:
    QMap<QString, QByteArray> files;
    QSet<QString> folders;
    QStringList log; ///< "PUT folder/file"
    bool canRead = false;
    bool acceptsFolders = true;
    bool corrupts = false;
    int dropConnections = 0; ///< Close the next n PUT requests without an answer
    int failStatus = 0;
    QString failPath; ///< Answer failStatus to requests on paths that end so

    DropServer()
    {
        listen(QHostAddress::LocalHost);
        connect(this, &QTcpServer::newConnection, this, [this] {
            auto *socket = nextPendingConnection();
            auto buffer = std::make_shared<QByteArray>();
            connect(socket, &QTcpSocket::readyRead, this, [this, socket, buffer] {
                *buffer += socket->readAll();
                while (handle(socket, *buffer)) { }
            });
        });
    }

    [[nodiscard]] QString link() const
    {
        return QStringLiteral("http://127.0.0.1:%1/cloud/index.php/s/%2").arg(serverPort()).arg(token);
    }

private:
    QMap<QString, QMap<QString, QByteArray>> _uploads;

    static void answer(QTcpSocket *socket, int status, const QByteArray &body = {}, const QByteArray &headers = {})
    {
        socket->write("HTTP/1.1 " + QByteArray::number(status) + " x\r\nContent-Length: " + QByteArray::number(body.size()) + "\r\n" + headers + "\r\n" + body);
    }

    QString freeName(const QString &path) const
    {
        auto name = path;
        const auto dot = path.lastIndexOf(QLatin1Char('.'));
        for (int i = 2; files.contains(name); ++i) {
            name = path.left(dot) + QStringLiteral(" (%1)").arg(i) + path.mid(dot);
        }
        return name;
    }

    bool handle(QTcpSocket *socket, QByteArray &buffer)
    {
        const auto headerEnd = buffer.indexOf("\r\n\r\n");
        if (headerEnd < 0) {
            return false;
        }
        const auto lines = buffer.left(headerEnd).split('\n');
        QMap<QByteArray, QByteArray> headers;
        for (const auto &line : lines.mid(1)) {
            const auto colon = line.indexOf(':');
            headers.insert(line.left(colon).toLower(), line.mid(colon + 1).trimmed());
        }
        const auto length = headers.value("content-length").toLongLong();
        if (buffer.size() < headerEnd + 4 + length) {
            return false;
        }
        const auto body = buffer.mid(headerEnd + 4, length);
        buffer.remove(0, headerEnd + 4 + length);

        const auto verb = lines.first().split(' ').at(0);
        const auto area = [](const QByteArray &url) { return QString::fromUtf8(QByteArray::fromPercentEncoding(url)); };
        const auto path = area(lines.first().split(' ').at(1));
        const auto filesRoot = QStringLiteral("/cloud/public.php/dav/files/%1/").arg(token);
        const auto uploadsRoot = QStringLiteral("/cloud/public.php/dav/uploads/%1/").arg(token);

        if (headers.value("authorization") != "Basic " + QByteArray("anonymous:" + password.toUtf8()).toBase64()
            || headers.value("x-requested-with") != "XMLHttpRequest") {
            answer(socket, 401);
            return true;
        }
        if (!failPath.isEmpty() && path.endsWith(failPath)) {
            answer(socket, failStatus, "<s:message>No way</s:message>");
            return true;
        }
        const QByteArray notAllowed = "<s:exception>Sabre\\DAV\\Exception\\MethodNotAllowed</s:exception>";
        const QByteArray hash = "X-Hash-SHA256: " + QCryptographicHash::hash(corrupts ? body + 'x' : body, QCryptographicHash::Sha256).toHex() + "\r\n";

        if (verb == "PROPFIND") {
            canRead ? answer(socket, 207, "<d:multistatus/>") : answer(socket, 405, notAllowed);
        } else if (verb == "MKCOL" && !acceptsFolders) {
            answer(socket, 405, notAllowed);
        } else if (path.startsWith(filesRoot)) {
            const auto name = path.mid(filesRoot.size());
            log << QString::fromLatin1(verb) + QLatin1Char(' ') + name;
            if (verb == "MKCOL") {
                folders.insert(name);
                answer(socket, 201);
            } else if (verb == "PUT") {
                if (dropConnections > 0) {
                    --dropConnections;
                    socket->abort();
                    return false;
                }
                files.insert(freeName(name), body);
                answer(socket, 201, {}, hash);
            } else {
                answer(socket, 405, notAllowed);
            }
        } else if (path.startsWith(uploadsRoot)) {
            const auto parts = path.mid(uploadsRoot.size()).split(QLatin1Char('/'));
            if (verb == "MKCOL") {
                _uploads.insert(parts.at(0), {});
                answer(socket, 201);
            } else if (verb == "PUT") {
                _uploads[parts.at(0)].insert(parts.at(1), body);
                answer(socket, 201, {}, hash);
            } else {
                const auto chunks = _uploads.take(parts.at(0)).values();
                const auto content = chunks.join();
                if (headers.value("oc-total-length").toLongLong() != content.size()) {
                    answer(socket, 400);
                    return true;
                }
                const auto target = area(QUrl(QString::fromLatin1(headers.value("destination"))).path(QUrl::FullyEncoded).toLatin1());
                log << QStringLiteral("MOVE %1 chunks").arg(chunks.size());
                files.insert(freeName(target.mid(filesRoot.size())), content);
                answer(socket, 201);
            }
        } else {
            answer(socket, 404);
        }
        return true;
    }
};

} // namespace

class TestDepositBackup : public QObject
{
    Q_OBJECT

    QTemporaryDir _dir;
    QNetworkAccessManager _network;

    void write(const QString &name, const QByteArray &content) const
    {
        const auto path = _dir.filePath(name);
        QVERIFY(QDir().mkpath(QFileInfo(path).path()));
        QFile file(path);
        QVERIFY(file.open(QIODevice::WriteOnly));
        QCOMPARE(file.write(content), content.size());
    }

    static DepositBackupPlan plan(const QStringList &sources)
    {
        return DepositBackupPlan::create(sources, std::make_shared<std::atomic_bool>(false));
    }

    DepositBackupResult backup(const DropServer &server, const DepositBackupPlan &plan, qint64 chunkSize = 1000)
    {
        return backup(*DepositLink::parse(server.link(), password), plan, QStringLiteral("run"), chunkSize);
    }

    DepositBackupResult backup(const DepositLink &link, const DepositBackupPlan &plan, const QString &folder, qint64 chunkSize)
    {
        DepositBackupJob job(link, plan, folder, &_network, nullptr);
        job.setChunkSize(chunkSize);
        job.setRetryDelay(1);
        DepositBackupResult result;
        QEventLoop loop;
        QTimer::singleShot(60000, &loop, &QEventLoop::quit);
        connect(&job, &DepositBackupJob::finished, &loop, [&](const DepositBackupResult &r) {
            result = r;
            loop.quit();
        });
        job.start();
        loop.exec();
        return result;
    }

    DepositLinkCheck::Verdict check(const QString &link, const QString &pass)
    {
        DepositLinkCheck job(*DepositLink::parse(link, pass), &_network, nullptr);
        QSignalSpy spy(&job, &DepositLinkCheck::finished);
        job.start();
        return spy.wait(30000) ? spy.first().first().value<DepositLinkCheck::Verdict>() : DepositLinkCheck::Verdict::Unreachable;
    }

private slots:
    void cleanup()
    {
        QDir(_dir.path()).removeRecursively();
        QDir().mkpath(_dir.path());
    }

    void parseLink_data()
    {
        QTest::addColumn<QString>("link");
        QTest::addColumn<QString>("expected");
        QTest::newRow("plain") << "https://c.example/s/AbC123" << "https://c.example/public.php/dav/files/AbC123/";
        QTest::newRow("index.php") << " https://c.example/index.php/s/AbC123/ " << "https://c.example/public.php/dav/files/AbC123/";
        QTest::newRow("subfolder and port") << "https://c.example:8443/next/s/AbC123?dir=/" << "https://c.example:8443/next/public.php/dav/files/AbC123/";
        QTest::newRow("no share") << "https://c.example/apps/files" << "";
        QTest::newRow("other scheme") << "file:///s/AbC123" << "";
        QTest::newRow("text") << "hello" << "";
    }
    void parseLink()
    {
        QFETCH(QString, link);
        QFETCH(QString, expected);
        const auto parsed = DepositLink::parse(link, {});
        QCOMPARE(parsed.has_value(), !expected.isEmpty());
        if (parsed) {
            QCOMPARE(parsed->fileUrl({}).toString(), expected);
        }
    }

    void encodesFileNames()
    {
        const auto link = DepositLink::parse(QStringLiteral("https://c.example/s/T"), {});
        QCOMPARE(link->fileUrl(QStringLiteral("a/100% #1 é?.txt")).toEncoded(),
            QByteArray("https://c.example/public.php/dav/files/T/a/100%25%20%231%20%C3%A9%3F.txt"));
    }

    void acceptsOnlyUploadOnlyLinks()
    {
        using Verdict = DepositLinkCheck::Verdict;
        DropServer server;
        QCOMPARE(check(server.link(), password), Verdict::UploadOnly);
        QCOMPARE(check(server.link(), QStringLiteral("wrong")), Verdict::Refused);
        server.canRead = true;
        QCOMPARE(check(server.link(), password), Verdict::CanReadBack);
        // A web server that is not Nextcloud
        QCOMPARE(DepositLinkCheck::classify(405, "<html>Not allowed</html>"), Verdict::NotADepositLink);
        QCOMPARE(DepositLinkCheck::classify(302, {}), Verdict::NotADepositLink);
        QCOMPARE(DepositLinkCheck::classify(200, {}), Verdict::NotADepositLink);
        // Another server: the connection to the first one is kept open
        DropServer stopped;
        const auto dead = stopped.link();
        stopped.close();
        QCOMPARE(check(dead, password), Verdict::Unreachable);
    }

    void copiesEverythingAsIs()
    {
        write(QStringLiteral("Docs/empty.txt"), {});
        write(QStringLiteral("Docs/.hidden"), "h");
        write(QStringLiteral("Docs/été/100% #1.txt"), "accents");
        write(QStringLiteral("Docs/limit.txt"), QByteArray(1000, 'a'));
        write(QStringLiteral("Docs/big.txt"), QByteArray(1000, 'a') + QByteArray(1000, 'b') + "c");
        QVERIFY(QDir().mkpath(_dir.filePath(QStringLiteral("Docs/nothing"))));

        DropServer server;
        const auto result = backup(server, plan({_dir.filePath(QStringLiteral("Docs"))}));
        QCOMPARE(result.outcome, Outcome::Complete);
        QCOMPARE(result.uploadedFiles, 5);
        QCOMPARE(result.uploadedBytes, 1 + 7 + 1000 + 2001);
        QCOMPARE(server.files.size(), 5);
        QCOMPARE(server.files.value(QStringLiteral("run/Docs/été/100% #1.txt")), QByteArray("accents"));
        QCOMPARE(server.files.value(QStringLiteral("run/Docs/big.txt")), QByteArray(1000, 'a') + QByteArray(1000, 'b') + "c");
        QCOMPARE(server.log.filter(QStringLiteral("MOVE")), QStringList{QStringLiteral("MOVE 3 chunks")});
        QVERIFY(server.folders.contains(QStringLiteral("run/Docs/nothing")));
    }

    void neverTouchesAnEarlierBackup()
    {
        write(QStringLiteral("a.txt"), "original");
        const QStringList sources{_dir.filePath(QStringLiteral("a.txt"))};
        DropServer server;
        QCOMPARE(backup(server, plan(sources)).outcome, Outcome::Complete);
        write(QStringLiteral("a.txt"), "scrambled");
        // Even in the same folder, which the date in its name prevents
        QCOMPARE(backup(server, plan(sources)).outcome, Outcome::Complete);
        QCOMPARE(server.files.value(QStringLiteral("run/a.txt")), QByteArray("original"));
        QCOMPARE(server.files.value(QStringLiteral("run/a (2).txt")), QByteArray("scrambled"));
    }

    void missingFileMakesItIncomplete()
    {
        write(QStringLiteral("a.txt"), "a");
        write(QStringLiteral("b.txt"), "b");
        const auto a = _dir.filePath(QStringLiteral("a.txt"));
        const auto b = _dir.filePath(QStringLiteral("b.txt"));

        DropServer server;
        // Gone before the listing
        auto result = backup(server, plan({a, _dir.filePath(QStringLiteral("gone.txt"))}));
        QCOMPARE(result.outcome, Outcome::Incomplete);
        QCOMPARE(result.problems.size(), 1);

        // Gone between the listing and the upload: the next file is still sent
        const auto listed = plan({a, b});
        QVERIFY(QFile::remove(a));
        result = backup(server, listed);
        QCOMPARE(result.outcome, Outcome::Incomplete);
        QCOMPARE(result.problems.first().path, a);
        QVERIFY(server.files.contains(QStringLiteral("run/b.txt")));
    }

    void refusedFileDoesNotStopTheOthers()
    {
        write(QStringLiteral("a.txt"), "a");
        write(QStringLiteral("b.txt"), "b");
        DropServer server;
        server.failPath = QStringLiteral("/a.txt");
        server.failStatus = 400;
        const auto result = backup(server, plan({_dir.filePath(QStringLiteral("a.txt")), _dir.filePath(QStringLiteral("b.txt"))}));
        QCOMPARE(result.outcome, Outcome::Incomplete);
        QCOMPARE(result.problems.first().reason, QStringLiteral("No way (HTTP 400)"));
        QVERIFY(server.files.contains(QStringLiteral("run/b.txt")));
    }

    void fullAccountStopsTheBackup()
    {
        write(QStringLiteral("a.txt"), "a");
        write(QStringLiteral("b.txt"), "b");
        DropServer server;
        server.failPath = QStringLiteral("/a.txt");
        server.failStatus = 507;
        const auto result = backup(server, plan({_dir.filePath(QStringLiteral("a.txt")), _dir.filePath(QStringLiteral("b.txt"))}));
        QCOMPARE(result.outcome, Outcome::Failed);
        QVERIFY(!result.error.isEmpty());
        QVERIFY(server.files.isEmpty());
    }

    void oldServerFailsClearly()
    {
        write(QStringLiteral("a.txt"), "a");
        DropServer server;
        server.acceptsFolders = false; // Nextcloud 31
        const auto result = backup(server, plan({_dir.filePath(QStringLiteral("a.txt"))}));
        QCOMPARE(result.outcome, Outcome::Failed);
        QVERIFY(result.error.contains(QStringLiteral("Nextcloud 32")));
        QVERIFY(server.files.isEmpty());
    }

    void damagedTransferIsReported()
    {
        write(QStringLiteral("a.txt"), "a");
        write(QStringLiteral("big.txt"), QByteArray(1500, 'b'));
        DropServer server;
        server.corrupts = true;
        const auto result = backup(server, plan({_dir.path()}));
        QCOMPARE(result.outcome, Outcome::Incomplete);
        QCOMPARE(result.problems.size(), 2);
        QCOMPARE(result.uploadedFiles, 0);
    }

    void survivesANetworkCut()
    {
        write(QStringLiteral("a.txt"), "a");
        DropServer server;
        server.dropConnections = 2;
        QCOMPARE(backup(server, plan({_dir.filePath(QStringLiteral("a.txt"))})).outcome, Outcome::Complete);
        QCOMPARE(server.files.value(QStringLiteral("run/a.txt")), QByteArray("a"));
    }

    void cancelStops()
    {
        for (int i = 0; i < 20; ++i) {
            write(QStringLiteral("f%1.txt").arg(i), "a");
        }
        DropServer server;
        DepositBackupJob job(*DepositLink::parse(server.link(), password), plan({_dir.path()}), QStringLiteral("run"), &_network, nullptr);
        QSignalSpy finished(&job, &DepositBackupJob::finished);
        connect(&job, &DepositBackupJob::progress, &job, [&job](int done) {
            if (done == 3) {
                job.cancel();
            }
        });
        job.start();
        QVERIFY(finished.wait(10000));
        QTest::qWait(200);
        QCOMPARE(finished.size(), 1);
        QCOMPARE(finished.first().first().value<DepositBackupResult>().outcome, Outcome::Canceled);
        QCOMPARE(server.files.size(), 3);
    }

    void listing()
    {
        write(QStringLiteral("x/Docs/a.txt"), "a");
        write(QStringLiteral("y/Docs/b.txt"), "b");
        write(QStringLiteral("y/Docs/online.txt.nextcloud"), " ");
        auto listed = plan({_dir.filePath(QStringLiteral("x/Docs")), _dir.filePath(QStringLiteral("y/Docs/"))});
        QCOMPARE(listed.directories, (QStringList{QStringLiteral("Docs"), QStringLiteral("Docs (2)")}));
        QCOMPARE(listed.files.size(), 2);
        QCOMPARE(listed.files.at(1).remotePath, QStringLiteral("Docs (2)/b.txt"));
        QCOMPARE(listed.unreadable.size(), 1);

#ifdef Q_OS_UNIX
        // A loop through a link must not hang, but a link chosen by the user is followed
        QVERIFY(QFile::link(_dir.path(), _dir.filePath(QStringLiteral("x/Docs/loop"))));
        QVERIFY(QFile::link(_dir.filePath(QStringLiteral("x/Docs")), _dir.filePath(QStringLiteral("shortcut"))));
        listed = plan({_dir.filePath(QStringLiteral("shortcut"))});
        QCOMPARE(listed.directories, QStringList{QStringLiteral("shortcut")});
        QCOMPARE(listed.files.size(), 1);
        QCOMPARE(listed.skippedLinks.size(), 1);

        if (geteuid() != 0) {
            const auto locked = _dir.filePath(QStringLiteral("y/Docs"));
            QVERIFY(QFile::setPermissions(locked, QFileDevice::WriteOwner));
            listed = plan({locked});
            QVERIFY(QFile::setPermissions(locked, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner));
            QCOMPARE(listed.unreadable.size(), 1);
        }
#endif
    }

    void warnsAboutEncryptedFiles()
    {
        QByteArray noise(20000, 0);
        QRandomGenerator(42).fillRange(reinterpret_cast<quint32 *>(noise.data()), noise.size() / 4);
        write(QStringLiteral("notes.txt"), "Bonjour, voici des notes tout à fait ordinaires.\n");
        write(QStringLiteral("report.pdf"), noise);
        write(QStringLiteral("budget.xlsx.locked"), "x");
        const auto listed = plan({_dir.path()});
        QStringList names;
        for (const auto &suspect : listed.suspicious) {
            names << QFileInfo(suspect.path).fileName();
        }
        QCOMPARE(names, (QStringList{QStringLiteral("budget.xlsx.locked"), QStringLiteral("report.pdf")}));
        QCOMPARE(listed.files.size(), 3); // a warning, the user decides
    }

    void folderNames()
    {
        const QDateTime now(QDate(2026, 12, 30), QTime(18, 30, 5));
        QCOMPARE(DepositBackupJob::folderName(now, QStringLiteral("PC de Zoé/1")), QStringLiteral("2026-12-30_183005_PC-de-Zo-1"));
        QCOMPARE(DepositBackupJob::folderName(now, {}), QStringLiteral("2026-12-30_183005"));
    }

    void liveServer()
    {
        const auto link = qEnvironmentVariable("CARDEA_DEPOSIT_LINK");
        if (link.isEmpty()) {
            QSKIP("CARDEA_DEPOSIT_LINK is not set");
        }
        const auto pass = qEnvironmentVariable("CARDEA_DEPOSIT_PASSWORD");
        QCOMPARE(check(link, pass), DepositLinkCheck::Verdict::UploadOnly);
        QCOMPARE(check(link, QStringLiteral("wrong")), DepositLinkCheck::Verdict::Refused);

        QByteArray big(12 * 1024 * 1024 + 7, 0);
        QRandomGenerator(7).fillRange(reinterpret_cast<quint32 *>(big.data()), big.size() / 4);
        write(QStringLiteral("Docs/été/100% #1.txt"), "accents");
        write(QStringLiteral("Docs/empty.txt"), {});
        write(QStringLiteral("Docs/big.bin"), big);
        const auto folder = DepositBackupJob::folderName(QDateTime::currentDateTime(), QStringLiteral("live-test"));
        const auto result = backup(*DepositLink::parse(link, pass), plan({_dir.filePath(QStringLiteral("Docs"))}), folder, 5 * 1024 * 1024);
        QVERIFY2(result.outcome == Outcome::Complete, qPrintable(result.error));
        qInfo() << "Uploaded to" << folder << "big.bin sha256" << QCryptographicHash::hash(big, QCryptographicHash::Sha256).toHex();
    }
};

QTEST_GUILESS_MAIN(TestDepositBackup)
#include "testdepositbackup.moc"
