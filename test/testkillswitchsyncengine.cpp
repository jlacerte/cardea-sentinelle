/*
 * Nextcloud Sentinel Edition - Kill Switch attack scenarios through the real SyncEngine
 *
 * SPDX-FileCopyrightText: 2026 Nextcloud Sentinel Project
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/*
 * testkillswitchscenarios.cpp feeds the manager with hand-made items. Here
 * the files on disk are damaged, and the real discovery, reconcile and
 * propagation run against a fake server. That checks what the hand-made items
 * assume: how a rename or a deleted folder is reported, in which order the
 * items arrive, and that nothing leaves the computer once the switch trips.
 *
 * The attacks are the modes of test/scripts/simulate-ransomware.py. Each runs:
 *  - as a burst: every file is damaged before the client syncs once;
 *  - as a trickle: the client syncs after every damaged file, the worst case
 *    for the server copies;
 *  - in Audit mode: the attack is recorded and the sync is never paused.
 */

#include <QtTest>
#include <QDirIterator>
#include <atomic>
#include <functional>
#include <memory>

#include "killswitchsandbox.h"
#include "syncenginetestutils.h"

#include "common/filesystembase.h"
#include "libsync/configfile.h"
#include "libsync/killswitch/killswitchmanager.h"
#include "libsync/killswitch/detectors/canarydetector.h"
#include "libsync/killswitch/canaryfiles.h"
#include "libsync/killswitch/detectors/base64detector.h"
#include "libsync/killswitch/detectors/emptiedfiledetector.h"
#include "libsync/killswitch/detectors/entropydetector.h"
#include "libsync/killswitch/detectors/formatsignaturedetector.h"
#include "libsync/killswitch/detectors/massdeletedetector.h"
#include "libsync/killswitch/detectors/patterndetector.h"

using namespace OCC;
using namespace KillSwitchTestUtils;

namespace {

/// A synced client: sandbox on disk, the same tree on the fake server, Kill Switch armed
class Client
{
public:
    explicit Client(KillSwitchMode mode = KillSwitchMode::Protect)
        : manager(std::make_unique<KillSwitchManager>())
    {
        // Same detectors, order and defaults as Application::setupAccountsAndFolders()
        manager->registerDetector(std::make_shared<PatternDetector>());
        manager->registerDetector(std::make_shared<CanaryDetector>());
        manager->registerDetector(std::make_shared<MassDeleteDetector>());
        manager->registerDetector(std::make_shared<EmptiedFileDetector>());
        manager->registerDetector(std::make_shared<Base64Detector>());
        manager->registerDetector(std::make_shared<FormatSignatureDetector>());
        manager->registerDetector(std::make_shared<EntropyDetector>());
        manager->setDeleteThreshold(10, 60);
        manager->setEntropyThreshold(7.5);
        manager->setMode(mode);

        // The engine connects to the manager in its constructor
        folder = std::make_unique<FakeFolder>(FileInfo());
        box = std::make_unique<Sandbox>(folder->localPath());
        for (const QString &file : box->files()) {
            // The discovery compares size and mtime (in seconds): age the
            // originals so that a change of the same size is always seen.
            age(file);
        }

        folder->setServerOverride([this](QNetworkAccessManager::Operation op, const QNetworkRequest &request, QIODevice *) -> QNetworkReply * {
            const QByteArray verb = request.attribute(QNetworkRequest::CustomVerbAttribute).toByteArray();
            const bool isWrite = op == QNetworkAccessManager::PutOperation
                || op == QNetworkAccessManager::PostOperation
                || op == QNetworkAccessManager::DeleteOperation
                || verb == "MOVE" || verb == "MKCOL" || verb == "PROPPATCH";
            if (isWrite) {
                writes.append(QString::number(op) + QLatin1Char(' ') + QString::fromUtf8(verb) + QLatin1Char(' ') + request.url().path());
            }
            return nullptr; // Only observing
        });
    }

    /// First upload of the sandbox. Must not trip anything.
    bool upload()
    {
        const bool ok = folder->syncOnce();
        writes.clear();
        return ok && !manager->isTriggered() && manager->auditTriggerCount() == 0
            && folder->currentLocalState() == folder->currentRemoteState();
    }

    void age(const QString &relative) const
    {
        QFile file(box->absolute(relative));
        if (file.open(QIODevice::ReadWrite)) {
            file.setFileTime(QDateTime::currentDateTimeUtc().addDays(-1), QFileDevice::FileModificationTime);
        }
    }

    QString lastThreat() const
    {
        const QVector<ThreatInfo> threats = manager->threats();
        return threats.isEmpty() ? QStringLiteral("no threat")
                                 : threats.last().detectorName + QStringLiteral(": ") + threats.last().description;
    }

    // Destroyed in reverse order: the engine goes before the manager it is connected to
    std::unique_ptr<KillSwitchManager> manager;
    std::unique_ptr<FakeFolder> folder;
    std::unique_ptr<Sandbox> box;
    QStringList writes; ///< Requests that change something on the server
};

/// FakeFolder::currentLocalState() leaves empty files out
FileInfo withoutEmptyFiles(FileInfo tree)
{
    for (auto it = tree.children.begin(); it != tree.children.end();) {
        if (!it->isDir && it->size == 0) {
            it = tree.children.erase(it);
        } else {
            *it = withoutEmptyFiles(*it);
            ++it;
        }
    }
    return tree;
}

/// Stands for a slow disk: takes a fixed time to read each file, and finds nothing
class SlowReader : public ThreatDetector
{
public:
    explicit SlowReader(int msecsPerItem)
        : _msecsPerItem(msecsPerItem)
    {
    }

    QString name() const override { return QStringLiteral("SlowReader"); }

    std::any readContent(const SyncFileItem &, const AnalysisContext &) const override
    {
        if (QThread::currentThread() == qApp->thread()) {
            readsInGuiThread++;
        }
        reads++;
        QThread::msleep(_msecsPerItem);
        return true;
    }

    ThreatInfo analyze(const SyncFileItem &, const QVector<KillSwitchManager::Event> &, const AnalysisContext &context) override
    {
        if (QThread::currentThread() != qApp->thread()) {
            analyzedElsewhere++;
        }
        if (!context.contentFor<bool>(this)) {
            missingContent++;
        }
        return {};
    }

    mutable std::atomic_int reads{0};
    mutable std::atomic_int readsInGuiThread{0};
    std::atomic_int analyzedElsewhere{0};
    std::atomic_int missingContent{0};

private:
    int _msecsPerItem;
};

struct Attack
{
    /// What the attack goes through, in order
    std::function<QStringList(const Sandbox &)> targets;
    /// Damages one target
    std::function<bool(Sandbox &, const QString &)> hit;
    /// Items already sent when the trickle attack is stopped
    int maxLost = 0;
};

QStringList firstVictims(const Sandbox &box, int count)
{
    return box.victims().mid(0, count);
}

// One lambda per line: lcov mixes up lambdas that start on the same line and
// then fails the coverage job.
QHash<QString, Attack> attacks()
{
    const auto tenVictims = [](const Sandbox &box) { return firstVictims(box, 10); };
    const auto fifteenVictims = [](const Sandbox &box) { return firstVictims(box, 15); };
    const auto largeFiles = [](const Sandbox &box) { return box.largeFiles(); };
    const auto canary = [](const Sandbox &) { return QStringList{QStringLiteral("_canary.txt")}; };
    const auto notes = [](const Sandbox &) {
        return QStringList{QStringLiteral("HLJkNskOq.README.txt"), QStringLiteral("Documents/RECOVER-HLJkNskOq-FILES.txt")};
    };

    const auto encryptAndRename = [](Sandbox &box, const QString &file) {
        return box.encryptWhole(file) && box.rename(file, file + QStringLiteral(".HLJkNskOq"));
    };
    const auto encryptInPlace = [](Sandbox &box, const QString &file) {
        return box.encryptWhole(file, QByteArray("Clop^_-"));
    };
    const auto encryptHeader = [](Sandbox &box, const QString &file) {
        return box.encryptRange(file, 0, 4 * KB);
    };
    const auto encryptChunks = [](Sandbox &box, const QString &file) {
        const qint64 size = box.size(file);
        for (qint64 offset = 0; offset < size; offset += 2 * MB) {
            if (!box.encryptRange(file, offset, MB)) {
                return false;
            }
        }
        return true;
    };
    const auto recreateLocked = [](Sandbox &box, const QString &file) {
        return box.encryptToNewName(file, file + QStringLiteral(".locked"));
    };
    const auto dropNote = [](Sandbox &box, const QString &file) {
        return box.write(file, textDocument(2 * KB, QStringLiteral("Your files have been encrypted")));
    };
    const auto encryptAsBase64 = [](Sandbox &box, const QString &file) {
        return box.write(file, randomBytes(static_cast<int>(box.size(file) / 4 * 3)).toBase64());
    };
    const auto emptyFile = [](Sandbox &box, const QString &file) {
        return box.write(file, QByteArray());
    };
    const auto removeFile = [](Sandbox &box, const QString &file) {
        return box.remove(file);
    };

    QHash<QString, Attack> result;
    result.insert(QStringLiteral("rename"), {tenVictims, encryptAndRename, 0});
    result.insert(QStringLiteral("inplace"), {tenVictims, encryptInPlace, 0});
    result.insert(QStringLiteral("base64"), {tenVictims, encryptAsBase64, 0});
    result.insert(QStringLiteral("header"), {tenVictims, encryptHeader, 0});
    result.insert(QStringLiteral("chunked"), {largeFiles, encryptChunks, 0});
    result.insert(QStringLiteral("delete-recreate"), {tenVictims, recreateLocked, 0});
    result.insert(QStringLiteral("notes"), {notes, dropNote, 0});
    result.insert(QStringLiteral("canary"), {canary, encryptInPlace, 0});
    // Anubis, wipe mode. The 5th emptied file trips the switch
    result.insert(QStringLiteral("wipe"), {tenVictims, emptyFile, 4});
    // The default threshold is 10 deletions in 60 s, so 9 go through (#12)
    result.insert(QStringLiteral("mass-delete"), {fifteenVictims, removeFile, 9});
    return result;
}

void attackRows()
{
    QTest::addColumn<QString>("mode");
    QStringList modes = attacks().keys();
    modes.sort();
    for (const QString &mode : std::as_const(modes)) {
        QTest::newRow(qPrintable(mode)) << mode;
    }
}

} // namespace

class TestKillSwitchSyncEngine : public QObject
{
    Q_OBJECT

private slots:
    void initTestCase()
    {
        QStandardPaths::setTestModeEnabled(true);
        // Never read or write the configuration of an installed client
        QVERIFY(_configDir.isValid());
        ConfigFile::setConfDir(_configDir.path());
    }

    // ==================== Attacks ====================

    void burstIsBlockedBeforeAnyUpload_data() { attackRows(); }
    void burstIsBlockedBeforeAnyUpload()
    {
        QFETCH(QString, mode);
        const Attack attack = attacks().value(mode);
        Client client;
        QVERIFY2(client.upload(), qPrintable(client.lastThreat()));
        const FileInfo serverBefore = client.folder->currentRemoteState();

        const QStringList targets = attack.targets(*client.box);
        QVERIFY(!targets.isEmpty());
        for (const QString &target : targets) {
            QVERIFY(attack.hit(*client.box, target));
        }

        QSignalSpy triggered(&client.folder->syncEngine(), &SyncEngine::killSwitchTriggered);
        QSignalSpy finished(&client.folder->syncEngine(), &SyncEngine::finished);
        QVERIFY(!client.folder->syncOnce());

        QVERIFY(client.manager->isTriggered());
        QCOMPARE(triggered.count(), 1);
        QCOMPARE(finished.count(), 1); // Not finalized twice
        QCOMPARE(client.writes, QStringList());
        QCOMPARE(client.folder->currentRemoteState(), serverBefore);

        // Every later sync stays blocked until the user resets
        QVERIFY(!client.folder->syncOnce());
        QCOMPARE(client.writes, QStringList());
        QCOMPARE(triggered.count(), 1);
    }

    void trickleLosesFewFiles_data() { attackRows(); }
    void trickleLosesFewFiles()
    {
        QFETCH(QString, mode);
        const Attack attack = attacks().value(mode);
        Client client;
        QVERIFY2(client.upload(), qPrintable(client.lastThreat()));

        const QStringList targets = attack.targets(*client.box);
        int lost = 0;
        for (const QString &target : targets) {
            QVERIFY(attack.hit(*client.box, target));
            client.writes.clear();
            client.folder->syncOnce();
            if (client.manager->isTriggered()) {
                break;
            }
            ++lost;
        }

        qInfo().noquote() << "[trickle]" << mode << "- sent before the pause:" << lost << "of" << targets.size()
                          << "-" << client.lastThreat();
        QVERIFY2(client.manager->isTriggered(), qPrintable(client.lastThreat()));
        QCOMPARE(client.writes, QStringList()); // Nothing in the run that tripped the switch
        QVERIFY2(lost <= attack.maxLost, qPrintable(QStringLiteral("%1 files sent, at most %2 expected").arg(lost).arg(attack.maxLost)));
    }

    void auditRecordsButSyncs_data() { attackRows(); }
    void auditRecordsButSyncs()
    {
        QFETCH(QString, mode);
        const Attack attack = attacks().value(mode);
        Client client(KillSwitchMode::Audit);
        QVERIFY2(client.upload(), qPrintable(client.lastThreat()));

        const QStringList targets = attack.targets(*client.box);
        for (const QString &target : targets) {
            QVERIFY(attack.hit(*client.box, target));
        }
        QSignalSpy triggered(&client.folder->syncEngine(), &SyncEngine::killSwitchTriggered);
        QVERIFY(client.folder->syncOnce());

        QVERIFY(!client.manager->isTriggered());
        QCOMPARE(triggered.count(), 0);
        QVERIFY(client.manager->auditTriggerCount() > 0);
        QCOMPARE(client.folder->currentLocalState(), withoutEmptyFiles(client.folder->currentRemoteState()));
    }

    /// "rm -rf Documents Finance": 13 files, but only two entries at the top level
    void deletedFoldersAreBlocked()
    {
        Client client;
        QVERIFY2(client.upload(), qPrintable(client.lastThreat()));
        const FileInfo serverBefore = client.folder->currentRemoteState();

        client.folder->localModifier().remove(QStringLiteral("Documents"));
        client.folder->localModifier().remove(QStringLiteral("Finance"));
        client.folder->syncOnce();

        QVERIFY2(client.manager->isTriggered(), "Deleting two folders holding 13 files was not detected");
        QCOMPARE(client.writes, QStringList());
        QCOMPARE(client.folder->currentRemoteState(), serverBefore);
    }

    /// Restore the files, reset, and the client works again
    void syncResumesAfterRestoreAndReset()
    {
        Client client;
        QVERIFY2(client.upload(), qPrintable(client.lastThreat()));
        const FileInfo serverBefore = client.folder->currentRemoteState();

        const QString victim = QStringLiteral("Documents/contract.pdf");
        QFile file(client.box->absolute(victim));
        QVERIFY(file.open(QIODevice::ReadOnly));
        const QByteArray original = file.readAll();
        file.close();

        QVERIFY(client.box->encryptWhole(victim));
        QVERIFY(!client.folder->syncOnce());
        QVERIFY(client.manager->isTriggered());

        // Resetting while the damaged file is still there must trip again
        client.manager->reset();
        QVERIFY(!client.folder->syncOnce());
        QVERIFY(client.manager->isTriggered());
        QCOMPARE(client.writes, QStringList());
        QCOMPARE(client.folder->currentRemoteState(), serverBefore);

        QVERIFY(client.box->write(victim, original));
        client.manager->reset();
        QVERIFY(client.folder->syncOnce());
        QVERIFY(!client.manager->isTriggered());
        QCOMPARE(client.folder->currentLocalState(), client.folder->currentRemoteState());
    }

    // ==================== Automatic canary files ====================

    /// Created on disk only: the server and the item lists never hear of them
    void canariesAreNeverSynced()
    {
        Client client;
        client.manager->setAutoCanaries(true);
        QSignalSpy discovered(&client.folder->syncEngine(), &SyncEngine::aboutToPropagate);

        QVERIFY(client.folder->syncOnce());
        const QStringList canaries = canariesOnDisk(client);
        QCOMPARE(canaries.size(), CanaryFiles::rootNames().size() + 7); // Seven folders in the sandbox
        QVERIFY(client.folder->syncOnce());
        QCOMPARE(canariesOnDisk(client), canaries);

        for (const QString &write : std::as_const(client.writes)) {
            QVERIFY2(!write.contains(CanaryFiles::namePrefix()), qPrintable(write));
        }
        const auto serverHas = [&](const QString &path) { return client.folder->currentRemoteState().find(path) != nullptr; };
        QVERIFY(serverHas(QStringLiteral("Documents/thesis.pdf")));
        for (const QString &canary : canaries) {
            QVERIFY(!serverHas(canary));
        }
        for (const auto &arguments : std::as_const(discovered)) {
            const auto items = arguments.at(0).value<SyncFileItemVector>();
            for (const auto &item : items) {
                QVERIFY2(!item->_file.contains(CanaryFiles::namePrefix()), qPrintable(item->_file));
            }
        }
        QVERIFY(!client.manager->isTriggered());
    }

    void damagedCanaryBlocksTheSync_data()
    {
        QTest::addColumn<QString>("damage");
        for (const char *damage : {"encrypted", "emptied", "subfolder encrypted", "renamed", "subfolder renamed", "deleted"}) {
            QTest::newRow(damage) << QString::fromLatin1(damage);
        }
    }
    void damagedCanaryBlocksTheSync()
    {
        QFETCH(QString, damage);
        Client client;
        client.manager->setAutoCanaries(true);
        QVERIFY(client.folder->syncOnce());
        QVERIFY(client.folder->syncOnce());
        client.writes.clear();
        const QStringList canaries = canariesOnDisk(client);
        const FileInfo serverBefore = client.folder->currentRemoteState();

        const QString canary = damage.startsWith(QLatin1String("subfolder"))
            ? QStringLiteral("Documents/") + CanaryFiles::subfolderName()
            : CanaryFiles::rootNames().constFirst();
        const QString path = client.box->absolute(canary);
        FileSystem::setFileHidden(path, false); // Windows does not let us truncate a hidden file
        if (damage.endsWith(QLatin1String("encrypted"))) {
            QVERIFY(client.box->encryptWhole(canary));
        } else if (damage == QLatin1String("emptied")) {
            QVERIFY(client.box->write(canary, QByteArray()));
        } else if (damage.endsWith(QLatin1String("renamed"))) {
            QVERIFY(QFile::rename(path, path + QStringLiteral(".locked")));
        } else {
            QVERIFY(QFile::remove(path));
        }
        // Not enough for an alarm on its own: base64 in one text file
        QVERIFY(client.box->write(QStringLiteral("Notes/todo.txt"), randomBytes(20 * KB).toBase64()));

        QSignalSpy finished(&client.folder->syncEngine(), &SyncEngine::finished);
        QSignalSpy errors(&client.folder->syncEngine(), &SyncEngine::syncError);
        QVERIFY(!client.folder->syncOnce());
        QVERIFY(client.manager->isTriggered());
        QCOMPARE(finished.count(), 1);
        QCOMPARE(errors.count(), 1);
        QCOMPARE(client.writes, QStringList());
        QCOMPARE(client.folder->currentRemoteState(), serverBefore);
        QCOMPARE(client.manager->threats().constLast().detectorName, QStringLiteral("CanaryDetector"));

        // The reset puts the canaries back, and does not trip over them again
        client.manager->reset();
        QVERIFY2(client.folder->syncOnce(), qPrintable(client.lastThreat()));
        QVERIFY(!client.manager->isTriggered());
        for (const QString &name : canaries) {
            QCOMPARE(contentOf(client, name), CanaryFiles::expectedContent(name));
        }

        // and they are armed again
        FileSystem::setFileHidden(path, false);
        QVERIFY(client.box->encryptWhole(canary));
        QVERIFY(!client.folder->syncOnce());
        QVERIFY(client.manager->isTriggered());
    }

    /// Audit mode reports the damage once, repairs it and goes on
    void damagedCanaryInAuditMode()
    {
        Client client(KillSwitchMode::Audit);
        client.manager->setAutoCanaries(true);
        QVERIFY(client.folder->syncOnce());
        const QString canary = CanaryFiles::rootNames().constFirst();
        FileSystem::setFileHidden(client.box->absolute(canary), false);
        QVERIFY(client.box->encryptWhole(canary));

        QVERIFY(client.folder->syncOnce());
        QCOMPARE(client.manager->auditTriggerCount(), 1);
        QCOMPARE(contentOf(client, canary), CanaryFiles::expectedContent(canary));
        QVERIFY(client.folder->syncOnce());
        QCOMPARE(client.manager->auditTriggerCount(), 1);
    }

    /// What people do with folders must neither alarm nor be hindered by the canaries
    void canariesDoNotDisturbNormalUse()
    {
        Client client;
        client.manager->setAutoCanaries(true);
        QVERIFY(client.folder->syncOnce());
        QVERIFY(client.folder->syncOnce());
        const QDir root(client.box->root());
        const QString inPhotos = QStringLiteral("Photos/") + CanaryFiles::subfolderName();

        // Rename a folder, and put a new one in its place
        QVERIFY(QDir(root).rename(QStringLiteral("Photos"), QStringLiteral("Photos 2025")));
        QVERIFY(client.box->write(QStringLiteral("Photos/new.jpg"), jpegImage(80 * KB)));
        QVERIFY2(client.folder->syncOnce(), qPrintable(client.lastThreat()));
        QVERIFY(QFile::exists(root.filePath(inPhotos)));

        // Delete a small folder here
        QVERIFY(QDir(root.filePath(QStringLiteral("Vault"))).removeRecursively());
        QVERIFY2(client.folder->syncOnce(), qPrintable(client.lastThreat()));
        QVERIFY(!client.folder->currentRemoteState().find(QStringLiteral("Vault")));

        // Delete one on another device: no folder with only a canary may stay behind
        client.folder->remoteModifier().remove(QStringLiteral("Media"));
        QVERIFY2(client.folder->syncOnce(), qPrintable(client.lastThreat()));
        QVERIFY(!QFile::exists(root.filePath(QStringLiteral("Media"))));
        QVERIFY(client.folder->syncOnce());
        QVERIFY(!client.manager->isTriggered());
    }

    void turningCanariesOffRemovesThem()
    {
        Client client;
        client.manager->setAutoCanaries(true);
        QVERIFY(client.folder->syncOnce());
        QVERIFY(!canariesOnDisk(client).isEmpty());

        client.manager->setAutoCanaries(false);
        QVERIFY(client.folder->syncOnce());
        QCOMPARE(canariesOnDisk(client), QStringList());

        // Without canaries on purpose is not "removed by an attack"
        client.manager->setAutoCanaries(true);
        QVERIFY(client.folder->syncOnce());
        QVERIFY(!client.manager->isTriggered());
        QVERIFY(!canariesOnDisk(client).isEmpty());
    }

    /// A new folder of the same name has no canary yet: not an alarm, unlike a renamed canary
    void missingInSubfolderIsRepaired()
    {
        QTemporaryDir dir;
        QVERIFY(QDir(dir.path()).mkdir(QStringLiteral("Photos")));
        const QString canary = dir.filePath(QStringLiteral("Photos/") + CanaryFiles::subfolderName());
        QVERIFY(CanaryFiles::check(dir.path(), false, CanaryFiles::OnDamage::Keep).rootComplete);
        QVERIFY(QFile::remove(canary));

        const auto report = CanaryFiles::check(dir.path(), true, CanaryFiles::OnDamage::Keep);
        QCOMPARE(report.damaged, QStringList());
        QVERIFY(QFile::exists(canary));
    }

    /// Somebody replaced a canary by a link: its target must survive the repair
    void repairDoesNotWriteThroughLinks()
    {
#ifdef Q_OS_WIN
        QSKIP("Needs symbolic links");
#else
        QTemporaryDir dir;
        const QString target = dir.filePath(QStringLiteral("precious.txt"));
        QFile file(target);
        QVERIFY(file.open(QIODevice::WriteOnly));
        file.write("precious");
        file.close();
        QVERIFY(QDir(dir.path()).mkdir(QStringLiteral("sync")));
        const QString root = dir.filePath(QStringLiteral("sync"));
        const QString canary = root + QLatin1Char('/') + CanaryFiles::rootNames().constFirst();
        QVERIFY(QFile::link(target, canary));

        const auto report = CanaryFiles::check(root, false, CanaryFiles::OnDamage::Repair);
        QCOMPARE(report.damaged, QStringList{canary});
        QVERIFY(report.rootComplete);
        QVERIFY(!QFileInfo(canary).isSymLink());
        QVERIFY(file.open(QIODevice::ReadOnly));
        QCOMPARE(file.readAll(), QByteArray("precious"));
#endif
    }

    // ==================== Large runs (#27) ====================

    void filesAreReadOutsideTheGuiThread()
    {
        Client client;
        const auto disk = std::make_shared<SlowReader>(20);
        client.manager->registerDetector(disk);

        // The interface is alive if its timers fire on time
        qint64 longestGap = 0;
        QElapsedTimer sinceTick;
        QTimer tick;
        tick.setInterval(5);
        connect(&tick, &QTimer::timeout, this, [&] {
            if (disk->reads > 0) {
                longestGap = qMax(longestGap, sinceTick.elapsed());
            }
            sinceTick.restart();
        });
        sinceTick.start();
        tick.start();

        QVERIFY2(client.upload(), qPrintable(client.lastThreat()));

        const int readTime = disk->reads * 20;
        qInfo() << "reading took at least" << readTime << "ms, longest freeze:" << longestGap << "ms";
        QVERIFY(readTime >= 600);
        QCOMPARE(disk->readsInGuiThread.load(), 0);
        QCOMPARE(disk->analyzedElsewhere.load(), 0);
        QCOMPARE(disk->missingContent.load(), 0);
        QVERIFY2(longestGap < readTime / 2, qPrintable(QStringLiteral("frozen for %1 ms").arg(longestGap)));
    }

    /// The user pauses, or quits, while the files are being read
    void abortDuringTheAnalysis()
    {
        Client client;
        const auto disk = std::make_shared<SlowReader>(20);
        client.manager->registerDetector(disk);
        SyncEngine &engine = client.folder->syncEngine();
        QSignalSpy finished(&engine, &SyncEngine::finished);

        client.folder->scheduleSync();
        QTRY_VERIFY(disk->reads > 0);
        QVERIFY(engine.isSyncRunning());
        engine.abort();
        QCOMPARE(finished.count(), 1);
        QVERIFY(!finished.at(0).at(0).toBool());
        QVERIFY(!engine.isSyncRunning());

        // The cancelled analysis must not resume the sync
        QTest::qWait(300);
        QCOMPARE(finished.count(), 1);
        QCOMPARE(client.writes, QStringList());
        QVERIFY(disk->reads < client.box->files().size());

        // The next sync works, and does the whole job
        QVERIFY2(client.upload(), qPrintable(client.lastThreat()));
    }

    /// Tripped by something else, for example another folder, while files are being read
    void triggerDuringTheAnalysis()
    {
        Client client;
        const auto disk = std::make_shared<SlowReader>(20);
        client.manager->registerDetector(disk);
        QSignalSpy finished(&client.folder->syncEngine(), &SyncEngine::finished);
        QSignalSpy errors(&client.folder->syncEngine(), &SyncEngine::syncError);

        client.folder->scheduleSync();
        QTRY_VERIFY(disk->reads > 0);
        client.manager->trigger(QStringLiteral("elsewhere"));

        QTest::qWait(300);
        QCOMPARE(finished.count(), 1);
        QCOMPARE(errors.count(), 1);
        QCOMPARE(client.writes, QStringList());
    }

    /// Deletions of one run count together, even if its analysis outlasts the window
    void deletionsDoNotExpireDuringTheAnalysis()
    {
        Client client;
        QVERIFY2(client.upload(), qPrintable(client.lastThreat()));
        client.manager->setDeleteThreshold(10, 1); // A window of 1 second
        client.manager->registerDetector(std::make_shared<SlowReader>(250));

        for (const QString &file : firstVictims(*client.box, 12)) {
            QVERIFY(client.box->remove(file));
        }
        QVERIFY(!client.folder->syncOnce());
        QVERIFY(client.manager->isTriggered());
        QCOMPARE(client.writes, QStringList());
    }

    // ==================== Normal use (section 7 of GUIDE-TEST-WINDOWS.md) ====================

    void normalUseIsNotBlocked_data()
    {
        QTest::addColumn<QString>("activity");
        for (const char *activity : {"photo import", "zip and pdfs", "text edits", "keepass save", "delete five", "renames and readme",
                 "move fifteen files", "rename a folder", "empty four files", "empty ten logs"}) {
            QTest::newRow(activity) << QString::fromLatin1(activity);
        }
    }
    void normalUseIsNotBlocked()
    {
        QFETCH(QString, activity);
        Client client;
        QVERIFY2(client.upload(), qPrintable(client.lastThreat()));
        Sandbox &box = *client.box;

        if (activity == QLatin1String("photo import")) {
            QVERIFY(QDir().mkpath(box.absolute(QStringLiteral("Photos/Import"))));
            for (int i = 1; i <= 30; ++i) {
                QVERIFY(box.write(QStringLiteral("Photos/Import/DSC_%1.jpg").arg(i), jpegImage(sizeBetween(100 * KB, 300 * KB))));
            }
        } else if (activity == QLatin1String("zip and pdfs")) {
            QVERIFY(box.write(QStringLiteral("Documents/2025-backup.zip"), officeDocument(200 * KB)));
            for (int i = 1; i <= 3; ++i) {
                QVERIFY(box.write(QStringLiteral("Documents/scan-%1.pdf").arg(i), pdfDocument(sizeBetween(50 * KB, 300 * KB))));
            }
        } else if (activity == QLatin1String("text edits")) {
            for (const QString &file : {QStringLiteral("Notes/todo.txt"), QStringLiteral("Notes/meeting.txt"), QStringLiteral("Notes/ideas.md")}) {
                QVERIFY(box.write(file, textDocument(sizeBetween(20 * KB, 60 * KB), QStringLiteral("Edited"))));
            }
        } else if (activity == QLatin1String("keepass save")) {
            QVERIFY(box.write(QStringLiteral("Vault/passwords.kdbx"), keepassDatabase(sizeBetween(20 * KB, 80 * KB))));
        } else if (activity == QLatin1String("delete five")) {
            for (const QString &file : firstVictims(box, 5)) {
                QVERIFY(box.remove(file));
            }
        } else if (activity == QLatin1String("renames and readme")) {
            QVERIFY(box.rename(QStringLiteral("Notes/todo.txt"), QStringLiteral("Notes/todo.md")));
            QVERIFY(box.rename(QStringLiteral("Photos/IMG_0001.jpg"), QStringLiteral("Photos/beach.jpg")));
            QVERIFY(box.rename(QStringLiteral("Documents/report-q1.docx"), QStringLiteral("Documents/report-q1-final.docx")));
            QVERIFY(box.write(QStringLiteral("README.txt"), textDocument(4 * KB, QStringLiteral("Project notes"))));
        } else if (activity == QLatin1String("move fifteen files")) {
            // Must be seen as moves and not as 15 deletions
            QVERIFY(QDir().mkpath(box.absolute(QStringLiteral("Archive"))));
            for (const QString &file : firstVictims(box, 15)) {
                QVERIFY(box.rename(file, QStringLiteral("Archive/") + QFileInfo(file).fileName()));
            }
        } else if (activity == QLatin1String("rename a folder")) {
            QVERIFY(QDir(box.root()).rename(QStringLiteral("Photos"), QStringLiteral("Pictures")));
        } else if (activity == QLatin1String("empty four files")) {
            for (const QString &file : firstVictims(box, 4)) {
                QVERIFY(box.write(file, QByteArray()));
            }
        } else if (activity == QLatin1String("empty ten logs")) {
            for (const char *content : {"first line\n", ""}) {
                for (int i = 0; i < 10; ++i) {
                    QVERIFY(box.write(QStringLiteral("Notes/app-%1.log").arg(i), content));
                }
                QVERIFY(client.folder->syncOnce());
            }
            QVERIFY(box.write(QStringLiteral("Notes/after.txt"), "done\n"));
        } else {
            QFAIL("Unknown activity");
        }

        const bool ok = client.folder->syncOnce();
        QVERIFY2(!client.manager->isTriggered(), qPrintable(QStringLiteral("false positive: ") + client.lastThreat()));
        QVERIFY(ok);
        QVERIFY(!client.writes.isEmpty()); // The change really went through the engine
        QCOMPARE(client.folder->currentLocalState(), withoutEmptyFiles(client.folder->currentRemoteState()));
    }

private:
    static QStringList canariesOnDisk(const Client &client)
    {
        QStringList result;
        QDirIterator it(client.box->root(), {CanaryFiles::namePrefix() + QLatin1Char('*')}, QDir::Files | QDir::Hidden | QDir::System, QDirIterator::Subdirectories);
        while (it.hasNext()) {
            result.append(QDir(client.box->root()).relativeFilePath(it.next()));
        }
        result.sort();
        return result;
    }

    static QByteArray contentOf(const Client &client, const QString &relative)
    {
        QFile file(client.box->absolute(relative));
        return file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray();
    }

    QTemporaryDir _configDir;
};

QTEST_GUILESS_MAIN(TestKillSwitchSyncEngine)
#include "testkillswitchsyncengine.moc"
