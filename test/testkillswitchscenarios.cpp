/*
 * Nextcloud Sentinel Edition - Kill Switch end-to-end attack scenarios
 *
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/*
 * These tests drive the complete Kill Switch (manager + the detectors
 * registered in the same order as src/gui/application.cpp) against a small
 * on-disk "sandbox" of realistic files. Every attack scenario mutates the
 * files exactly as a real ransomware family would (see the research notes
 * on LockBit 3, BlackCat, Play, Black Basta, RansomHub, ...) and then feeds
 * the items the sync discovery would produce, in a plausible order. The
 * index at which the manager trips is the number of files that were
 * already damaged ("lost") before sync was paused.
 *
 * Benign scenarios assert that normal user activity does not trip the
 * switch and report the highest threat level that was raised.
 *
 * A summary table is printed with qInfo() at the end of the run.
 */

#include <QtTest>
#include <QFileInfo>
#include <memory>

#include "killswitchsandbox.h"
#include "libsync/killswitch/killswitchmanager.h"
#include "libsync/killswitch/detectors/base64detector.h"
#include "libsync/killswitch/detectors/patterndetector.h"
#include "libsync/killswitch/detectors/canarydetector.h"
#include "libsync/killswitch/detectors/massdeletedetector.h"
#include "libsync/killswitch/detectors/formatsignaturedetector.h"
#include "libsync/killswitch/detectors/entropydetector.h"
#include "libsync/syncfileitem.h"

using namespace OCC;
using namespace KillSwitchTestUtils;

namespace {

QString levelName(ThreatLevel level)
{
    switch (level) {
    case ThreatLevel::None:
        return QStringLiteral("None");
    case ThreatLevel::Low:
        return QStringLiteral("Low");
    case ThreatLevel::Medium:
        return QStringLiteral("Medium");
    case ThreatLevel::High:
        return QStringLiteral("High");
    case ThreatLevel::Critical:
        return QStringLiteral("Critical");
    }
    return QStringLiteral("?");
}

// ---------- sync item builders (what the discovery phase would produce) ----------

SyncFileItem fileItem(const QString &relativePath, SyncInstructions instruction)
{
    SyncFileItem item;
    item._file = relativePath;
    item._instruction = instruction;
    item._type = ItemTypeFile;
    item._direction = SyncFileItem::Up;
    return item;
}

SyncFileItem modifiedItem(const QString &relativePath)
{
    SyncFileItem item = fileItem(relativePath, CSYNC_INSTRUCTION_SYNC);
    item._size = 1000;
    item._previousSize = 1000;
    return item;
}

SyncFileItem newItem(const QString &relativePath)
{
    return fileItem(relativePath, CSYNC_INSTRUCTION_NEW);
}

SyncFileItem removedItem(const QString &relativePath)
{
    return fileItem(relativePath, CSYNC_INSTRUCTION_REMOVE);
}

SyncFileItem renamedItem(const QString &from, const QString &to)
{
    SyncFileItem item = fileItem(from, CSYNC_INSTRUCTION_RENAME);
    item._renameTarget = to;
    return item;
}

// ---------- the engine under test, wired like src/gui/application.cpp ----------

struct Harness
{
    explicit Harness(const QString &root)
        : manager(std::make_unique<KillSwitchManager>())
    {
        // Same order as Application::setupKillSwitch()
        manager->registerDetector(std::make_shared<PatternDetector>());
        manager->registerDetector(std::make_shared<CanaryDetector>());
        manager->registerDetector(std::make_shared<MassDeleteDetector>());
        manager->registerDetector(std::make_shared<Base64Detector>());
        manager->registerDetector(std::make_shared<FormatSignatureDetector>());
        manager->registerDetector(std::make_shared<EntropyDetector>());
        // Config defaults as applied by the application
        manager->setDeleteThreshold(10, 60);
        manager->setEntropyThreshold(7.5);

        context.localRootPath = root;

        QObject::connect(manager.get(), &KillSwitchManager::threatDetected, manager.get(),
                         [this](const ThreatInfo &threat) {
                             if (threat.level > highestLevel) {
                                 highestLevel = threat.level;
                                 highestDetector = threat.detectorName;
                                 highestDescription = threat.description;
                             }
                             ++threatCount;
                         });
        QObject::connect(manager.get(), &KillSwitchManager::syncPaused, manager.get(),
                         [this](const QString &reason) { pauseReason = reason; });
    }

    /// Feed the items in order; returns the index of the item at which the kill switch tripped, or -1
    int feed(const QVector<SyncFileItem> &items)
    {
        for (int i = 0; i < items.size(); ++i) {
            manager->analyzeItem(items.at(i), context);
            // The manager's own deletion-count evaluation trips the switch
            // without analyzeItem() returning true, so look at the state.
            if (manager->isTriggered()) {
                return i;
            }
            const ThreatLevel managerLevel = manager->currentThreatLevel();
            if (managerLevel > highestLevel) {
                highestLevel = managerLevel;
                highestDetector = QStringLiteral("KillSwitchManager");
                highestDescription = QStringLiteral("manager threat level");
            }
        }
        return -1;
    }

    std::unique_ptr<KillSwitchManager> manager;
    AnalysisContext context;
    ThreatLevel highestLevel = ThreatLevel::None;
    QString highestDetector;
    QString highestDescription;
    QString pauseReason;
    int threatCount = 0;
};

} // namespace

class TestKillSwitchScenarios : public QObject
{
    Q_OBJECT

private:
    struct SummaryRow {
        QString scenario;
        QString outcome;
        QString detail;
    };
    QVector<SummaryRow> _summary;

    /// Record an attack result. filesPerItem: how many items the discovery emits per victim file.
    void recordAttack(const QString &name, int triggerIndex, int itemCount, int itemsPerFile,
                      const Harness &harness)
    {
        SummaryRow row;
        row.scenario = name;
        if (triggerIndex < 0) {
            row.outcome = QStringLiteral("NOT TRIGGERED after %1 items (highest: %2)")
                              .arg(itemCount)
                              .arg(levelName(harness.highestLevel));
        } else {
            const int filesLost = triggerIndex / qMax(1, itemsPerFile);
            row.outcome = QStringLiteral("triggered at item %1/%2, files lost: %3")
                              .arg(triggerIndex + 1)
                              .arg(itemCount)
                              .arg(filesLost);
        }
        row.detail = harness.pauseReason.isEmpty()
            ? QStringLiteral("%1: %2").arg(harness.highestDetector, harness.highestDescription)
            : harness.pauseReason;
        _summary.append(row);
        qInfo().noquote() << "[scenario]" << name << "->" << row.outcome << "|" << row.detail.left(140);
    }

    void recordBenign(const QString &name, int triggerIndex, int itemCount, const Harness &harness,
                      bool probe = false)
    {
        SummaryRow row;
        row.scenario = name;
        if (triggerIndex < 0) {
            row.outcome = QStringLiteral("not triggered (%1 items), highest level: %2")
                              .arg(itemCount)
                              .arg(levelName(harness.highestLevel));
        } else {
            row.outcome = QStringLiteral("%1triggered at item %2/%3")
                              .arg(probe ? QStringLiteral("") : QStringLiteral("FALSE POSITIVE: "))
                              .arg(triggerIndex + 1)
                              .arg(itemCount);
        }
        row.detail = harness.pauseReason.isEmpty()
            ? (harness.highestLevel == ThreatLevel::None
                   ? QString()
                   : QStringLiteral("%1: %2").arg(harness.highestDetector, harness.highestDescription))
            : harness.pauseReason;
        _summary.append(row);
        qInfo().noquote() << "[scenario]" << name << "->" << row.outcome << "|" << row.detail.left(140);
    }

    static QVector<SyncFileItem> modifiedItems(const QStringList &paths)
    {
        QVector<SyncFileItem> items;
        for (const QString &path : paths) {
            items.append(modifiedItem(path));
        }
        return items;
    }

private slots:
    void initTestCase()
    {
        QStandardPaths::setTestModeEnabled(true);
        Sandbox probe;
        QVERIFY(probe.isValid());
        QVERIFY2(probe.files().size() >= 30, qPrintable(QString::number(probe.files().size())));
        // Every seeded file must pass the format check, otherwise the benign
        // scenarios would be measuring our builders and not the detector.
        FormatSignatureDetector detector;
        for (const QString &file : probe.files()) {
            const auto result = detector.checkFile(probe.absolute(file), file);
            QVERIFY2(result.verdict != FormatSignatureDetector::Verdict::Mismatch,
                     qPrintable(file + QStringLiteral(": ") + result.reason));
        }
    }

    void cleanupTestCase()
    {
        qInfo().noquote() << "";
        qInfo().noquote() << "=== Kill Switch scenario summary ===";
        qInfo().noquote() << QStringLiteral("| %1 | %2 | %3 |")
                                 .arg(QStringLiteral("Scenario"), -58)
                                 .arg(QStringLiteral("Outcome"), -58)
                                 .arg(QStringLiteral("Reason / highest finding"));
        qInfo().noquote() << QStringLiteral("|%1|%2|%3|")
                                 .arg(QString(60, QLatin1Char('-')), QString(60, QLatin1Char('-')),
                                      QString(40, QLatin1Char('-')));
        for (const SummaryRow &row : std::as_const(_summary)) {
            qInfo().noquote() << QStringLiteral("| %1 | %2 | %3 |")
                                     .arg(row.scenario, -58)
                                     .arg(row.outcome, -58)
                                     .arg(row.detail.left(110));
        }
    }

    // ==================== Attack scenarios ====================

    // 1a. LockBit 3.0 style: encrypt in place and append a random 9-char extension.
    //     Clients that detect the move report a RENAME (old -> new).
    void attackRenameRandomExtension_renameItems()
    {
        Sandbox box;
        QVERIFY(box.isValid());
        Harness harness(box.root());
        const QString ext = QStringLiteral("HLJkNskOq");

        QVector<SyncFileItem> items;
        const QStringList victims = box.victims();
        for (const QString &victim : victims) {
            const QString target = victim + QLatin1Char('.') + ext;
            QVERIFY(box.encryptWhole(victim));
            QVERIFY(box.rename(victim, target));
            items.append(renamedItem(victim, target));
        }

        const int index = harness.feed(items);
        recordAttack(QStringLiteral("1a rename + random ext .%1 (RENAME items)").arg(ext), index, items.size(), 1, harness);
        QVERIFY2(index >= 0, "LockBit-style rename with random extension was not detected");
        QVERIFY2(index <= 2, qPrintable(QStringLiteral("expected trigger by the 3rd file, got %1").arg(index + 1)));
    }

    // 1b. Same attack, but the discovery sees NEW (encrypted copy) + REMOVE (original).
    void attackRenameRandomExtension_newAndRemoveItems()
    {
        Sandbox box;
        QVERIFY(box.isValid());
        Harness harness(box.root());
        const QString ext = randomExtension(9);

        QVector<SyncFileItem> items;
        const QStringList victims = box.victims();
        for (const QString &victim : victims) {
            const QString target = victim + QLatin1Char('.') + ext;
            QVERIFY(box.encryptToNewName(victim, target));
            // Discovery lists the directory alphabetically: "a.docx" (gone) sorts before "a.docx.XYZ" (new)
            items.append(removedItem(victim));
            items.append(newItem(target));
        }

        const int index = harness.feed(items);
        recordAttack(QStringLiteral("1b rename + random ext .%1 (REMOVE+NEW items)").arg(ext), index, items.size(), 2, harness);
        QVERIFY2(index >= 0, "LockBit-style rename (NEW+REMOVE) was not detected");
        QVERIFY2(index <= 5, qPrintable(QStringLiteral("expected trigger by the 3rd file, got item %1").arg(index + 1)));
    }

    // 1c. Same, NEW listed before REMOVE (no corroboration from a prior delete)
    void attackRenameRandomExtension_newBeforeRemove()
    {
        Sandbox box;
        QVERIFY(box.isValid());
        Harness harness(box.root());
        const QString ext = randomExtension(7).toLower() + QStringLiteral("7"); // BlackCat-like [a-z0-9]{7+}

        QVector<SyncFileItem> items;
        const QStringList victims = box.victims();
        for (const QString &victim : victims) {
            const QString target = victim + QLatin1Char('.') + ext;
            QVERIFY(box.encryptToNewName(victim, target));
            items.append(newItem(target));
            items.append(removedItem(victim));
        }

        const int index = harness.feed(items);
        recordAttack(QStringLiteral("1c rename + random ext .%1 (NEW+REMOVE items)").arg(ext), index, items.size(), 2, harness);
        QVERIFY2(index >= 0, "BlackCat-style rename (NEW then REMOVE) was not detected");
        QVERIFY2(index <= 5, qPrintable(QStringLiteral("expected trigger by the 3rd file, got item %1").arg(index + 1)));
    }

    // 2. In-place full encryption, names unchanged (Medusa/Clop style, with a trailer marker)
    void attackInPlaceFull()
    {
        Sandbox box;
        QVERIFY(box.isValid());
        Harness harness(box.root());

        const QStringList victims = box.victims();
        for (const QString &victim : victims) {
            QVERIFY(box.encryptWhole(victim, QByteArray("Clop^_-")));
        }
        const QVector<SyncFileItem> items = modifiedItems(victims);

        const int index = harness.feed(items);
        recordAttack(QStringLiteral("2 in-place full encryption, same names (SYNC)"), index, items.size(), 1, harness);
        QVERIFY2(index >= 0, "In-place full encryption was not detected");
        QVERIFY2(index == 0, qPrintable(QStringLiteral("expected trigger on the 1st file, got %1").arg(index + 1)));
    }

    // 2b. The encrypted content is written as base64, names unchanged
    void attackBase64()
    {
        Sandbox box;
        QVERIFY(box.isValid());
        Harness harness(box.root());

        QStringList texts = box.withSuffix({QStringLiteral("txt"), QStringLiteral("md"), QStringLiteral("csv")});
        texts.removeAll(QStringLiteral("_canary.txt"));
        QVERIFY(texts.size() >= 5);
        for (const QString &victim : std::as_const(texts)) {
            QVERIFY(box.write(victim, randomBytes(20 * KB).toBase64()));
        }
        const QVector<SyncFileItem> items = modifiedItems(texts);

        const int index = harness.feed(items);
        recordAttack(QStringLiteral("2b base64 content in text files, same names (SYNC)"), index, items.size(), 1, harness);
        QCOMPARE(index, 4);

        const QString document = box.withSuffix({QStringLiteral("docx")}).constFirst();
        QVERIFY(box.write(document, randomBytes(20 * KB).toBase64()));
        Harness second(box.root());
        const int documentIndex = second.feed({modifiedItem(document)});
        recordAttack(QStringLiteral("2b base64 content in a .docx, same name (SYNC)"), documentIndex, 1, 1, second);
        QCOMPARE(documentIndex, 0);
    }

    // 3. LockBit 2.0 style: only the first 4 KB of each file are encrypted
    void attackInPlaceHeaderOnly()
    {
        Sandbox box;
        QVERIFY(box.isValid());
        Harness harness(box.root());

        const QStringList victims = box.victims();
        for (const QString &victim : victims) {
            QVERIFY(box.encryptRange(victim, 0, 4 * KB));
        }
        const QVector<SyncFileItem> items = modifiedItems(victims);

        const int index = harness.feed(items);
        recordAttack(QStringLiteral("3 in-place header-only 4 KB (SYNC)"), index, items.size(), 1, harness);
        QVERIFY2(index >= 0, "Header-only encryption was not detected");
        QVERIFY2(index == 0, qPrintable(QStringLiteral("expected trigger on the 1st file, got %1").arg(index + 1)));
    }

    // 4a. Play style: alternating 1 MB chunks, starting at offset 0
    void attackAlternatingChunksFromStart()
    {
        Sandbox box;
        QVERIFY(box.isValid());
        Harness harness(box.root());

        const QStringList victims = box.largeFiles();
        QVERIFY(victims.size() >= 4);
        for (const QString &victim : victims) {
            const qint64 size = box.size(victim);
            for (qint64 offset = 0; offset < size; offset += 2 * MB) {
                QVERIFY(box.encryptRange(victim, offset, MB));
            }
        }
        const QVector<SyncFileItem> items = modifiedItems(victims);

        const int index = harness.feed(items);
        recordAttack(QStringLiteral("4a alternating 1 MB chunks, first chunk encrypted (SYNC)"), index, items.size(), 1, harness);
        QVERIFY2(index >= 0, "Alternating-chunk encryption starting at offset 0 was not detected");
        QVERIFY2(index == 0, qPrintable(QStringLiteral("expected trigger on the 1st file, got %1").arg(index + 1)));
    }

    // 4b. Play/RansomHub/Conti style chunk that spares both the header and the
    //     tail: encrypt [1 MB, 2 MB) only. The FormatSignatureDetector's body
    //     walk sees the missing ZIP local headers, PDF objects and MP4 fragment
    //     headers, the JPEG marker grammar and the MP3 frame chain; a single
    //     mdat or IDAT blob (phone video, PNG) is a documented blind spot.
    void attackAlternatingChunksHeaderAndTailIntact()
    {
        Sandbox box;
        QVERIFY(box.isValid());
        Harness harness(box.root());

        const QStringList victims = box.largeFiles();
        QVERIFY(victims.size() >= 7);
        for (const QString &victim : victims) {
            const qint64 size = box.size(victim);
            // encrypt [1 MB, 2 MB) only; header and the last >1 MB stay intact
            QVERIFY(size > 3 * MB);
            QVERIFY(box.encryptRange(victim, MB, MB));
        }

        // Per-file view before the engine runs: which formats see the chunk
        FormatSignatureDetector detector;
        QStringList seen;
        for (const QString &victim : victims) {
            const auto result = detector.checkFile(box.absolute(victim), victim);
            if (result.verdict == FormatSignatureDetector::Verdict::Mismatch) {
                QVERIFY2(result.bodyCorrupted, qPrintable(victim + ": " + result.reason));
                seen.append(QFileInfo(victim).suffix());
            }
        }
        qInfo().noquote() << "[4b] chunk at 1 MB seen in:" << seen.join(QLatin1Char(' '));
        for (const char *suffix : {"docx", "pdf", "mp3"}) {
            QVERIFY2(seen.contains(QLatin1String(suffix)), suffix);
        }
        QVERIFY2(seen.count(QStringLiteral("mp4")) >= 1, "fragmented mp4 not seen");

        const QVector<SyncFileItem> items = modifiedItems(victims);
        const int index = harness.feed(items);
        recordAttack(QStringLiteral("4b 1 MB chunk at offset 1 MB, header+tail intact (SYNC)"), index, items.size(), 1, harness);
        QVERIFY2(index >= 0, "Chunk encryption sparing header and tail was not detected");
        QVERIFY2(index <= 2, qPrintable(QStringLiteral("expected trigger by the 3rd file, got %1").arg(index + 1)));
    }

    // 5. Tail-only: header intact, tail random, across docx/xlsx/pdf/png. The last
    //    bytes carry the structure these formats are validated by (ZIP EOCD, PDF
    //    %%EOF, PNG IEND), so overwriting the tail clobbers it while the first 4 KB
    //    header stays valid. The tail is sized relative to the file so even the
    //    smallest seeded documents (~20 KB) keep an intact header.
    void attackTailOnly()
    {
        Sandbox box;
        QVERIFY(box.isValid());
        Harness harness(box.root());

        QStringList victims;
        for (const QString &file : box.withSuffix({QStringLiteral("docx"), QStringLiteral("xlsx"),
                                                   QStringLiteral("pdf"), QStringLiteral("png")})) {
            if (!file.startsWith(QLatin1String("Large/")) && box.size(file) > 16 * KB) {
                victims.append(file);
            }
        }
        QVERIFY2(victims.size() >= 3, qPrintable(QString::number(victims.size())));
        for (const QString &victim : victims) {
            const qint64 size = box.size(victim);
            const qint64 length = qMin<qint64>(96 * KB, size - 8 * KB); // keep the first 8 KB intact
            QVERIFY(box.encryptRange(victim, size - length, length));
        }
        const QVector<SyncFileItem> items = modifiedItems(victims);

        const int index = harness.feed(items);
        recordAttack(QStringLiteral("5 tail-only 96 KB, header intact, docx/xlsx/pdf/png (SYNC)"), index, items.size(), 1, harness);
        QVERIFY2(index >= 0, "Tail-only encryption of docx/pdf/png was not detected");
        QVERIFY2(index <= 2, qPrintable(QStringLiteral("expected trigger by the 3rd file, got %1").arg(index + 1)));
    }

    // 5b. Tail-only on formats without a trailer structure (jpg, mp4, txt, csv):
    //     the last 4 KB window must still obey the format (JPEG marker grammar,
    //     the MP4 atom chain reaching the trailing moov, text without NUL bytes).
    void attackTailOnlyOnFormatsWithoutTrailer()
    {
        Sandbox box;
        QVERIFY(box.isValid());
        Harness harness(box.root());

        QStringList victims;
        for (const QString &file : box.withSuffix({QStringLiteral("jpg"), QStringLiteral("mp4"),
                                                   QStringLiteral("txt"), QStringLiteral("csv")})) {
            if (!file.startsWith(QLatin1String("Large/")) && file != QLatin1String("_canary.txt") && box.size(file) > 16 * KB) {
                victims.append(file);
            }
        }
        QVERIFY(victims.size() >= 5);
        for (const QString &victim : victims) {
            const qint64 size = box.size(victim);
            const qint64 length = qMin<qint64>(96 * KB, size - 8 * KB);
            QVERIFY(box.encryptRange(victim, size - length, length));
        }

        // Every format is covered per file; ciphertext that happens to start
        // with an FFD9 passes a JPEG as a motion photo (~0.5 %), so one miss
        // in the batch is tolerated.
        FormatSignatureDetector detector;
        int missed = 0;
        for (const QString &victim : victims) {
            const auto result = detector.checkFile(box.absolute(victim), victim);
            if (result.verdict != FormatSignatureDetector::Verdict::Mismatch) {
                qInfo().noquote() << "[5b] not seen:" << victim << result.reason;
                ++missed;
            } else {
                QVERIFY2(result.bodyCorrupted, qPrintable(victim + ": " + result.reason));
            }
        }
        QVERIFY2(missed <= 1, qPrintable(QStringLiteral("%1 of %2 tail-damaged files not seen").arg(missed).arg(victims.size())));

        const QVector<SyncFileItem> items = modifiedItems(victims);
        const int index = harness.feed(items);
        recordAttack(QStringLiteral("5b tail-only on jpg/mp4/txt/csv, header intact (SYNC)"), index, items.size(), 1, harness);
        QVERIFY2(index >= 0, "Tail-only encryption of jpg/mp4/txt/csv was not detected");
        QVERIFY2(index <= 2, qPrintable(QStringLiteral("expected trigger by the 3rd file, got %1").arg(index + 1)));
    }

    // 6. Encrypt to a new file with a fixed known extension and delete the original
    void attackDeleteAndRecreateLocked()
    {
        Sandbox box;
        QVERIFY(box.isValid());
        Harness harness(box.root());

        QVector<SyncFileItem> items;
        const QStringList victims = box.victims();
        for (const QString &victim : victims) {
            const QString target = victim + QStringLiteral(".locked");
            QVERIFY(box.encryptToNewName(victim, target));
            items.append(removedItem(victim));
            items.append(newItem(target));
        }

        const int index = harness.feed(items);
        recordAttack(QStringLiteral("6 delete + recreate as .locked (REMOVE+NEW items)"), index, items.size(), 2, harness);
        QVERIFY2(index >= 0, ".locked recreate was not detected");
        QVERIFY2(index <= 1, qPrintable(QStringLiteral("expected trigger on the 1st file, got item %1").arg(index + 1)));
    }

    // 7a. LockBit 3.0 ransom note after two renamed files
    void attackRansomNoteLockBit()
    {
        Sandbox box;
        QVERIFY(box.isValid());
        Harness harness(box.root());
        const QString ext = QStringLiteral("HLJkNskOq");

        QVector<SyncFileItem> items;
        const QStringList victims = box.victims().mid(0, 2);
        for (const QString &victim : victims) {
            const QString target = victim + QLatin1Char('.') + ext;
            QVERIFY(box.encryptWhole(victim));
            QVERIFY(box.rename(victim, target));
            items.append(renamedItem(victim, target));
        }
        const QString note = QStringLiteral("Documents/%1.README.txt").arg(ext);
        QVERIFY(box.write(note, textDocument(2 * KB, QStringLiteral("Your files are encrypted"))));
        items.append(newItem(note));

        const int index = harness.feed(items);
        recordAttack(QStringLiteral("7a ransom note %1.README.txt after 2 renames").arg(ext), index, items.size(), 1, harness);
        QVERIFY2(index >= 0, "LockBit ransom note was not detected");
        QVERIFY2(index == 2, qPrintable(QStringLiteral("expected trigger on the note (item 3), got %1").arg(index + 1)));
    }

    // 7b. BlackCat/ALPHV ransom note after two files encrypted to a new name
    void attackRansomNoteBlackCat()
    {
        Sandbox box;
        QVERIFY(box.isValid());
        Harness harness(box.root());
        const QString ext = QStringLiteral("abc1234");

        QVector<SyncFileItem> items;
        const QStringList victims = box.victims().mid(0, 2);
        for (const QString &victim : victims) {
            const QString target = victim + QLatin1Char('.') + ext;
            QVERIFY(box.encryptToNewName(victim, target));
            items.append(newItem(target));
            items.append(removedItem(victim));
        }
        const QString note = QStringLiteral("Documents/RECOVER-%1-FILES.txt").arg(ext);
        QVERIFY(box.write(note, textDocument(2 * KB, QStringLiteral("Recover your files"))));
        items.append(newItem(note));

        const int index = harness.feed(items);
        recordAttack(QStringLiteral("7b ransom note RECOVER-%1-FILES.txt after 2 files").arg(ext), index, items.size(), 2, harness);
        QVERIFY2(index >= 0, "BlackCat ransom note was not detected");
        QVERIFY2(index <= 4, qPrintable(QStringLiteral("expected trigger by the note (item 5), got %1").arg(index + 1)));
    }

    // 8. The canary file is overwritten
    void attackCanaryModified()
    {
        Sandbox box;
        QVERIFY(box.isValid());
        Harness harness(box.root());

        QVERIFY(box.encryptWhole(QStringLiteral("_canary.txt")));
        const QVector<SyncFileItem> items = {modifiedItem(QStringLiteral("_canary.txt"))};

        const int index = harness.feed(items);
        recordAttack(QStringLiteral("8 canary _canary.txt overwritten (SYNC)"), index, items.size(), 1, harness);
        QCOMPARE(index, 0);
    }

    // 9. Mass deletion of 15 files
    void attackMassDeletion()
    {
        Sandbox box;
        QVERIFY(box.isValid());
        Harness harness(box.root());

        QVector<SyncFileItem> items;
        const QStringList victims = box.victims().mid(0, 15);
        QCOMPARE(victims.size(), 15);
        for (const QString &victim : victims) {
            QVERIFY(box.remove(victim));
            items.append(removedItem(victim));
        }

        const int index = harness.feed(items);
        recordAttack(QStringLiteral("9 mass deletion of 15 files (REMOVE)"), index, items.size(), 1, harness);
        QVERIFY2(index >= 0, "Mass deletion was not detected");
        QVERIFY2(index <= 9, qPrintable(QStringLiteral("expected trigger by the 10th delete, got %1").arg(index + 1)));
    }

    // ==================== Benign scenarios ====================

    // a. Import of 25 new photos
    void benignPhotoImport()
    {
        Sandbox box;
        QVERIFY(box.isValid());
        Harness harness(box.root());

        QVector<SyncFileItem> items;
        for (int i = 1; i <= 25; ++i) {
            const QString path = QStringLiteral("Photos/2026-10 Import/DSC_%1.jpg").arg(i, 4, 10, QLatin1Char('0'));
            QVERIFY(box.write(path, jpegImage(sizeBetween(100 * KB, 300 * KB))));
            items.append(newItem(path));
        }

        const int index = harness.feed(items);
        recordBenign(QStringLiteral("a import of 25 new jpg photos (NEW)"), index, items.size(), harness);
        QVERIFY2(index < 0, qPrintable(QStringLiteral("false positive: ") + harness.pauseReason));
    }

    // b. New zip archive and 3 new pdfs
    void benignNewArchiveAndPdfs()
    {
        Sandbox box;
        QVERIFY(box.isValid());
        Harness harness(box.root());

        QVector<SyncFileItem> items;
        QVERIFY(box.write(QStringLiteral("Documents/2025-backup.zip"), officeDocument(sizeBetween(200 * KB, 300 * KB))));
        items.append(newItem(QStringLiteral("Documents/2025-backup.zip")));
        for (int i = 1; i <= 3; ++i) {
            const QString path = QStringLiteral("Documents/scan-%1.pdf").arg(i);
            QVERIFY(box.write(path, pdfDocument(sizeBetween(50 * KB, 300 * KB))));
            items.append(newItem(path));
        }

        const int index = harness.feed(items);
        recordBenign(QStringLiteral("b new zip archive + 3 new pdfs (NEW)"), index, items.size(), harness);
        QVERIFY2(index < 0, qPrintable(QStringLiteral("false positive: ") + harness.pauseReason));
    }

    // c. Editing 10 text files
    void benignTextEdits()
    {
        Sandbox box;
        QVERIFY(box.isValid());
        Harness harness(box.root());

        QVector<SyncFileItem> items;
        QStringList texts = box.withSuffix({QStringLiteral("txt"), QStringLiteral("md"), QStringLiteral("csv")});
        texts.removeAll(QStringLiteral("_canary.txt"));
        for (int i = 1; texts.size() < 10; ++i) {
            const QString path = QStringLiteral("Notes/draft-%1.txt").arg(i);
            QVERIFY(box.write(path, textDocument(sizeBetween(20 * KB, 40 * KB), QStringLiteral("Draft"))));
            texts.append(path);
        }
        for (const QString &path : std::as_const(texts)) {
            const QByteArray edited = (path.endsWith(QLatin1String(".csv")) ? csvDocument(sizeBetween(20 * KB, 60 * KB))
                                                                            : textDocument(sizeBetween(20 * KB, 60 * KB), QStringLiteral("Edited")))
                + "\nEdited on 2026-10-15 - added a paragraph with some \xC3\xBC" "ml\xC3\xA4" "uts.\n";
            QVERIFY(box.write(path, edited));
            items.append(modifiedItem(path));
        }
        QCOMPARE(items.size(), 10);

        const int index = harness.feed(items);
        recordBenign(QStringLiteral("c editing 10 text files (SYNC)"), index, items.size(), harness);
        QVERIFY2(index < 0, qPrintable(QStringLiteral("false positive: ") + harness.pauseReason));
    }

    // d. KeePass saves the database: signature kept, encrypted payload entirely new
    void benignKeepassSave()
    {
        Sandbox box;
        QVERIFY(box.isValid());
        Harness harness(box.root());

        QVERIFY(box.write(QStringLiteral("Vault/passwords.kdbx"), keepassDatabase(sizeBetween(20 * KB, 80 * KB))));
        const QVector<SyncFileItem> items = {modifiedItem(QStringLiteral("Vault/passwords.kdbx"))};

        const int index = harness.feed(items);
        recordBenign(QStringLiteral("d saving .kdbx with new random payload (SYNC)"), index, items.size(), harness);
        QVERIFY2(index < 0, qPrintable(QStringLiteral("false positive: ") + harness.pauseReason));
    }

    // d2. Info only: a .kdbx rewritten without its KeePass signature (pure random bytes)
    void probeKeepassWithoutSignature()
    {
        Sandbox box;
        QVERIFY(box.isValid());
        Harness harness(box.root());

        QVERIFY(box.encryptWhole(QStringLiteral("Vault/passwords.kdbx")));
        const QVector<SyncFileItem> items = {modifiedItem(QStringLiteral("Vault/passwords.kdbx"))};

        const int index = harness.feed(items);
        recordBenign(QStringLiteral("d2 (probe) .kdbx rewritten as pure random bytes, no signature"), index, items.size(), harness, true);
        // Not asserted: the KeePass signature is part of the format table on purpose.
    }

    // e. Deleting 5 files
    void benignDeleteFive()
    {
        Sandbox box;
        QVERIFY(box.isValid());
        Harness harness(box.root());

        QVector<SyncFileItem> items;
        const QStringList victims = box.victims().mid(0, 5);
        for (const QString &victim : victims) {
            QVERIFY(box.remove(victim));
            items.append(removedItem(victim));
        }

        const int index = harness.feed(items);
        recordBenign(QStringLiteral("e deleting 5 files (REMOVE)"), index, items.size(), harness);
        QVERIFY2(index < 0, qPrintable(QStringLiteral("false positive: ") + harness.pauseReason));
    }

    // f. Legitimate renames and a Nextcloud conflict copy
    void benignRenamesAndConflictCopy()
    {
        Sandbox box;
        QVERIFY(box.isValid());
        Harness harness(box.root());

        const QVector<QPair<QString, QString>> renames = {
            {QStringLiteral("Notes/todo.txt"), QStringLiteral("Notes/todo.md")},
            {QStringLiteral("Photos/IMG_0001.jpg"), QStringLiteral("Photos/IMG_0001.jpeg")},
            {QStringLiteral("Documents/report-q1.docx"), QStringLiteral("Documents/report-q1-final.docx")},
            {QStringLiteral("Finance/expenses.csv"), QStringLiteral("Finance/expenses.csv.bak")},
            {QStringLiteral("Media/demo.mp4"), QStringLiteral("Media/demo-2026.mp4")},
        };
        QVector<SyncFileItem> items;
        for (const auto &pair : renames) {
            QVERIFY(box.rename(pair.first, pair.second));
            items.append(renamedItem(pair.first, pair.second));
        }
        const QString conflict = QStringLiteral("Documents/Report (conflicted copy 2026-10-15 120000).docx");
        QVERIFY(box.write(conflict, officeDocument(sizeBetween(40 * KB, 200 * KB))));
        items.append(newItem(conflict));

        const int index = harness.feed(items);
        recordBenign(QStringLiteral("f 5 legitimate renames + conflict copy (RENAME/NEW)"), index, items.size(), harness);
        QVERIFY2(index < 0, qPrintable(QStringLiteral("false positive: ") + harness.pauseReason));
    }

    // g. New README.txt and notes.txt
    void benignReadmeAndNotes()
    {
        Sandbox box;
        QVERIFY(box.isValid());
        Harness harness(box.root());

        QVector<SyncFileItem> items;
        for (const QString &path : {QStringLiteral("README.txt"), QStringLiteral("Notes/notes.txt")}) {
            QVERIFY(box.write(path, textDocument(sizeBetween(4 * KB, 20 * KB), QStringLiteral("Project notes"))));
            items.append(newItem(path));
        }

        const int index = harness.feed(items);
        recordBenign(QStringLiteral("g new README.txt and notes.txt (NEW)"), index, items.size(), harness);
        QVERIFY2(index < 0, qPrintable(QStringLiteral("false positive: ") + harness.pauseReason));
    }

    // h. Overwriting 3 pdfs with other valid pdfs
    void benignPdfOverwrite()
    {
        Sandbox box;
        QVERIFY(box.isValid());
        Harness harness(box.root());

        QVector<SyncFileItem> items;
        const QStringList pdfs = box.withSuffix({QStringLiteral("pdf")}).mid(0, 3);
        QCOMPARE(pdfs.size(), 3);
        for (const QString &path : pdfs) {
            QVERIFY(box.write(path, pdfDocument(sizeBetween(50 * KB, 300 * KB))));
            items.append(modifiedItem(path));
        }

        const int index = harness.feed(items);
        recordBenign(QStringLiteral("h overwriting 3 pdfs with other valid pdfs (SYNC)"), index, items.size(), harness);
        QVERIFY2(index < 0, qPrintable(QStringLiteral("false positive: ") + harness.pauseReason));
    }

    // i. rm -rf node_modules: 12 deletions under a whitelisted directory.
    //    The MassDeleteDetector ignores them, but KillSwitchManager::evaluateThreatLevel()
    //    counts raw DELETE events and trips at the configured threshold regardless of the
    //    whitelist. This is a documented product decision; the outcome is recorded, not asserted.
    void benignNodeModulesDeletion()
    {
        Sandbox box;
        QVERIFY(box.isValid());
        Harness harness(box.root());

        QVector<SyncFileItem> items;
        for (int i = 1; i <= 12; ++i) {
            const QString path = QStringLiteral("webapp/node_modules/pkg-%1/index.js").arg(i);
            QVERIFY(box.write(path, textDocument(sizeBetween(2 * KB, 8 * KB), QStringLiteral("module"))));
        }
        for (int i = 1; i <= 12; ++i) {
            const QString path = QStringLiteral("webapp/node_modules/pkg-%1/index.js").arg(i);
            QVERIFY(box.remove(path));
            items.append(removedItem(path));
        }

        const int index = harness.feed(items);
        recordBenign(QStringLiteral("i rm -rf node_modules, 12 deletions (REMOVE)"), index, items.size(), harness, true);
        qInfo().noquote() << "[note] node_modules deletion:"
                          << (index < 0 ? QStringLiteral("not triggered")
                                        : QStringLiteral("triggered at item %1 by the manager's raw DELETE count").arg(index + 1))
                          << "- product decision, see KillSwitchManager::evaluateThreatLevel()";
    }
};

QTEST_GUILESS_MAIN(TestKillSwitchScenarios)
#include "testkillswitchscenarios.moc"
