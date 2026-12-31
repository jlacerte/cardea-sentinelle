/*
 * Nextcloud Sentinel Edition - Kill Switch Analysis Job Implementation
 *
 * SPDX-FileCopyrightText: 2026 Nextcloud Sentinel Project
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "killswitchanalysisjob.h"
#include "threatdetector.h"

#include <QElapsedTimer>
#include <QLoggingCategory>
#include <QtConcurrentRun>

namespace OCC {

Q_LOGGING_CATEGORY(lcKillSwitchAnalysis, "nextcloud.sync.killswitch.analysis", QtInfoMsg)

namespace {
// Files read ahead of the analysis. The time limit keeps the reaction to an
// attack short on a slow disk.
constexpr int maxBatchSize = 500;
constexpr qint64 maxBatchReadMs = 100;

// Longest stretch of analysis before the event loop gets its turn
constexpr qint64 maxAnalysisMs = 20;
}

KillSwitchAnalysisJob::KillSwitchAnalysisJob(KillSwitchManager *manager, const SyncFileItemVector &items, const QString &localPath, QObject *parent)
    : QObject(parent)
    , _manager(manager)
    , _items(items)
    , _cancelled(std::make_shared<std::atomic_bool>(false))
{
    // Items carry sync-relative paths; detectors that read the file need the folder root.
    _context.localRootPath = localPath;
    connect(&_watcher, &QFutureWatcherBase::finished, this, [this] {
        if (!_running) {
            return;
        }
        _findings = _watcher.result();
        _batchStart = _next;
        analyzeReadItems();
    });
    connect(&_canaryWatcher, &QFutureWatcherBase::finished, this, [this] {
        if (_running) {
            canariesRead(_canaryWatcher.result());
        }
    });
}

KillSwitchAnalysisJob::~KillSwitchAnalysisJob()
{
    cancel();
}

void KillSwitchAnalysisJob::enableCanaries(bool rootWasComplete, bool forgive)
{
    _useCanaries = true;
    _rootCanariesWereComplete = rootWasComplete;
    _forgiveCanaries = forgive;
}

void KillSwitchAnalysisJob::start()
{
    Q_ASSERT(!_running && _manager);
    _running = true;
    _manager->beginAnalysisRun();
    _readers = _manager->contentReaders();
    if (_useCanaries) {
        checkCanaries();
    } else {
        readNextFiles();
    }
}

void KillSwitchAnalysisJob::checkCanaries()
{
    // In Protect mode damaged canaries stay as they are until the reset, as
    // evidence. In Audit mode there is no reset, and each run would report the
    // same ones again.
    const bool repair = _forgiveCanaries || _manager->mode() == KillSwitchMode::Audit;
    _canaryWatcher.setFuture(QtConcurrent::run(&CanaryFiles::check, _context.localRootPath, _rootCanariesWereComplete,
        repair ? CanaryFiles::OnDamage::Repair : CanaryFiles::OnDamage::Keep));
}

void KillSwitchAnalysisJob::canariesRead(const CanaryFiles::Report &report)
{
    if (!_manager) {
        finish(true);
        return;
    }
    if (!report.damaged.isEmpty() && !_forgiveCanaries) {
        ThreatInfo threat;
        threat.level = ThreatLevel::Critical;
        threat.detectorName = QStringLiteral("CanaryDetector");
        threat.description = QStringLiteral("Trap file modified or removed: %1. Nobody should touch it, so a program may be "
                                            "damaging your files. If you did it yourself, reset the Kill Switch and "
                                            "the file will be created again.")
                                 .arg(report.damaged.constFirst());
        threat.affectedFiles = report.damaged;
        const bool blocked = _manager->reportThreat(threat);
        if (!_running) {
            return; // The switch tripped, and the sync engine cancelled us
        }
        if (blocked) {
            finish(true);
            return;
        }
    }
    emit canariesChecked(report.rootComplete);
    readNextFiles();
}

void KillSwitchAnalysisJob::cancel()
{
    *_cancelled = true;
    endRun();
}

void KillSwitchAnalysisJob::readNextFiles()
{
    // The worker only gets copies: it may still be busy with a file on a slow
    // disk when the job is gone.
    _watcher.setFuture(QtConcurrent::run([items = _items, first = _next, readers = _readers, context = _context, cancelled = _cancelled] {
        QVector<FileContentFindings> batch;
        QElapsedTimer timer;
        timer.start();
        for (int i = first; i < items.size() && batch.size() < maxBatchSize && !*cancelled; ++i) {
            FileContentFindings findings;
            for (const auto &reader : readers) {
                std::any content = reader->readContent(*items.at(i), context);
                if (content.has_value()) {
                    findings.insert(reader.get(), std::move(content));
                }
            }
            batch.append(findings);
            if (timer.elapsed() >= maxBatchReadMs) {
                break;
            }
        }
        return batch;
    }));
}

void KillSwitchAnalysisJob::analyzeReadItems()
{
    if (!_running) {
        return;
    }

    QElapsedTimer timer;
    timer.start();
    while (_next < _batchStart + _findings.size()) {
        if (!_manager) {
            qCWarning(lcKillSwitchAnalysis) << "The Kill Switch manager is gone, stopping the sync";
            finish(true);
            return;
        }

        AnalysisContext context = _context;
        context.content = &_findings.at(_next - _batchStart);
        const bool blocked = _manager->analyzeItem(*_items.at(_next), context);
        if (!_running) {
            return; // The switch tripped, and the sync engine cancelled us
        }
        if (blocked) {
            finish(true);
            return;
        }
        ++_next;

        if (timer.elapsed() >= maxAnalysisMs) {
            QMetaObject::invokeMethod(this, &KillSwitchAnalysisJob::analyzeReadItems, Qt::QueuedConnection);
            return;
        }
    }

    if (_next < _items.size()) {
        readNextFiles();
    } else {
        finish(false);
    }
}

void KillSwitchAnalysisJob::finish(bool blocked)
{
    endRun();
    emit finished(blocked);
}

void KillSwitchAnalysisJob::endRun()
{
    if (!_running) {
        return;
    }
    _running = false;
    if (_manager) {
        _manager->endAnalysisRun();
    }
}

} // namespace OCC
