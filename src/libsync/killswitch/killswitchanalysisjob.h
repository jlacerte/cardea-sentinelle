/*
 * Nextcloud Sentinel Edition - Kill Switch Analysis Job
 *
 * SPDX-FileCopyrightText: 2026 Nextcloud Sentinel Project
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#pragma once

#include "canaryfiles.h"
#include "killswitchmanager.h"
#include "syncfileitem.h"

#include <QFutureWatcher>
#include <QPointer>

#include <atomic>
#include <memory>

namespace OCC {

/**
 * @brief Analyzes the items of one sync run without freezing the interface
 *
 * Several detectors open every new or modified file, which takes minutes for
 * a large first upload. The job alternates between two steps:
 * - a worker thread reads the next files (ThreatDetector::readContent());
 * - the thread of the job hands these items to KillSwitchManager::analyzeItem(),
 *   in order, and returns to the event loop regularly.
 *
 * All decisions, and therefore all signals of the manager, stay in the thread
 * of the job. Only a small batch is read ahead, so an attack at the start of a
 * large run is still stopped after a few files.
 */
class OWNCLOUDSYNC_EXPORT KillSwitchAnalysisJob : public QObject
{
    Q_OBJECT

public:
    KillSwitchAnalysisJob(KillSwitchManager *manager, const SyncFileItemVector &items, const QString &localPath, QObject *parent = nullptr);
    ~KillSwitchAnalysisJob() override;

    /**
     * @brief Check the trap files of the folder before anything else
     * @param rootWasComplete see CanaryFiles::check()
     * @param forgive Replace damaged canaries without an alarm: the user has
     *        just reset the Kill Switch, and knows about them
     */
    void enableCanaries(bool rootWasComplete, bool forgive);

    void start();

    /// Stop. finished() is not emitted anymore.
    void cancel();

signals:
    /**
     * @brief The trap files were checked, and nothing blocks the sync
     * @param rootComplete see CanaryFiles::Report
     */
    void canariesChecked(bool rootComplete);

    /**
     * @brief Every item was analyzed, or the analysis stopped early
     * @param blocked true if the sync must not go on
     */
    void finished(bool blocked);

private:
    void checkCanaries();
    void canariesRead(const CanaryFiles::Report &report);
    void readNextFiles();
    void analyzeReadItems();
    void finish(bool blocked);
    void endRun();

    QPointer<KillSwitchManager> _manager;
    SyncFileItemVector _items;
    AnalysisContext _context;
    QVector<std::shared_ptr<const ThreatDetector>> _readers;

    QFutureWatcher<QVector<FileContentFindings>> _watcher;
    QVector<FileContentFindings> _findings; ///< For the items from _batchStart on
    QFutureWatcher<CanaryFiles::Report> _canaryWatcher;
    bool _useCanaries = false;
    bool _rootCanariesWereComplete = false;
    bool _forgiveCanaries = false;

    int _batchStart = 0;
    int _next = 0; ///< First item not analyzed yet

    bool _running = false;
    std::shared_ptr<std::atomic_bool> _cancelled; ///< Shared with the worker, which may outlive the job
};

} // namespace OCC
