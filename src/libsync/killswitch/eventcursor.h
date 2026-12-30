/*
 * Nextcloud Sentinel Edition - Kill Switch Event Cursor
 *
 * SPDX-FileCopyrightText: 2026 Nextcloud Sentinel Project
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#pragma once

#include "killswitchmanager.h"

#include <QVector>

namespace OCC {

/**
 * @brief Tells a detector which recent events it has not counted yet
 *
 * The manager hands every detector the whole event window for every item. A
 * detector that recounts it each time makes a burst quadratic, which Audit
 * mode really runs into because nothing stops the analysis there.
 *
 * The window only grows at the end, except when old events expire or after a
 * reset. The event ids tell the two apart: a detector adds the new events to
 * its running totals, and starts over when the beginning of the window moved.
 * Events without an id (built by hand in tests) are always recounted.
 */
class EventCursor
{
public:
    /**
     * @brief Move to the end of the window
     * @return Index of the first event to count. 0 means that the totals must
     *         be cleared first, because the window is not the one seen before.
     */
    int advance(const QVector<KillSwitchManager::Event> &events)
    {
        if (events.isEmpty()) {
            reset();
            return 0;
        }

        const quint64 first = events.constFirst().id;
        const quint64 last = events.constLast().id;
        // Ids only grow, so this also rules out a hole in the middle
        const bool complete = first != 0 && last >= first && last - first + 1 == static_cast<quint64>(events.size());
        if (!complete) {
            reset();
            return 0;
        }

        const int next = (first == m_first && last >= m_last) ? static_cast<int>(m_last - first + 1) : 0;
        m_first = first;
        m_last = last;
        return next;
    }

    /// Count everything again next time (the rules or the totals changed)
    void reset()
    {
        m_first = 0;
        m_last = 0;
    }

private:
    quint64 m_first = 0; ///< Id of the first event of the window, 0 when nothing was counted
    quint64 m_last = 0; ///< Id of the last event counted
};

} // namespace OCC
