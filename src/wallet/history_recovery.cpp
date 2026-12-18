// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/history_recovery.h>

#include <util/thread.h>

#include <cassert>
#include <exception>
#include <utility>

namespace wallet {

namespace {
void ApplyProgressToState(const interfaces::HistoryRecoveryProgress& progress, interfaces::HistoryRecoveryState& state)
{
    state.phase = progress.phase;
    state.current = progress.current;
    state.total = progress.total;
    state.scanned_blocks = progress.scanned_blocks;
    state.total_blocks = progress.total_blocks;
    state.matched_blocks = progress.matched_blocks;
    state.downloaded_blocks = progress.downloaded_blocks;
    state.rescanned_blocks = progress.rescanned_blocks;
    state.needs_unlock = progress.needs_unlock;
}

bool IsActiveWorkPhase(interfaces::HistoryRecoveryPhase phase)
{
    using Phase = interfaces::HistoryRecoveryPhase;
    switch (phase) {
    case Phase::Checking:
    case Phase::Scanning:
    case Phase::Downloading:
    case Phase::Rescanning:
        return true;
    case Phase::WaitingForNode:
    case Phase::WaitingForFilters:
    case Phase::WaitingForWallet:
    case Phase::Complete:
    case Phase::Disabled:
    case Phase::Failed:
    case Phase::Cancelled:
        return false;
    }
    return false;
}
} // namespace

HistoryRecoveryController::HistoryRecoveryController(RecoverFn recover_fn, AbortFn abort_fn)
    : m_recover_fn(std::move(recover_fn)),
      m_abort_fn(std::move(abort_fn))
{
}

HistoryRecoveryController::~HistoryRecoveryController()
{
    Stop();
}

interfaces::HistoryRecoveryState HistoryRecoveryController::GetState() const
{
    LOCK(m_mutex);
    return m_state;
}

void HistoryRecoveryController::SetRetryIntervalForTesting(std::chrono::milliseconds interval)
{
    LOCK(m_mutex);
    m_retry_interval = interval;
}

void HistoryRecoveryController::Start()
{
    LOCK(m_lifecycle_mutex);
    LaunchLocked(/*is_retry=*/false);
}

void HistoryRecoveryController::Retry()
{
    {
        LOCK(m_mutex);
        if (m_stopping) return;
        if (m_worker_running) {
            if (!m_in_scan) {
                m_cancelled = false;
                m_wakeup_requested = true;
                m_retry_requested = true;
                m_state.error.clear();
                m_cv.notify_all();
            }
            return;
        }
    }
    LOCK(m_lifecycle_mutex);
    LaunchLocked(/*is_retry=*/true);
}

void HistoryRecoveryController::LaunchLocked(bool is_retry)
{
    {
        LOCK(m_mutex);
        if (m_stopping) return;
        if (!is_retry && m_state.started) return;
        if (m_worker_running) {
            if (is_retry && !m_in_scan) {
                m_cancelled = false;
                m_wakeup_requested = true;
                m_retry_requested = true;
                m_state.error.clear();
                m_cv.notify_all();
            }
            return;
        }
    }

    if (m_worker.joinable()) {
        assert(m_worker.get_id() != std::this_thread::get_id());
        m_worker.join();
    }

    {
        LOCK(m_mutex);
        if (m_stopping) return;
        m_cancelled = false;
        m_wakeup_requested = false;
        m_retry_requested = false;
        m_worker_running = true;
        m_in_scan = true;
        m_state = interfaces::HistoryRecoveryState{};
        m_state.phase = interfaces::HistoryRecoveryPhase::Checking;
        m_state.started = true;
        m_state.active = true;
        m_state.incomplete = true;
    }

    m_worker = std::thread(&util::TraceThread, "wrecovery", [this] { RunLoop(); });
}

void HistoryRecoveryController::Cancel()
{
    interfaces::HistoryRecoveryState snapshot;
    bool should_abort{false};
    bool should_emit{false};
    {
        LOCK(m_mutex);
        if (m_stopping || !m_state.incomplete) return;
        m_cancelled = true;
        m_retry_requested = false;
        should_abort = m_in_scan;
        interfaces::HistoryRecoveryState next = m_state;
        next.phase = interfaces::HistoryRecoveryPhase::Cancelled;
        next.active = m_in_scan;
        next.error.clear();
        if (next != m_state) {
            m_state = next;
            snapshot = m_state;
            should_emit = true;
        }
    }
    if (should_abort && m_abort_fn) {
        m_abort_fn();
    }
    m_cv.notify_all();
    if (should_emit) {
        EmitState(snapshot);
    }
}

void HistoryRecoveryController::Stop()
{
    LOCK(m_lifecycle_mutex);
    {
        LOCK(m_mutex);
        m_stopping = true;
        m_cancelled = true;
        m_retry_requested = false;
    }
    if (m_abort_fn) {
        m_abort_fn();
    }
    m_cv.notify_all();
    if (m_worker.joinable()) {
        assert(m_worker.get_id() != std::this_thread::get_id());
        m_worker.join();
    }
    {
        LOCK(m_mutex);
        m_worker_running = false;
        m_in_scan = false;
        m_state.active = false;
    }
}

void HistoryRecoveryController::NotifyBlockTip()
{
    bool should_notify{false};
    {
        LOCK(m_mutex);
        if (m_worker_running && !m_in_scan && !m_stopping && !m_cancelled &&
            (m_state.phase == interfaces::HistoryRecoveryPhase::WaitingForNode ||
             m_state.phase == interfaces::HistoryRecoveryPhase::WaitingForFilters)) {
            m_wakeup_requested = true;
            should_notify = true;
        }
    }
    if (should_notify) {
        m_cv.notify_all();
    }
}

void HistoryRecoveryController::NotifyWalletUnlocked()
{
    bool should_notify{false};
    {
        LOCK(m_mutex);
        if (m_worker_running && !m_in_scan && !m_stopping && !m_cancelled &&
            m_state.needs_unlock) {
            m_wakeup_requested = true;
            should_notify = true;
        }
    }
    if (should_notify) {
        m_cv.notify_all();
    }
}

void HistoryRecoveryController::EmitState(const interfaces::HistoryRecoveryState& state)
{
    NotifyStateChanged(state);
}

void HistoryRecoveryController::RunLoop()
{
    using Outcome = interfaces::HistoryRecoveryOutcome;
    using Phase = interfaces::HistoryRecoveryPhase;

    bool is_retry_attempt{false};
    bool emit_initial{true};

    while (true) {
        interfaces::HistoryRecoveryState pre_snapshot;
        bool emit_pre{false};
        bool stop_now{false};
        bool cancel_exit{false};
        {
            LOCK(m_mutex);
            if (m_stopping) {
                m_in_scan = false;
                m_worker_running = false;
                m_state.active = false;
                stop_now = true;
            } else if (m_cancelled) {
                m_in_scan = false;
                interfaces::HistoryRecoveryState next = m_state;
                next.phase = Phase::Cancelled;
                next.active = false;
                next.incomplete = true;
                next.error.clear();
                if (next != m_state) {
                    m_state = next;
                    pre_snapshot = m_state;
                    emit_pre = true;
                }
                cancel_exit = true;
            } else {
                m_in_scan = true;
                if (emit_initial) {
                    pre_snapshot = m_state;
                    emit_pre = true;
                    emit_initial = false;
                }
            }
        }
        if (stop_now) return;
        if (emit_pre) {
            EmitState(pre_snapshot);
        }
        if (cancel_exit) {
            LOCK(m_mutex);
            if (m_retry_requested && !m_stopping) {
                m_retry_requested = false;
                m_cancelled = false;
                m_wakeup_requested = false;
                m_in_scan = true;
                m_state = interfaces::HistoryRecoveryState{};
                m_state.phase = Phase::Checking;
                m_state.started = true;
                m_state.active = true;
                m_state.incomplete = true;
                is_retry_attempt = false;
                emit_initial = true;
                continue;
            }
            m_worker_running = false;
            return;
        }

        interfaces::HistoryRecoveryProgress last_progress;
        bool has_progress{false};
        interfaces::HistoryRecoveryResult result;
        try {
            result = m_recover_fn([this, is_retry_attempt, &last_progress, &has_progress](const interfaces::HistoryRecoveryProgress& progress) {
                last_progress = progress;
                has_progress = true;
                // Avoid flickering back to Checking on periodic waiting retries.
                if (is_retry_attempt && progress.phase == Phase::Checking) return;

                interfaces::HistoryRecoveryState snapshot;
                bool should_emit{false};
                {
                    LOCK(m_mutex);
                    if (m_stopping || m_cancelled) return;
                    interfaces::HistoryRecoveryState next = m_state;
                    ApplyProgressToState(progress, next);
                    next.started = true;
                    next.active = IsActiveWorkPhase(progress.phase);
                    next.incomplete = (progress.phase != Phase::Disabled && progress.phase != Phase::Complete);
                    if (next != m_state) {
                        m_state = next;
                        snapshot = m_state;
                        should_emit = true;
                    }
                }
                if (should_emit) {
                    EmitState(snapshot);
                }
            });
        } catch (const std::exception& e) {
            result = interfaces::HistoryRecoveryResult{Outcome::Failed, e.what()};
        } catch (...) {
            result = interfaces::HistoryRecoveryResult{Outcome::Failed, "Wallet history recovery failed."};
        }

        interfaces::HistoryRecoveryState snapshot;
        bool should_emit{false};
        bool should_wait{false};
        bool wait_indefinitely{false};
        std::chrono::milliseconds retry_interval{2000};
        {
            LOCK(m_mutex);
            m_in_scan = false;
            if (m_stopping) {
                m_worker_running = false;
                m_state.active = false;
                return;
            }

            interfaces::HistoryRecoveryState next = m_state;
            if (has_progress) {
                ApplyProgressToState(last_progress, next);
            }
            next.started = true;
            next.active = false;

            if (m_cancelled || result.outcome == Outcome::Cancelled) {
                next.phase = Phase::Cancelled;
                next.incomplete = true;
                next.error.clear();
            } else {
                switch (result.outcome) {
                case Outcome::Complete:
                    next.phase = Phase::Complete;
                    next.current = 1;
                    next.total = 1;
                    next.needs_unlock = false;
                    next.incomplete = false;
                    next.error.clear();
                    break;
                case Outcome::Disabled:
                    next.phase = Phase::Disabled;
                    next.needs_unlock = false;
                    next.incomplete = false;
                    next.error.clear();
                    break;
                case Outcome::Retry:
                    next.incomplete = true;
                    next.error.clear();
                    should_wait = true;
                    wait_indefinitely = next.needs_unlock;
                    retry_interval = m_retry_interval;
                    break;
                case Outcome::Failed:
                    next.phase = Phase::Failed;
                    next.incomplete = true;
                    next.error = result.error;
                    break;
                case Outcome::Cancelled:
                    break;
                }
            }

            if (next != m_state) {
                m_state = next;
                snapshot = m_state;
                should_emit = true;
            }
        }

        if (should_emit) {
            EmitState(snapshot);
        }

        if (!should_wait) {
            LOCK(m_mutex);
            if (m_retry_requested && !m_stopping) {
                m_retry_requested = false;
                m_cancelled = false;
                m_wakeup_requested = false;
                m_in_scan = true;
                m_state = interfaces::HistoryRecoveryState{};
                m_state.phase = Phase::Checking;
                m_state.started = true;
                m_state.active = true;
                m_state.incomplete = true;
                is_retry_attempt = false;
                emit_initial = true;
                continue;
            }
            m_worker_running = false;
            return;
        }

        is_retry_attempt = true;
        {
            WAIT_LOCK(m_mutex, lock);
            if (!m_stopping && !m_cancelled && !m_wakeup_requested) {
                if (wait_indefinitely) {
                    while (!m_stopping && !m_cancelled && !m_wakeup_requested) {
                        m_cv.wait(lock);
                    }
                } else {
                    m_cv.wait_for(lock, retry_interval);
                }
            }
            m_wakeup_requested = false;
            m_retry_requested = false;
        }
    }
}

} // namespace wallet
