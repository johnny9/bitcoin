// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/prunedhistoryrecoverycontroller.h>

#include <QMetaObject>
#include <QPointer>
#include <QThread>

#include <algorithm>
#include <cassert>

namespace {
constexpr int COMPLETION_HIDE_MS{5000};

PrunedHistoryRecoveryController::State MapPhase(interfaces::HistoryRecoveryPhase phase)
{
    using Phase = interfaces::HistoryRecoveryPhase;
    using State = PrunedHistoryRecoveryController::State;
    switch (phase) {
    case Phase::Checking: return State::Checking;
    case Phase::WaitingForNode: return State::WaitingForNode;
    case Phase::WaitingForFilters: return State::WaitingForFilters;
    case Phase::WaitingForWallet: return State::WaitingForWallet;
    case Phase::Scanning: return State::Scanning;
    case Phase::Downloading: return State::Downloading;
    case Phase::Rescanning: return State::Rescanning;
    case Phase::Complete: return State::Complete;
    case Phase::Disabled: return State::Disabled;
    case Phase::Failed: return State::Error;
    case Phase::Cancelled: return State::Cancelled;
    }
    return State::Error;
}

bool IsWorkPhase(interfaces::HistoryRecoveryPhase phase)
{
    using Phase = interfaces::HistoryRecoveryPhase;
    switch (phase) {
    case Phase::WaitingForNode:
    case Phase::WaitingForFilters:
    case Phase::WaitingForWallet:
    case Phase::Scanning:
    case Phase::Downloading:
    case Phase::Rescanning:
    case Phase::Failed:
    case Phase::Cancelled:
        return true;
    case Phase::Checking:
    case Phase::Complete:
    case Phase::Disabled:
        return false;
    }
    return false;
}

bool IsTerminalState(const interfaces::HistoryRecoveryState& state)
{
    using Phase = interfaces::HistoryRecoveryPhase;
    return !state.active &&
           (state.phase == Phase::Complete ||
            state.phase == Phase::Disabled ||
            state.phase == Phase::Failed ||
            state.phase == Phase::Cancelled);
}
} // namespace

PrunedHistoryRecoveryController::PrunedHistoryRecoveryController(interfaces::Wallet& wallet, QObject* parent)
    : QObject(parent),
      m_wallet(wallet),
      m_relock_on_finish(std::make_shared<std::atomic<bool>>(false)),
      m_completion_timer(this)
{
    m_completion_timer.setSingleShot(true);
    m_completion_timer.setInterval(COMPLETION_HIDE_MS);
    connect(&m_completion_timer, &QTimer::timeout, this, [this] {
        m_hide_complete = true;
        publish();
    });
}

PrunedHistoryRecoveryController::~PrunedHistoryRecoveryController()
{
    shutdown();
}

void PrunedHistoryRecoveryController::setCompletionHideIntervalForTesting(int completion_hide_ms)
{
    m_completion_timer.setInterval(completion_hide_ms);
}

void PrunedHistoryRecoveryController::start()
{
    assert(QThread::currentThread() == thread());
    if (m_stopping || m_state_handler) return;

    const auto relock_flag = m_relock_on_finish;
    interfaces::Wallet* wallet_ptr{&m_wallet};

    m_state_handler = wallet_ptr->handleHistoryRecoveryChanged(
        [this, relock_flag, wallet_ptr](const interfaces::HistoryRecoveryState& state) {
            // Relock before notifying the UI so Complete is never observed while still unlocked.
            if (IsTerminalState(state) && relock_flag->exchange(false, std::memory_order_acq_rel)) {
                wallet_ptr->lock();
            }
            QMetaObject::invokeMethod(this, [this, state] {
                applyState(state);
            }, Qt::QueuedConnection);
        });

    const auto current{wallet_ptr->getHistoryRecoveryState()};
    if (current.started) {
        applyState(current);
    } else {
        wallet_ptr->startHistoryRecovery();
    }
}

void PrunedHistoryRecoveryController::shutdown()
{
    if (m_stopping) return;
    m_stopping = true;
    m_completion_timer.stop();
    if (m_state_handler) {
        m_state_handler->disconnect();
        m_state_handler.reset();
    }
    if (m_state.active) {
        m_wallet.cancelHistoryRecovery();
    }
    relockIfNeeded();
}

void PrunedHistoryRecoveryController::relockIfNeeded()
{
    if (m_relock_on_finish->exchange(false, std::memory_order_acq_rel)) {
        m_wallet.lock();
    }
}

void PrunedHistoryRecoveryController::applyState(const interfaces::HistoryRecoveryState& next)
{
    if (m_stopping) return;

    const auto prev_phase{m_state.phase};
    const int prev_rescanned{m_state.rescanned_blocks};
    const bool was_active{m_state.active};

    m_state = next;
    if (IsWorkPhase(m_state.phase) || m_state.scanned_blocks > 0 || m_state.rescanned_blocks > 0) {
        m_ever_active_work = true;
    }

    if (m_state.rescanned_blocks > prev_rescanned) {
        Q_EMIT transactionsUpdated();
    }

    using Phase = interfaces::HistoryRecoveryPhase;
    if (m_state.phase == Phase::Complete && prev_phase != Phase::Complete) {
        relockIfNeeded();
        if (m_ever_active_work) {
            m_hide_complete = false;
            m_completion_timer.start();
        } else {
            m_hide_complete = true;
        }
        Q_EMIT recoveryCompleted();
    } else if (m_state.phase != Phase::Complete) {
        m_hide_complete = false;
        m_completion_timer.stop();
        if (IsTerminalState(m_state)) {
            relockIfNeeded();
        }
    }

    const bool became_finished{was_active && !m_state.active};
    const QPointer<PrunedHistoryRecoveryController> guard{this};
    publish();
    if (guard && became_finished) {
        Q_EMIT finished();
    }
}

void PrunedHistoryRecoveryController::cancel()
{
    if (m_stopping || !incomplete()) return;
    m_wallet.cancelHistoryRecovery();
}

void PrunedHistoryRecoveryController::retry()
{
    if (m_stopping || active()) return;
    if (!m_state_handler) {
        start();
        return;
    }
    m_hide_complete = false;
    m_completion_timer.stop();
    m_wallet.retryHistoryRecovery();
}

void PrunedHistoryRecoveryController::unlockAndRetry()
{
    if (m_stopping || active() || !canUnlock()) return;

    const bool was_locked{m_wallet.isCrypted() && m_wallet.isLocked()};
    const QPointer<PrunedHistoryRecoveryController> guard{this};
    if (was_locked) {
        // Set before unlocking so an immediate recovery completion relocks deterministically.
        m_relock_on_finish->store(true, std::memory_order_release);
        Q_EMIT unlockRequested();
        if (!guard || m_stopping) return;
        if (m_wallet.isCrypted() && m_wallet.isLocked()) {
            m_relock_on_finish->store(false, std::memory_order_release);
            return;
        }
    }

    m_wallet.retryHistoryRecovery();
}

PrunedHistoryRecoveryController::State PrunedHistoryRecoveryController::state() const
{
    if (!m_state.started) return State::Disabled;
    return MapPhase(m_state.phase);
}

bool PrunedHistoryRecoveryController::enabled() const
{
    const State current{state()};
    return m_state.started && current != State::Disabled && current != State::Checking;
}

bool PrunedHistoryRecoveryController::incomplete() const
{
    return m_state.started && m_state.incomplete;
}

bool PrunedHistoryRecoveryController::visible() const
{
    const State current{state()};
    return m_state.started && current != State::Disabled && current != State::Checking && !m_hide_complete;
}

bool PrunedHistoryRecoveryController::indeterminate() const
{
    return m_state.total <= 0 && state() != State::Complete;
}

bool PrunedHistoryRecoveryController::canUnlock() const
{
    return needsUnlock() && incomplete() && state() != State::Cancelled && !active();
}

bool PrunedHistoryRecoveryController::canRetry() const
{
    const State current{state()};
    return (current == State::Error || current == State::Cancelled) && !active() && !canUnlock();
}

bool PrunedHistoryRecoveryController::canCancel() const
{
    const State current{state()};
    const bool retry_state{current == State::Error || current == State::Cancelled};
    return incomplete() && (!retry_state || canUnlock());
}

double PrunedHistoryRecoveryController::progress() const
{
    if (state() == State::Complete) return 1.0;
    return m_state.total > 0 ? std::clamp(static_cast<double>(m_state.current) / m_state.total, 0.0, 1.0) : 0.0;
}

QString PrunedHistoryRecoveryController::statusText() const
{
    switch (state()) {
    case State::Checking:
        return tr("Checking wallet history…");
    case State::WaitingForNode:
        return tr("Waiting for the node to finish syncing…");
    case State::WaitingForFilters:
        if (m_state.total > 0) {
            return tr("Waiting for block filter index: %1 of %2 blocks").arg(m_state.current).arg(m_state.total);
        }
        return tr("Waiting for the block filter index…");
    case State::WaitingForWallet:
        return needsUnlock() ? tr("Unlock the wallet to recover its history.") : tr("Waiting for the wallet…");
    case State::Scanning:
        return tr("Searching wallet history: %1 of %2 blocks").arg(m_state.current).arg(m_state.total);
    case State::Downloading:
        return tr("Downloading wallet history: %1 of %2 blocks").arg(m_state.current).arg(m_state.total);
    case State::Rescanning:
        return tr("Recovering wallet transactions: %1 of %2 blocks").arg(m_state.current).arg(m_state.total);
    case State::Complete:
        return tr("Wallet history recovered");
    case State::Error:
        return tr("Wallet history is incomplete");
    case State::Cancelled:
        return active() ? tr("Stopping wallet history recovery…") : tr("Wallet history recovery paused");
    case State::Disabled:
        return {};
    }
    return {};
}

void PrunedHistoryRecoveryController::publish()
{
    const bool next_incomplete{incomplete()};
    const bool incomplete_changed{next_incomplete != m_published_incomplete};
    m_published_incomplete = next_incomplete;

    const QPointer<PrunedHistoryRecoveryController> guard{this};
    if (incomplete_changed) {
        Q_EMIT incompleteChanged(next_incomplete);
        if (!guard) return;
    }
    Q_EMIT stateChanged();
}
