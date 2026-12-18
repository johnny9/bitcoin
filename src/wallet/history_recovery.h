// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_WALLET_HISTORY_RECOVERY_H
#define BITCOIN_WALLET_HISTORY_RECOVERY_H

#include <interfaces/wallet.h>
#include <sync.h>
#include <util/btcsignals.h>

#include <chrono>
#include <condition_variable>
#include <functional>
#include <thread>

namespace wallet {

/**
 * Coordinates background pruned-node compact-filter wallet history recovery
 * for a single CWallet.
 *
 * No background thread is created until Start() or Retry() is called. While
 * active or waiting on chain/filter/wallet readiness, a single worker thread
 * runs the provided recovery function, sleeps on a condition variable woken by
 * block tips, wallet unlock, retry, cancel, or unload/shutdown, and emits state
 * snapshots through NotifyStateChanged with no locks held.
 */
class HistoryRecoveryController
{
public:
    using RecoverFn = std::function<interfaces::HistoryRecoveryResult(interfaces::HistoryRecoveryProgressFn)>;
    using AbortFn = std::function<void()>;

    HistoryRecoveryController(RecoverFn recover_fn, AbortFn abort_fn);
    ~HistoryRecoveryController();

    HistoryRecoveryController(const HistoryRecoveryController&) = delete;
    HistoryRecoveryController& operator=(const HistoryRecoveryController&) = delete;

    //! Return the latest recovery state snapshot.
    interfaces::HistoryRecoveryState GetState() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    //! Start background recovery if not already started (idempotent).
    void Start() EXCLUSIVE_LOCKS_REQUIRED(!m_lifecycle_mutex, !m_mutex);

    //! Retry recovery after an error, cancellation, or waiting state.
    void Retry() EXCLUSIVE_LOCKS_REQUIRED(!m_lifecycle_mutex, !m_mutex);

    //! Cancel recovery immediately and abort any in-flight scan/fetch.
    void Cancel() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    //! Permanently stop recovery and join the worker thread (idempotent).
    //! Called before wallet unload and in CWallet destructor.
    void Stop() EXCLUSIVE_LOCKS_REQUIRED(!m_lifecycle_mutex, !m_mutex);

    //! Wake a waiting recovery loop when the active chain tip advances.
    void NotifyBlockTip() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    //! Wake a waiting recovery loop when the wallet is unlocked.
    void NotifyWalletUnlocked() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    //! Override retry wait interval in unit tests.
    void SetRetryIntervalForTesting(std::chrono::milliseconds interval) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    //! Signal emitted on every meaningful state or progress transition (with no locks held).
    btcsignals::signal<void(const interfaces::HistoryRecoveryState&)> NotifyStateChanged;

private:
    void LaunchLocked(bool is_retry) EXCLUSIVE_LOCKS_REQUIRED(m_lifecycle_mutex, !m_mutex);
    void RunLoop() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void EmitState(const interfaces::HistoryRecoveryState& state) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    RecoverFn m_recover_fn;
    AbortFn m_abort_fn;

    //! Serializes Start(), Retry(), and Stop() thread creation/joining.
    //! Never acquired by the worker thread.
    Mutex m_lifecycle_mutex;
    std::thread m_worker GUARDED_BY(m_lifecycle_mutex);

    //! Leaf mutex guarding shared state and wait condition.
    mutable Mutex m_mutex;
    std::condition_variable m_cv;
    interfaces::HistoryRecoveryState m_state GUARDED_BY(m_mutex){};
    std::chrono::milliseconds m_retry_interval GUARDED_BY(m_mutex){std::chrono::milliseconds{2000}};
    bool m_stopping GUARDED_BY(m_mutex){false};
    bool m_cancelled GUARDED_BY(m_mutex){false};
    bool m_worker_running GUARDED_BY(m_mutex){false};
    bool m_in_scan GUARDED_BY(m_mutex){false};
    bool m_wakeup_requested GUARDED_BY(m_mutex){false};
    bool m_retry_requested GUARDED_BY(m_mutex){false};
};

} // namespace wallet

#endif // BITCOIN_WALLET_HISTORY_RECOVERY_H
