// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_PRUNEDHISTORYRECOVERYCONTROLLER_H
#define BITCOIN_QT_PRUNEDHISTORYRECOVERYCONTROLLER_H

#include <interfaces/handler.h>
#include <interfaces/wallet.h>

#include <QObject>
#include <QString>
#include <QTimer>

#include <atomic>
#include <memory>

/**
 * Thin Qt Widgets adapter over interfaces::Wallet's wallet-owned pruned
 * compact-filter history recovery controller.
 *
 * Subscribes to Wallet::handleHistoryRecoveryChanged, marshals state snapshots
 * onto the Qt GUI thread, formats localized status strings, auto-hides the
 * completion banner, and coordinates AskPassphraseDialog unlock/relock.
 */
class PrunedHistoryRecoveryController : public QObject
{
    Q_OBJECT

public:
    enum class State {
        Disabled,
        Checking,
        WaitingForNode,
        WaitingForFilters,
        WaitingForWallet,
        Scanning,
        Downloading,
        Rescanning,
        Complete,
        Error,
        Cancelled,
    };

    explicit PrunedHistoryRecoveryController(interfaces::Wallet& wallet, QObject* parent = nullptr);
    ~PrunedHistoryRecoveryController() override;

    void start();
    void shutdown();

    State state() const;
    bool enabled() const;
    bool active() const { return m_state.active; }
    bool incomplete() const;
    bool visible() const;
    bool indeterminate() const;
    bool needsUnlock() const { return m_state.needs_unlock; }
    bool canCancel() const;
    bool canRetry() const;
    bool canUnlock() const;
    double progress() const;
    int scannedBlocks() const { return m_state.scanned_blocks; }
    int totalBlocks() const { return m_state.total_blocks; }
    int matchedBlocks() const { return m_state.matched_blocks; }
    int downloadedBlocks() const { return m_state.downloaded_blocks; }
    int rescannedBlocks() const { return m_state.rescanned_blocks; }
    QString statusText() const;
    QString errorText() const { return QString::fromStdString(m_state.error); }

    void setCompletionHideIntervalForTesting(int completion_hide_ms);

public Q_SLOTS:
    void cancel();
    void retry();
    void unlockAndRetry();

Q_SIGNALS:
    void stateChanged();
    void incompleteChanged(bool incomplete);
    void unlockRequested();
    void transactionsUpdated();
    void recoveryCompleted();
    void finished();

private:
    void applyState(const interfaces::HistoryRecoveryState& next);
    void relockIfNeeded();
    void publish();

    interfaces::Wallet& m_wallet;
    std::unique_ptr<interfaces::Handler> m_state_handler;
    std::shared_ptr<std::atomic<bool>> m_relock_on_finish;

    interfaces::HistoryRecoveryState m_state{};
    QTimer m_completion_timer;

    bool m_stopping{false};
    bool m_hide_complete{false};
    bool m_ever_active_work{false};
    bool m_published_incomplete{false};
};

#endif // BITCOIN_QT_PRUNEDHISTORYRECOVERYCONTROLLER_H
