// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_PRUNEDHISTORYRECOVERYBANNER_H
#define BITCOIN_QT_PRUNEDHISTORYRECOVERYBANNER_H

#include <QFrame>

class PrunedHistoryRecoveryController;

QT_BEGIN_NAMESPACE
class QLabel;
class QProgressBar;
class QPushButton;
QT_END_NAMESPACE

/**
 * Non-blocking banner displayed at the top of WalletView while pruned
 * compact-filter wallet history recovery is active, paused, or errored.
 */
class PrunedHistoryRecoveryBanner : public QFrame
{
    Q_OBJECT

public:
    explicit PrunedHistoryRecoveryBanner(PrunedHistoryRecoveryController* controller, QWidget* parent = nullptr);

private Q_SLOTS:
    void updateFromController();

private:
    PrunedHistoryRecoveryController* const m_controller;
    QLabel* m_status_label{nullptr};
    QLabel* m_error_label{nullptr};
    QProgressBar* m_progress_bar{nullptr};
    QPushButton* m_unlock_button{nullptr};
    QPushButton* m_retry_button{nullptr};
    QPushButton* m_cancel_button{nullptr};
};

#endif // BITCOIN_QT_PRUNEDHISTORYRECOVERYBANNER_H
