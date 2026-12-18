// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/prunedhistoryrecoverybanner.h>

#include <qt/prunedhistoryrecoverycontroller.h>

#include <QHBoxLayout>
#include <QLabel>
#include <QProgressBar>
#include <QPushButton>
#include <QVBoxLayout>

#include <cmath>

namespace {
constexpr int PROGRESS_SCALE{1000};
} // namespace

PrunedHistoryRecoveryBanner::PrunedHistoryRecoveryBanner(PrunedHistoryRecoveryController* controller, QWidget* parent)
    : QFrame(parent),
      m_controller(controller)
{
    setObjectName(QStringLiteral("prunedHistoryRecoveryBanner"));
    setFrameShape(QFrame::StyledPanel);
    setFrameShadow(QFrame::Plain);
    setAutoFillBackground(true);

    auto* root_layout = new QVBoxLayout(this);
    root_layout->setContentsMargins(10, 8, 10, 8);
    root_layout->setSpacing(6);

    auto* header_layout = new QHBoxLayout();
    header_layout->setSpacing(8);

    m_status_label = new QLabel(this);
    m_status_label->setObjectName(QStringLiteral("recoveryStatusLabel"));
    m_status_label->setWordWrap(true);
    QFont status_font = m_status_label->font();
    status_font.setBold(true);
    m_status_label->setFont(status_font);
    header_layout->addWidget(m_status_label, 1);

    m_unlock_button = new QPushButton(tr("Unlock"), this);
    m_unlock_button->setObjectName(QStringLiteral("recoveryUnlockButton"));
    header_layout->addWidget(m_unlock_button);

    m_retry_button = new QPushButton(tr("Retry"), this);
    m_retry_button->setObjectName(QStringLiteral("recoveryRetryButton"));
    header_layout->addWidget(m_retry_button);

    m_cancel_button = new QPushButton(tr("Cancel"), this);
    m_cancel_button->setObjectName(QStringLiteral("recoveryCancelButton"));
    header_layout->addWidget(m_cancel_button);

    root_layout->addLayout(header_layout);

    m_error_label = new QLabel(this);
    m_error_label->setObjectName(QStringLiteral("recoveryErrorLabel"));
    m_error_label->setWordWrap(true);
    m_error_label->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_error_label->setVisible(false);
    root_layout->addWidget(m_error_label);

    m_progress_bar = new QProgressBar(this);
    m_progress_bar->setObjectName(QStringLiteral("recoveryProgressBar"));
    m_progress_bar->setTextVisible(false);
    m_progress_bar->setMaximumHeight(12);
    root_layout->addWidget(m_progress_bar);

    if (m_controller) {
        connect(m_unlock_button, &QPushButton::clicked, m_controller, &PrunedHistoryRecoveryController::unlockAndRetry);
        connect(m_retry_button, &QPushButton::clicked, m_controller, &PrunedHistoryRecoveryController::retry);
        connect(m_cancel_button, &QPushButton::clicked, m_controller, &PrunedHistoryRecoveryController::cancel);
        connect(m_controller, &PrunedHistoryRecoveryController::stateChanged, this, &PrunedHistoryRecoveryBanner::updateFromController);
    }

    updateFromController();
}

void PrunedHistoryRecoveryBanner::updateFromController()
{
    if (!m_controller || !m_controller->visible()) {
        setVisible(false);
        return;
    }

    setVisible(true);
    m_status_label->setText(m_controller->statusText());

    const QString error_text{m_controller->errorText()};
    m_error_label->setText(error_text);
    m_error_label->setVisible(!error_text.isEmpty());

    const auto state{m_controller->state()};
    const bool show_progress{
        state != PrunedHistoryRecoveryController::State::Error &&
        !(state == PrunedHistoryRecoveryController::State::Cancelled && !m_controller->active()) &&
        !(state == PrunedHistoryRecoveryController::State::WaitingForWallet && m_controller->needsUnlock())
    };
    m_progress_bar->setVisible(show_progress);
    if (show_progress) {
        if (m_controller->indeterminate()) {
            m_progress_bar->setRange(0, 0);
        } else {
            m_progress_bar->setRange(0, PROGRESS_SCALE);
            m_progress_bar->setValue(static_cast<int>(std::lround(m_controller->progress() * PROGRESS_SCALE)));
        }
    }

    m_unlock_button->setVisible(m_controller->canUnlock());
    m_unlock_button->setEnabled(m_controller->canUnlock());

    m_retry_button->setVisible(m_controller->canRetry());
    m_retry_button->setEnabled(m_controller->canRetry());

    m_cancel_button->setVisible(m_controller->canCancel());
    m_cancel_button->setEnabled(m_controller->canCancel());
}
