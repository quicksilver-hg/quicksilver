// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/consensusreviewpage.h>

#include <qt/benchpanel.h>
#include <qt/guiconstants.h>

#include <QHBoxLayout>
#include <QLabel>
#include <QPushButton>
#include <QStyle>
#include <QVariant>
#include <QVBoxLayout>

namespace {
void SetActionClass(QPushButton* button, const QString& class_name)
{
    if (button->property("class").toString() == class_name) return;
    button->setProperty("class", class_name);
    button->style()->unpolish(button);
    button->style()->polish(button);
}
} // namespace

ConsensusReviewPage::ConsensusReviewPage(uint64_t blockchain_size_gb, uint64_t chain_state_size_gb, QWidget* parent)
    : QWidget(parent),
      m_blockchain_size_gb(blockchain_size_gb),
      m_chain_state_size_gb(chain_state_size_gb)
{
    setObjectName(QStringLiteral("consensusReviewPage"));
    setProperty("class", QStringLiteral("quicksilverPage"));

    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(14, 14, 14, 14);
    root->setSpacing(14);

    // F-720 (owner-signed 2026-11-30): one panel, the title and one paragraph that
    // says what Consensus does, what the vault needs it for and what it costs. This
    // page alone holds the cost; Home's Node panel only opens it. The buttons sit
    // under the paragraph (the separate "Choose without pressure" panel is dropped).
    const BenchPanel::Parts review = BenchPanel::Make(QStringLiteral("consensusReviewHeader"), tr("Consensus"), this);
    m_title = new QLabel(review.frame);
    m_title->setObjectName(QStringLiteral("consensusReviewTitle"));
    m_title->setProperty("class", QStringLiteral("benchValue"));
    review.body->addWidget(m_title);
    m_intro = new QLabel(review.frame);
    m_intro->setObjectName(QStringLiteral("consensusReviewIntro"));
    m_intro->setProperty("class", QStringLiteral("benchNote"));
    m_intro->setWordWrap(true);
    review.body->addWidget(m_intro);
    m_choice_copy = new QLabel(review.frame);
    m_choice_copy->setObjectName(QStringLiteral("consensusChoiceCopy"));
    m_choice_copy->setProperty("class", QStringLiteral("benchNote"));
    m_choice_copy->setWordWrap(true);
    review.body->addWidget(m_choice_copy);

    auto* button_row = new QHBoxLayout();
    button_row->setContentsMargins(0, 4, 0, 0);
    button_row->setSpacing(10);
    m_decline_button = new QPushButton(review.frame);
    m_decline_button->setObjectName(QStringLiteral("consensusDeclineButton"));
    connect(m_decline_button, &QPushButton::clicked, this, &ConsensusReviewPage::declined);
    button_row->addWidget(m_decline_button);

    m_continue_button = new QPushButton(review.frame);
    m_continue_button->setObjectName(QStringLiteral("consensusContinueButton"));
    connect(m_continue_button, &QPushButton::clicked, this, &ConsensusReviewPage::continueRequested);
    button_row->addWidget(m_continue_button);
    button_row->addStretch();
    review.body->addLayout(button_row);

    root->addWidget(review.frame);
    root->addStretch();
    setConsensusEnabled(false);
}

QString ConsensusReviewPage::offText() const
{
    // Figures come only from the two chainparams values: first-year growth, the same
    // sum the first-run dialog quotes. A network that publishes no estimate (sandbox)
    // gets no figure at all, never "0 GB".
    if (m_blockchain_size_gb == 0) {
        return tr("Consensus verifies the blockchain on this computer and stays online in the background to sync with peers. The vault needs it to see incoming payments and to send; keys and addresses work without it. This network has no published storage estimate. The full blockchain is kept unless you turn on pruning, which caps block data at %1 GB.")
            .arg(DEFAULT_PRUNE_TARGET_GB);
    }
    return tr("Consensus verifies the blockchain on this computer and stays online in the background to sync with peers. The vault needs it to see incoming payments and to send; keys and addresses work without it. Storage: about %3 GB in the first year (%1 GB of block data and %2 GB of chain state), growing after that. The full blockchain is kept unless you turn on pruning, which caps block data at %4 GB.")
        .arg(m_blockchain_size_gb)
        .arg(m_chain_state_size_gb)
        .arg(m_blockchain_size_gb + m_chain_state_size_gb)
        .arg(DEFAULT_PRUNE_TARGET_GB);
}

void ConsensusReviewPage::setConsensusEnabled(bool enabled)
{
    m_consensus_enabled = enabled;
    refreshState();
}

void ConsensusReviewPage::setStartupFailed(bool failed)
{
    m_startup_failed = failed;
    refreshState();
}

void ConsensusReviewPage::refreshState()
{
    if (m_startup_failed) {
        m_title->setText(tr("Consensus restart required"));
        m_intro->setText(tr("Consensus did not start. The vault-first shell can stay open, but consensus needs a fresh application start after node settings are fixed."));
        m_choice_copy->setText(tr("The saved opt-in was cleared so the next launch returns to the vault-first path."));
        m_decline_button->setText(tr("Back to home"));
        m_continue_button->setText(tr("Restart required"));
        m_continue_button->setEnabled(false);
        m_title->setVisible(true);
        m_choice_copy->setVisible(true);
        SetActionClass(m_decline_button, QStringLiteral("primaryActionButton"));
        SetActionClass(m_continue_button, QStringLiteral("secondaryActionButton"));
        return;
    }

    if (m_consensus_enabled) {
        m_title->setText(tr("Consensus is enabled"));
        m_intro->setText(tr("Independent verification has been accepted on this desktop. Node status shows the current peer and sync state."));
        m_choice_copy->setText(tr("You can review live status now. To turn consensus off, untick it in Settings > Options > Network. It stops when the client restarts."));
        m_decline_button->setText(tr("Back to home"));
        m_continue_button->setText(tr("Show node status"));
    } else {
        // S7's title is the panel's own, "Consensus"; a second line saying it again
        // is hidden.
        m_title->setText(tr("Consensus"));
        m_intro->setText(offText());
        m_choice_copy->clear();
        m_decline_button->setText(tr("Not now"));
        m_continue_button->setText(tr("Enable Consensus"));
    }
    m_title->setVisible(m_consensus_enabled);
    m_choice_copy->setVisible(m_consensus_enabled);
    m_continue_button->setEnabled(true);
    // Enable consensus is the primary action (G15, owner 2026-11-12): without it the
    // vault cannot see what it receives (F-611). Once it is running, live status is.
    SetActionClass(m_decline_button, QStringLiteral("secondaryActionButton"));
    SetActionClass(m_continue_button, QStringLiteral("primaryActionButton"));
}
