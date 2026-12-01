// Copyright (c) 2011-2021 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef QUICKSILVER_QT_VAULTFRAME_H
#define QUICKSILVER_QT_VAULTFRAME_H

#include <qt/clientmodel.h>

#include <QFrame>
#include <QMap>

class ConsensusReviewPage;
class DesktopLaunchPage;
class MineMintPage;
class MiningModel;
class NetworkPage;
class PageStack;
class PlatformStyle;
class SendCoinsRecipient;
class VaultModel;
class VaultView;

namespace interfaces {
struct MiningStatus;
}

QT_BEGIN_NAMESPACE
class QDateTime;
class QLabel;
class QPushButton;
QT_END_NAMESPACE

//! Per-network QSettings key. QSettings() is already named for the network.
inline constexpr char CONSENSUS_ENABLED_SETTING[] = "Desktop/ConsensusEnabled";
//! Per network, like CONSENSUS_ENABLED_SETTING: this network's Consensus question has
//! been answered, on the first-run dialog or on Home, either way (F-720). An absent
//! CONSENSUS_ENABLED_SETTING cannot tell "declined" from "never asked".
inline constexpr char CONSENSUS_CHOICE_MADE_SETTING[] = "Desktop/ConsensusChoiceMade";

/**
 * A container for embedding all vault-related
 * controls into QuicksilverGUI. The purpose of this class is to allow future
 * refinements of the vault controls with minimal need for further
 * modifications to QuicksilverGUI, thus greatly simplifying merges while
 * reducing the risk of breaking top-level stuff.
 */
class VaultFrame : public QFrame
{
    Q_OBJECT

public:
    explicit VaultFrame(const PlatformStyle* platformStyle, QWidget* parent);
    ~VaultFrame();

    void setClientModel(ClientModel *clientModel);
    //! Forward one miner status from the mining model. The status strip listens;
    //! the mine page keeps its own connection and is not updated here.
    void setMiningStatus(const interfaces::MiningStatus& status);
    //! Block tip for the Home Node panel. A negative height means it is not known yet.
    void setChainTip(int height, const QDateTime& block_time);
    //! GUI sync snapshot for the Home Node panel and every Network page.
    void setSyncState(ClientModel::SyncState sync_state, double progress, int peers, int blocks, int answered, bool behind_known_headers);
    void setVaultRuntimeAvailable(bool available);

    bool addView(VaultView* vaultView);
    void setCurrentVault(VaultModel* vault_model);
    void removeVault(VaultModel* vault_model);

    bool handlePaymentRequest(const SendCoinsRecipient& recipient);

    void markConsensusInitializationFailed();
    //! Consensus was refused before starting: no Tor. Unlike a failed start this
    //! needs no restart, so opting in again after placing Tor is enough.
    void markConsensusTorMissing();

    QSize sizeHint() const override { return m_size_hint; }

    //! How much room the page on screen needs; see PageStack for why.
    //!
    //! These have to be answered here as well as in the stack. The scroll area
    //! that holds this frame asks the frame, and the frame's own layout would
    //! otherwise answer from QStackedLayout: QWidgetItem::heightForWidth asks a
    //! child widget's *layout* rather than the widget, so the stack's override
    //! is stepped over on the way through.
    QSize minimumSizeHint() const override;
    bool hasHeightForWidth() const override;
    int heightForWidth(int width) const override;

Q_SIGNALS:
    void createVaultButtonClicked();
    void openVaultButtonClicked();
    void message(const QString& title, const QString& message, unsigned int style);
    void currentVaultSet();
    void homeRequested();
    void consensusStateChanged(bool enabled);
    void networkRestartRequested(const QString& chain_token, const QString& network_name);
    void privacyRequested(bool privacy);
    //! Home asked for the vault page.
    void vaultRequested();
    //! A child page asked for the network page.
    void networkRequested();
    //! Home asked for the Mine / Mint page.
    void miningRequested();
    //! The top-level Mine page, the one in use with no vault open, asked for the solver setting.
    void solverSettingsRequested();
    //! Home asked for the Ledger page.
    void ledgerRequested();
    void miningStatusUpdated(const interfaces::MiningStatus& status);

private:
    PageStack* vaultStack{nullptr};
    DesktopLaunchPage* m_launch_page{nullptr};
    ConsensusReviewPage* m_consensus_review_page{nullptr};
    NetworkPage* m_network_page{nullptr};
    MineMintPage* m_mining_page{nullptr};
    MiningModel* m_mining_model{nullptr};
    QWidget* m_no_vault_page{nullptr};
    QLabel* m_no_vault_body{nullptr};
    QPushButton* m_no_vault_create_button{nullptr};
    QPushButton* m_no_vault_open_button{nullptr};
    VaultView* m_current_vault_view{nullptr};
    ClientModel* clientModel{nullptr};
    QMap<VaultModel*, VaultView*> mapVaultViews;
    ClientModel::SyncState m_sync_state{ClientModel::SyncState::Connecting};
    double m_sync_progress{0.0};
    int m_sync_peers{-1};
    bool m_consensus_enabled{false};
    bool m_consensus_start_failed{false};
    bool m_consensus_tor_missing{false};
    bool m_privacy{false};

    const PlatformStyle* platformStyle{nullptr};

    QSize m_size_hint;

    void updateLaunchSummary();
    void connectLaunchSummarySignals(VaultModel* vault_model);
    //! Repaint Home's backup row and the status strip after a backup check was recorded.
    void refreshBackupState();
    void updateConsensusState();
    void setConsensusEnabled(bool enabled);
    void refreshNetworkPage();
    void refreshTopLevelMiningAddressHelper();
    //! Push the connection count to every surface that has to distinguish an isolated
    //! node from a connected one. -1 means "not known yet", not "zero".
    void setPeerCount(int peers);
    //! Hand a user-typed peer address to the node; reports the outcome on the page.
    void addPeer(const QString& address);

public:
    VaultView* currentVaultView() const;
    VaultModel* currentVaultModel() const;
    bool consensusEnabled() const { return m_consensus_enabled; }

    /** Undo a consensus opt-in the user declined to see through.
     *
     * The opt-in is saved by the page that offers it, before anything is asked of the
     * open vault. If the user then backs out of closing it, the saved answer has to go
     * back with them -- otherwise the desktop believes consensus is on while nothing
     * has started it, which is the state a failed start already leaves behind.
     */
    void revertConsensusOptIn() { setConsensusEnabled(false); }

    /** Home's Enable: save the opt-in and show the network page. The window then starts
     *  Consensus, or says why it cannot. Also the route a first-run opt-in takes (F-720). */
    void acceptConsensusAndShowStatus();

public Q_SLOTS:
    /** Switch to the desktop launch page */
    void gotoLaunchPage();
    /** Switch to Home, or to vault creation/opening if no vault is open */
    void gotoVaultPage();
    /** Switch to history (transactions) page */
    void gotoHistoryPage();
    /** Switch to mine/mint page */
    void gotoMineMintPage();
    /** Switch to agent allotments page */
    void gotoAgentAllotmentPage();
    /** Switch to the network page in every consensus state */
    void gotoNetworkPage();
    /** Switch to the consensus review page */
    void gotoConsensusReviewPage();
    /** Switch to node status page */
    void gotoNetworkStatusPage();
    /** Switch to request page */
    void gotoReceiveCoinsPage();
    /** Switch to the current vault's transfer page, or to the vault chooser when none is open. */
    void gotoSendCoinsPage(QString addr = "");
    /** Apply the global balance privacy mode to launch-surface summaries */
    void setPrivacy(bool privacy);

    /** Show Sign/Verify Message dialog and switch to sign message tab */
    void gotoSignMessageTab(QString addr = "");
    /** Show Sign/Verify Message dialog and switch to verify message tab */
    void gotoVerifyMessageTab(QString addr = "");

    /** Load Partially Signed Quicksilver Transaction */
    void gotoLoadPSQT(bool from_clipboard = false);

    /** Encrypt the vault */
    void encryptVault();
    /** Backup the vault */
    void backupVault();
    /** Change encrypted vault passphrase */
    void changePassphrase();

    /** Show used sending addresses */
    void usedSendingAddresses();
    /** Show used receiving addresses */
    void usedReceivingAddresses();
};

#endif // QUICKSILVER_QT_VAULTFRAME_H
