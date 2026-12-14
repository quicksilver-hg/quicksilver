// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef QUICKSILVER_QT_NETWORKPAGE_H
#define QUICKSILVER_QT_NETWORKPAGE_H

#include <qt/clientmodel.h>
#include <util/chaintype.h>

#include <QWidget>

class QFrame;
class QLabel;
class QLineEdit;
class QPushButton;
class QVBoxLayout;

class NetworkPage : public QWidget
{
    Q_OBJECT

public:
    //! The page for the network this process runs on.
    explicit NetworkPage(QWidget* parent = nullptr);
    //! The page as it reads on active_chain; public so the tests can build the
    //! main-network page from a binary that runs on the sandbox.
    explicit NetworkPage(ChainType active_chain, QWidget* parent = nullptr);

    //! What a switch command names: "Switch to Public Test", "Switch to main network".
    static QString switchTargetName(ChainType chain);

    //! Why a node with zero peers has nothing to dial. Zero peers is not by itself
    //! a fault -- a node that has just started has none either -- so the page has to
    //! separate "not yet" from "there is no route at all", which is the state a
    //! Windows first run lands in and which nothing previously reported.
    enum class BootstrapObstacle {
        None,              //!< something is dialable; zero peers is still "not yet"
        NoSeeds,           //!< this network ships no seed addresses (sandbox)
        OnionSeedsNeedTor, //!< every seed is an onion and no Tor proxy is configured
    };

    //! Pure, and public for the tests: the running binary can only ever exercise one
    //! chain's combination, and the case that matters is the one this box is not.
    static BootstrapObstacle diagnoseBootstrap(bool has_fixed_seeds, bool onion_only_seeds, bool onion_proxy_configured);

    void showInitializing();
    void showStartFailed();
    //! Consensus was not started because no Tor executable was found.
    void showTorMissing();
    //! Consensus is off. The switch cards stay; health says it is not running.
    void showConsensusOff();
    void updateStatus(int peers, ClientModel::SyncState sync_state, double progress);
    void setNetworkActive(bool active);
    void setPeerCount(int peers);
    //! Outcome of the last manual peer addition, reported by the container that owns
    //! the node handle.
    void setAddPeerResult(const QString& message);
    //! Point to the Tor recipe in Options only when there is no onion proxy to use. The
    //! fact is a parameter rather than a read of netbase because SetProxy() refuses an
    //! invalid Proxy: a test that installed one could never remove it, and would silently
    //! change the answer for every case that ran after it in the same binary.
    Q_INVOKABLE void applyTorSetupAdvice(bool onion_proxy_configured);

Q_SIGNALS:
    //! network_name is what the confirmation calls it: "Public Test", "main network".
    void restartRequested(const QString& chain_token, const QString& network_name);
    //! The consensus-off health panel asked for the consensus review page.
    void reviewConsensusRequested();
    //! A peer address typed by the user, for the container to hand to the node. The
    //! page holds no node handle, so it cannot add the peer itself.
    void addPeerRequested(const QString& address);
    //! The Tor line asked for the Tor recipe, which is in Settings > Options > Network.
    void torSetupRequested();

private:
    void buildDeveloperNetworkSection(QVBoxLayout* root, ChainType active_chain);
    void buildAddPeerSection(QVBoxLayout* root);
    void setNodeControlsEnabled(bool enabled);
    void setReviewConsensusVisible(bool visible);
    void refreshBootstrapDiagnosis(int peers);

    QLabel* m_intro{nullptr};
    QLabel* m_developer_banner{nullptr};
    QLabel* m_status_value{nullptr};
    QLabel* m_peers_value{nullptr};
    QLabel* m_sync_value{nullptr};
    QLabel* m_bootstrap_diagnosis{nullptr};
    QLabel* m_tor_setup_pointer{nullptr};
    QPushButton* m_open_tor_setup_button{nullptr};
    QLineEdit* m_add_peer_edit{nullptr};
    QPushButton* m_add_peer_button{nullptr};
    QPushButton* m_review_consensus_button{nullptr};
    QLabel* m_add_peer_result{nullptr};
    bool m_network_active{true};
};

#endif // QUICKSILVER_QT_NETWORKPAGE_H
