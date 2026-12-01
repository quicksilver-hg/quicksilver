// Copyright (c) 2011-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef QUICKSILVER_QT_QUICKSILVER_H
#define QUICKSILVER_QT_QUICKSILVER_H

#include <quicksilver-build-config.h> // IWYU pragma: keep

#include <interfaces/node.h>
#include <qt/initexecutor.h>
#include <util/fs.h>

#include <assert.h>
#include <functional>
#include <memory>
#include <optional>

#include <QApplication>
#include <QString>
#include <QStringList>

class ArgsManager;
class QuicksilverGUI;
class ClientModel;
class NetworkStyle;
class OptionsModel;
class PaymentServer;
class PlatformStyle;
class SplashScreen;
class VaultController;
class QTimer;
class QWidget;
namespace interfaces {
class Init;
} // namespace interfaces


/** Main Quicksilver application object */
class QuicksilverApplication: public QApplication
{
    Q_OBJECT
public:
    explicit QuicksilverApplication();
    ~QuicksilverApplication();

#ifdef ENABLE_VAULT
    /// Create payment server
    void createPaymentServer();
#endif
    /// parameter interaction/setup based on rules
    void parameterSetup();
    /// Create options model
    [[nodiscard]] bool createOptionsModel(bool resetSettings);
    /// Initialize prune setting
    void InitPruneSetting(int64_t prune_MiB);
    /**
     * Record the first-run dialog's Consensus answer in this network's settings
     * (F-720). Runs after createOptionsModel, like InitPruneSetting. The choice is
     * always marked made; a decline also saves Consensus off. It never saves
     * Consensus on: an intro opt-in starts through Home's Enable route once the
     * window shows (startDesktop), so a failure keeps the desktop open instead of
     * taking the saved-opt-in path, which exits.
     */
    void InitConsensusChoice(bool enabled);
    /**
     * Whether this launch starts the consensus opt-in saved by an earlier session.
     * Never when the first-run dialog just asked: that answer is started in session.
     */
    static bool consensusEnabledAtLaunch(const std::optional<bool>& intro_consensus_choice);
    /**
     * Start the desktop once baseInitialize has succeeded: the saved opt-in when
     * <consensus_enabled>, otherwise show the window and, when the first-run dialog's
     * box was ticked, enable Consensus from it. Returns false only when
     * startPersistedConsensus does.
     */
    bool startDesktop(bool consensus_enabled, const std::optional<bool>& intro_consensus_choice);
    /// Create main window
    void createWindow(const NetworkStyle *networkStyle);
    /// Show the main shell before or after consensus initialization.
    void showWindow();
    /// Create splash screen
    void createSplashScreen(const NetworkStyle *networkStyle);
    /// Create or spawn node
    void createNode(interfaces::Init& init);
    /// Store the original process command line for network-context restarts.
    void setRestartCommandLine(int argc, char* argv[]);
    /// Test wrapper for the network-context restart argument sanitizer.
    static QStringList restartArgumentsForChainForTesting(const QStringList& original_arguments, const QString& chain_token);
    //! Test wrapper for recognising a session manager's `-session <id>` start (F-599).
    static bool isSessionRestoreStartForTesting(const QStringList& arguments);
#if defined(Q_OS_LINUX)
    //! Test wrappers for the no-display advice (F-605).
    static bool quicksilverDaemonAvailableForTesting(const fs::path& executable_dir);
    static QString noDisplayMessageForTesting(bool daemon_available);
#endif
    //! Finds the tor executable for an -bundledtorpath value (empty: the default search).
    using TorLocator = std::function<std::optional<fs::path>(const fs::path& override_path)>;
    //! Test wrapper for the check that a consensus start will find the Tor it needs.
    static bool consensusTorAvailableForTesting(const ArgsManager& args, const TorLocator& locate);
    //! Test wrapper for the launch decision: a saved opt-in without that Tor opens the vault alone.
    static bool launchOpensVaultOnlyForTesting(const ArgsManager& args, const TorLocator& locate);
    //! Replace the Tor search the consensus preflight uses. tor::LocateBundledTor in production.
    void setTorLocatorForTesting(TorLocator locate) { m_tor_locator = std::move(locate); }
    //! How many times startPersistedConsensus has run in this process.
    int persistedConsensusStartsForTesting() const { return m_persisted_consensus_starts; }
    //! Replace the process launch inside launchPendingRestart. Empty in production.
    void setRestartLauncherForTesting(std::function<bool(const QString& executable, const QStringList& arguments)> launcher);
    /**
     * One tick of the shutdown poll, with the node's answer passed in.
     *
     * A granted shutdown request must not be parked behind a dialog nobody is
     * going to answer, so an open modal is closed rather than deferred to. The
     * shutdown itself is taken on a later tick, once the modal's nested event
     * loop has unwound: requestShutdown() deletes the models and controllers
     * that loop may still be standing on.
     */
    void pollShutdownTick(bool shutdown_requested);
    /// Basic initialization, before starting initialization/shutdown thread. Return true on success.
    bool baseInitialize();

    /// Request core initialization
    void requestInitialize();

    /**
     * Start the consensus opt-in saved by an earlier session. If the node would
     * start a bundled Tor and none can be found, start nothing: open the desktop
     * vault-only and say why, instead of letting node startup fail and exit
     * (F-441). Otherwise this is requestInitialize(). Returns false only when
     * the vault-only start could not open debug.log.
     */
    bool startPersistedConsensus();

    /**
     * Open debug.log for a desktop that runs without the node (F-716). Only
     * AppInitMain starts the logger otherwise, so a vault-only start kept every
     * log line in memory. Does nothing once logging has started.
     */
    static bool startVaultOnlyLogging();

    /// Get window identifier of QMainWindow (QuicksilverGUI)
    WId getMainWinId() const;

    /// Setup platform style
    void setupPlatformStyle();

    interfaces::Node& node() const { assert(m_node); return *m_node; }

public Q_SLOTS:
    void initializeResult(bool success, interfaces::BlockAndHeaderTipInfo tip_info);
    /// Request core shutdown
    void requestShutdown();
    /// Request process restart with a different startup-bound network context.
    void requestRestart(const QString& chain_token);
    void shutdownResult();
    /// Handle runaway exceptions. Shows a message box with the problem and quits the program.
    void handleRunawayException(const QString &message);

    /**
     * A helper function that shows a message box
     * with details about a non-fatal exception.
     */
    void handleNonFatalException(const QString& message);

Q_SIGNALS:
    void requestedInitialize();
    void requestedShutdown();
    void windowShown(QuicksilverGUI* window);

protected:
    bool event(QEvent* e) override;

private:
    std::optional<InitExecutor> m_executor;
    //! A session ending can ask more than once (Die, then the lost connection).
    bool m_shutdown_requested{false};
    OptionsModel* optionsModel{nullptr};
    ClientModel* clientModel{nullptr};
    QuicksilverGUI* window{nullptr};
    QTimer* pollShutdownTimer{nullptr};
    bool m_consensus_initialization_requested{false};
    bool m_consensus_failure_cleanup{false};
    //! appShutdown has run, here or on the executor. It must not run twice.
    bool m_node_shut_down{false};
    bool m_window_shown{false};
    QString m_restart_executable;
    QStringList m_restart_arguments;
    std::optional<QString> m_pending_restart_chain;
    std::function<bool(const QString& executable, const QStringList& arguments)> m_restart_launcher;
    TorLocator m_tor_locator;
    int m_persisted_consensus_starts{0};
#ifdef ENABLE_VAULT
    PaymentServer* paymentServer{nullptr};
    VaultController* m_vault_controller{nullptr};
#endif
    const PlatformStyle* platformStyle{nullptr};
    std::unique_ptr<QWidget> shutdownWindow;
    SplashScreen* m_splash = nullptr;
    std::unique_ptr<interfaces::Node> m_node;

    void startThread();
#ifdef ENABLE_VAULT
    void createVaultController();
#endif
    void cleanupFailedConsensusInitialization();
    //! Run appShutdown here unless it has already run, here or on the executor.
    void shutDownNodeOnce();
    void finishShutdown();
    void launchPendingRestart();
};

int GuiMain(int argc, char* argv[]);

#endif // QUICKSILVER_QT_QUICKSILVER_H
