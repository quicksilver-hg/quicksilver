// Copyright (c) 2011-2021 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef QUICKSILVER_QT_INTRO_H
#define QUICKSILVER_QT_INTRO_H

#include <util/chaintype.h>
#include <util/fs.h>

#include <QDialog>
#include <QMutex>
#include <QThread>

#include <optional>
#include <string>
#include <utility>

static const bool DEFAULT_CHOOSE_DATADIR = false;

class ArgsManager;
class FreespaceChecker;

namespace Ui {
    class Intro;
}

/** Introduction screen (pre-GUI startup).
  Allows the user to choose a data directory,
  in which the vault and blockchain will be stored.
 */
class Intro : public QDialog
{
    Q_OBJECT

public:
    explicit Intro(QWidget *parent = nullptr,
                   int64_t blockchain_size_gb = 0, int64_t chain_state_size_gb = 0,
                   std::string net_subdir = "");
    ~Intro();

    QString getDataDirectory();
    void setDataDirectory(const QString &dataDir);

    /** The network this dialog is for, and the name its storage sentence uses (F-720). */
    void setNetwork(ChainType chain, const QString& network_name);
    /** The name the dialog gives <chain>'s blockchain when the caller passes none. */
    static QString NetworkName(ChainType chain);
    /**
     * Show the data folder without letting it change. The folder is shared by every
     * network, so once a desktop has one, only an explicit -choosedatadir may move it:
     * a developer network's dialog must not move main's data (F-720).
     */
    void setFolderLocked(bool locked);
    /** Offer the Enable Consensus box, unticked: this network's choice is not yet made. */
    void setConsensusOffered(bool offered);
    /**
     * Whether the user ticked Enable Consensus, or std::nullopt when the box was not
     * offered. Ticking it starts nothing here; the desktop starts Consensus through
     * Home's Enable route once its window is shown.
     */
    std::optional<bool> getConsensusChoice() const;

    /**
     * The pruning choice the user made, or std::nullopt when they were not offered one
     * because the selected data directory already holds a chain, or because -prune given
     * to this run locked the box (S0225-C-06). Nullopt means "leave
     * this node's storage policy alone": writing either value over an existing chain is
     * harmful, since pruning deletes history the operator already paid for and
     * unpruning leaves the node unable to start without -reindex.
     */
    std::optional<int64_t> getPruneMiB() const;

    /**
     * Whether the first-run dialog is needed.
     *
     * The dialog is the desktop's first-run experience, not merely a data directory
     * picker: it discloses what a year of chain storage costs and takes the pruning
     * choice that doc/design/chain-storage.md section 3 requires an operator to make
     * rather than inherit. So the question is whether this desktop has ever been
     * through it, not whether a directory happens to exist -- an empty directory, or
     * one quicksilver-daemon created, answered the old question and skipped every screen
     * (F-123). doc/getting-started.md leads with quicksilver-daemon, so that was the
     * documented path.
     *
     * Each network also gets the dialog once, for its Consensus choice (F-720): a
     * developer network (public test, sandbox) whose choice is not yet made needs it
     * even on a configured desktop. Main's first run is the strDataDir case above, so
     * an existing main user is never asked again; they keep the choice on Home.
     *
     * @param desktop_configured  this desktop has completed the dialog before
     * @param datadir_exists      the candidate data directory is present on disk
     * @param chain               the network this run will use
     * @param choice_made         that network's CONSENSUS_CHOICE_MADE_SETTING
     * @param consensus_enabled   that network's CONSENSUS_ENABLED_SETTING
     */
    static bool IsNeeded(bool desktop_configured, bool datadir_exists,
                         ChainType chain = ChainType::MAIN, bool choice_made = false, bool consensus_enabled = false);

    /**
     * Whether a network still has to be asked about Consensus (F-720). An absent
     * Desktop/ConsensusEnabled cannot tell "declined" from "never asked", so the
     * answer is kept in its own per-network key, CONSENSUS_CHOICE_MADE_SETTING. A
     * network that already has Consensus on (an opt-in saved by an older version,
     * before the key existed) counts as answered.
     */
    static bool ConsensusChoiceNeeded(bool choice_made, bool consensus_enabled);

    /**
     * Whether <datadir> already holds chain data for the network kept in <net_subdir>
     * ("" for main, which lives in the data directory itself). A directory a node has
     * initialised in has a settled storage policy; the dialog discloses it but must not
     * change it. State that is not a chain -- a vaults directory, a settings file --
     * does not count: an operator with no history has nothing to lose and everything to
     * choose.
     */
    static bool DataDirHasChainData(const fs::path& datadir, const std::string& net_subdir);

    /**
     * The network this run will use, taking a chain= (or sandbox=, publictest=) set only
     * in <datadir>'s config file into account. The dialog runs before InitConfig reads
     * that file, and the existing-chain probe needs the network's subdirectory.
     * Command-line values win over the file, as they will in InitConfig; a file that does
     * not parse, or a conflicting combination, falls back to the command line alone and
     * is left for InitConfig to report. Files named by includeconf are not followed.
     */
    static ChainType ChainTypeForDataDir(const ArgsManager& args, const fs::path& datadir);

    /**
     * Determine data directory. Let the user choose if the current one doesn't exist.
     * Let the user configure additional preferences such as pruning.
     *
     * @param[out] consensus_choice  the Enable Consensus box, or std::nullopt when it
     * was not offered. Carried out like prune_MiB: the network's settings file is only
     * QSettings() once InitConfig has renamed the application (F-720).
     *
     * @returns true if a data directory was selected, false if the user cancelled the selection
     * dialog.
     *
     * @note do NOT call global gArgs.GetDataDirNet() before calling this function, this
     * will cause the wrong path to be cached.
     */
    static bool showIfNeeded(bool& did_show_intro, std::optional<int64_t>& prune_MiB, std::optional<bool>& consensus_choice);

Q_SIGNALS:
    void requestCheck();

public Q_SLOTS:
    void setStatus(int status, const QString &message, quint64 bytesAvailable);

private Q_SLOTS:
    void on_dataDirectory_textChanged(const QString &arg1);
    void on_ellipsisButton_clicked();
    void on_dataDirDefault_clicked();
    void on_dataDirCustom_clicked();

private:
    Ui::Intro *ui;
    QThread* thread{nullptr};
    QMutex mutex;
    bool signalled{false};
    QString pathToCheck;
    quint64 m_check_generation{0};
    bool m_check_pending{true};
    const int64_t m_blockchain_size_gb;
    const int64_t m_chain_state_size_gb;
    //! Where the selected network keeps its chain, relative to the data directory.
    const std::string m_net_subdir;
    //! Set from the selected data directory; withholds the pruning choice when true.
    bool m_datadir_has_chain{false};
    //! Total required space (in GB) depending on user choice (prune or not prune).
    int64_t m_required_space_gb{0};
    //! Whether m_required_space_gb is the pruned figure rather than the full chain.
    bool m_required_is_pruned{false};
    uint64_t m_bytes_available{0};
    int64_t m_prune_target_gb;
    //! The network's name in the storage sentence.
    QString m_network_name;
    bool m_folder_locked{false};
    bool m_consensus_offered{false};

    void startThread();
    void checkPath(const QString &dataDir);
    std::pair<QString, quint64> getPathToCheck();
    void UpdatePruneLabels(bool prune_checked);
    void UpdatePruneVisibility();
    void UpdateFreeSpaceLabel();
    void UpdateStorageLabel();
    void UpdateFolderControls();

    friend class FreespaceChecker;
};

#endif // QUICKSILVER_QT_INTRO_H
