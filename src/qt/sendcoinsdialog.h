// Copyright (c) 2011-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef QUICKSILVER_QT_SENDCOINSDIALOG_H
#define QUICKSILVER_QT_SENDCOINSDIALOG_H

#include <crypto/cuckatoo/gpu_devices.h>
#include <qt/vaultmodel.h>
#include <vault/coincontrol.h>

#include <QDialog>
#include <QElapsedTimer>
#include <QList>
#include <QMessageBox>
#include <QPointer>
#include <QString>
#include <QTimer>

#include <cstdint>
#include <memory>
#include <optional>
#include <string>

class PlatformStyle;
class SendCoinsEntry;
class SendCoinsRecipient;

namespace Ui {
    class SendCoinsDialog;
}

QT_BEGIN_NAMESPACE
class QAbstractButton;
class QAction;
class QKeySequence;
class QLabel;
class QLineEdit;
class QShowEvent;
QT_END_NAMESPACE

/** Dialog for Quicksilver transfers. */
class SendCoinsDialog : public QDialog
{
    Q_OBJECT

public:
    explicit SendCoinsDialog(const PlatformStyle *platformStyle, QWidget *parent = nullptr);
    ~SendCoinsDialog();

    void setModel(VaultModel *model);

    /** Set up the tab chain manually, as Qt messes up the tab chain by default in some cases (issue https://bugreports.qt-project.org/browse/QTBUG-10907).
     */
    QWidget *setupTabChain(QWidget *prev);

    void setAddress(const QString &address);
    void pasteEntry(const SendCoinsRecipient &rv);
    bool handlePaymentRequest(const SendCoinsRecipient &recipient);

    // Only used for testing-purposes
    vault::CCoinControl* getCoinControl() { return m_coin_control.get(); }

    // Generation token for an async PoW solve. Bumped on every send/cancel; a worker
    // result is only honoured while its captured generation still matches.
    //
    // The generation alone only discards the answer. It used to be the whole of
    // "cancel", so the interface reported the work stopped while the worker ground on
    // for minutes, holding the vault and the GPU. bumpSolveGeneration now also asks
    // the grind itself to stop, which is why it is no longer inline.
    quint64 currentSolveGeneration() const { return m_solve_generation; }
    void bumpSolveGeneration();
    bool acceptSolveResult(quint64 gen) const { return gen == m_solve_generation; }
    QString currentTransferNoteForTesting() const;
    void setCurrentAttemptForTesting(const std::shared_ptr<VaultModel::ProofOfWorkAttempt>& attempt) { m_current_attempt = attempt; }
    //! What the summary says about preparing a transfer: the notes, then how
    //! the proof will be computed. When the processor takes over, that last
    //! line is a warning and the page sets it apart (F-453).
    struct SendWorkNotes {
        QString intro;
        QString acceleration;
        bool processor_fallback{false};
    };
    static SendWorkNotes sendWorkNotesForTesting(const std::optional<cuckatoo::GpuDiscovery>& discovery, bool sandbox) { return sendWorkNotes(discovery, sandbox); }
    void showSendWorkNotesForTesting(const SendWorkNotes& notes) { showSendWorkNotes(notes); }
    static QString sendWorkResourceTextForTesting(const std::optional<cuckatoo::GpuDiscovery>& discovery, bool sandbox);
    static QString sendWorkGraphsConfirmationTextForTesting(quint64 graphs_tried) { return sendWorkGraphsConfirmationText(graphs_tried); }
    static bool cpuFallbackWarningRequiredForTesting(bool slow_network, bool card_will_work, bool warning_enabled);
    static QMessageBox* createCpuFallbackWarning(QWidget* parent, const std::optional<cuckatoo::GpuDiscovery>& discovery);
    //! Writes a serialized PSQT to \a filename; false when the file was not fully written.
    static bool writePSQTFile(const QString& filename, const std::string& serialized);

public Q_SLOTS:
    void clear();
    void reject() override;
    void accept() override;
    SendCoinsEntry *addEntry();
    void updateTabsAndLabels();
    void setBalance(const interfaces::VaultBalances& balances);

Q_SIGNALS:
    void coinsSent(const Txid& txid);
    void solverSettingsRequested();
    void prepareSendConfirmationReadyForTesting();
    void cpuFallbackCheckReachedForTesting();
    //! Always emitted once an accepted asynchronous preparation finishes, including
    //! failures. This keeps tests from misreporting a preparation error as a timeout.
    void sendPreparationFinishedForTesting(int status, const QString& reason);

protected:
    void showEvent(QShowEvent* event) override;

private:
    //! The amounts of the visible recipient rows.
    QList<CAmount> payAmounts() const;
    Ui::SendCoinsDialog *ui;
    VaultModel* model{nullptr};
    //! Copy amount and Copy change on the coin-control labels. Off while balances are hidden (S0226-A-05).
    QList<QAction*> m_copy_amount_actions;
    bool valuesHidden() const;
    void applyHiddenValues();
    std::unique_ptr<vault::CCoinControl> m_coin_control;
    std::unique_ptr<VaultModelTransaction> m_current_transaction;
    bool fNewRecipientAllowed{true};
    CAmount m_spendable{0};
    QLabel* m_summary_from{nullptr};
    QLabel* m_summary_spendable_key{nullptr};
    QLabel* m_summary_recipients{nullptr};
    QLabel* m_summary_total{nullptr};
    QLabel* m_summary_spendable{nullptr};
    QLabel* m_summary_remaining{nullptr};
    QLabel* m_summary_flag{nullptr};
    QLineEdit* m_transfer_note{nullptr};
    //! The processor-fallback line, in the warning tone (F-453).
    QLabel* m_acceleration_warning{nullptr};
    const PlatformStyle *platformStyle;
    quint64 m_solve_generation{0};
    std::weak_ptr<VaultModel::ProofOfWorkAttempt> m_current_attempt;
    bool m_send_work_graph_attempted{false};
    QElapsedTimer m_send_work_started;
    QTimer m_send_work_update_timer;
    std::optional<cuckatoo::GpuDiscovery> m_gpu_discovery;
    bool m_startup_notice_pending{false};
    bool m_startup_warning_queued{false};
    //! The recipient row that last held the focus. A QPointer, so a removed
    //! row's deletion clears it.
    QPointer<SendCoinsEntry> m_last_focused_row;
    //! The app-wide focusChanged connection; dropped first in the destructor.
    QMetaObject::Connection m_focus_changed_connection;

    //! The listed, not removed, row that `widget` is in, or nullptr.
    SendCoinsEntry* recipientRowOf(QWidget* widget) const;
    //! The row the page's Alt+A and Alt+P act on: the one holding the focus,
    //! else the one that last held it, else the first row.
    SendCoinsEntry* shortcutTargetRow() const;
    //! One page-wide shortcut per key, so the key is never ambiguous however
    //! many rows there are (c05b-10).
    void addRecipientShortcut(const QKeySequence& key, QAbstractButton* (SendCoinsEntry::*button)() const);

    // Copy PSQT to clipboard and offer to save it.
    void presentPSQT(PartiallySignedQuicksilverTransaction& psqt);
    // Process VaultModel::SendCoinsReturn and generate a pair consisting
    // of a message and message flags for use in Q_EMIT message().
    void processSendCoinsReturn(const VaultModel::SendCoinsReturn &sendCoinsReturn);
    bool prepareTransactionForAsync(std::unique_ptr<VaultModelTransaction>& transaction, vault::CCoinControl& coin_control);
    // Format confirmation message for m_current_transaction after prepare succeeds.
    bool PrepareSendText(QString& question_string, QString& informative_text, QString& detailed_text) const;
    void finishSendPrepare(std::unique_ptr<VaultModelTransaction> transaction, const VaultModel::SendCoinsReturn& prepare_status, quint64 generation);
    void confirmAndSendPreparedTransaction();
    void handleSendConfirmationFinished(int retval);
    void finishSendFlow(bool send_failure);
    void setSendControlsEnabled(bool enabled);
    void beginSendWorkProgress();
    void completeSendWorkProgress();
    void failSendWorkProgress();
    void hideSendWorkProgress();
    void updateSendWorkElapsed();
    void updateSendWorkDisclosure();
    void updateSendWorkGraphs(uint32_t nonce);
    QString sendWorkGraphsTriedText() const;
    QString sendWorkGraphsConfirmationText() const;
    static QString sendWorkGraphsConfirmationText(quint64 graphs_tried);
    QString sendWorkResourceText() const;
    static QString sendWorkResourceText(const std::optional<cuckatoo::GpuDiscovery>& discovery, bool sandbox);
    static SendWorkNotes sendWorkNotes(const std::optional<cuckatoo::GpuDiscovery>& discovery, bool sandbox);
    void showSendWorkNotes(const SendWorkNotes& notes);
    void showStartupAccelerationWarningIfNeeded();
    //! `unlock` is held until the worker has signed (F-519).
    void confirmCpuFallbackIfNeededAndPrepare(std::unique_ptr<VaultModelTransaction> transaction, vault::CCoinControl coin_control, std::shared_ptr<VaultModel::UnlockContext> unlock);
    void startAsyncSendPrepare(std::unique_ptr<VaultModelTransaction> transaction, vault::CCoinControl coin_control, std::shared_ptr<VaultModel::UnlockContext> unlock);
    static bool cpuFallbackWarningRequired(bool slow_network, bool card_will_work, bool warning_enabled);

private Q_SLOTS:
    void sendButtonClicked(bool checked);
    void cancelSendWork();
    void removeEntry(SendCoinsEntry* entry);
    void useAvailableBalance(SendCoinsEntry* entry);
    void refreshBalance();
    void coinControlFeatureChanged(bool);
    void coinControlButtonClicked();
    void coinControlChangeChecked(int);
    void coinControlChangeEdited(const QString &);
    void coinControlUpdateLabels();
    void refreshTransferSummary();
    void createTransferSummary();
    void coinControlClipboardQuantity();
    void coinControlClipboardAmount();
    void coinControlClipboardChange();

Q_SIGNALS:
    // Fired when a message should be reported to the user
    void message(const QString &title, const QString &message, unsigned int style);
};


static constexpr int SEND_CONFIRM_DELAY{3};

class SendConfirmationDialog : public QMessageBox
{
    Q_OBJECT

public:
    SendConfirmationDialog(const QString& title, const QString& text, const QString& informative_text = "", const QString& detailed_text = "", int secDelay = SEND_CONFIRM_DELAY, bool enable_send = true, bool always_show_unsigned = true, QWidget* parent = nullptr);

protected:
    void showEvent(QShowEvent* event) override;

private Q_SLOTS:
    void countDown();
    void updateButtons();

private:
    QAbstractButton *yesButton;
    QAbstractButton *m_psqt_button;
    QTimer countDownTimer;
    int secDelay;
    QString confirmButtonText{tr("Send")};
    bool m_enable_send;
    QString m_psqt_button_text{tr("Create Unsigned")};
};

#endif // QUICKSILVER_QT_SENDCOINSDIALOG_H
