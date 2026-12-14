// Copyright (c) 2011-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <quicksilver-build-config.h> // IWYU pragma: keep

#include <qt/sendcoinsdialog.h>
#include <qt/forms/ui_sendcoinsdialog.h>

#include <qt/addresstablemodel.h>
#include <qt/benchpanel.h>
#include <qt/quicksilverunits.h>
#include <qt/coincontroldialog.h>
#include <qt/guiutil.h>
#include <qt/gpusituation.h>
#include <qt/optionsmodel.h>
#include <qt/platformstyle.h>
#include <qt/sendcoinsentry.h>
#include <qt/transactiontablemodel.h>

#include <chainparams.h>
#include <interfaces/node.h>
#include <interfaces/vault.h>
#include <key_io.h>
#include <node/interface_ui.h>
#include <node/types.h>
#include <txrelaypool.h>
#include <validation.h>
#include <vault/coincontrol.h>
#include <vault/vault.h>
#include <crypto/cuckatoo/gpu_solver.h>

#include <algorithm>
#include <chrono>
#include <memory>
#include <optional>

#include <QAbstractButton>
#include <QApplication>
#include <QKeySequence>
#include <QDebug>
#include <QCheckBox>
#include <QCoreApplication>
#include <QEvent>
#include <QFontDatabase>
#include <QFrame>
#include <QSaveFile>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QLineEdit>
#include <QLocale>
#include <QVBoxLayout>
#include <QPointer>
#include <QPushButton>
#include <QScrollBar>
#include <QSet>
#include <QShortcut>
#include <QSharedPointer>
#include <QShowEvent>
#include <QStringList>
#include <QTextDocument>
#include <QThread>
#include <QValidator>

using vault::CCoinControl;

namespace {
struct PreparedSendResult {
    std::unique_ptr<VaultModelTransaction> transaction;
    VaultModel::SendCoinsReturn status;
    quint64 generation;
};

bool TxProofWantsGraphicsCard()
{
    return Params().GetConsensus().nTxEdgeBits > 19;
}

bool g_startup_acceleration_warning_shown{false};

// Ruling 4 A (2026-11-27): the note box holds at most the bytes of UTF-8 the
// vault model accepts.
constexpr int TRANSFER_NOTE_MAX_BYTES{static_cast<int>(VaultModel::MAX_TRANSFER_NOTE_BYTES)};

//! UTF-8 width of the code point at text[i]; units is set to the UTF-16 units
//! it spans (2 for a surrogate pair). A lone surrogate counts as 3 bytes.
int Utf8WidthAt(const QString& text, int i, int& units)
{
    const char16_t unit = text.at(i).unicode();
    units = 1;
    if (QChar::isHighSurrogate(unit) && i + 1 < text.size() && QChar::isLowSurrogate(text.at(i + 1).unicode())) {
        units = 2;
        return 4;
    }
    if (unit >= 0x800) return 3;
    if (unit >= 0x80) return 2;
    return 1;
}

int Utf8Bytes(const QString& text)
{
    int bytes{0};
    int units{1};
    for (int i = 0; i < text.size(); i += units) bytes += Utf8WidthAt(text, i, units);
    return bytes;
}

//! The longest prefix of text that fits in max_bytes of UTF-8, cut only on a
//! code point boundary. QLineEdit::maxLength counts UTF-16 units, not bytes.
QString TrimToUtf8Bytes(const QString& text, int max_bytes)
{
    int bytes{0};
    int i{0};
    while (i < text.size()) {
        int units{1};
        const int width = Utf8WidthAt(text, i, units);
        if (bytes + width > max_bytes) break;
        bytes += width;
        i += units;
    }
    return i == text.size() ? text : text.left(i);
}

//! Holds the Transfer note box to TRANSFER_NOTE_MAX_BYTES of UTF-8 without
//! ever changing the text already in it. An edit that would pass the limit is
//! refused, which QLineEdit undoes and drops from its undo history, so the box
//! is exactly as it was. The part of the inserted text that fits is then
//! inserted as an ordinary edit, so one undo returns to the text before the
//! paste. A validator that rewrote the text instead would make QLineEdit
//! replace it wholesale and clear the undo history.
class TransferNoteValidator : public QValidator
{
public:
    explicit TransferNoteValidator(QLineEdit* edit) : QValidator(edit), m_edit(edit), m_last(edit->text())
    {
        connect(edit, &QLineEdit::textChanged, this, [this](const QString& text) { m_last = text; });
    }

    State validate(QString& input, int& pos) const override
    {
        if (Utf8Bytes(input) <= TRANSFER_NOTE_MAX_BYTES) return Acceptable;
        // The edit replaced prev[head, prev.size() - tail) with
        // input[head, pos): the cursor ends after the inserted text.
        const QString& prev = m_last;
        const int tail = int(input.size()) - pos;
        if (pos < 0 || tail < 0 || tail > prev.size() || !prev.endsWith(QStringView{input}.mid(pos))) return Invalid;
        int head{0};
        const int max_head = std::min(pos, int(prev.size()) - tail);
        while (head < max_head && input.at(head) == prev.at(head)) ++head;
        // Never start the inserted text on the low half of a surrogate pair.
        if (head > 0 && head < pos && QChar::isHighSurrogate(input.at(head - 1).unicode())) --head;
        const int removed = int(prev.size()) - tail - head;
        const QString kept = prev.left(head) + prev.right(tail);
        const QString fit = TrimToUtf8Bytes(input.mid(head, pos - head), TRANSFER_NOTE_MAX_BYTES - Utf8Bytes(kept));
        if (!fit.isEmpty()) {
            QLineEdit* edit = m_edit;
            QMetaObject::invokeMethod(edit, [edit, prev, head, removed, fit] {
                // Only onto the text the refused edit left behind.
                if (edit->text() != prev) return;
                if (removed > 0) {
                    edit->setSelection(head, removed);
                } else {
                    edit->setCursorPosition(head);
                }
                edit->insert(fit);
            }, Qt::QueuedConnection);
        }
        return Invalid;
    }

private:
    QLineEdit* const m_edit;
    QString m_last;
};
} // namespace

SendCoinsDialog::SendCoinsDialog(const PlatformStyle *_platformStyle, QWidget *parent) :
    QDialog(parent, GUIUtil::dialog_flags),
    ui(new Ui::SendCoinsDialog),
    m_coin_control(new CCoinControl),
    platformStyle(_platformStyle)
{
    ui->setupUi(this);
    gpusituation::RunDiscovery(Params().GetConsensus().nTxEdgeBits, this, [this](const cuckatoo::GpuDiscovery& discovery) {
        m_gpu_discovery = discovery;
        updateSendWorkDisclosure();
        if (m_startup_notice_pending) showStartupAccelerationWarningIfNeeded();
    });

    // A command is its words (F-442): the text buttons carry no icon.
    for (QPushButton* button : {ui->addButton, ui->clearButton, ui->sendButton}) {
        button->setIcon(QIcon());
    }

    GUIUtil::setupAddressWidget(ui->lineEditCoinControlChange, this);
    createTransferSummary();
    ui->sendWorkProgressPanel->hide();
    ui->sendWorkProgressBar->setRange(0, 0);
    updateSendWorkDisclosure();

    addEntry();

    connect(ui->addButton, &QPushButton::clicked, this, &SendCoinsDialog::addEntry);
    connect(ui->clearButton, &QPushButton::clicked, this, &SendCoinsDialog::clear);

    // Alt+A and Alt+P press the address-book and paste buttons of one row.
    // The page owns one shortcut per key: a shortcut per row made the key
    // ambiguous with two rows, and a row-scoped one did nothing while the
    // focus was outside the only row (c05b-10, S0261-B-02).
    m_focus_changed_connection = connect(qApp, &QApplication::focusChanged, this, [this](QWidget*, QWidget* now) {
        if (SendCoinsEntry* row = recipientRowOf(now)) m_last_focused_row = row;
    });
    addRecipientShortcut(QKeySequence(QStringLiteral("Alt+A")), &SendCoinsEntry::addressBookButton);
    addRecipientShortcut(QKeySequence(QStringLiteral("Alt+P")), &SendCoinsEntry::pasteButton);

    // Coin Control
    connect(ui->pushButtonCoinControl, &QPushButton::clicked, this, &SendCoinsDialog::coinControlButtonClicked);
    connect(ui->checkBoxCoinControlChange, &QCheckBox::stateChanged, this, &SendCoinsDialog::coinControlChangeChecked);
    connect(ui->lineEditCoinControlChange, &QValidatedLineEdit::textEdited, this, &SendCoinsDialog::coinControlChangeEdited);

    // Coin Control: clipboard actions
    QAction *clipboardQuantityAction = new QAction(tr("Copy quantity"), this);
    QAction *clipboardAmountAction = new QAction(tr("Copy amount"), this);
    QAction *clipboardChangeAction = new QAction(tr("Copy change"), this);
    connect(clipboardQuantityAction, &QAction::triggered, this, &SendCoinsDialog::coinControlClipboardQuantity);
    connect(clipboardAmountAction, &QAction::triggered, this, &SendCoinsDialog::coinControlClipboardAmount);
    connect(clipboardChangeAction, &QAction::triggered, this, &SendCoinsDialog::coinControlClipboardChange);
    ui->labelCoinControlQuantity->addAction(clipboardQuantityAction);
    ui->labelCoinControlAmount->addAction(clipboardAmountAction);
    ui->labelCoinControlChange->addAction(clipboardChangeAction);
    m_copy_amount_actions = {clipboardAmountAction, clipboardChangeAction};

    GUIUtil::ExceptionSafeConnect(ui->sendButton, &QPushButton::clicked, this, &SendCoinsDialog::sendButtonClicked);
    connect(ui->sendWorkCancelButton, &QPushButton::clicked, this, &SendCoinsDialog::cancelSendWork);
    connect(&m_send_work_update_timer, &QTimer::timeout, this, &SendCoinsDialog::updateSendWorkElapsed);
    m_send_work_update_timer.setInterval(1000);
}

bool SendCoinsDialog::valuesHidden() const
{
    return model && model->getOptionsModel() && model->getOptionsModel()->getMaskValues();
}

void SendCoinsDialog::applyHiddenValues()
{
    for (QAction* action : m_copy_amount_actions) action->setEnabled(!valuesHidden());
}

void SendCoinsDialog::setModel(VaultModel *_model)
{
    this->model = _model;
    applyHiddenValues();
    updateSendWorkDisclosure();

    if(_model && _model->getOptionsModel())
    {
        for(int i = 0; i < ui->entries->count(); ++i)
        {
            SendCoinsEntry *entry = qobject_cast<SendCoinsEntry*>(ui->entries->itemAt(i)->widget());
            if(entry)
            {
                entry->setModel(_model);
            }
        }

        m_summary_from->setText(_model->getDisplayName());
        connect(_model, &VaultModel::balanceChanged, this, &SendCoinsDialog::setBalance);
        connect(_model->getOptionsModel(), &OptionsModel::displayUnitChanged, this, &SendCoinsDialog::refreshBalance);
        refreshBalance();

        connect(_model->getOptionsModel(), &OptionsModel::maskValuesChanged, this, &SendCoinsDialog::applyHiddenValues);

        // Coin Control
        connect(_model->getOptionsModel(), &OptionsModel::displayUnitChanged, this, &SendCoinsDialog::coinControlUpdateLabels);
        coinControlUpdateLabels();

        if (model->vault().privateKeysDisabled()) {
            ui->sendButton->setText(tr("Cr&eate Unsigned"));
            ui->sendButton->setToolTip(tr("Creates a Partially Signed Quicksilver Transaction (PSQT) for use with e.g. an offline %1 vault, or a PSQT-compatible hardware signer.").arg(CLIENT_NAME));
        }
    }
}

void SendCoinsDialog::showEvent(QShowEvent* event)
{
    QDialog::showEvent(event);
    if (m_startup_warning_queued || g_startup_acceleration_warning_shown || !model) return;

    m_startup_warning_queued = true;
    QTimer::singleShot(0, this, [this] {
        m_startup_warning_queued = false;
        showStartupAccelerationWarningIfNeeded();
    });
}

SendCoinsDialog::~SendCoinsDialog()
{
    // ~QDialog hides the page, which emits focusChanged after this body and
    // `delete ui` have run; QObject drops the connection only after that, so
    // the handler would run on a part-destroyed dialog. Drop it first.
    disconnect(m_focus_changed_connection);
    if (auto attempt = m_current_attempt.lock()) attempt->cancel();
    delete ui;
}

QString SendCoinsDialog::currentTransferNoteForTesting() const
{
    return m_current_transaction ? m_current_transaction->getTransferNote() : QString{};
}

namespace {
//! Automatic coin selection follows the vault's avoid_reuse flag, and partial-spend
//! avoidance with it, as the spend RPCs do (F-667). A default CCoinControl says "do not
//! avoid reuse", which AvailableCoins reads as permission to spend the dirty coins the
//! balance leaves out (F-696). Coins picked in Coin Control are still spent as picked.
void ApplyVaultAvoidReuse(interfaces::Vault& vault, CCoinControl& coin_control)
{
    coin_control.m_avoid_address_reuse = vault.avoidAddressReuse();
    coin_control.m_avoid_partial_spends |= coin_control.m_avoid_address_reuse;
}
} // namespace

bool SendCoinsDialog::prepareTransactionForAsync(std::unique_ptr<VaultModelTransaction>& transaction, CCoinControl& coin_control)
{
    QList<SendCoinsRecipient> recipients;
    bool valid = true;
    bool non_positive_amount = false;
    bool not_post_quantum = false;

    for (int i = 0; i < ui->entries->count(); ++i) {
        auto* entry = qobject_cast<SendCoinsEntry*>(ui->entries->itemAt(i)->widget());
        if (!entry) continue;
        const SendCoinsRecipient recipient = entry->getValue();
        // Keep the entry's field highlighting, while reporting a non-positive
        // amount through the same status/message path as the worker.
        if (model->validateAddress(recipient.address) && recipient.amount <= 0) {
            non_positive_amount = true;
        }
        if (model->addressRefusedFromFork(recipient.address)) {
            not_post_quantum = true;
        }
        if (entry->validate()) {
            recipients.append(recipient);
        } else {
            if (valid) ui->scrollArea->ensureWidgetVisible(entry);
            valid = false;
        }
    }

    const auto refuse = [this](VaultModel::StatusCode status) {
        fNewRecipientAllowed = true;
        hideSendWorkProgress();
        processSendCoinsReturn(status);
        return false;
    };
    if (non_positive_amount) return refuse(VaultModel::InvalidAmount);
    if (not_post_quantum) return refuse(VaultModel::AddressNotPostQuantum);
    if (!valid || recipients.isEmpty()) return false;

    QSet<QString> addresses;
    CAmount total = 0;
    for (const auto& recipient : recipients) {
        addresses.insert(recipient.address);
        // Bound the sum without overflowing, including maliciously large input.
        if (!MoneyRange(recipient.amount) || recipient.amount > MAX_MONEY - total) {
            return refuse(VaultModel::AmountExceedsBalance);
        }
        total += recipient.amount;
    }
    if (addresses.size() != recipients.size()) return refuse(VaultModel::DuplicateAddress);

    coin_control = *m_coin_control;
    ApplyVaultAvoidReuse(model->vault(), coin_control);
    coin_control.m_allow_other_inputs = !coin_control.HasSelected();
    // Selected/unsafe inputs are outside the automatic safe-input bound.
    // A busy, uninitialized or uncertain-policy vault defers to the worker.
    if (!coin_control.HasSelected() && !coin_control.m_include_unsafe_inputs) {
        const auto balance = model->vault().tryGetAutoSelectionBound(coin_control.m_avoid_address_reuse);
        if (balance && total > *balance) return refuse(VaultModel::AmountExceedsBalance);
    }

    fNewRecipientAllowed = false;
    transaction = std::make_unique<VaultModelTransaction>(recipients);
    transaction->setTransferNote(m_transfer_note->text());
    return true;
}

bool SendCoinsDialog::PrepareSendText(QString& question_string, QString& informative_text, QString& detailed_text) const
{
    assert(m_current_transaction);

    // Plain text: the details box shows it as typed, and the one-recipient
    // question escapes it where it goes into HTML (S0243-A-04).
    QStringList formatted;
    for (const SendCoinsRecipient &rcp : m_current_transaction->getRecipients())
    {
        // generate amount string with vault name in case of multivault
        QString amount = QuicksilverUnits::formatWithUnit(model->getOptionsModel()->getDisplayUnit(), rcp.amount);
        if (model->isMultivault()) {
            amount = tr("%1 from vault '%2'").arg(amount, model->getVaultName());
        }

        // generate address string
        QString address = rcp.address;

        QString recipientElement;

        {
            if(rcp.label.length() > 0) // label with address
            {
                recipientElement.append(tr("%1 to '%2'").arg(amount, rcp.label));
                recipientElement.append(QString(" (%1)").arg(address));
            }
            else // just address
            {
                recipientElement.append(tr("%1 to %2").arg(amount, address));
            }
        }
        formatted.append(recipientElement);
    }

    /*: Message displayed when attempting to create a transaction. Cautionary text to prompt the user to verify
        that the displayed transaction details represent the transaction the user intends to create. */
    question_string.append(tr("Do you want to create this transaction?"));
    question_string.append("<br /><span style='font-size:10pt;'>");
    if (model->vault().privateKeysDisabled()) {
        /*: Text to inform a user attempting to create a transaction of their current options. At this stage,
            a user can only create a PSQT. This string is displayed when private keys are disabled and an external
            signer is not available. */
        question_string.append(tr("Please, review your transaction proposal. This will produce a Partially Signed Quicksilver Transaction (PSQT) which you can save or copy and then sign with e.g. an offline %1 vault, or a PSQT-compatible hardware signer.").arg(CLIENT_NAME));
    } else if (model->getOptionsModel()->getEnablePSQTControls()) {
        /*: Text to inform a user attempting to create a transaction of their current options. At this stage,
            a user can send their transaction or create a PSQT. This string is displayed when both private keys
            and PSQT controls are enabled. */
        question_string.append(tr("Please, review your transaction. You can create and send this transaction or create a Partially Signed Quicksilver Transaction (PSQT), which you can save or copy and then sign with, e.g., an offline %1 vault, or a PSQT-compatible hardware signer.").arg(CLIENT_NAME));
    } else {
        /*: Text to prompt a user to review the details of the transaction they are attempting to send. */
        question_string.append(tr("Please, review your transaction."));
    }
    question_string.append("<br /><br />");
    question_string.append(tr("Sending uses proof-of-work, which this desktop has already solved. Nothing is deducted from the amount; the full amount arrives."));
    if (m_current_transaction->getWtx() && model->vault().spendsUnconfirmedChange(*m_current_transaction->getWtx())) {
        question_string.append("<br /><br />");
        question_string.append(tr("This transfer spends change from an earlier transfer that has not confirmed yet. If that transfer is dropped, this one fails too and its work is lost. To avoid this, wait for the earlier transfer to confirm."));
    }
    const QString graph_count = sendWorkGraphsConfirmationText();
    if (!graph_count.isEmpty()) {
        question_string.append("<br />");
        question_string.append(graph_count);
    }
    question_string.append("</span>%1");

    // add total amount in all subdivision units
    question_string.append("<hr />");
    const CAmount totalAmount = m_current_transaction->getTotalTransactionAmount();
    QStringList alternativeUnits;
    for (const QuicksilverUnit u : QuicksilverUnits::availableUnits()) {
        if(u != model->getOptionsModel()->getDisplayUnit())
            alternativeUnits.append(QuicksilverUnits::formatHtmlWithUnit(u, totalAmount));
    }
    question_string.append(QString("<b>%1</b>: <b>%2</b>").arg(tr("Total Amount"))
        .arg(QuicksilverUnits::formatHtmlWithUnit(model->getOptionsModel()->getDisplayUnit(), totalAmount)));
    question_string.append(QString("<br /><span style='font-size:10pt; font-weight:normal;'>(=%1)</span>")
        .arg(alternativeUnits.join(" " + tr("or") + " ")));

    if (formatted.size() > 1) {
        question_string = question_string.arg("");
        informative_text = tr("To review recipient list click \"Show Details…\"");
        detailed_text = formatted.join("\n\n");
    } else {
        question_string = question_string.arg("<br /><br />" + GUIUtil::HtmlEscape(formatted.at(0)));
    }

    return true;
}

void SendCoinsDialog::presentPSQT(PartiallySignedQuicksilverTransaction& psqtx)
{
    // Serialize the PSQT
    DataStream ssTx{};
    ssTx << psqtx;
    GUIUtil::setClipboard(EncodeBase64(ssTx.str()).c_str());
    const std::string serialized = ssTx.str();

    QString fileNameSuggestion;
    bool first = true;
    for (const SendCoinsRecipient &rcp : m_current_transaction->getRecipients()) {
        if (!first) {
            fileNameSuggestion.append(" - ");
        }
        QString labelOrAddress = rcp.label.isEmpty() ? rcp.address : rcp.label;
        QString amount = QuicksilverUnits::formatWithUnit(model->getOptionsModel()->getDisplayUnit(), rcp.amount);
        fileNameSuggestion.append(labelOrAddress + "-" + amount);
        first = false;
    }
    fileNameSuggestion.append(".psqt");

    auto* msgBox = new QMessageBox(this);
    //: Caption of "PSQT has been copied" messagebox
    msgBox->setText(tr("Unsigned Transaction", "PSQT copied"));
    msgBox->setInformativeText(tr("The PSQT has been copied to the clipboard. You can also save it."));
    msgBox->setStandardButtons(QMessageBox::Save | QMessageBox::Discard);
    msgBox->setDefaultButton(QMessageBox::Discard);
    msgBox->setObjectName("psqt_copied_message");
    GUIUtil::ShowModalMessageBoxAsynchronously(msgBox, [this, serialized, fileNameSuggestion](int result, QAbstractButton*) {
        if (result == QMessageBox::Save) {
            QPointer<SendCoinsDialog> self{this};
            GUIUtil::getSaveFileName(this,
                tr("Save Transaction Data"), fileNameSuggestion,
                //: Expanded name of the binary PSQT file format.
                tr("Partially Signed Transaction (Binary)") + QLatin1String(" (*.psqt)"),
                [self, serialized](const QString& filename) {
                    if (self && !filename.isEmpty()) {
                        if (writePSQTFile(filename, serialized)) {
                            //: Popup message when a PSQT has been saved to a file
                            Q_EMIT self->message(self->tr("PSQT saved"), self->tr("PSQT saved to disk"), CClientUIInterface::MSG_INFORMATION);
                        } else {
                            // The write was never checked, so a failed save still said it was saved (S0243-A-03).
                            //: Popup message when a PSQT could not be written. %1 is the file name.
                            Q_EMIT self->message(self->tr("PSQT not saved"), self->tr("PSQT could not be saved to %1. It is still on the clipboard.").arg(filename), CClientUIInterface::MSG_ERROR);
                        }
                    }
                    if (self) self->finishSendFlow(false);
                });
            return;
        }
        finishSendFlow(false);
    });
}

bool SendCoinsDialog::writePSQTFile(const QString& filename, const std::string& serialized)
{
    // Written to a temporary file and renamed over the target only once every
    // byte is down, so a failed write leaves an earlier file intact.
    QSaveFile out(filename);
    if (!out.open(QIODevice::WriteOnly)) return false;
    const qint64 size = static_cast<qint64>(serialized.size());
    // Qt 5.15 reports a write that stops partway (EFBIG, ENOSPC) as complete
    // and would then commit the short file, so the size on disk is checked too.
    if (out.write(serialized.data(), size) != size || !out.flush() || out.size() != size) {
        out.cancelWriting();
        return false;
    }
    return out.commit();
}

void SendCoinsDialog::finishSendFlow(bool send_failure)
{
    if (!send_failure) {
        accept();
        m_transfer_note->clear();
        m_coin_control->UnSelectAll();
        coinControlUpdateLabels();
    } else {
        // The proof was ready but the commit failed: "ready for review" no longer
        // describes anything (S0243-A-02).
        hideSendWorkProgress();
    }
    fNewRecipientAllowed = true;
    m_current_transaction.reset();
}

void SendCoinsDialog::confirmAndSendPreparedTransaction()
{
    assert(m_current_transaction);
    QString question_string, informative_text, detailed_text;
    if (!PrepareSendText(question_string, informative_text, detailed_text)) {
        fNewRecipientAllowed = true;
        m_current_transaction.reset();
        hideSendWorkProgress();
        return;
    }

    const QString confirmation = tr("Confirm transfer");
    const bool enable_send{!model->vault().privateKeysDisabled()};
    const bool always_show_unsigned{model->getOptionsModel()->getEnablePSQTControls()};
    Q_EMIT prepareSendConfirmationReadyForTesting();
    auto confirmationDialog = new SendConfirmationDialog(confirmation, question_string, informative_text, detailed_text, SEND_CONFIRM_DELAY, enable_send, always_show_unsigned, this);
    connect(confirmationDialog, &QDialog::finished, this, &SendCoinsDialog::handleSendConfirmationFinished, Qt::QueuedConnection);
    GUIUtil::ShowModalDialogAsynchronously(confirmationDialog);
}

void SendCoinsDialog::handleSendConfirmationFinished(int retval)
{
    if (!m_current_transaction) return;
    if(retval != QMessageBox::Yes && retval != QMessageBox::Save)
    {
        fNewRecipientAllowed = true;
        m_current_transaction.reset();
        hideSendWorkProgress();
        return;
    }

    bool send_failure = false;
    if (retval == QMessageBox::Save) {
        CMutableTransaction mtx = CMutableTransaction{*(m_current_transaction->getWtx())};
        PartiallySignedQuicksilverTransaction psqtx(mtx);
        bool complete = false;
        const auto err{model->vault().fillPSQT(SIGHASH_ALL, /*sign=*/false, /*bip32derivs=*/true, /*n_signed=*/nullptr, psqtx, complete)};
        // An unsigned fill neither completes nor fails today; if it ever does, say
        // so rather than abort the application (S0243-A-05).
        if (complete || err) {
            Q_EMIT message(tr("PSQT not saved"), tr("The unsigned transaction could not be prepared, so no PSQT was made."), CClientUIInterface::MSG_ERROR);
            finishSendFlow(/*send_failure=*/true);
            return;
        }
        presentPSQT(psqtx);
        return;
    }

    assert(!model->vault().privateKeysDisabled());
    const VaultModel::SendCoinsReturn status{model->sendCoins(*m_current_transaction)};
    if (status.status == VaultModel::OK || status.status == VaultModel::OkNotAcceptedYet) {
        // The vault holds the transfer either way, so the page moves on to
        // History; a transfer the node did not take yet also says so.
        // The vault tells History's model about the new transfer through a
        // queued call. Deliver it first, so a receiver of coinsSent (History's
        // focusTransaction) finds the row instead of clearing the selection
        // (c05b-10, S0249-A-06).
        if (QObject* history = model->getTransactionTableModel()) {
            QCoreApplication::sendPostedEvents(history, QEvent::MetaCall);
        }
        Q_EMIT coinsSent(m_current_transaction->getWtx()->GetHash());
        processSendCoinsReturn(status);
    } else {
        processSendCoinsReturn(status);
        send_failure = true;
    }
    finishSendFlow(send_failure);
}

void SendCoinsDialog::finishSendPrepare(std::unique_ptr<VaultModelTransaction> transaction, const VaultModel::SendCoinsReturn& prepare_status, quint64 generation)
{
    if (!acceptSolveResult(generation)) {
        return;
    }

    setSendControlsEnabled(true);
    m_current_transaction = std::move(transaction);
    Q_EMIT sendPreparationFinishedForTesting(static_cast<int>(prepare_status.status), prepare_status.reason);
    processSendCoinsReturn(prepare_status);

    if(prepare_status.status != VaultModel::OK) {
        fNewRecipientAllowed = true;
        m_current_transaction.reset();
        failSendWorkProgress();
        return;
    }

    completeSendWorkProgress();
    confirmAndSendPreparedTransaction();
}

void SendCoinsDialog::setSendControlsEnabled(bool enabled)
{
    ui->entries->setEnabled(enabled);
    m_transfer_note->setEnabled(enabled);
    ui->addButton->setEnabled(enabled);
    ui->clearButton->setEnabled(enabled);
    ui->sendButton->setEnabled(enabled);
    ui->frameCoinControl->setEnabled(enabled);
}

void SendCoinsDialog::beginSendWorkProgress()
{
    m_send_work_graph_attempted = false;
    m_send_work_started.restart();
    ui->sendWorkStatusLabel->setText(tr("Solving transfer proof-of-work"));
    ui->sendWorkGraphsLabel->setText(tr("Graphs tried: pending"));
    ui->sendWorkProgressBar->setRange(0, 0);
    ui->sendWorkProgressBar->setFormat(tr("Working"));
    ui->sendWorkCancelButton->setEnabled(true);
    ui->sendWorkProgressPanel->show();
    updateSendWorkElapsed();
    m_send_work_update_timer.start();
}

void SendCoinsDialog::completeSendWorkProgress()
{
    m_send_work_update_timer.stop();
    updateSendWorkElapsed();
    ui->sendWorkStatusLabel->setText(tr("Proof-of-work ready for review"));
    ui->sendWorkGraphsLabel->setText(sendWorkGraphsTriedText());
    ui->sendWorkProgressBar->setRange(0, 1);
    ui->sendWorkProgressBar->setValue(1);
    ui->sendWorkProgressBar->setFormat(tr("Ready"));
    ui->sendWorkCancelButton->setEnabled(false);
}

void SendCoinsDialog::failSendWorkProgress()
{
    if (!m_send_work_graph_attempted) {
        hideSendWorkProgress();
        return;
    }
    m_send_work_update_timer.stop();
    updateSendWorkElapsed();
    ui->sendWorkStatusLabel->setText(tr("Proof-of-work was not completed"));
    ui->sendWorkGraphsLabel->setText(tr("Graphs tried: not completed"));
    ui->sendWorkProgressBar->setRange(0, 1);
    ui->sendWorkProgressBar->setValue(0);
    ui->sendWorkProgressBar->setFormat(tr("Stopped"));
    ui->sendWorkCancelButton->setEnabled(false);
    ui->sendWorkProgressPanel->show();
}

void SendCoinsDialog::hideSendWorkProgress()
{
    m_send_work_update_timer.stop();
    ui->sendWorkProgressPanel->hide();
}

void SendCoinsDialog::updateSendWorkElapsed()
{
    const qint64 elapsed_seconds = m_send_work_started.isValid() ? m_send_work_started.elapsed() / 1000 : 0;
    ui->sendWorkElapsedLabel->setText(tr("Elapsed: %1s").arg(elapsed_seconds));
}

void SendCoinsDialog::updateSendWorkDisclosure()
{
    showSendWorkNotes(sendWorkNotes(m_gpu_discovery, !TxProofWantsGraphicsCard()));
}

void SendCoinsDialog::updateSendWorkGraphs(uint32_t nonce)
{
    m_send_work_graph_attempted = true;
    ui->sendWorkGraphsLabel->setText(tr("Graphs tried: at least %1").arg(QLocale().toString(static_cast<quint64>(nonce) + 1)));
}

QString SendCoinsDialog::sendWorkGraphsTriedText() const
{
    if (!m_current_transaction || !m_current_transaction->getWtx()) {
        return tr("Graphs tried: pending");
    }
    const quint64 graphs_tried = static_cast<quint64>(m_current_transaction->getWtx()->nPowNonce) + 1;
    return tr("Graphs tried: %1").arg(QLocale().toString(graphs_tried));
}

QString SendCoinsDialog::sendWorkGraphsConfirmationText() const
{
    if (!m_current_transaction || !m_current_transaction->getWtx()) {
        return QString();
    }
    return sendWorkGraphsConfirmationText(static_cast<quint64>(m_current_transaction->getWtx()->nPowNonce) + 1);
}

QString SendCoinsDialog::sendWorkGraphsConfirmationText(quint64 graphs_tried)
{
    // F-574: a proof found on the first graph reads "1 graph", as gpusituation.cpp does for "1 card".
    if (graphs_tried == 1) return tr("Proof-of-work completed after 1 graph tried.");
    return tr("Proof-of-work completed after %1 graphs tried.").arg(QLocale().toString(graphs_tried));
}

QString SendCoinsDialog::sendWorkResourceText() const
{
    return sendWorkResourceText(m_gpu_discovery, !TxProofWantsGraphicsCard());
}

QString SendCoinsDialog::sendWorkResourceTextForTesting(const std::optional<cuckatoo::GpuDiscovery>& discovery, bool sandbox)
{
    return sendWorkResourceText(discovery, sandbox);
}

bool SendCoinsDialog::cpuFallbackWarningRequiredForTesting(bool slow_network, bool card_will_work, bool warning_enabled)
{
    return cpuFallbackWarningRequired(slow_network, card_will_work, warning_enabled);
}

QString SendCoinsDialog::sendWorkResourceText(const std::optional<cuckatoo::GpuDiscovery>& discovery, bool sandbox)
{
    const SendWorkNotes notes = sendWorkNotes(discovery, sandbox);
    return notes.intro + QLatin1Char('\n') + notes.acceleration;
}

SendCoinsDialog::SendWorkNotes SendCoinsDialog::sendWorkNotes(const std::optional<cuckatoo::GpuDiscovery>& discovery, bool sandbox)
{
    const gpusituation::SendNote acceleration{gpusituation::SendNoteFor(discovery, sandbox)};
    return {tr("Quicksilver sends the full amount. Before broadcast, this desktop prepares a transfer proof; that work can take time."),
            acceleration.text, acceleration.processor_fallback};
}

void SendCoinsDialog::showSendWorkNotes(const SendWorkNotes& notes)
{
    ui->sendWorkDisclosureLabel->setText(notes.processor_fallback ? notes.intro : notes.intro + QLatin1Char('\n') + notes.acceleration);
    m_acceleration_warning->setText(notes.processor_fallback ? notes.acceleration : QString());
    m_acceleration_warning->setVisible(notes.processor_fallback);
}

bool SendCoinsDialog::cpuFallbackWarningRequired(bool slow_network, bool card_will_work, bool warning_enabled)
{
    return slow_network && !card_will_work && warning_enabled;
}

void SendCoinsDialog::showStartupAccelerationWarningIfNeeded()
{
    if (g_startup_acceleration_warning_shown || !TxProofWantsGraphicsCard()) return;
    if (!m_gpu_discovery) {
        m_startup_notice_pending = true;
        return;
    }
    m_startup_notice_pending = false;
#ifdef Q_OS_WIN
    constexpr bool windows{true};
#else
    constexpr bool windows{false};
#endif
    const QMap<QString, QString> names{model && model->getOptionsModel() ? model->getOptionsModel()->getGpuDeviceNames() : QMap<QString, QString>{}};
    const auto notice{gpusituation::StartupNoticeFor(*m_gpu_discovery, windows, names)};
    if (!notice) return;

    g_startup_acceleration_warning_shown = true;
    auto* box = new QMessageBox{QMessageBox::Information, tr("Transfer acceleration"), QString(), QMessageBox::NoButton, this};
    box->setObjectName(QStringLiteral("cpuFallbackStartupWarning"));
    box->setText(notice->headline);
    box->setInformativeText(notice->informative);
    box->setDetailedText(QString::fromStdString(cuckatoo::DescribeDiscovery(*m_gpu_discovery)));
    QPushButton* settings_button{notice->offer_settings ? box->addButton(tr("Open settings"), QMessageBox::ActionRole) : nullptr};
    QPushButton* continue_button{box->addButton(tr("Continue"), QMessageBox::AcceptRole)};
    box->setDefaultButton(continue_button);
    connect(box, &QMessageBox::finished, this, [this, box, settings_button] {
        if (settings_button && box->clickedButton() == settings_button) Q_EMIT solverSettingsRequested();
    });
    GUIUtil::ShowModalDialogAsynchronously(box);
}

void SendCoinsDialog::confirmCpuFallbackIfNeededAndPrepare(std::unique_ptr<VaultModelTransaction> transaction, CCoinControl coin_control, std::shared_ptr<VaultModel::UnlockContext> unlock)
{
    Q_EMIT cpuFallbackCheckReachedForTesting();
    const bool warning_enabled{model && model->getOptionsModel()
        ? model->getOptionsModel()->getOption(OptionsModel::ShowCpuFallbackWarning).toBool()
        : true};
    if (!cpuFallbackWarningRequired(TxProofWantsGraphicsCard(), gpusituation::CardWillWork(m_gpu_discovery), warning_enabled)) {
        startAsyncSendPrepare(std::move(transaction), coin_control, std::move(unlock));
        return;
    }

    auto* box = createCpuFallbackWarning(this, m_gpu_discovery);
    auto* suppress_warning = box->findChild<QCheckBox*>(QStringLiteral("cpuFallbackDontWarnAgain"));
    auto* proceed_button = box->findChild<QPushButton*>(QStringLiteral("cpuFallbackProceedButton"));
    auto pending = std::make_shared<std::unique_ptr<VaultModelTransaction>>(std::move(transaction));
    connect(box, &QMessageBox::finished, this, [this, box, proceed_button, suppress_warning, pending, coin_control, unlock]() {
        const bool proceed = box->clickedButton() == proceed_button;
        const bool suppress = suppress_warning->isChecked();
        QTimer::singleShot(0, this, [this, proceed, suppress, pending, coin_control, unlock]() mutable {
            if (!proceed) {
                fNewRecipientAllowed = true;
                return;
            }
            if (suppress && model && model->getOptionsModel()) {
                model->getOptionsModel()->setOption(OptionsModel::ShowCpuFallbackWarning, false);
            }
            startAsyncSendPrepare(std::move(*pending), coin_control, std::move(unlock));
        });
    });
    GUIUtil::ShowModalDialogAsynchronously(box);
}

QMessageBox* SendCoinsDialog::createCpuFallbackWarning(QWidget* parent, const std::optional<cuckatoo::GpuDiscovery>& discovery)
{
    auto* box = new QMessageBox{QMessageBox::Warning, tr("Slower transfer preparation"),
                    tr("Graphics acceleration is not ready, so Quicksilver will use this computer's processor."),
                    QMessageBox::NoButton, parent};
    box->setObjectName(QStringLiteral("cpuFallbackSendWarning"));
    box->setInformativeText(tr("This may take many minutes. The transfer screen will stay responsive, and you can stop the work at any time."));
    const QString fault_details{gpusituation::FaultedCardDetails(discovery)};
    if (!fault_details.isEmpty()) box->setDetailedText(fault_details);
    auto* suppress_warning{new QCheckBox(tr("Don't warn me again"), box)};
    suppress_warning->setObjectName(QStringLiteral("cpuFallbackDontWarnAgain"));
    box->setCheckBox(suppress_warning);
    QPushButton* cancel_button{box->addButton(QMessageBox::Cancel)};
    QPushButton* proceed_button{box->addButton(tr("Use processor"), QMessageBox::AcceptRole)};
    proceed_button->setObjectName(QStringLiteral("cpuFallbackProceedButton"));
    box->setDefaultButton(cancel_button);
    return box;
}

void SendCoinsDialog::startAsyncSendPrepare(std::unique_ptr<VaultModelTransaction> transaction, CCoinControl coin_control, std::shared_ptr<VaultModel::UnlockContext> unlock)
{
    const quint64 generation = ++m_solve_generation;
    setSendControlsEnabled(false);
    beginSendWorkProgress();

    VaultModel* vault_model = model;
    auto attempt = vault_model->beginProofOfWorkAttempt();
    m_current_attempt = attempt;
    QPointer<SendCoinsDialog> self(this);
    QThread* thread = QThread::create([self, vault_model, transaction = std::move(transaction), coin_control, generation, unlock = std::move(unlock), attempt = std::move(attempt)]() mutable {
        auto progress_callback = [self, generation](uint32_t nonce) {
            if (!self) return;
            QMetaObject::invokeMethod(self, [self, generation, nonce]() {
                if (!self || !self->acceptSolveResult(generation)) return;
                self->updateSendWorkGraphs(nonce);
            }, Qt::QueuedConnection);
        };
        VaultModel::SendCoinsReturn status = vault_model->prepareTransaction(*transaction, coin_control, progress_callback, attempt);
        // Signed or failed: the keys are no longer needed, so relock now (F-519).
        unlock.reset();
        auto result = QSharedPointer<PreparedSendResult>::create(PreparedSendResult{
            std::move(transaction),
            status,
            generation,
        });
        attempt.reset();

        if (!self) {
            return;
        }

        QMetaObject::invokeMethod(self, [self, result]() {
            if (!self) return;
            self->finishSendPrepare(std::move(result->transaction), result->status, result->generation);
        }, Qt::QueuedConnection);
    });
    connect(thread, &QThread::finished, thread, &QObject::deleteLater);
    thread->start();
}

void SendCoinsDialog::sendButtonClicked([[maybe_unused]] bool checked)
{
    if(!model || !model->getOptionsModel())
        return;

    std::unique_ptr<VaultModelTransaction> transaction;
    CCoinControl coin_control;
    if (!prepareTransactionForAsync(transaction, coin_control)) return;
    QPointer<SendCoinsDialog> self(this);
    auto pending = std::make_shared<std::unique_ptr<VaultModelTransaction>>(std::move(transaction));
    model->requestUnlock([self, pending, coin_control](std::shared_ptr<VaultModel::UnlockContext> ctx) {
        if (!self) return;
        if (!ctx || !ctx->isValid()) {
            self->fNewRecipientAllowed = true;
            return;
        }
        self->confirmCpuFallbackIfNeededAndPrepare(std::move(*pending), coin_control, std::move(ctx));
    });
}

void SendCoinsDialog::bumpSolveGeneration()
{
    ++m_solve_generation;
    // Reach into the grind as well as disowning its result. Whoever asked for this
    // is entitled to have the machine stop working on their behalf.
    if (auto attempt = m_current_attempt.lock()) attempt->cancel();
}

void SendCoinsDialog::cancelSendWork()
{
    bumpSolveGeneration();
    setSendControlsEnabled(true);
    fNewRecipientAllowed = true;
    m_current_transaction.reset();
    m_send_work_update_timer.stop();
    updateSendWorkElapsed();
    ui->sendWorkStatusLabel->setText(tr("Proof-of-work canceled"));
    ui->sendWorkGraphsLabel->setText(tr("Graphs tried: canceled"));
    ui->sendWorkProgressBar->setRange(0, 1);
    ui->sendWorkProgressBar->setValue(0);
    ui->sendWorkProgressBar->setFormat(tr("Canceled"));
    ui->sendWorkCancelButton->setEnabled(false);
    ui->sendWorkProgressPanel->show();
}

void SendCoinsDialog::clear()
{
    bumpSolveGeneration();
    setSendControlsEnabled(true);
    hideSendWorkProgress();
    fNewRecipientAllowed = true;
    m_current_transaction.reset();

    // Clear coin control settings
    m_coin_control->UnSelectAll();
    ui->checkBoxCoinControlChange->setChecked(false);
    ui->lineEditCoinControlChange->clear();
    m_transfer_note->clear();
    coinControlUpdateLabels();

    // Remove entries until only one left
    while (QLayoutItem* item = ui->entries->takeAt(0)) {
        item->widget()->deleteLater();
        delete item;
    }
    addEntry();

    updateTabsAndLabels();
}

void SendCoinsDialog::reject()
{
    clear();
}

void SendCoinsDialog::accept()
{
    clear();
}

SendCoinsEntry *SendCoinsDialog::addEntry()
{
    SendCoinsEntry *entry = new SendCoinsEntry(platformStyle, this);
    entry->setModel(model);
    ui->entries->addWidget(entry);
    // Rows are counted and summed by !isHidden(), and a removed row is hidden.
    // A widget added to a visible page's layout is shown later, from a queued
    // call, so until then the new row would read as removed; show it now.
    entry->show();
    connect(entry, &SendCoinsEntry::removeEntry, this, &SendCoinsDialog::removeEntry);
    connect(entry, &SendCoinsEntry::useAvailableBalance, this, &SendCoinsDialog::useAvailableBalance);
    connect(entry, &SendCoinsEntry::payAmountChanged, this, &SendCoinsDialog::coinControlUpdateLabels);

    // Focus the field, so that entry can start immediately
    entry->clear();
    entry->focusAddress();
    ui->scrollAreaWidgetContents->resize(ui->scrollAreaWidgetContents->sizeHint());

    // Scroll to the newly added entry on a QueuedConnection because Qt doesn't
    // adjust the scroll area and scrollbar immediately when the widget is added.
    // Invoking on a DirectConnection will only scroll to the second-to-last entry.
    QMetaObject::invokeMethod(ui->scrollArea, [this] {
        if (ui->scrollArea->verticalScrollBar()) {
            ui->scrollArea->verticalScrollBar()->setValue(ui->scrollArea->verticalScrollBar()->maximum());
        }
    }, Qt::QueuedConnection);

    updateTabsAndLabels();
    return entry;
}

void SendCoinsDialog::updateTabsAndLabels()
{
    int index = 0;
    for (int i = 0; i < ui->entries->count(); ++i) {
        auto* entry = qobject_cast<SendCoinsEntry*>(ui->entries->itemAt(i)->widget());
        if (entry) entry->setIndex(++index);
    }
    setupTabChain(nullptr);
    coinControlUpdateLabels();
}

void SendCoinsDialog::removeEntry(SendCoinsEntry* entry)
{
    entry->hide();

    // If the last entry is about to be removed add an empty one
    if (ui->entries->count() == 1)
        addEntry();

    // Out of the list now, so the rows renumber without it.
    ui->entries->removeWidget(entry);
    entry->deleteLater();

    updateTabsAndLabels();
}

SendCoinsEntry* SendCoinsDialog::recipientRowOf(QWidget* widget) const
{
    for (QWidget* w = widget; w && w != this; w = w->parentWidget()) {
        auto* row = qobject_cast<SendCoinsEntry*>(w);
        if (!row) continue;
        // A removed row is hidden and out of the list until it is deleted.
        return ui->entries->indexOf(row) >= 0 && !row->isHidden() ? row : nullptr;
    }
    return nullptr;
}

SendCoinsEntry* SendCoinsDialog::shortcutTargetRow() const
{
    if (SendCoinsEntry* row = recipientRowOf(QApplication::focusWidget())) return row;
    if (m_last_focused_row && recipientRowOf(m_last_focused_row.data())) return m_last_focused_row.data();
    for (int i = 0; i < ui->entries->count(); ++i) {
        auto* row = qobject_cast<SendCoinsEntry*>(ui->entries->itemAt(i)->widget());
        if (row && !row->isHidden()) return row;
    }
    return nullptr;
}

void SendCoinsDialog::addRecipientShortcut(const QKeySequence& key, QAbstractButton* (SendCoinsEntry::*button)() const)
{
    auto* shortcut = new QShortcut(key, this);
    shortcut->setContext(Qt::WindowShortcut);
    connect(shortcut, &QShortcut::activated, this, [this, button] {
        if (SendCoinsEntry* row = shortcutTargetRow()) (row->*button)()->animateClick();
    });
}

QWidget *SendCoinsDialog::setupTabChain(QWidget *prev)
{
    for(int i = 0; i < ui->entries->count(); ++i)
    {
        SendCoinsEntry *entry = qobject_cast<SendCoinsEntry*>(ui->entries->itemAt(i)->widget());
        if(entry)
        {
            prev = entry->setupTabChain(prev);
        }
    }
    QWidget::setTabOrder(prev, m_transfer_note);
    QWidget::setTabOrder(m_transfer_note, ui->sendButton);
    QWidget::setTabOrder(ui->sendButton, ui->clearButton);
    QWidget::setTabOrder(ui->clearButton, ui->addButton);
    return ui->addButton;
}

void SendCoinsDialog::setAddress(const QString &address)
{
    SendCoinsEntry *entry = nullptr;
    // Replace the first entry if it is still unused
    if(ui->entries->count() == 1)
    {
        SendCoinsEntry *first = qobject_cast<SendCoinsEntry*>(ui->entries->itemAt(0)->widget());
        if(first->isClear())
        {
            entry = first;
        }
    }
    if(!entry)
    {
        entry = addEntry();
    }

    entry->setAddress(address);
}

void SendCoinsDialog::pasteEntry(const SendCoinsRecipient &rv)
{
    if (!fNewRecipientAllowed) {
        // A transfer is being prepared or confirmed. Its recipients are fixed,
        // so say why nothing was added rather than leave the page as it was
        // with no word (c05b-11).
        Q_EMIT message(tr("Transfer Quicksilver"),
                       tr("A transfer is already being prepared, so this recipient was not added. Finish or cancel that transfer, then try again."),
                       CClientUIInterface::MSG_WARNING);
        return;
    }

    SendCoinsEntry *entry = nullptr;
    // Replace the first entry if it is still unused
    if(ui->entries->count() == 1)
    {
        SendCoinsEntry *first = qobject_cast<SendCoinsEntry*>(ui->entries->itemAt(0)->widget());
        if(first->isClear())
        {
            entry = first;
        }
    }
    if(!entry)
    {
        entry = addEntry();
    }

    entry->setValue(rv);
    updateTabsAndLabels();
}

bool SendCoinsDialog::handlePaymentRequest(const SendCoinsRecipient &rv)
{
    // Just paste the entry, all pre-checks
    // are done in paymentserver.cpp.
    pasteEntry(rv);
    return true;
}

void SendCoinsDialog::setBalance(const interfaces::VaultBalances& balances)
{
    if(model && model->getOptionsModel())
    {
        m_spendable = balances.balance;
        refreshTransferSummary();
    }
}

void SendCoinsDialog::refreshBalance()
{
    setBalance(model->getCachedBalance());
}

void SendCoinsDialog::processSendCoinsReturn(const VaultModel::SendCoinsReturn &sendCoinsReturn)
{
    QPair<QString, CClientUIInterface::MessageBoxFlags> msgParams;
    // Default to a warning message, override if error message is needed
    msgParams.second = CClientUIInterface::MSG_WARNING;

    // TransactionCommitFailed and OkNotAcceptedYet come from VaultModel::sendCoins();
    // the other status values come from preparing the transfer.
    switch(sendCoinsReturn.status)
    {
    case VaultModel::InvalidAddress:
        msgParams.first = tr("The recipient address is not valid. Please recheck.");
        break;
    case VaultModel::InvalidAmount:
        msgParams.first = tr("The transfer amount must be larger than 0.");
        break;
    case VaultModel::AmountExceedsBalance:
        msgParams.first = tr("The amount exceeds your balance.");
        break;
    case VaultModel::DuplicateAddress:
        msgParams.first = tr("Duplicate address found: addresses should only be used once each.");
        break;
    case VaultModel::AddressNotPostQuantum:
        msgParams.first = tr("Only slhdsa addresses are accepted.");
        msgParams.second = CClientUIInterface::MSG_ERROR;
        break;
    case VaultModel::VaultSyncUnavailable:
        msgParams.first = tr("Transfer is waiting for vault header sync. Start consensus or wait for the thin header source before sending.");
        break;
    case VaultModel::TransactionCreationFailed:
        // Prefer what the layer that failed had to say. Only when nothing was
        // reported does the transfer get described in the abstract.
        msgParams.first = sendCoinsReturn.reason.isEmpty()
            ? tr("The transfer could not be prepared.")
            : sendCoinsReturn.reason;
        msgParams.second = CClientUIInterface::MSG_ERROR;
        break;
    case VaultModel::TransactionCommitFailed:
        msgParams.first = sendCoinsReturn.reason.isEmpty()
            ? tr("The transfer was rejected and was not saved to the vault.")
            : sendCoinsReturn.reason;
        msgParams.second = CClientUIInterface::MSG_ERROR;
        break;
    case VaultModel::OkNotAcceptedYet:
        // A warning, not an error: the vault kept the transfer and offers it
        // again. The client message box is plain text, so the signed lead
        // sentence carries no bold here.
        msgParams.first = sendCoinsReturn.reason == QLatin1String("relaypool full")
            ? tr("Transfer saved, not sent yet. This node's relay pool is full, so it did not accept the transfer. Your vault will offer it again automatically. A transfer carrying more proof of work is more likely to be accepted.")
            : tr("Transfer saved, not sent yet. This node did not accept it: %1. Your vault will offer it again automatically.").arg(sendCoinsReturn.reason);
        break;
    // included to prevent a compiler warning.
    case VaultModel::OK:
    default:
        return;
    }

    if (sendCoinsReturn.solver_configuration_required) {
        auto* box = new QMessageBox(QMessageBox::Critical, tr("Transfer Quicksilver"), msgParams.first,
                                    QMessageBox::NoButton, this);
        QPushButton* settings_button = box->addButton(tr("Open graphics settings"), QMessageBox::ActionRole);
        box->addButton(QMessageBox::Ok);
        connect(box, &QMessageBox::finished, this, [this, box, settings_button] {
            if (box->clickedButton() == settings_button) Q_EMIT solverSettingsRequested();
        });
        GUIUtil::ShowModalDialogAsynchronously(box);
        return;
    }

    Q_EMIT message(tr("Transfer Quicksilver"), msgParams.first, msgParams.second);
}

void SendCoinsDialog::useAvailableBalance(SendCoinsEntry* entry)
{
    // Same behavior as send: if we have selected coins, only obtain their available balance.
    // Copy to avoid modifying the member's data.
    CCoinControl coin_control = *m_coin_control;
    coin_control.m_allow_other_inputs = !coin_control.HasSelected();

    // Calculate available amount to send. A vault that cannot answer right now
    // (busy, or waiting for its headers) leaves the amount as it was and says
    // so; a silent 0 reads as an empty vault (c05b-25).
    const std::optional<CAmount> available{model->tryGetAvailableBalance(&coin_control)};
    if (!available) {
        Q_EMIT message(tr("Transfer Quicksilver"),
                       tr("The available balance cannot be read right now, so the amount was not changed. Try again in a moment."),
                       CClientUIInterface::MSG_WARNING);
        return;
    }
    CAmount amount = *available;
    for (int i = 0; i < ui->entries->count(); ++i) {
        SendCoinsEntry* e = qobject_cast<SendCoinsEntry*>(ui->entries->itemAt(i)->widget());
        if (e && !e->isHidden() && e != entry) {
            amount -= e->getValue().amount;
        }
    }

    if (amount > 0) {
      entry->setAmount(amount);
    } else {
      entry->setAmount(0);
    }
}

// Coin Control: copy label "Quantity" to clipboard
void SendCoinsDialog::coinControlClipboardQuantity()
{
    GUIUtil::setClipboard(ui->labelCoinControlQuantity->text());
}

// Coin Control: copy label "Amount" to clipboard
void SendCoinsDialog::coinControlClipboardAmount()
{
    if (valuesHidden()) return;
    const auto unit = model && model->getOptionsModel() ? model->getOptionsModel()->getDisplayUnit() : QuicksilverUnit::HGS;
    const CAmount amount = static_cast<CAmount>(ui->labelCoinControlAmount->property(CoinControlDialog::kRawAmountProperty).toLongLong());
    GUIUtil::setClipboard(QuicksilverUnits::formatForCopy(unit, amount));
}

// Coin Control: copy label "Change" to clipboard
void SendCoinsDialog::coinControlClipboardChange()
{
    if (valuesHidden()) return;
    const auto unit = model && model->getOptionsModel() ? model->getOptionsModel()->getDisplayUnit() : QuicksilverUnit::HGS;
    const CAmount amount = static_cast<CAmount>(ui->labelCoinControlChange->property(CoinControlDialog::kRawAmountProperty).toLongLong());
    GUIUtil::setClipboard(QuicksilverUnits::formatForCopy(unit, amount));
}

// Coin Control: settings menu - coin control enabled/disabled by user
void SendCoinsDialog::coinControlFeatureChanged(bool checked)
{
    ui->frameCoinControl->setVisible(checked);

    if (!checked && model) { // input selection disabled
        m_coin_control = std::make_unique<CCoinControl>();
        // The new state has no custom change address, so the box and the address
        // that claimed one go too (S0243-A-06).
        ui->checkBoxCoinControlChange->setChecked(false);
        ui->lineEditCoinControlChange->clear();
        ui->labelCoinControlChangeLabel->clear();
    }

    coinControlUpdateLabels();
}

// Coin Control: button inputs -> show actual coin control dialog
void SendCoinsDialog::coinControlButtonClicked()
{
    auto dlg = new CoinControlDialog(*m_coin_control, model, platformStyle, nullptr, payAmounts());
    connect(dlg, &QDialog::finished, this, &SendCoinsDialog::coinControlUpdateLabels);
    GUIUtil::ShowModalDialogAsynchronously(dlg);
}

// Coin Control: checkbox custom change address
void SendCoinsDialog::coinControlChangeChecked(int state)
{
    if (state == Qt::Unchecked)
    {
        m_coin_control->destChange = CNoDestination();
        ui->labelCoinControlChangeLabel->clear();
    }
    else
        // use this to re-validate an already entered address
        coinControlChangeEdited(ui->lineEditCoinControlChange->text());

    ui->lineEditCoinControlChange->setEnabled((state == Qt::Checked));
    ui->lineEditCoinControlChange->setVisible(state == Qt::Checked);
    ui->labelCoinControlChangeLabel->setVisible(state == Qt::Checked);
}

// Coin Control: custom change address changed
void SendCoinsDialog::coinControlChangeEdited(const QString& text)
{
    if (model && model->getAddressTableModel())
    {
        // Default to no change address until verified
        m_coin_control->destChange = CNoDestination();
        ui->labelCoinControlChangeLabel->setStyleSheet("QLabel{color:red;}");

        const CTxDestination dest = DecodeDestination(text.toStdString());

        if (text.isEmpty()) // Nothing entered
        {
            ui->labelCoinControlChangeLabel->setText("");
        }
        else if (!IsValidDestination(dest)) // Invalid address
        {
            ui->labelCoinControlChangeLabel->setText(tr("Warning: Invalid Quicksilver address"));
        }
        else // Valid address
        {
            if (!model->vault().isSpendable(dest)) {
                ui->labelCoinControlChangeLabel->setText(tr("Warning: Unknown change address"));

                if (findChild<QMessageBox*>(QStringLiteral("customChangeAddressConfirm"))) {
                    return;
                }

                auto* box = new QMessageBox(this);
                box->setObjectName(QStringLiteral("customChangeAddressConfirm"));
                box->setIcon(QMessageBox::Question);
                box->setWindowTitle(tr("Confirm custom change address"));
                box->setText(tr("The address you selected for change is not part of this vault. Any or all funds in your vault may be sent to this address. Are you sure?"));
                box->setStandardButtons(QMessageBox::Yes | QMessageBox::Cancel);
                box->setDefaultButton(QMessageBox::Cancel);
                const QString confirmed_text = text;
                QPointer<SendCoinsDialog> self{this};
                GUIUtil::ShowModalMessageBoxAsynchronously(box, [self, dest, confirmed_text](int result, QAbstractButton*) {
                    if (!self || self->ui->lineEditCoinControlChange->text() != confirmed_text) return;
                    if (result == QMessageBox::Yes) {
                        self->m_coin_control->destChange = dest;
                        return;
                    }
                    self->ui->lineEditCoinControlChange->setText("");
                    self->ui->labelCoinControlChangeLabel->setStyleSheet("QLabel{color:black;}");
                    self->ui->labelCoinControlChangeLabel->setText("");
                });
            }
            else // Known change address
            {
                ui->labelCoinControlChangeLabel->setStyleSheet("QLabel{color:black;}");

                // Query label
                QString associatedLabel = model->getAddressTableModel()->labelForAddress(text);
                if (!associatedLabel.isEmpty())
                    ui->labelCoinControlChangeLabel->setText(associatedLabel);
                else
                    ui->labelCoinControlChangeLabel->setText(tr("(no label)"));

                m_coin_control->destChange = dest;
            }
        }
    }
}

// Coin Control: update labels
QList<CAmount> SendCoinsDialog::payAmounts() const
{
    QList<CAmount> amounts;
    for (int i = 0; i < ui->entries->count(); ++i) {
        SendCoinsEntry* entry = qobject_cast<SendCoinsEntry*>(ui->entries->itemAt(i)->widget());
        if (entry && !entry->isHidden()) amounts.append(entry->getValue().amount);
    }
    return amounts;
}

void SendCoinsDialog::coinControlUpdateLabels()
{
    if (!model || !model->getOptionsModel())
        return;

    if (m_coin_control->HasSelected())
    {
        // actual coin control calculation
        CoinControlDialog::updateLabels(*m_coin_control, model, this, payAmounts());

        // show coin control stats
        ui->labelCoinControlAutomaticallySelected->hide();
        ui->widgetCoinControl->show();
    }
    else
    {
        // hide coin control stats
        ui->labelCoinControlAutomaticallySelected->show();
        ui->widgetCoinControl->hide();
        ui->labelCoinControlInsuffFunds->hide();
    }

    refreshTransferSummary();
}

namespace {
QLabel* ColumnHead(const QString& text, QWidget* parent)
{
    auto* label = new QLabel(text, parent);
    label->setProperty("class", QStringLiteral("benchColumnHead"));
    QFont font = label->font();
    font.setLetterSpacing(QFont::AbsoluteSpacing, 1.5);
    label->setFont(font);
    return label;
}
} // namespace

void SendCoinsDialog::createTransferSummary()
{
    // Take the form's parts out of the stacked .ui layout; they are laid out
    // here as two panels: the recipients with their inputs, and the summary.
    for (QWidget* widget : {static_cast<QWidget*>(ui->frameCoinControl), static_cast<QWidget*>(ui->scrollArea),
                            static_cast<QWidget*>(ui->sendWorkDisclosureLabel), static_cast<QWidget*>(ui->sendWorkProgressPanel)}) {
        ui->verticalLayout->removeWidget(widget);
    }
    for (QWidget* widget : {ui->sendButton, ui->clearButton, ui->addButton}) {
        ui->horizontalLayout->removeWidget(widget);
    }
    // removeItem() leaves the row with no parent, so it is ours to free; its
    // buttons were taken out above and stay children of this dialog.
    ui->verticalLayout->removeItem(ui->horizontalLayout);
    delete ui->horizontalLayout;
    ui->horizontalLayout = nullptr;
    ui->verticalLayout->setContentsMargins(14, 14, 14, 14);

    // TRANSFER · RECIPIENTS: one line per recipient under column heads, then
    // the inputs line.
    auto* recipients = new QFrame(this);
    recipients->setObjectName(QStringLiteral("transferRecipientsPanel"));
    recipients->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Maximum);
    QVBoxLayout* body = BenchPanel::Install(recipients, tr("Transfer") + QStringLiteral(" \u00B7 ") + tr("Recipients")).body;
    body->setContentsMargins(12, 12, 12, 12);
    body->setSpacing(10);

    auto* header = new QWidget(recipients);
    header->setObjectName(QStringLiteral("transferRecipientsHeader"));
    auto* header_row = new QHBoxLayout(header);
    header_row->setContentsMargins(0, 0, 0, 0);
    header_row->setSpacing(SendCoinsEntry::SPACING);
    auto* index_head = ColumnHead(QStringLiteral("#"), header);
    index_head->setFixedWidth(SendCoinsEntry::INDEX_WIDTH);
    header_row->addWidget(index_head);
    header_row->addWidget(ColumnHead(tr("Address").toUpper(), header), 1);
    body->addWidget(header);

    ui->scrollArea->setFrameShape(QFrame::NoFrame);
    ui->scrollArea->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Maximum);
    ui->entries->setSpacing(8);
    body->addWidget(ui->scrollArea);

    auto* more = new QHBoxLayout;
    more->setSpacing(8);
    for (QPushButton* button : {ui->addButton, ui->clearButton}) {
        button->setIcon(QIcon());
        button->setProperty("class", QStringLiteral("benchQuiet"));
        more->addWidget(button);
    }
    more->addStretch();
    body->addLayout(more);

    auto* note_key = new QLabel(tr("Transfer Note"), recipients);
    note_key->setObjectName(QStringLiteral("transferNoteKey"));
    note_key->setProperty("class", QStringLiteral("benchKey"));
    m_transfer_note = new QLineEdit(recipients);
    m_transfer_note->setObjectName(QStringLiteral("transferNote"));
    // Typing or pasting past the byte limit inserts only what fits (ruling 4 A).
    m_transfer_note->setValidator(new TransferNoteValidator(m_transfer_note));
    note_key->setBuddy(m_transfer_note);
    auto* note_hint = new QLabel(tr("For your records only — it is not sent with the transfer."), recipients);
    note_hint->setObjectName(QStringLiteral("transferNoteHint"));
    note_hint->setProperty("class", QStringLiteral("benchNote"));
    note_hint->setWordWrap(true);
    body->addWidget(note_key);
    body->addWidget(m_transfer_note);
    body->addWidget(note_hint);

    // The rule belongs to the inputs line.
    auto* rule = new QFrame(ui->frameCoinControl);
    rule->setObjectName(QStringLiteral("benchRule"));
    rule->setFixedHeight(1);
    ui->verticalLayoutCoinControl2->insertWidget(0, rule);
    ui->verticalLayoutCoinControl2->insertSpacing(1, 8);

    // Inputs: one line, the coin control command at its right; the selected
    // inputs and the custom change address show under it when used.
    ui->labelCoinControlFeatures->hide();
    auto* inputs_key = new QLabel(tr("Inputs"), ui->frameCoinControl);
    inputs_key->setProperty("class", QStringLiteral("benchKey"));
    ui->horizontalLayoutCoinControl2->insertWidget(0, inputs_key);
    ui->horizontalLayoutCoinControl2->removeWidget(ui->pushButtonCoinControl);
    // The custom change address is a choice on the same line; its address
    // field opens under the line only once the choice is made.
    ui->horizontalLayoutCoinControl4->removeWidget(ui->checkBoxCoinControlChange);
    ui->horizontalLayoutCoinControl2->addWidget(ui->checkBoxCoinControlChange);
    ui->horizontalLayoutCoinControl2->addWidget(ui->pushButtonCoinControl);
    ui->lineEditCoinControlChange->setVisible(false);
    ui->labelCoinControlChangeLabel->setVisible(false);
    ui->horizontalLayoutCoinControl2->setSpacing(10);
    ui->pushButtonCoinControl->setProperty("class", QStringLiteral("benchQuiet"));
    ui->labelCoinControlAutomaticallySelected->setProperty("class", QStringLiteral("benchValue"));
    ui->labelCoinControlAutomaticallySelected->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    ui->verticalLayoutCoinControl2->setContentsMargins(0, 0, 0, 0);
    ui->verticalLayoutCoinControl2->setSpacing(0);
    ui->verticalLayoutCoinControl->setContentsMargins(0, 0, 0, 0);
    ui->verticalLayoutCoinControl->setSpacing(6);
    ui->verticalSpacerCoinControl->changeSize(0, 0, QSizePolicy::Minimum, QSizePolicy::Fixed);
    ui->frameCoinControl->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Maximum);
    body->addWidget(ui->frameCoinControl);

    auto* column = new QVBoxLayout;
    column->setSpacing(12);
    column->addWidget(recipients);
    column->addWidget(ui->sendWorkProgressPanel);
    column->addStretch(1);

    // SUMMARY: label/value rows, the notes, and the one primary command.
    auto* panel = new QFrame(this);
    panel->setObjectName(QStringLiteral("transferSummaryPanel"));
    panel->setFixedWidth(330);
    panel->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Maximum);
    QVBoxLayout* summary = BenchPanel::Install(panel, tr("Summary")).body;
    summary->setContentsMargins(12, 12, 12, 12);
    summary->setSpacing(10);
    auto* rows_host = new QWidget(panel);
    QGridLayout* rows = BenchPanel::MakeRows(rows_host);
    rows->setVerticalSpacing(9);
    const auto add_row = [rows_host, rows](const QString& name, const QString& caption, QLabel** key_out = nullptr) {
        return BenchPanel::AddRow(rows, caption, name, rows_host, key_out);
    };
    m_summary_from = add_row(QStringLiteral("transferSummaryFrom"), tr("From"));
    m_summary_spendable = add_row(QStringLiteral("transferSummarySpendable"), tr("Spendable"), &m_summary_spendable_key);
    m_summary_recipients = add_row(QStringLiteral("transferSummaryRecipients"), tr("Recipients"));
    m_summary_total = add_row(QStringLiteral("transferSummaryTotal"), tr("Sending"));
    m_summary_remaining = add_row(QStringLiteral("transferSummaryRemaining"), tr("Spendable after"));
    summary->addWidget(rows_host);

    m_summary_flag = new QLabel(tr("Above spendable balance"), panel);
    m_summary_flag->setObjectName(QStringLiteral("transferSummaryFlag"));
    m_summary_flag->setProperty("class", QStringLiteral("benchNote"));
    m_summary_flag->setProperty("benchTone", QStringLiteral("warn"));
    m_summary_flag->setWordWrap(true);
    m_summary_flag->hide();
    summary->addWidget(m_summary_flag);

    // Review follows the figures it acts on, at its own width; the notes on
    // how the transfer is prepared come after it rather than burying it.
    ui->sendButton->setProperty("class", QStringLiteral("primaryActionButton"));
    summary->addWidget(ui->sendButton, 0, Qt::AlignRight);

    // The full-amount line and the preparation notice.
    ui->sendWorkDisclosureLabel->setProperty("class", QStringLiteral("benchNote"));
    ui->sendWorkDisclosureLabel->setWordWrap(true);
    summary->addWidget(ui->sendWorkDisclosureLabel);
    // When the processor will take over, that line reads as a warning, so it
    // is noticed before Review (F-453).
    m_acceleration_warning = new QLabel(panel);
    m_acceleration_warning->setObjectName(QStringLiteral("sendWorkAccelerationWarning"));
    m_acceleration_warning->setProperty("class", QStringLiteral("benchNote"));
    m_acceleration_warning->setProperty("benchTone", QStringLiteral("warn"));
    m_acceleration_warning->setWordWrap(true);
    m_acceleration_warning->hide();
    summary->addWidget(m_acceleration_warning);

    auto* side = new QVBoxLayout;
    side->addWidget(panel);
    side->addStretch(1);

    auto* row = new QHBoxLayout;
    row->setSpacing(12);
    row->addLayout(column, 1);
    row->addLayout(side);
    ui->verticalLayout->addLayout(row, 1);
}

void SendCoinsDialog::refreshTransferSummary()
{
    if (!m_summary_total) return;

    int count = 0;
    CAmount total = 0;
    for (int i = 0; i < ui->entries->count(); ++i) {
        auto* entry = qobject_cast<SendCoinsEntry*>(ui->entries->itemAt(i)->widget());
        if (!entry || entry->isHidden()) continue;
        ++count;
        total += entry->getValue().amount;
    }

    m_summary_recipients->setText(QString::number(count));
    const bool over = total > m_spendable;
    const CAmount left = over ? 0 : m_spendable - total;
    if (model && model->getOptionsModel()) {
        const auto unit = model->getOptionsModel()->getDisplayUnit();
        const auto format_amount = [unit](CAmount amount) {
            return QuicksilverUnits::formatInlineWithPrivacy(unit, amount, QuicksilverUnits::SeparatorStyle::ALWAYS, false);
        };
        m_summary_total->setText(format_amount(total));
        m_summary_spendable->setText(format_amount(m_spendable));
        m_summary_remaining->setText(format_amount(left));
    }
    m_summary_flag->setVisible(over);
}

SendConfirmationDialog::SendConfirmationDialog(const QString& title, const QString& text, const QString& informative_text, const QString& detailed_text, int _secDelay, bool enable_send, bool always_show_unsigned, QWidget* parent)
    : QMessageBox(parent), secDelay(_secDelay), m_enable_send(enable_send)
{
    setIcon(QMessageBox::Question);
    setWindowTitle(title); // On macOS, the window title is ignored (as required by the macOS Guidelines).
    setText(text);
    setInformativeText(informative_text);
    setDetailedText(detailed_text);
    setStandardButtons(QMessageBox::Yes | QMessageBox::Cancel);
    if (always_show_unsigned || !enable_send) addButton(QMessageBox::Save);
    setDefaultButton(QMessageBox::Cancel);
    yesButton = button(QMessageBox::Yes);
    if (confirmButtonText.isEmpty()) {
        confirmButtonText = yesButton->text();
    }
    m_psqt_button = button(QMessageBox::Save);
    updateButtons();
    connect(&countDownTimer, &QTimer::timeout, this, &SendConfirmationDialog::countDown);
}

void SendConfirmationDialog::showEvent(QShowEvent* event)
{
    QMessageBox::showEvent(event);
    updateButtons();
    if (!countDownTimer.isActive()) {
        countDownTimer.start(1s);
    }
}

void SendConfirmationDialog::countDown()
{
    secDelay--;
    updateButtons();

    if(secDelay <= 0)
    {
        countDownTimer.stop();
    }
}

void SendConfirmationDialog::updateButtons()
{
    if(secDelay > 0)
    {
        yesButton->setEnabled(false);
        yesButton->setText(confirmButtonText + (m_enable_send ? (" (" + QString::number(secDelay) + ")") : QString("")));
        if (m_psqt_button) {
            m_psqt_button->setEnabled(false);
            m_psqt_button->setText(m_psqt_button_text + " (" + QString::number(secDelay) + ")");
        }
    }
    else
    {
        yesButton->setEnabled(m_enable_send);
        yesButton->setText(confirmButtonText);
        if (m_psqt_button) {
            m_psqt_button->setEnabled(true);
            m_psqt_button->setText(m_psqt_button_text);
        }
    }
}
