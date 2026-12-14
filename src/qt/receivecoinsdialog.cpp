// Copyright (c) 2011-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/receivecoinsdialog.h>
#include <qt/forms/ui_receivecoinsdialog.h>

#include <qt/addresstablemodel.h>
#include <qt/benchpanel.h>
#include <qt/guiutil.h>
#include <qt/optionsmodel.h>
#include <qt/quicksilverunits.h>
#include <qt/receiverequestdialog.h>
#include <qt/recentrequeststablemodel.h>
#include <qt/vaultmodel.h>

#include <algorithm>

#include <QAction>
#include <QHeaderView>
#include <QMessageBox>
#include <QPointer>
#include <QSettings>
#include <QSignalBlocker>
#include <QVariant>

ReceiveCoinsDialog::ReceiveCoinsDialog(QWidget *parent) :
    QDialog(parent, GUIUtil::dialog_flags),
    ui(new Ui::ReceiveCoinsDialog)
{
    ui->setupUi(this);

    // A command is its words (F-442): the text buttons carry no icon.
    for (QPushButton* button : {ui->clearButton, ui->receiveButton, ui->showRequestButton, ui->removeRequestButton}) {
        button->setIcon(QIcon());
    }

    // The request form and the request history are Bench panels, on the
    // page margins the other pages use.
    ui->verticalLayout->setContentsMargins(14, 14, 14, 14);
    ui->verticalLayout->setSpacing(12);
    BenchPanel::Wrap(ui->receiveRequestPanel, QStringLiteral("receiveRequestBenchPanel"), tr("Request"));
    BenchPanel::Wrap(ui->receiveHistoryPanel, QStringLiteral("receiveHistoryBenchPanel"), tr("Recent requests"));
    for (QPushButton* button : {ui->clearButton, ui->showRequestButton, ui->removeRequestButton}) {
        button->setProperty("class", QStringLiteral("benchQuiet"));
    }
    ui->recentRequestsView->setProperty("class", QStringLiteral("benchTable"));
    for (QLabel* label : {ui->label, ui->label_2, ui->label_3, ui->addressFormatLabel}) {
        label->setProperty("class", QStringLiteral("benchKey"));
        label->setAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    }
    ui->label_5->setProperty("class", QStringLiteral("benchNote"));
    ui->addressFormatAdvice->setProperty("class", QStringLiteral("benchNote"));
    ui->addressType->setSizePolicy(QSizePolicy::Maximum, QSizePolicy::Fixed);
    connect(ui->addressType, qOverload<int>(&QComboBox::currentIndexChanged), this, [this](int index) {
        ui->addressFormatAdvice->setText(ui->addressType->itemData(index, Qt::ToolTipRole).toString());
    });
    ui->gridLayout->setHorizontalSpacing(12);
    ui->gridLayout->setVerticalSpacing(8);
    ui->recentRequestsView->horizontalHeader()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    // The page scrolls in the main window, which gives it its preferred height for
    // the width it has. The list's preferred height is Qt's default box (192 px),
    // which made the page 36 px taller than a 1200x800 window's viewport and put
    // Show and Remove below the fold (F-722). The list takes the room left over
    // instead, and keeps a header and three rows before the page scrolls.
    ui->recentRequestsView->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Ignored);
    ui->recentRequestsView->ensurePolished();
    ui->recentRequestsView->setMinimumHeight(ui->recentRequestsView->horizontalHeader()->sizeHint().height()
                                             + 3 * ui->recentRequestsView->verticalHeader()->defaultSectionSize()
                                             + 2 * ui->recentRequestsView->frameWidth());

    // context menu
    contextMenu = new QMenu(this);
    copyURIAction = contextMenu->addAction(tr("Copy &URI"), this, &ReceiveCoinsDialog::copyURI);
    contextMenu->addAction(tr("&Copy address"), this, &ReceiveCoinsDialog::copyAddress);
    copyLabelAction = contextMenu->addAction(tr("Copy &label"), this, &ReceiveCoinsDialog::copyLabel);
    copyMessageAction = contextMenu->addAction(tr("Copy &message"), this, &ReceiveCoinsDialog::copyMessage);
    copyAmountAction = contextMenu->addAction(tr("Copy &amount"), this, &ReceiveCoinsDialog::copyAmount);
    connect(ui->recentRequestsView, &QWidget::customContextMenuRequested, this, &ReceiveCoinsDialog::showMenu);

    connect(ui->clearButton, &QPushButton::clicked, this, &ReceiveCoinsDialog::clear);

    QTableView* tableView = ui->recentRequestsView;
    tableView->verticalHeader()->hide();
    tableView->setAlternatingRowColors(true);
    tableView->setSelectionBehavior(QAbstractItemView::SelectRows);
    tableView->setSelectionMode(QAbstractItemView::ContiguousSelection);
}

void ReceiveCoinsDialog::setModel(VaultModel *_model)
{
    this->model = _model;

    if(_model && _model->getOptionsModel())
    {
        _model->getRecentRequestsTableModel()->sort(RecentRequestsTableModel::Date, Qt::DescendingOrder);
        connect(_model->getOptionsModel(), &OptionsModel::displayUnitChanged, this, &ReceiveCoinsDialog::updateDisplayUnit);
        updateDisplayUnit();

        QTableView* tableView = ui->recentRequestsView;
        tableView->setModel(_model->getRecentRequestsTableModel());
        QHeaderView* header = tableView->horizontalHeader();
        header->restoreState(QSettings().value("RecentRequestsViewHeaderState").toByteArray());
        header->setStretchLastSection(false);
        header->setSectionResizeMode(RecentRequestsTableModel::Date, QHeaderView::ResizeToContents);
        header->setSectionResizeMode(RecentRequestsTableModel::Label, QHeaderView::Stretch);
        header->setSectionResizeMode(RecentRequestsTableModel::Message, QHeaderView::Stretch);
        header->setSectionResizeMode(RecentRequestsTableModel::Amount, QHeaderView::ResizeToContents);
        tableView->sortByColumn(RecentRequestsTableModel::Date, Qt::DescendingOrder);

        connect(tableView->selectionModel(),
            &QItemSelectionModel::selectionChanged, this,
            &ReceiveCoinsDialog::recentRequestsView_selectionChanged);

        updateAddressTypes();

        // The offered formats and the button follow the vault's receiving
        // descriptors as they are activated or removed (F-708).
        connect(model, &VaultModel::canGetAddressesChanged, this, &ReceiveCoinsDialog::updateAddressTypes);
    }
}

void ReceiveCoinsDialog::updateAddressTypes()
{
    if (!model) return;
    // Offer each format only when the vault has an active receiving descriptor
    // for it (F-708), with the advice visible beside the choice. A rebuild keeps
    // the current choice while it is still offered.
    const QVariant previous = ui->addressType->currentData();
    const QSignalBlocker block(ui->addressType);
    ui->addressType->clear();
    int keep{-1};
    // F-724: slhdsa (witness v2) is offered from the post-quantum fork height; the vault makes none before.
    const bool offer_slhdsa{model->vault().isPQActive() && model->vault().hasActiveReceiveDescriptor(OutputType::SLHDSA)};
    const bool slhdsa_changed{offer_slhdsa != m_slhdsa_offered};
    m_slhdsa_offered = offer_slhdsa;
    auto add_address_type = [&](OutputType type, const QString& text, const QString& tooltip) {
        if (!model->vault().hasActiveReceiveDescriptor(type)) return;
        const auto index = ui->addressType->count();
        ui->addressType->addItem(text, (int) type);
        ui->addressType->setItemData(index, tooltip, Qt::ToolTipRole);
        if (previous.isValid() && previous.toInt() == int(type)) keep = index;
        if (model->vault().getDefaultAddressType() == type) ui->addressType->setCurrentIndex(index);
    };
    // D8: from the fork height slhdsa is the only type, so there is no choice to show.
    const bool pq_only{model->vault().isPQActive()};
    if (offer_slhdsa) {
        // The hidden combo only carries the type the receive button asks for, so the item needs no text.
        add_address_type(OutputType::SLHDSA, QString(), QString());
    }
    if (!pq_only) {
        add_address_type(OutputType::BECH32, tr("Bech32 (recommended)"), tr("Recommended. Smaller transfers and better protection against mistyped addresses."));
        add_address_type(OutputType::BASE58, tr("Base58"), tr("Not recommended: larger transfers and weaker typo protection."));
    }
    if (keep >= 0 && !slhdsa_changed) ui->addressType->setCurrentIndex(keep);
    ui->addressFormatAdvice->setText(ui->addressType->currentData(Qt::ToolTipRole).toString());
    ui->addressFormatLabel->setVisible(!pq_only);
    ui->addressType->setVisible(!pq_only);
    ui->addressFormatAdvice->setVisible(!pq_only);

    // The button needs a vault that can give out addresses and a type to ask for:
    // an empty combo would otherwise read as OutputType 0 (Base58).
    ui->receiveButton->setEnabled(model->vault().canGetAddresses() && ui->addressType->count() > 0);
}

void ReceiveCoinsDialog::showEvent(QShowEvent* event)
{
    QDialog::showEvent(event);
    updateAddressTypes();
}

ReceiveCoinsDialog::~ReceiveCoinsDialog()
{
    // Only a page that had a model laid the columns out (S0240-A-05).
    if (model) {
        QSettings settings;
        settings.setValue("RecentRequestsViewHeaderState", ui->recentRequestsView->horizontalHeader()->saveState());
    }
    delete ui;
}

void ReceiveCoinsDialog::clear()
{
    ui->reqAmount->clear();
    ui->reqLabel->setText("");
    ui->reqMessage->setText("");
    updateDisplayUnit();
}

void ReceiveCoinsDialog::reject()
{
    clear();
}

void ReceiveCoinsDialog::accept()
{
    clear();
}

void ReceiveCoinsDialog::updateDisplayUnit()
{
    if(model && model->getOptionsModel())
    {
        ui->reqAmount->setDisplayUnit(model->getOptionsModel()->getDisplayUnit());
    }
}

void ReceiveCoinsDialog::on_receiveButton_clicked()
{
    if(!model || !model->getOptionsModel() || !model->getAddressTableModel() || !model->getRecentRequestsTableModel())
        return;

    const QLineEdit* amount_edit = ui->reqAmount->findChild<QLineEdit*>();
    if (amount_edit && !amount_edit->text().trimmed().isEmpty() && !ui->reqAmount->validate()) return;

    QString label = ui->reqLabel->text();
    /* Generate new receiving address */
    // No offered type means no request: never read an empty combo as type 0 (F-708).
    const QVariant type_data = ui->addressType->currentData();
    if (!type_data.isValid()) return;
    const OutputType address_type = static_cast<OutputType>(type_data.toInt());
    QString address = model->getAddressTableModel()->addRow(AddressTableModel::Receive, label, "", address_type);
    if (model->getAddressTableModel()->getEditStatus() == AddressTableModel::EditStatus::VAULT_UNLOCK_FAILURE) {
        QPointer<ReceiveCoinsDialog> self(this);
        model->requestUnlock([self, label, address_type](std::shared_ptr<VaultModel::UnlockContext> ctx) {
            if (!self) return;
            if (!ctx || !ctx->isValid()) {
                self->finishReceiveRequest(QString(), label, address_type);
                return;
            }
            const QString unlocked_address = self->model->getAddressTableModel()->addRow(AddressTableModel::Receive, label, "", address_type);
            self->finishReceiveRequest(unlocked_address, label, address_type);
        });
        return;
    }
    finishReceiveRequest(address, label, address_type);
}

void ReceiveCoinsDialog::finishReceiveRequest(const QString& address, const QString& label, OutputType address_type)
{
    switch(model->getAddressTableModel()->getEditStatus())
    {
    case AddressTableModel::EditStatus::OK: {
        // Success
        SendCoinsRecipient info(address, label,
            ui->reqAmount->value(), ui->reqMessage->text());
        ReceiveRequestDialog *dialog = new ReceiveRequestDialog(this);
        dialog->setAttribute(Qt::WA_DeleteOnClose);
        dialog->setModel(model);
        dialog->setInfo(info);
        dialog->show();

        /* Store request for later reference */
        if (!model->getRecentRequestsTableModel()->addNewRequest(info)) {
            // S0240-A-07: the request still works, but it was not saved.
            auto* box = new QMessageBox(QMessageBox::Warning, windowTitle(),
                tr("This request could not be saved to the vault, so it will not be listed under Recent requests."),
                QMessageBox::Ok, this);
            box->setObjectName(QStringLiteral("receiveRequestNotSaved"));
            box->setTextFormat(Qt::PlainText);
            GUIUtil::ShowModalDialogAsynchronously(box);
        }
        break;
    }
    case AddressTableModel::EditStatus::VAULT_UNLOCK_FAILURE: {
        auto* box = new QMessageBox(QMessageBox::Critical, windowTitle(),
            tr("Could not unlock vault."),
            QMessageBox::Ok, this);
        box->setObjectName(QStringLiteral("receiveUnlockFailed"));
        GUIUtil::ShowModalDialogAsynchronously(box);
        break;
    }
    case AddressTableModel::EditStatus::KEY_GENERATION_FAILURE: {
        auto* box = new QMessageBox(QMessageBox::Critical, windowTitle(),
            tr("Could not generate new %1 address").arg(QString::fromStdString(FormatOutputType(address_type))),
            QMessageBox::Ok, this);
        box->setObjectName(QStringLiteral("receiveKeyGenerationFailed"));
        GUIUtil::ShowModalDialogAsynchronously(box);
        break;
    }
    // These aren't valid return values for our action
    case AddressTableModel::EditStatus::INVALID_ADDRESS:
    case AddressTableModel::EditStatus::DUPLICATE_ADDRESS:
    case AddressTableModel::EditStatus::NO_CHANGES:
    case AddressTableModel::EditStatus::VAULT_WRITE_FAILURE:
        assert(false);
    }
    clear();
}

void ReceiveCoinsDialog::on_recentRequestsView_doubleClicked(const QModelIndex &index)
{
    const RecentRequestsTableModel *submodel = model->getRecentRequestsTableModel();
    ReceiveRequestDialog *dialog = new ReceiveRequestDialog(this);
    dialog->setModel(model);
    dialog->setInfo(submodel->entry(index.row()).recipient);
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->show();
}

void ReceiveCoinsDialog::recentRequestsView_selectionChanged(const QItemSelection &selected, const QItemSelection &deselected)
{
    // Enable Show/Remove buttons only if anything is selected.
    bool enable = !ui->recentRequestsView->selectionModel()->selectedRows().isEmpty();
    ui->showRequestButton->setEnabled(enable);
    ui->removeRequestButton->setEnabled(enable);
}

void ReceiveCoinsDialog::on_showRequestButton_clicked()
{
    if(!model || !model->getRecentRequestsTableModel() || !ui->recentRequestsView->selectionModel())
        return;
    QModelIndexList selection = ui->recentRequestsView->selectionModel()->selectedRows();

    for (const QModelIndex& index : selection) {
        on_recentRequestsView_doubleClicked(index);
    }
}

void ReceiveCoinsDialog::on_removeRequestButton_clicked()
{
    if(!model || !model->getRecentRequestsTableModel() || !ui->recentRequestsView->selectionModel())
        return;
    QModelIndexList selection = ui->recentRequestsView->selectionModel()->selectedRows();
    if(selection.empty())
        return;
    // ContiguousSelection: the block starts at the lowest selected row, which
    // need not be the first index the selection model returns.
    int first_row = selection.at(0).row();
    for (const QModelIndex& index : selection) first_row = std::min(first_row, index.row());
    if (!model->getRecentRequestsTableModel()->removeRows(first_row, selection.length())) {
        // S0240-C-02: say so; the requests the vault kept are still listed.
        QMessageBox::warning(this, windowTitle(),
            tr("Some requests could not be removed from the vault. The ones still listed are kept."));
    }
}

QModelIndex ReceiveCoinsDialog::menuRow() const
{
    if (!model || !model->getRecentRequestsTableModel() || !m_menu_row.isValid()) return {};
    return QModelIndex(m_menu_row);
}

// copy column of selected row to clipboard
void ReceiveCoinsDialog::copyColumnToClipboard(int column)
{
    QModelIndex firstIndex = menuRow();
    if (!firstIndex.isValid()) {
        return;
    }
    GUIUtil::setClipboard(model->getRecentRequestsTableModel()->index(firstIndex.row(), column).data(Qt::EditRole).toString());
}

bool ReceiveCoinsDialog::valuesHidden() const
{
    return model && model->getOptionsModel() && model->getOptionsModel()->getMaskValues();
}

// context menu
void ReceiveCoinsDialog::showMenu(const QPoint &point)
{
    // The row under the cursor, not the first selected one; nothing on empty space (S0240-C-06, -A-06).
    if (!model || !model->getRecentRequestsTableModel()) return;
    const QModelIndex sel = ui->recentRequestsView->indexAt(point);
    if (!sel.isValid()) {
        return;
    }
    m_menu_row = sel.siblingAtColumn(0);

    // disable context menu actions when appropriate
    const RecentRequestsTableModel* const submodel = model->getRecentRequestsTableModel();
    const RecentRequestEntry& req = submodel->entry(sel.row());
    copyLabelAction->setDisabled(req.recipient.label.isEmpty());
    copyMessageAction->setDisabled(req.recipient.message.isEmpty());
    // Hidden balances put no amount on the clipboard, nor a URI that carries one (S0226-A-05).
    const bool hidden = valuesHidden();
    copyURIAction->setDisabled(hidden);
    copyAmountAction->setDisabled(req.recipient.amount == 0 || hidden);

    contextMenu->exec(ui->recentRequestsView->viewport()->mapToGlobal(point));
}

// context menu action: copy URI
void ReceiveCoinsDialog::copyURI()
{
    const QModelIndex sel = menuRow();
    if (!sel.isValid() || valuesHidden()) {
        return;
    }

    const RecentRequestsTableModel * const submodel = model->getRecentRequestsTableModel();
    const QString uri = GUIUtil::formatQuicksilverURI(submodel->entry(sel.row()).recipient);
    GUIUtil::setClipboard(uri);
}

// context menu action: copy address
void ReceiveCoinsDialog::copyAddress()
{
    const QModelIndex sel = menuRow();
    if (!sel.isValid()) {
        return;
    }

    const RecentRequestsTableModel* const submodel = model->getRecentRequestsTableModel();
    const QString address = submodel->entry(sel.row()).recipient.address;
    GUIUtil::setClipboard(address);
}

// context menu action: copy label
void ReceiveCoinsDialog::copyLabel()
{
    copyColumnToClipboard(RecentRequestsTableModel::Label);
}

// context menu action: copy message
void ReceiveCoinsDialog::copyMessage()
{
    copyColumnToClipboard(RecentRequestsTableModel::Message);
}

// context menu action: copy amount
void ReceiveCoinsDialog::copyAmount()
{
    const QModelIndex sel = menuRow();
    if (!sel.isValid() || valuesHidden()) {
        return;
    }

    const RecentRequestsTableModel* const submodel = model->getRecentRequestsTableModel();
    const CAmount amount = submodel->entry(sel.row()).recipient.amount;
    GUIUtil::setClipboard(QuicksilverUnits::formatForCopy(model->getOptionsModel()->getDisplayUnit(), amount));
}
