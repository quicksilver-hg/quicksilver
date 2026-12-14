// Copyright (c) 2011-2021 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/editaddressdialog.h>
#include <qt/forms/ui_editaddressdialog.h>

#include <qt/addresstablemodel.h>
#include <qt/guiutil.h>

#include <vault/types.h>

#include <QDataWidgetMapper>
#include <QMessageBox>


EditAddressDialog::EditAddressDialog(Mode _mode, QWidget* parent)
    : QDialog(parent, GUIUtil::dialog_flags),
      ui(new Ui::EditAddressDialog),
      mode(_mode)
{
    ui->setupUi(this);

    GUIUtil::setupAddressWidget(ui->addressEdit, this);

    switch(mode)
    {
    case NewSendingAddress:
        setWindowTitle(tr("New sending address"));
        break;
    case EditReceivingAddress:
        setWindowTitle(tr("Edit receiving address"));
        ui->addressEdit->setEnabled(false);
        break;
    case EditSendingAddress:
        setWindowTitle(tr("Edit sending address"));
        break;
    }

    mapper = new QDataWidgetMapper(this);
    mapper->setSubmitPolicy(QDataWidgetMapper::ManualSubmit);

    GUIUtil::ItemDelegate* delegate = new GUIUtil::ItemDelegate(mapper);
    connect(delegate, &GUIUtil::ItemDelegate::keyEscapePressed, this, &EditAddressDialog::reject);
    mapper->setItemDelegate(delegate);

    GUIUtil::handleCloseWindowShortcut(this);
}

EditAddressDialog::~EditAddressDialog()
{
    delete ui;
}

void EditAddressDialog::setModel(AddressTableModel *_model)
{
    this->model = _model;
    if(!_model)
        return;

    mapper->setModel(_model);
    mapper->addMapping(ui->labelEdit, AddressTableModel::Label);
    mapper->addMapping(ui->addressEdit, AddressTableModel::Address);
}

void EditAddressDialog::loadRow(int row)
{
    mapper->setCurrentIndex(row);
}

bool EditAddressDialog::saveCurrentRow()
{
    if(!model)
        return false;

    switch(mode)
    {
    case NewSendingAddress:
        address = model->addRow(
                AddressTableModel::Send,
                ui->labelEdit->text(),
                ui->addressEdit->text(),
                model->GetDefaultAddressType());
        break;
    case EditReceivingAddress:
    case EditSendingAddress: {
        // QDataWidgetMapper::submit() ignores what setData returns, so a refused
        // edit closed the dialog with no message (S0222-A-01). Check the address
        // before anything is written, then write each changed field.
        const int row = mapper->currentIndex();
        const QModelIndex label_index = model->index(row, AddressTableModel::Label, QModelIndex());
        const QModelIndex address_index = model->index(row, AddressTableModel::Address, QModelIndex());
        if (!label_index.isValid() || !address_index.isValid()) return false;
        // Taken before any write: the mapper reloads the fields from the model
        // when a write changes it.
        const QString new_label = ui->labelEdit->text();
        const QString new_address = ui->addressEdit->text();
        const QString old_address = address_index.data(Qt::EditRole).toString();
        const bool address_changed = mode == EditSendingAddress && new_address != old_address;
        const bool label_changed = new_label != label_index.data(Qt::EditRole).toString();
        if (address_changed && !model->checkAddressEdit(address_index, new_address)) return false;
        // The label goes first: the address change carries the vault's label over.
        if (label_changed && !model->setData(label_index, new_label, Qt::EditRole)) return false;
        if (address_changed && !model->setData(address_index, new_address, Qt::EditRole)) return false;
        // Nothing changed is not an error: the dialog closes and writes nothing.
        address = address_changed ? new_address : old_address;
        break;
    }
    }
    return !address.isEmpty();
}

void EditAddressDialog::accept()
{
    if(!model)
        return;

    if(!saveCurrentRow())
    {
        switch(model->getEditStatus())
        {
        case AddressTableModel::OK:
            // Failed with unknown reason. Just reject.
            break;
        case AddressTableModel::NO_CHANGES:
            // No changes were made during edit operation. Just reject.
            break;
        case AddressTableModel::INVALID_ADDRESS: {
            auto* box = new QMessageBox(QMessageBox::Warning, windowTitle(),
                tr("The entered address \"%1\" is not a valid Quicksilver address.").arg(ui->addressEdit->text()),
                QMessageBox::Ok, this);
            box->setObjectName(QStringLiteral("editAddressInvalid"));
            GUIUtil::ShowModalDialogAsynchronously(box);
            break;
        }
        case AddressTableModel::DUPLICATE_ADDRESS: {
            auto* box = new QMessageBox(QMessageBox::Warning, windowTitle(),
                getDuplicateAddressWarning(),
                QMessageBox::Ok, this);
            box->setObjectName(QStringLiteral("editAddressDuplicate"));
            GUIUtil::ShowModalDialogAsynchronously(box);
            break;
        }
        case AddressTableModel::VAULT_UNLOCK_FAILURE:
        case AddressTableModel::KEY_GENERATION_FAILURE:
            // Only adding a receiving row sets these, and this dialog adds only
            // sending rows (S0222-A-02).
            break;
        case AddressTableModel::VAULT_WRITE_FAILURE: {
            auto* box = new QMessageBox(QMessageBox::Warning, windowTitle(),
                tr("The vault could not save this change to the address book."),
                QMessageBox::Ok, this);
            box->setObjectName(QStringLiteral("editAddressWriteFailed"));
            GUIUtil::ShowModalDialogAsynchronously(box);
            break;
        }
        }
        return;
    }
    QDialog::accept();
}

QString EditAddressDialog::getDuplicateAddressWarning() const
{
    QString dup_address = ui->addressEdit->text();
    QString existing_label = model->labelForAddress(dup_address);
    auto existing_purpose = model->purposeForAddress(dup_address);

    if (existing_purpose == vault::AddressPurpose::RECEIVE &&
            (mode == NewSendingAddress || mode == EditSendingAddress)) {
        return tr(
            "Address \"%1\" already exists as a receiving address with label "
            "\"%2\" and so cannot be added as a sending address."
            ).arg(dup_address).arg(existing_label);
    }
    return tr(
        "The entered address \"%1\" is already in the address book with "
        "label \"%2\"."
        ).arg(dup_address).arg(existing_label);
}

QString EditAddressDialog::getAddress() const
{
    return address;
}

void EditAddressDialog::setAddress(const QString &_address)
{
    this->address = _address;
    ui->addressEdit->setText(_address);
}
