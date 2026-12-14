// Copyright (c) 2011-2021 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/receiverequestdialog.h>
#include <key_io.h>
#include <outputtype.h>
#include <qt/forms/ui_receiverequestdialog.h>

#include <qt/quicksilverunits.h>
#include <qt/guiutil.h>
#include <qt/optionsmodel.h>
#include <qt/qrimagewidget.h>
#include <qt/vaultmodel.h>

#include <QDialog>
#include <QString>

#include <quicksilver-build-config.h> // IWYU pragma: keep

ReceiveRequestDialog::ReceiveRequestDialog(QWidget* parent)
    : QDialog(parent, GUIUtil::dialog_flags),
      ui(new Ui::ReceiveRequestDialog)
{
    ui->setupUi(this);
    GUIUtil::handleCloseWindowShortcut(this);
}

ReceiveRequestDialog::~ReceiveRequestDialog()
{
    delete ui;
}

void ReceiveRequestDialog::setModel(VaultModel *_model)
{
    this->model = _model;

    if (_model) {
        connect(_model->getOptionsModel(), &OptionsModel::displayUnitChanged, this, &ReceiveRequestDialog::updateDisplayUnit);
        connect(_model->getOptionsModel(), &OptionsModel::maskValuesChanged, this, &ReceiveRequestDialog::applyHiddenValues);
    }
    // The amount is written in the display unit by setInfo() (S0240-B-03).
    applyHiddenValues();
}

bool ReceiveRequestDialog::valuesHidden() const
{
    return model && model->getOptionsModel() && model->getOptionsModel()->getMaskValues();
}

void ReceiveRequestDialog::applyHiddenValues()
{
    ui->btnCopyURI->setEnabled(!valuesHidden());
}

void ReceiveRequestDialog::setInfo(const SendCoinsRecipient &_info)
{
    this->info = _info;
    setWindowTitle(tr("Address request for %1").arg(info.label.isEmpty() ? info.address : info.label));
    QString uri = GUIUtil::formatQuicksilverURI(info);

#ifdef USE_QRCODE
    if (ui->qr_code->setQR(uri, info.address)) {
        connect(ui->btnSaveAs, &QPushButton::clicked, ui->qr_code, &QRImageWidget::saveImage);
    } else {
        ui->btnSaveAs->setEnabled(false);
    }
#else
    ui->btnSaveAs->hide();
    ui->qr_code->hide();
#endif

    // A stored request is the vault database's word; escape it in the attribute too (S0260-C-05).
    ui->uri_content->setText("<a href=\"" + GUIUtil::HtmlEscape(uri) + "\">" + GUIUtil::HtmlEscape(uri) + "</a>");
    ui->address_content->setText(info.address);
    // Derive the format from the address, including when reopening a saved request.
    const auto type = OutputTypeFromDestination(DecodeDestination(info.address.toStdString()));
    QString format = tr("Unknown");
    if (type == OutputType::BASE58) format = QStringLiteral("Base58");
    if (type == OutputType::BECH32) format = QStringLiteral("Bech32");
    if (type == OutputType::BECH32M) format = QStringLiteral("Bech32m");
    if (type == OutputType::SLHDSA) format = QStringLiteral("SLH-DSA");
    ui->address_format_content->setText(format);

    if (!info.amount) {
        ui->amount_tag->hide();
        ui->amount_content->hide();
    } // Amount is set in updateDisplayUnit() slot.
    updateDisplayUnit();

    if (!info.label.isEmpty()) {
        ui->label_content->setText(info.label);
    } else {
        ui->label_tag->hide();
        ui->label_content->hide();
    }

    if (!info.message.isEmpty()) {
        ui->message_content->setText(info.message);
    } else {
        ui->message_tag->hide();
        ui->message_content->hide();
    }

    if (model && !model->getVaultName().isEmpty()) {
        ui->vault_content->setText(model->getVaultName());
    } else {
        ui->vault_tag->hide();
        ui->vault_content->hide();
    }
}

void ReceiveRequestDialog::updateDisplayUnit()
{
    if (!model) return;
    ui->amount_content->setText(QuicksilverUnits::formatWithUnit(model->getOptionsModel()->getDisplayUnit(), info.amount));
}

void ReceiveRequestDialog::on_btnCopyURI_clicked()
{
    if (valuesHidden()) return;
    GUIUtil::setClipboard(GUIUtil::formatQuicksilverURI(info));
}

void ReceiveRequestDialog::on_btnCopyAddress_clicked()
{
    GUIUtil::setClipboard(info.address);
}
