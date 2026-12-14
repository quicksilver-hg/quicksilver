// Copyright (c) 2017-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/test/addressbooktests.h>
#include <qt/test/util.h>
#include <test/util/setup_common.h>

#include <interfaces/chain.h>
#include <interfaces/node.h>
#include <qt/addressbookpage.h>
#include <qt/addresstablemodel.h>
#include <qt/clientmodel.h>
#include <qt/csvmodelwriter.h>
#include <qt/editaddressdialog.h>
#include <qt/guiutil.h>
#include <qt/optionsmodel.h>
#include <qt/platformstyle.h>
#include <qt/qvalidatedlineedit.h>
#include <qt/sendcoinsentry.h>
#include <qt/vaultmodel.h>

#include <addresstype.h>
#include <key.h>
#include <key_io.h>
#include <vault/vault.h>
#include <vault/test/util.h>
#include <vaultinitinterface.h>

#include <QApplication>
#include <QDataWidgetMapper>
#include <QFile>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QStandardItemModel>
#include <QTableView>
#include <QTemporaryDir>

using vault::AddVault;
using vault::CVault;
using vault::CreateMockableVaultDatabase;
using vault::RemoveVault;
using vault::VAULT_FLAG_DESCRIPTORS;
using vault::VaultContext;

namespace
{

/**
 * Fill the edit address dialog box with data, submit it, and ensure that
 * the resulting message meets expectations.
 */
void EditAddressAndSubmit(
        EditAddressDialog* dialog,
        const QString& label, const QString& address, QString expected_msg)
{
    dialog->findChild<QLineEdit*>("labelEdit")->setText(label);
    dialog->findChild<QValidatedLineEdit*>("addressEdit")->setText(address);
    dialog->accept();

    if (expected_msg.isEmpty()) {
        QApplication::processEvents();
        for (QWidget* widget : QApplication::topLevelWidgets()) {
            QVERIFY2(!(widget->inherits("QMessageBox") && widget->isVisible()),
                     "unexpected message box on successful address add");
        }
        return;
    }

    QWidget* modal = nullptr;
    QTRY_VERIFY_WITH_TIMEOUT((modal = QApplication::activeModalWidget()) && modal->inherits("QMessageBox"), 1000);
    auto* box = qobject_cast<QMessageBox*>(modal);
    QVERIFY(box);
    QCOMPARE(box->text(), expected_msg);
    QVERIFY(box->defaultButton());
    box->defaultButton()->click();
}

/**
 * Test adding various send addresses to the address book.
 *
 * There are three cases tested:
 *
 *   - new_address: a new address which should add as a send address successfully.
 *   - existing_s_address: an existing sending address which won't add successfully.
 *   - existing_r_address: an existing receiving address which won't add successfully.
 *
 * In each case, verify the resulting state of the address book and optionally
 * the warning message presented to the user.
 */
void TestAddAddressesToSendBook(interfaces::Node& node)
{
    TestChain100Setup test;
    auto vault_loader = interfaces::MakeVaultLoader(*test.m_node.chain, *Assert(test.m_node.args));
    test.m_node.vault_loader = vault_loader.get();
    // The setup lives on this stack; put the application node's context back
    // before it is destroyed, on every exit (S0290-B-01).
    const ScopedNodeContext scoped_context(node, test.m_node);
    const std::shared_ptr<CVault> vault = std::make_shared<CVault>(node.context()->chain.get(), "", CreateMockableVaultDatabase());
    vault->LoadVault();
    vault->SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
    {
        LOCK(vault->cs_vault);
        vault->SetupDescriptorScriptPubKeyMans();
    }

    auto build_address = []() {
        CKey key = GenerateRandomKey();
        CTxDestination dest{WitnessV0KeyHash(key.GetPubKey())};

        return std::make_pair(dest, QString::fromStdString(EncodeDestination(dest)));
    };

    CTxDestination r_key_dest, s_key_dest;

    // Add a preexisting "receive" entry in the address book.
    QString preexisting_r_address;
    QString r_label("already here (r)");

    // Add a preexisting "send" entry in the address book.
    QString preexisting_s_address;
    QString s_label("already here (s)");

    // Define a new address (which should add to the address book successfully).
    QString new_address_a;
    QString new_address_b;

    std::tie(r_key_dest, preexisting_r_address) = build_address();
    std::tie(s_key_dest, preexisting_s_address) = build_address();
    std::tie(std::ignore, new_address_a) = build_address();
    std::tie(std::ignore, new_address_b) = build_address();

    {
        LOCK(vault->cs_vault);
        vault->SetAddressBook(r_key_dest, r_label.toStdString(), vault::AddressPurpose::RECEIVE);
        vault->SetAddressBook(s_key_dest, s_label.toStdString(), vault::AddressPurpose::SEND);
    }

    auto check_addbook_size = [&vault](int expected_size) {
        LOCK(vault->cs_vault);
        QCOMPARE(static_cast<int>(vault->m_address_book.size()), expected_size);
    };

    // We should start with the two addresses we added earlier and nothing else.
    check_addbook_size(2);

    // Initialize relevant QT models.
    std::unique_ptr<const PlatformStyle> platformStyle(PlatformStyle::instantiate("other"));
    OptionsModel optionsModel(node);
    bilingual_str error;
    QVERIFY(optionsModel.Init(error));
    ClientModel clientModel(node, &optionsModel);
    VaultContext& context = *node.vaultLoader().context();
    AddVault(context, vault);
    VaultModel vaultModel(interfaces::MakeVault(context, vault), clientModel, platformStyle.get());
    RemoveVault(context, vault, /* load_on_start= */ std::nullopt);
    EditAddressDialog editAddressDialog(EditAddressDialog::NewSendingAddress);
    editAddressDialog.setModel(vaultModel.getAddressTableModel());

    AddressBookPage address_book{platformStyle.get(), AddressBookPage::ForEditing, AddressBookPage::SendingTab};
    address_book.setModel(vaultModel.getAddressTableModel());
    auto table_view = address_book.findChild<QTableView*>("tableView");
    QCOMPARE(table_view->model()->rowCount(), 1);

    AddressBookPage receiving_book{platformStyle.get(), AddressBookPage::ForEditing, AddressBookPage::ReceivingTab};
    receiving_book.setModel(vaultModel.getAddressTableModel());
    QCOMPARE(receiving_book.findChild<QLabel*>(QStringLiteral("labelExplanation"))->text(),
             QStringLiteral("These are your Quicksilver receiving addresses. Use the 'Generate receiving address' button on the Request page to create new addresses.\nMessage signing is only possible with Base58 addresses."));
    // The receiving tab lists the one receiving row and offers no "New" (S0290-B-03).
    QCOMPARE(receiving_book.findChild<QTableView*>("tableView")->model()->rowCount(), 1);
    QVERIFY(receiving_book.findChild<QPushButton*>(QStringLiteral("newAddress"))->isHidden());

    EditAddressAndSubmit(
        &editAddressDialog, QString("uhoh"), preexisting_r_address,
        QString(
            "Address \"%1\" already exists as a receiving address with label "
            "\"%2\" and so cannot be added as a sending address."
            ).arg(preexisting_r_address).arg(r_label));
    check_addbook_size(2);
    QCOMPARE(table_view->model()->rowCount(), 1);

    EditAddressAndSubmit(
        &editAddressDialog, QString("uhoh, different"), preexisting_s_address,
        QString(
            "The entered address \"%1\" is already in the address book with "
            "label \"%2\"."
            ).arg(preexisting_s_address).arg(s_label));
    check_addbook_size(2);
    QCOMPARE(table_view->model()->rowCount(), 1);

    // Submit a new address which should add successfully - we expect the
    // warning message to be blank.
    EditAddressAndSubmit(
        &editAddressDialog, QString("io - new A"), new_address_a, QString(""));
    check_addbook_size(3);
    QCOMPARE(table_view->model()->rowCount(), 2);

    EditAddressAndSubmit(
        &editAddressDialog, QString("io - new B"), new_address_b, QString(""));
    check_addbook_size(4);
    QCOMPARE(table_view->model()->rowCount(), 3);

    auto search_line = address_book.findChild<QLineEdit*>("searchLineEdit");

    search_line->setText(r_label);
    QCOMPARE(table_view->model()->rowCount(), 0);

    search_line->setText(s_label);
    QCOMPARE(table_view->model()->rowCount(), 1);

    search_line->setText("io");
    QCOMPARE(table_view->model()->rowCount(), 2);

    // Check wildcard "?".
    search_line->setText("io?new");
    QCOMPARE(table_view->model()->rowCount(), 0);
    search_line->setText("io???new");
    QCOMPARE(table_view->model()->rowCount(), 2);

    // Check wildcard "*".
    search_line->setText("io*new");
    QCOMPARE(table_view->model()->rowCount(), 2);
    search_line->setText("*");
    QCOMPARE(table_view->model()->rowCount(), 3);

    search_line->setText(preexisting_r_address);
    QCOMPARE(table_view->model()->rowCount(), 0);

    search_line->setText(preexisting_s_address);
    QCOMPARE(table_view->model()->rowCount(), 1);

    search_line->setText(new_address_a);
    QCOMPARE(table_view->model()->rowCount(), 1);

    search_line->setText(new_address_b);
    QCOMPARE(table_view->model()->rowCount(), 1);

    search_line->setText("");
    QCOMPARE(table_view->model()->rowCount(), 3);

    // Edit mode (S0222-A-01): QDataWidgetMapper::submit() ignored a refused edit,
    // so the dialog closed with no message. Each refusal now says why and writes
    // nothing; an unchanged row closes without a message.
    AddressTableModel* address_model = vaultModel.getAddressTableModel();
    QString new_address_c;
    std::tie(std::ignore, new_address_c) = build_address();
    {
        EditAddressDialog edit_dialog(EditAddressDialog::EditSendingAddress);
        edit_dialog.setModel(address_model);
        const int row_a = address_model->lookupAddress(new_address_a);
        QVERIFY(row_a >= 0);

        edit_dialog.loadRow(row_a);
        EditAddressAndSubmit(&edit_dialog, QString("io - renamed"), QString("notanaddress"),
            QString("The entered address \"notanaddress\" is not a valid Quicksilver address."));
        QCOMPARE(address_model->labelForAddress(new_address_a), QString("io - new A"));

        edit_dialog.loadRow(row_a);
        EditAddressAndSubmit(&edit_dialog, QString("io - renamed"), preexisting_s_address,
            QString("The entered address \"%1\" is already in the address book with label \"%2\".").arg(preexisting_s_address).arg(s_label));
        QCOMPARE(address_model->labelForAddress(new_address_a), QString("io - new A"));
        check_addbook_size(4);

        edit_dialog.loadRow(row_a);
        EditAddressAndSubmit(&edit_dialog, QString("io - new A"), new_address_a, QString(""));
        QCOMPARE(edit_dialog.result(), int(QDialog::Accepted));
        QCOMPARE(edit_dialog.getAddress(), new_address_a);
        check_addbook_size(4);

        // A new label and a new address together: the moved entry keeps the new
        // label, not the address text.
        edit_dialog.loadRow(row_a);
        EditAddressAndSubmit(&edit_dialog, QString("io - moved"), new_address_c, QString(""));
        QCOMPARE(edit_dialog.getAddress(), new_address_c);
        QCOMPARE(address_model->labelForAddress(new_address_c), QString("io - moved"));
        QCOMPARE(address_model->lookupAddress(new_address_a), -1);
        check_addbook_size(4);
    }
    QTRY_COMPARE(table_view->model()->rowCount(), 3);

    // Delete asks first (S0214-C-04): Cancel keeps the row, Yes removes it.
    QPushButton* delete_button = address_book.findChild<QPushButton*>(QStringLiteral("deleteAddress"));
    QVERIFY(delete_button);
    auto confirm_delete = [&](QMessageBox::StandardButton answer) {
        table_view->selectRow(0);
        const QString selected = table_view->model()->index(0, AddressTableModel::Address).data(Qt::EditRole).toString();
        delete_button->click();
        QWidget* modal = nullptr;
        QTRY_VERIFY_WITH_TIMEOUT((modal = QApplication::activeModalWidget()) && modal->objectName() == QStringLiteral("addressBookDeleteConfirm"), 1000);
        auto* box = qobject_cast<QMessageBox*>(modal);
        QVERIFY(box);
        QCOMPARE(box->text(), QString("Delete the saved address %1? This cannot be undone.").arg(selected));
        QCOMPARE(box->defaultButton(), box->button(QMessageBox::Cancel));
        box->button(answer)->click();
    };
    confirm_delete(QMessageBox::Cancel);
    QApplication::processEvents();
    check_addbook_size(4);
    QCOMPARE(table_view->model()->rowCount(), 3);
    confirm_delete(QMessageBox::Yes);
    check_addbook_size(3);
    QTRY_COMPARE(table_view->model()->rowCount(), 2);

    // S0244-B-01: the label filled in for one saved address stayed when the
    // address changed to one with no label, and was saved under it. A label the
    // user typed stays.
    SendCoinsEntry entry(platformStyle.get());
    entry.setModel(&vaultModel);
    auto* pay_to = entry.findChild<QValidatedLineEdit*>(QStringLiteral("payTo"));
    auto* label = entry.findChild<QLineEdit*>(QStringLiteral("addAsLabel"));
    QVERIFY(pay_to && label);
    QString unknown_address;
    std::tie(std::ignore, unknown_address) = build_address();
    pay_to->setText(new_address_b);
    QCOMPARE(label->text(), QString("io - new B"));
    pay_to->setText(unknown_address);
    QCOMPARE(label->text(), QString());
    label->setText(QStringLiteral("typed"));
    pay_to->setText(new_address_b);
    QCOMPARE(label->text(), QString("io - new B"));
    label->setText(QStringLiteral("typed"));
    pay_to->setText(unknown_address);
    QCOMPARE(label->text(), QStringLiteral("typed"));
}

} // namespace

void AddressBookTests::addressBookTests()
{
    TestAddAddressesToSendBook(m_node);
}

void AddressBookTests::newSendingAddressDoesNotNestEventLoop()
{
    TestChain100Setup test;
    auto vault_loader = interfaces::MakeVaultLoader(*test.m_node.chain, *Assert(test.m_node.args));
    test.m_node.vault_loader = vault_loader.get();
    const ScopedNodeContext scoped_context(m_node, test.m_node);
    const std::shared_ptr<CVault> vault = std::make_shared<CVault>(m_node.context()->chain.get(), "", CreateMockableVaultDatabase());
    vault->LoadVault();
    vault->SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
    {
        LOCK(vault->cs_vault);
        vault->SetupDescriptorScriptPubKeyMans();
    }

    std::unique_ptr<const PlatformStyle> platformStyle(PlatformStyle::instantiate("other"));
    OptionsModel optionsModel(m_node);
    bilingual_str error;
    QVERIFY(optionsModel.Init(error));
    ClientModel clientModel(m_node, &optionsModel);
    VaultContext& context = *m_node.vaultLoader().context();
    AddVault(context, vault);
    VaultModel vaultModel(interfaces::MakeVault(context, vault), clientModel, platformStyle.get());
    RemoveVault(context, vault, /* load_on_start= */ std::nullopt);

    AddressBookPage address_book{platformStyle.get(), AddressBookPage::ForEditing, AddressBookPage::SendingTab};
    address_book.setModel(vaultModel.getAddressTableModel());
    QPushButton* new_address = address_book.findChild<QPushButton*>(QStringLiteral("newAddress"));
    QVERIFY(new_address);
    ExpectModalWithoutNestedEventLoop("EditAddressDialog", [&] {
        new_address->click();
    });
}

void AddressBookTests::exportDoesNotNestEventLoop()
{
    TestChain100Setup test;
    auto vault_loader = interfaces::MakeVaultLoader(*test.m_node.chain, *Assert(test.m_node.args));
    test.m_node.vault_loader = vault_loader.get();
    const ScopedNodeContext scoped_context(m_node, test.m_node);
    const std::shared_ptr<CVault> vault = std::make_shared<CVault>(m_node.context()->chain.get(), "", CreateMockableVaultDatabase());
    vault->LoadVault();
    vault->SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
    {
        LOCK(vault->cs_vault);
        vault->SetupDescriptorScriptPubKeyMans();
    }

    std::unique_ptr<const PlatformStyle> platformStyle(PlatformStyle::instantiate("other"));
    OptionsModel optionsModel(m_node);
    bilingual_str error;
    QVERIFY(optionsModel.Init(error));
    ClientModel clientModel(m_node, &optionsModel);
    VaultContext& context = *m_node.vaultLoader().context();
    AddVault(context, vault);
    VaultModel vaultModel(interfaces::MakeVault(context, vault), clientModel, platformStyle.get());
    RemoveVault(context, vault, /* load_on_start= */ std::nullopt);

    AddressBookPage address_book{platformStyle.get(), AddressBookPage::ForEditing, AddressBookPage::SendingTab};
    address_book.setModel(vaultModel.getAddressTableModel());
    QPushButton* export_button = address_book.findChild<QPushButton*>(QStringLiteral("exportButton"));
    QVERIFY(export_button);
    QVERIFY(!export_button->isHidden());
    ExpectModalWithoutNestedEventLoop("QFileDialog", [&] {
        export_button->click();
    });
}

void AddressBookTests::csvExportNeutralisesFormulasAndWritesUtf8()
{
    // S0214-C-05, S0220-B-01: a text cell starting =, +, -, @, tab or CR was
    // written verbatim and a spreadsheet ran it as a formula. Numbers, typed or
    // as plain decimal text (an exported amount), stay numeric. S0220-B-02: the
    // file is UTF-8 whatever the locale.
    QStandardItemModel model(0, 2);
    const QList<QPair<QVariant, QVariant>> rows{
        {QStringLiteral("=HYPERLINK(\"x\")"), QStringLiteral("+1+1")},
        {QStringLiteral("@SUM(A1)"), QStringLiteral("-2+3")},
        {QStringLiteral("\tlead"), QStringLiteral("\rlead")},
        {QStringLiteral("-1.50000000"), QVariant(qlonglong{-5})},
        {QString::fromUtf8("Zo\xc3\xab \xe2\x98\xbf"), QStringLiteral("plain")},
    };
    for (const auto& [a, b] : rows) {
        auto* left = new QStandardItem;
        left->setData(a, Qt::EditRole);
        auto* right = new QStandardItem;
        right->setData(b, Qt::EditRole);
        model.appendRow({left, right});
    }
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString path = dir.filePath(QStringLiteral("out.csv"));
    CSVModelWriter writer(path);
    writer.setModel(&model);
    writer.addColumn(QStringLiteral("A"), 0, Qt::EditRole);
    writer.addColumn(QStringLiteral("B"), 1, Qt::EditRole);
    QVERIFY(writer.write());
    QFile file(path);
    QVERIFY(file.open(QIODevice::ReadOnly));
    QByteArray expected{
        "\"A\",\"B\"\n"
        "\"'=HYPERLINK(\"\"x\"\")\",\"'+1+1\"\n"
        "\"'@SUM(A1)\",\"'-2+3\"\n"
        "\"'\tlead\",\"'\rlead\"\n"
        "\"-1.50000000\",\"-5\"\n"
        "\"Zo\xc3\xab \xe2\x98\xbf\",\"plain\"\n"};
#ifdef Q_OS_WIN
    // The writer opens its file with QIODevice::Text, so each row ends in the
    // platform's newline: CRLF on Windows. No cell holds an LF, and the CR
    // inside a cell is written as is.
    expected.replace('\n', "\r\n");
#endif
    QCOMPARE(file.readAll(), expected);

    // A target that cannot be written reports failure.
    CSVModelWriter bad(dir.filePath(QStringLiteral("missing/out.csv")));
    bad.setModel(&model);
    bad.addColumn(QStringLiteral("A"), 0, Qt::EditRole);
    QVERIFY(!bad.write());
}

void AddressBookTests::validatedLineEditChecksTextHoweverSet()
{
    // S0239-B-02: text set by a QDataWidgetMapper or through a QLineEdit pointer
    // skipped the check, so a rejected address showed as valid. S0239-B-03:
    // isValid() returned the cached mark for text the check validator rejects.
    BasicTestingSetup test;
    QWidget parent;
    auto* edit = new QValidatedLineEdit(&parent);
    GUIUtil::setupAddressWidget(edit, &parent);
    const QString good = QString::fromStdString(EncodeDestination(WitnessV0KeyHash(GenerateRandomKey().GetPubKey())));

    QStandardItemModel model(1, 1);
    model.setData(model.index(0, 0), QStringLiteral("bad"));
    QDataWidgetMapper mapper;
    mapper.setModel(&model);
    mapper.addMapping(edit, 0);
    mapper.toFirst();
    QCOMPARE(edit->text(), QStringLiteral("bad"));
    QVERIFY(!edit->isValid());
    QVERIFY(!edit->styleSheet().isEmpty());

    static_cast<QLineEdit*>(edit)->setText(good);
    QVERIFY(edit->isValid());
    QVERIFY(edit->styleSheet().isEmpty());

    static_cast<QLineEdit*>(edit)->setText(QStringLiteral("bad"));
    QVERIFY(!edit->styleSheet().isEmpty());
    edit->setValid(true);
    QVERIFY(!edit->isValid());

    // Disabling through a QWidget pointer clears the mark; enabling rechecks.
    static_cast<QWidget*>(edit)->setEnabled(false);
    QVERIFY(edit->styleSheet().isEmpty());
    static_cast<QWidget*>(edit)->setEnabled(true);
    QVERIFY(!edit->styleSheet().isEmpty());

    // Empty text is valid, as before.
    static_cast<QLineEdit*>(edit)->setText(QString());
    QVERIFY(edit->isValid());
    QVERIFY(edit->styleSheet().isEmpty());
}
