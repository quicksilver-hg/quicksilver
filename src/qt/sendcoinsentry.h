// Copyright (c) 2011-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef QUICKSILVER_QT_SENDCOINSENTRY_H
#define QUICKSILVER_QT_SENDCOINSENTRY_H

#include <qt/sendcoinsrecipient.h>

#include <QWidget>

class VaultModel;
class PlatformStyle;
QT_BEGIN_NAMESPACE
class QAbstractButton;
class QLabel;
QT_END_NAMESPACE

namespace Ui {
    class SendCoinsEntry;
}

/**
 * A single entry in the transfer dialog.
 */
class SendCoinsEntry : public QWidget
{
    Q_OBJECT

public:
    explicit SendCoinsEntry(const PlatformStyle *platformStyle, QWidget *parent = nullptr);
    ~SendCoinsEntry();

    void setModel(VaultModel *model);
    bool validate();
    SendCoinsRecipient getValue();

    /** Return whether the entry is still empty and unedited */
    bool isClear();

    void setValue(const SendCoinsRecipient &value);
    void setAddress(const QString &address);
    void setAmount(const CAmount &amount);

    /** Set up the tab chain manually, as Qt messes up the tab chain by default in some cases
     *  (issue https://bugreports.qt-project.org/browse/QTBUG-10907).
     */
    QWidget *setupTabChain(QWidget *prev);

    //! Put the focus in the recipient address field.
    void focusAddress();
    //! The row's position in the recipient list, from 1.
    void setIndex(int index);
    //! The row's address-book and paste buttons, for the page's Alt+A and
    //! Alt+P shortcuts.
    QAbstractButton* addressBookButton() const;
    QAbstractButton* pasteButton() const;

    //! Column widths shared with the recipient list's heading row.
    static constexpr int INDEX_WIDTH{16};
    static constexpr int MAX_WIDTH{56};
    static constexpr int REMOVE_WIDTH{26};
    static constexpr int SPACING{8};

public Q_SLOTS:
    void clear();

Q_SIGNALS:
    void removeEntry(SendCoinsEntry *entry);
    void useAvailableBalance(SendCoinsEntry* entry);
    void payAmountChanged();

private Q_SLOTS:
    void deleteClicked();
    void useAvailableBalanceClicked();
    void on_payTo_textChanged(const QString &address);
    void on_addressBookButton_clicked();
    void on_pasteButton_clicked();
    void updateDisplayUnit();

protected:
    void changeEvent(QEvent* e) override;
    bool eventFilter(QObject* object, QEvent* event) override;

private:
    SendCoinsRecipient recipient;
    Ui::SendCoinsEntry *ui;
    VaultModel* model{nullptr};
    const PlatformStyle *platformStyle;
    //! Names the amount field and its unit on the recipient's second line.
    QLabel* m_amount_key{nullptr};

    //! The label this entry last filled in from the address book.
    QString m_autofilled_label;

    bool updateLabel(const QString &address);
    //! The label field's minimum follows its font and the style's frame.
    void updateLabelFieldMinimum();
};

#endif // QUICKSILVER_QT_SENDCOINSENTRY_H
