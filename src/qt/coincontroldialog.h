// Copyright (c) 2011-2021 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef QUICKSILVER_QT_COINCONTROLDIALOG_H
#define QUICKSILVER_QT_COINCONTROLDIALOG_H

#include <consensus/amount.h>

#include <QAbstractButton>
#include <QAction>
#include <QDialog>
#include <QList>
#include <QMenu>
#include <QPoint>
#include <QString>
#include <QTreeWidgetItem>

class PlatformStyle;
class VaultModel;

namespace vault {
class CCoinControl;
} // namespace vault

namespace Ui {
    class CoinControlDialog;
}

class CCoinControlWidgetItem : public QTreeWidgetItem
{
public:
    explicit CCoinControlWidgetItem(QTreeWidget *parent, int type = Type) : QTreeWidgetItem(parent, type) {}
    explicit CCoinControlWidgetItem(QTreeWidgetItem *parent, int type = Type) : QTreeWidgetItem(parent, type) {}

    bool operator<(const QTreeWidgetItem &other) const override;
};


class CoinControlDialog : public QDialog
{
    Q_OBJECT

public:
    //! \a pay_amounts are the send page's recipient amounts, for the change estimate.
    explicit CoinControlDialog(vault::CCoinControl& coin_control, VaultModel* model, const PlatformStyle *platformStyle, QWidget *parent = nullptr, QList<CAmount> pay_amounts = {});
    ~CoinControlDialog();

    //! Base-unit amount stored on an amount label, so copy does not parse the label text.
    static constexpr char kRawAmountProperty[] = "rawAmount";

    //! Points the amount-copy action at one row and runs it. Production uses the context menu.
    void copyContextAmountForTesting(QTreeWidgetItem* item);

    // static because also called from sendcoinsdialog. The pay amounts belong to
    // the calling send page; a static list was shared by every vault (S0243-A-07).
    static void updateLabels(vault::CCoinControl& m_coin_control, VaultModel*, QDialog*, const QList<CAmount>& pay_amounts);

protected:
    void changeEvent(QEvent* e) override;

private:
    Ui::CoinControlDialog *ui;
    vault::CCoinControl& m_coin_control;
    VaultModel *model;
    const QList<CAmount> m_pay_amounts;
    int sortColumn;
    Qt::SortOrder sortOrder;

    QMenu *contextMenu;
    QTreeWidgetItem *contextMenuItem;
    QAction* m_copy_transaction_outpoint_action;
    //! The actions that copy an amount. Off while balances are hidden (S0226-A-05).
    QList<QAction*> m_copy_amount_actions;
    QAction *lockAction;
    QAction *unlockAction;

    const PlatformStyle *platformStyle;

    void sortView(int, Qt::SortOrder);
    bool valuesHidden() const;
    void applyHiddenValues();
    void updateView();

    enum
    {
        COLUMN_CHECKBOX = 0,
        COLUMN_AMOUNT,
        COLUMN_LABEL,
        COLUMN_ADDRESS,
        COLUMN_DATE,
        COLUMN_CONFIRMATIONS,
    };

    enum
    {
        TxHashRole = Qt::UserRole,
        VOutRole
    };

    friend class CCoinControlWidgetItem;

private Q_SLOTS:
    void showMenu(const QPoint &);
    void copyAmount();
    void copyLabel();
    void copyAddress();
    void copyTransactionOutpoint();
    void lockCoin();
    void unlockCoin();
    void clipboardQuantity();
    void clipboardAmount();
    void clipboardChange();
    void radioTreeMode(bool);
    void radioListMode(bool);
    void viewItemChanged(QTreeWidgetItem*, int);
    void headerSectionClicked(int);
    void buttonBoxClicked(QAbstractButton*);
    void buttonSelectAllClicked();
    void updateLabelLocked();
};

#endif // QUICKSILVER_QT_COINCONTROLDIALOG_H
