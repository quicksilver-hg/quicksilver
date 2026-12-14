// Copyright (c) 2011-2021 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef QUICKSILVER_QT_TRANSACTIONVIEW_H
#define QUICKSILVER_QT_TRANSACTIONVIEW_H

#include <qt/guiutil.h>

#include <util/transaction_identifier.h>

#include <QWidget>
#include <QKeyEvent>

class TransactionDescDialog;
class LedgerRows;
class TransactionFilterProxy;
class VaultModel;

QT_BEGIN_NAMESPACE
class QComboBox;
class QDateTimeEdit;
class QFrame;
class QLineEdit;
class QMenu;
class QModelIndex;
class QTableView;
QT_END_NAMESPACE

/** Widget showing the transaction list for a vault, including a filter row.
    Using the filter row, the user can view or export a subset of the transactions.
  */
class TransactionView : public QWidget
{
    Q_OBJECT

public:
    explicit TransactionView(QWidget* parent = nullptr);
    ~TransactionView();

    void setModel(VaultModel *model);

    // Date ranges for filter
    enum DateEnum
    {
        All,
        Today,
        ThisWeek,
        ThisMonth,
        LastMonth,
        ThisYear,
        Range
    };

    enum ColumnWidths {
        STATUS_COLUMN_WIDTH = 30,
        DATE_COLUMN_WIDTH = 120,
        TYPE_COLUMN_WIDTH = 113,
        AMOUNT_MINIMUM_COLUMN_WIDTH = 120,
        MINIMUM_COLUMN_WIDTH = 23
    };

protected:
    void showEvent(QShowEvent* event) override;

private:
    VaultModel *model{nullptr};
    TransactionFilterProxy *transactionProxyModel{nullptr};
    //! Home's reading of the rows (F-451), over the filtered, sorted ones.
    LedgerRows* m_ledger_rows{nullptr};
    bool m_column_fit_pending{false};
    QTableView *transactionView{nullptr};

    QComboBox *dateWidget;
    QComboBox *typeWidget;
    QLineEdit *search_widget;
    QLineEdit *amountWidget;

    QMenu *contextMenu;

    QFrame *dateRangeWidget;
    QDateTimeEdit *dateFrom;
    QDateTimeEdit *dateTo;
    QAction *copyAddressAction{nullptr};
    QAction *copyLabelAction{nullptr};
    QAction* editLabelAction{nullptr};
    QAction* m_copy_amount_action{nullptr};
    QAction* m_copy_details_action{nullptr};
    //! Hide balance is on: no copy puts an amount on the clipboard (S0226-A-05).
    bool valuesHidden() const;

    QWidget *createDateRangeWidget();

    bool eventFilter(QObject *obj, QEvent *event) override;


    QList<TransactionDescDialog*> m_opened_dialogs;
    bool m_third_party_actions{false};

private Q_SLOTS:
    void contextualMenu(const QPoint &);
    void dateRangeChanged();
    void showDetails();
    void copyAddress();
    void editLabel();
    void copyLabel();
    void copyAmount();
    void copyTxID();
    void copyTxHex();
    void copyTxPlainText();
    void openThirdPartyTxUrl(QString url);
    //! Give Date and Type their content, Amount exactly its figures, and the
    //! rest to Label.
    void fitColumns();
    void scheduleColumnFit();

Q_SIGNALS:
    void doubleClicked(const QModelIndex&);

    /**  Fired when a message should be reported to the user */
    void message(const QString &title, const QString &message, unsigned int style);

public Q_SLOTS:
    void chooseDate(int idx);
    void chooseType(int idx);
    void changedAmount();
    void changedSearch();
    void exportClicked();
    void closeOpenedDialogs();
    void focusTransaction(const Txid& txid);
};

#endif // QUICKSILVER_QT_TRANSACTIONVIEW_H
