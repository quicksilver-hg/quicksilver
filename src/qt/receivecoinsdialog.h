// Copyright (c) 2011-2021 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef QUICKSILVER_QT_RECEIVECOINSDIALOG_H
#define QUICKSILVER_QT_RECEIVECOINSDIALOG_H

#include <outputtype.h>
#include <qt/guiutil.h>

#include <QDialog>
#include <QPersistentModelIndex>
#include <QItemSelection>
#include <QMenu>
#include <QPoint>

class VaultModel;

namespace Ui {
    class ReceiveCoinsDialog;
}

QT_BEGIN_NAMESPACE
class QModelIndex;
QT_END_NAMESPACE

/** Dialog for requesting payment of coins */
class ReceiveCoinsDialog : public QDialog
{
    Q_OBJECT

public:
    explicit ReceiveCoinsDialog(QWidget *parent = nullptr);
    ~ReceiveCoinsDialog();

    //! Call once: the connections it makes are not undone by a later call (S0240-A-06).
    void setModel(VaultModel *model);

public Q_SLOTS:
    void clear();
    void reject() override;
    void accept() override;

private:
    Ui::ReceiveCoinsDialog *ui;
    VaultModel* model{nullptr};
    QMenu *contextMenu;
    QAction* copyURIAction;
    QAction* copyLabelAction;
    QAction* copyMessageAction;
    QAction* copyAmountAction;

    //! The row the context menu was opened on.
    QPersistentModelIndex m_menu_row;
    QModelIndex menuRow() const;
    //! Hide balance is on: no request's URI or amount goes on the clipboard (S0226-A-05).
    bool valuesHidden() const;
    void copyColumnToClipboard(int column);
    void finishReceiveRequest(const QString& address, const QString& label, OutputType address_type);
    //! Rebuilds the offered address types and the request button from the vault.
    void updateAddressTypes();
    //! Whether the last rebuild offered slhdsa: when that changes (the post-quantum fork height
    //! was reached), the vault's default is selected instead of the earlier choice (F-724).
    bool m_slhdsa_offered{false};

protected:
    //! The fork height can pass while the page is hidden, so the choice is rebuilt when it is shown (F-724).
    void showEvent(QShowEvent* event) override;

private Q_SLOTS:
    void on_receiveButton_clicked();
    void on_showRequestButton_clicked();
    void on_removeRequestButton_clicked();
    void on_recentRequestsView_doubleClicked(const QModelIndex &index);
    void recentRequestsView_selectionChanged(const QItemSelection &selected, const QItemSelection &deselected);
    void updateDisplayUnit();
    void showMenu(const QPoint &point);
    void copyURI();
    void copyAddress();
    void copyLabel();
    void copyMessage();
    void copyAmount();
};

#endif // QUICKSILVER_QT_RECEIVECOINSDIALOG_H
