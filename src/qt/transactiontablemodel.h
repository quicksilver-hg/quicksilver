// Copyright (c) 2011-2020 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef QUICKSILVER_QT_TRANSACTIONTABLEMODEL_H
#define QUICKSILVER_QT_TRANSACTIONTABLEMODEL_H

#include <qt/quicksilverunits.h>

#include <QAbstractTableModel>
#include <QString>

#include <array>
#include <memory>

namespace interfaces {
class Handler;
}

class TransactionRecord;
class TransactionTablePriv;
class VaultModel;

/** UI model for the transaction table of a vault.
 */
class TransactionTableModel : public QAbstractTableModel
{
    Q_OBJECT

public:
    explicit TransactionTableModel(VaultModel* parent);
    ~TransactionTableModel();

    enum ColumnIndex {
        Status = 0,
        Date = 1,
        Type = 2,
        ToAddress = 3,
        Amount = 4
    };

    /** Roles to get specific information from a transaction row.
        These are independent of column.
    */
    enum RoleIndex {
        /** Type of transaction */
        TypeRole = Qt::UserRole,
        /** Vault transaction time (smart time when available, otherwise received time). */
        DateRole,
        /** Long description (HTML format) */
        LongDescriptionRole,
        /** Address of transaction */
        AddressRole,
        /** Label of address related to transaction */
        LabelRole,
        /** Net amount of transaction */
        AmountRole,
        /** Transaction hash */
        TxHashRole,
        /** Transaction data, hex-encoded */
        TxHexRole,
        /** Whole transaction as plain text */
        TxPlainTextRole,
        /** Is transaction confirmed? */
        ConfirmedRole,
        /** Formatted amount, without brackets when unconfirmed */
        FormattedAmountRole,
        /** Transaction status (TransactionStatus::Status) */
        StatusRole,
        /** Blocks remaining until an immature coinbase matures */
        MaturesInRole,
    };

    int rowCount(const QModelIndex &parent) const override;
    int columnCount(const QModelIndex &parent) const override;
    QVariant data(const QModelIndex &index, int role) const override;
    QVariant headerData(int section, Qt::Orientation orientation, int role) const override;
    QModelIndex index(int row, int column, const QModelIndex & parent = QModelIndex()) const override;
    bool processingQueuedTransactions() const { return fProcessingQueuedTransactions; }
    void updateConfirmations();

    //! The words every ledger view reads a transaction with: Home's and the
    //! Ledger page's. One source, so the two never disagree.
    static QString typeWord(int type);
    static QString stateWord(int status);
    //! The net amount with its sign, formatted in the selected unit. Masked
    //! when \p privacy is set.
    static QString signedAmount(QuicksilverUnit unit, qint64 net, bool privacy);
    //! The type column while balances are hidden: the same '#' mask as the
    //! digits, one length for every type.
    static QString maskedTypeWord();

private:
    VaultModel *vaultModel;
    std::unique_ptr<interfaces::Handler> m_handler_transaction_changed;
    std::unique_ptr<interfaces::Handler> m_handler_show_progress;
    std::array<QString, Amount + 1> columns;
    std::shared_ptr<TransactionTablePriv> priv;
    bool fProcessingQueuedTransactions{false};

    void subscribeToCoreSignals();
    void unsubscribeFromCoreSignals();

    QString lookupAddress(const std::string &address, bool tooltip) const;
    QVariant addressColor(const TransactionRecord *wtx) const;
    QString formatTxStatus(const TransactionRecord *wtx) const;
    QString formatTxDate(const TransactionRecord *wtx) const;
    QString formatTxType(const TransactionRecord *wtx) const;
    QString formatTxToAddress(const TransactionRecord *wtx, bool tooltip) const;
    QString formatTxAmount(const TransactionRecord* wtx) const;
    QString formatTooltip(const TransactionRecord *rec) const;
    void updateAmountColumnTitle();

public Q_SLOTS:
    /* New transaction, or transaction changed status */
    void updateTransaction(const QString& hash, int status);
    void updateDisplayUnit();
    /* Needed to update fProcessingQueuedTransactions through a QueuedConnection */
    void setProcessingQueuedTransactions(bool value) { fProcessingQueuedTransactions = value; }

    friend class TransactionTablePriv;
};

#endif // QUICKSILVER_QT_TRANSACTIONTABLEMODEL_H
