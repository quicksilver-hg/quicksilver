// Copyright (c) 2011-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/transactiontablemodel.h>

#include <qt/addresstablemodel.h>
#include <qt/quicksilverunits.h>
#include <qt/clientmodel.h>
#include <qt/guiconstants.h>
#include <qt/guiutil.h>
#include <qt/optionsmodel.h>
#include <qt/transactiondesc.h>
#include <qt/transactionrecord.h>
#include <qt/vaultmodel.h>

#include <core_io.h>
#include <interfaces/handler.h>
#include <sync.h>
#include <tinyformat.h>
#include <uint256.h>
#include /* This is a source header, so hide it from AUTOUIC. */ <util/ui_change_type.h>

#include <algorithm>

#include <QColor>
#include <QDateTime>
#include <QDebug>
#include <QLatin1Char>
#include <QLatin1String>
#include <QList>


// Amount column is right-aligned it contains numbers
static constexpr std::array<int, TransactionTableModel::Amount + 1> column_alignments{
        Qt::AlignLeft|Qt::AlignVCenter, /*status=*/
        Qt::AlignLeft|Qt::AlignVCenter, /*date=*/
        Qt::AlignLeft|Qt::AlignVCenter, /*type=*/
        Qt::AlignLeft|Qt::AlignVCenter, /*address=*/
        Qt::AlignRight|Qt::AlignVCenter /* amount */
    };

// Comparison operator for sort/binary search of model tx list
struct TxLessThan
{
    bool operator()(const TransactionRecord &a, const Txid &b) const
    {
        return a.hash < b;
    }
    bool operator()(const Txid &a, const TransactionRecord &b) const
    {
        return a < b.hash;
    }
};

// queue notifications to show a non freezing progress dialog e.g. for rescan
struct TransactionNotification
{
public:
    TransactionNotification(const Txid& hash, ChangeType status) : hash(hash), status(status) {}

    void invoke(QObject *ttm)
    {
        QString strHash = QString::fromStdString(hash.GetHex());
        bool invoked = QMetaObject::invokeMethod(ttm, "updateTransaction", Qt::QueuedConnection,
                                  Q_ARG(QString, strHash),
                                  Q_ARG(int, status));
        assert(invoked);
    }
private:
    Txid hash;
    ChangeType status;
};

// Private implementation
class TransactionTablePriv
{
public:
    explicit TransactionTablePriv(TransactionTableModel *_parent) :
        parent(_parent)
    {
    }

    TransactionTableModel *parent;

    //! Local cache of vault sorted by transaction hash
    QList<TransactionRecord> cachedVault;

    Mutex m_notification_mutex;
    /** True when model finishes loading all vault transactions on start */
    bool m_loaded GUARDED_BY(m_notification_mutex){false};
    /** True when transactions are being notified, for instance when scanning */
    bool m_loading GUARDED_BY(m_notification_mutex){false};
    bool m_stopping GUARDED_BY(m_notification_mutex){false};
    std::vector<TransactionNotification> vQueueNotifications GUARDED_BY(m_notification_mutex);

    void NotifyTransactionChanged(const Txid& hash, ChangeType status) EXCLUSIVE_LOCKS_REQUIRED(!m_notification_mutex);
    void DispatchNotifications() EXCLUSIVE_LOCKS_REQUIRED(m_notification_mutex);
    void SetProgress(int progress) EXCLUSIVE_LOCKS_REQUIRED(!m_notification_mutex)
    {
        LOCK(m_notification_mutex);
        if (m_stopping) return;
        m_loading = progress < 100;
        DispatchNotifications();
    }

    void StopNotifications() EXCLUSIVE_LOCKS_REQUIRED(!m_notification_mutex)
    {
        LOCK(m_notification_mutex);
        m_stopping = true;
    }

    /* Query entire vault anew from core.
     */
    void refreshVault(interfaces::Vault& vault) EXCLUSIVE_LOCKS_REQUIRED(!m_notification_mutex)
    {
        for (const auto& wtx : vault.getVaultTxs()) {
            cachedVault.append(TransactionRecord::decomposeTransaction(wtx));
        }
        LOCK(m_notification_mutex);
        assert(!m_loaded);
        m_loaded = true;
        DispatchNotifications();
    }

    /* Update our model of the vault incrementally, to synchronize our model of the vault
       with that of the core.

       Call with transaction that was added, removed or changed.
     */
    void updateVault(interfaces::Vault& vault, const Txid &hash, int status)
    {
        qDebug() << "TransactionTablePriv::updateVault: " + QString::fromStdString(hash.ToString()) + " " + QString::number(status);

        // Find bounds of this transaction in model
        QList<TransactionRecord>::iterator lower = std::lower_bound(
            cachedVault.begin(), cachedVault.end(), hash, TxLessThan());
        QList<TransactionRecord>::iterator upper = std::upper_bound(
            cachedVault.begin(), cachedVault.end(), hash, TxLessThan());
        int lowerIndex = (lower - cachedVault.begin());
        int upperIndex = (upper - cachedVault.begin());
        bool inModel = (lower != upper);

        if (status == CT_UPDATED && !inModel) status = CT_NEW;

        qDebug() << "    inModel=" + QString::number(inModel) +
                    " Index=" + QString::number(lowerIndex) + "-" + QString::number(upperIndex) +
                    " derivedStatus=" + QString::number(status);

        switch(status)
        {
        case CT_NEW:
            if(inModel)
            {
                qWarning() << "TransactionTablePriv::updateVault: Warning: Got CT_NEW, but transaction is already in model";
                break;
            }
            {
                // Find transaction in vault
                interfaces::VaultTx wtx = vault.getVaultTx(hash);
                if(!wtx.tx)
                {
                    qWarning() << "TransactionTablePriv::updateVault: Warning: Got CT_NEW, but transaction is not in vault";
                    break;
                }
                // Added -- insert at the right position
                QList<TransactionRecord> toInsert =
                        TransactionRecord::decomposeTransaction(wtx);
                if(!toInsert.isEmpty()) /* only if something to insert */
                {
                    parent->beginInsertRows(QModelIndex(), lowerIndex, lowerIndex+toInsert.size()-1);
                    int insert_idx = lowerIndex;
                    for (const TransactionRecord &rec : toInsert)
                    {
                        cachedVault.insert(insert_idx, rec);
                        insert_idx += 1;
                    }
                    parent->endInsertRows();
                }
            }
            break;
        case CT_DELETED:
            if(!inModel)
            {
                qWarning() << "TransactionTablePriv::updateVault: Warning: Got CT_DELETED, but transaction is not in model";
                break;
            }
            // Removed -- remove entire transaction from table
            parent->beginRemoveRows(QModelIndex(), lowerIndex, upperIndex-1);
            cachedVault.erase(lower, upper);
            parent->endRemoveRows();
            break;
        case CT_UPDATED: {
            if (!inModel) break;
            const auto wtx = vault.getVaultTx(hash);
            if (!wtx.tx) break; // A deletion may already be queued.
            auto records = TransactionRecord::decomposeTransaction(wtx);
            if (records.size() == upperIndex - lowerIndex) {
                for (int i = lowerIndex; i < upperIndex; ++i) {
                    auto& record = records[i - lowerIndex];
                    record.status = cachedVault[i].status;
                    record.status.needsUpdate = true;
                    cachedVault[i] = std::move(record);
                }
                Q_EMIT parent->dataChanged(parent->index(lowerIndex, 0),
                                           parent->index(upperIndex - 1, parent->columnCount({}) - 1));
            } else {
                parent->beginRemoveRows({}, lowerIndex, upperIndex - 1);
                cachedVault.erase(lower, upper);
                parent->endRemoveRows();
                if (!records.isEmpty()) {
                    parent->beginInsertRows({}, lowerIndex, lowerIndex + records.size() - 1);
                    for (const auto& record : records) cachedVault.insert(lowerIndex++, record);
                    parent->endInsertRows();
                }
            }
            break;
        }
        }
    }

    int size()
    {
        return cachedVault.size();
    }

    TransactionRecord* index(interfaces::Vault& vault, const uint256& cur_block_hash, const int idx)
    {
        if (idx >= 0 && idx < cachedVault.size()) {
            TransactionRecord *rec = &cachedVault[idx];

            // If a status update is needed (blocks came in since last check),
            // try to update the status of this transaction from the vault.
            // Otherwise, simply reuse the cached status.
            interfaces::VaultTxStatus wtx;
            int numBlocks;
            int64_t block_time;
            if (rec->statusUpdateNeeded(cur_block_hash) && vault.tryGetTxStatus(rec->hash, wtx, numBlocks, block_time)) {
                rec->updateStatus(wtx, cur_block_hash);
            }
            return rec;
        }
        return nullptr;
    }

    QString describe(interfaces::Node& node, interfaces::Vault& vault, TransactionRecord* rec, QuicksilverUnit unit)
    {
        return TransactionDesc::toHTML(node, vault, rec, unit);
    }

    QString getTxHex(interfaces::Vault& vault, TransactionRecord *rec)
    {
        auto tx = vault.getTx(rec->hash);
        if (tx) {
            std::string strHex = EncodeHexTx(*tx);
            return QString::fromStdString(strHex);
        }
        return QString();
    }
};

TransactionTableModel::TransactionTableModel(VaultModel* parent):
        QAbstractTableModel(parent),
        vaultModel(parent),
        columns{QString{}, tr("Date"), tr("Type"), tr("Label"),
                QuicksilverUnits::getAmountColumnTitle(vaultModel->getOptionsModel()->getDisplayUnit())},
        priv(std::make_shared<TransactionTablePriv>(this))
{
    subscribeToCoreSignals();

    priv->refreshVault(vaultModel->vault());

    connect(vaultModel->getOptionsModel(), &OptionsModel::displayUnitChanged, this, &TransactionTableModel::updateDisplayUnit);
}

TransactionTableModel::~TransactionTableModel()
{
    priv->StopNotifications();
    unsubscribeFromCoreSignals();
}

/** Updates the column title to "Amount (DisplayUnit)" and emits headerDataChanged() signal for table headers to react. */
void TransactionTableModel::updateAmountColumnTitle()
{
    columns[Amount] = QuicksilverUnits::getAmountColumnTitle(vaultModel->getOptionsModel()->getDisplayUnit());
    Q_EMIT headerDataChanged(Qt::Horizontal,Amount,Amount);
}

void TransactionTableModel::updateTransaction(const QString &hash, int status)
{
    const auto updated = Txid::FromHex(hash.toStdString());
    if (!updated) return;
    priv->updateVault(vaultModel->vault(), *updated, status);
}

void TransactionTableModel::updateConfirmations()
{
    // Blocks came in since last poll.
    // Invalidate status (number of confirmations) and (possibly) description
    //  for all rows. Qt is smart enough to only actually request the data for the
    //  visible rows.
    if (priv->size() == 0) return;
    Q_EMIT dataChanged(index(0, 0), index(priv->size() - 1, columnCount({}) - 1));
}

int TransactionTableModel::rowCount(const QModelIndex &parent) const
{
    if (parent.isValid()) {
        return 0;
    }
    return priv->size();
}

int TransactionTableModel::columnCount(const QModelIndex &parent) const
{
    if (parent.isValid()) {
        return 0;
    }
    return columns.size();
}

QString TransactionTableModel::formatTxStatus(const TransactionRecord *wtx) const
{
    QString status;

    switch(wtx->status.status)
    {
    case TransactionStatus::Unconfirmed:
        status = tr("Unconfirmed");
        break;
    case TransactionStatus::Abandoned:
        status = tr("Abandoned");
        break;
    case TransactionStatus::Confirming:
        status = tr("Confirming (%1 of %2 recommended confirmations)").arg(wtx->status.depth).arg(TransactionRecord::RecommendedNumConfirmations);
        break;
    case TransactionStatus::Confirmed:
        status = tr("Confirmed (%1 confirmations)").arg(wtx->status.depth);
        break;
    case TransactionStatus::Conflicted:
        status = tr("Conflicted");
        break;
    case TransactionStatus::Immature:
        status = tr("Immature (%1 confirmations, will be available after %2)").arg(wtx->status.depth).arg(wtx->status.depth + wtx->status.matures_in);
        break;
    case TransactionStatus::NotAccepted:
        status = tr("Generated but not accepted");
        break;
    }

    return status;
}

QString TransactionTableModel::formatTxDate(const TransactionRecord *wtx) const
{
    if(wtx->time)
    {
        return GUIUtil::dateTimeStr(wtx->time);
    }
    return QString();
}

/* Look up address in address book, if found return label (address)
   otherwise just return (address)
 */
QString TransactionTableModel::lookupAddress(const std::string &address, bool tooltip) const
{
    QString label = vaultModel->getAddressTableModel()->labelForAddress(QString::fromStdString(address));
    QString description;
    if(!label.isEmpty())
    {
        description += label;
    }
    if(label.isEmpty() || tooltip)
    {
        description += QString(" (") + QString::fromStdString(address) + QString(")");
    }
    return description;
}

QString TransactionTableModel::typeWord(int type)
{
    switch (type) {
    case TransactionRecord::Generated:
        return tr("Mining reward");
    case TransactionRecord::RecvWithAddress:
    case TransactionRecord::RecvFromOther:
        return tr("Received");
    case TransactionRecord::SendToAddress:
    case TransactionRecord::SendToOther:
        return tr("Transferred");
    }
    return tr("Other");
}

QString TransactionTableModel::stateWord(int status)
{
    switch (status) {
    case TransactionStatus::Unconfirmed: return tr("Pending");
    case TransactionStatus::Confirming: return tr("Confirming");
    case TransactionStatus::Confirmed: return tr("Confirmed");
    case TransactionStatus::Conflicted: return tr("Conflicted");
    case TransactionStatus::Abandoned: return tr("Abandoned");
    case TransactionStatus::Immature: return tr("Maturing");
    case TransactionStatus::NotAccepted: return tr("Not accepted");
    }
    return tr("Unknown");
}

QString TransactionTableModel::signedAmount(QuicksilverUnit unit, qint64 net, bool privacy)
{
    const CAmount magnitude = net < 0 ? -net : net;
    const QString value = QuicksilverUnits::formatInlineValueWithPrivacy(unit, magnitude, QuicksilverUnits::SeparatorStyle::ALWAYS, privacy);
    // Hidden, the sign is masked like the digits: it would say which way the amount went (S0226-A-05).
    const QString sign = privacy ? QStringLiteral("# ") : net < 0 ? QStringLiteral("− ") : QStringLiteral("+ ");
    return sign + value + QuicksilverUnits::displaySuffix(unit);
}

QString TransactionTableModel::maskedTypeWord()
{
    return QStringLiteral("####");
}

QString TransactionTableModel::formatTxType(const TransactionRecord *wtx) const
{
    return typeWord(wtx->type);
}

QString TransactionTableModel::formatTxToAddress(const TransactionRecord *wtx, bool tooltip) const
{
    switch(wtx->type)
    {
    case TransactionRecord::RecvFromOther:
        return QString::fromStdString(wtx->address);
    case TransactionRecord::RecvWithAddress: {
        const QString label = vaultModel->getAddressTableModel()->labelForAddress(QString::fromStdString(wtx->address));
        if (label.isEmpty()) return lookupAddress(wtx->address, tooltip);
        QString text = TransactionDesc::receivedAt(label);
        if (tooltip) text += QString(" (") + QString::fromStdString(wtx->address) + QString(")");
        return text;
    }
    case TransactionRecord::SendToAddress:
    case TransactionRecord::Generated:
        return lookupAddress(wtx->address, tooltip);
    case TransactionRecord::SendToOther:
        return QString::fromStdString(wtx->address);
    default:
        return tr("(n/a)");
    }
}

QVariant TransactionTableModel::addressColor(const TransactionRecord *wtx) const
{
    // Show addresses without label in a less visible color
    switch(wtx->type)
    {
    case TransactionRecord::RecvWithAddress:
    case TransactionRecord::SendToAddress:
    case TransactionRecord::Generated:
        {
        QString label = vaultModel->getAddressTableModel()->labelForAddress(QString::fromStdString(wtx->address));
        if(label.isEmpty())
            return COLOR_BAREADDRESS;
        } break;
    default:
        break;
    }
    return QVariant();
}

QString TransactionTableModel::formatTxAmount(const TransactionRecord* wtx) const
{
    return QuicksilverUnits::format(vaultModel->getOptionsModel()->getDisplayUnit(), wtx->credit + wtx->debit, false, QuicksilverUnits::SeparatorStyle::NEVER);
}

QString TransactionTableModel::formatTooltip(const TransactionRecord *rec) const
{
    QString tooltip = formatTxStatus(rec) + QString("\n");
    // A receive to a labelled address already reads "Received at <label>"
    // (F-608), so the type word would only repeat it.
    const bool received_at = rec->type == TransactionRecord::RecvWithAddress &&
        !vaultModel->getAddressTableModel()->labelForAddress(QString::fromStdString(rec->address)).isEmpty();
    if (received_at) return tooltip + formatTxToAddress(rec, true);
    tooltip += formatTxType(rec);
    if(rec->type==TransactionRecord::RecvFromOther || rec->type==TransactionRecord::SendToOther ||
       rec->type==TransactionRecord::SendToAddress || rec->type==TransactionRecord::RecvWithAddress)
    {
        tooltip += QString(" ") + formatTxToAddress(rec, true);
    }
    return tooltip;
}

QVariant TransactionTableModel::data(const QModelIndex &index, int role) const
{
    if (!index.isValid() || index.model() != this || index.column() >= columnCount({}))
        return QVariant();
    TransactionRecord* rec = priv->index(vaultModel->vault(), vaultModel->getLastBlockProcessed(), index.row());
    if (!rec) return {};

    const auto column = static_cast<ColumnIndex>(index.column());
    switch (role) {
    case Qt::DisplayRole:
        switch (column) {
        case Status:
            return stateWord(rec->status.status);
        case Date:
            return formatTxDate(rec);
        case Type:
            return formatTxType(rec);
        case ToAddress:
            return formatTxToAddress(rec, false);
        case Amount:
            return signedAmount(vaultModel->getOptionsModel()->getDisplayUnit(), rec->credit + rec->debit, false);
        } // no default case, so the compiler can warn about missing cases
        assert(false);
    case Qt::EditRole:
        // Edit role is used for sorting, so return the unformatted values
        switch (column) {
        case Status:
            return QString::fromStdString(rec->status.sortKey);
        case Date:
            return QString::fromStdString(strprintf("%020s-%s", rec->time, rec->status.sortKey));
        case Type:
            return formatTxType(rec);
        case ToAddress:
            return formatTxToAddress(rec, true);
        case Amount:
            return qint64(rec->credit + rec->debit);
        } // no default case, so the compiler can warn about missing cases
        assert(false);
    case Qt::ToolTipRole:
        return formatTooltip(rec);
    case Qt::TextAlignmentRole:
        return column_alignments[index.column()];
    case Qt::ForegroundRole:
        // Use the "danger" color for abandoned transactions
        if(rec->status.status == TransactionStatus::Abandoned)
        {
            return COLOR_TX_STATUS_DANGER;
        }
        // Non-confirmed (but not immature) as transactions are grey
        if(!rec->status.countsForBalance && rec->status.status != TransactionStatus::Immature)
        {
            return COLOR_UNCONFIRMED;
        }
        if(index.column() == Amount && (rec->credit+rec->debit) < 0)
        {
            return COLOR_NEGATIVE;
        }
        if(index.column() == ToAddress)
        {
            return addressColor(rec);
        }
        break;
    case TypeRole:
        return rec->type;
    case DateRole:
        return QDateTime::fromSecsSinceEpoch(rec->time);
    case LongDescriptionRole:
        return priv->describe(vaultModel->node(), vaultModel->vault(), rec, vaultModel->getOptionsModel()->getDisplayUnit());
    case AddressRole:
        return QString::fromStdString(rec->address);
    case LabelRole:
        return vaultModel->getAddressTableModel()->labelForAddress(QString::fromStdString(rec->address));
    case AmountRole:
        return qint64(rec->credit + rec->debit);
    case TxHashRole:
        return rec->getTxHash();
    case TxHexRole:
        return priv->getTxHex(vaultModel->vault(), rec);
    case TxPlainTextRole:
        {
            QString details;
            QDateTime date = QDateTime::fromSecsSinceEpoch(rec->time);
            QString txLabel = vaultModel->getAddressTableModel()->labelForAddress(QString::fromStdString(rec->address));

            details.append(date.toString("M/d/yy HH:mm"));
            details.append(" ");
            details.append(formatTxStatus(rec));
            details.append(". ");
            if(!formatTxType(rec).isEmpty()) {
                details.append(formatTxType(rec));
                details.append(" ");
            }
            if(!rec->address.empty()) {
                if(txLabel.isEmpty())
                    details.append(tr("(no label)") + " ");
                else {
                    details.append("(");
                    details.append(txLabel);
                    details.append(") ");
                }
                details.append(QString::fromStdString(rec->address));
                details.append(" ");
            }
            details.append(QuicksilverUnits::formatForCopy(vaultModel->getOptionsModel()->getDisplayUnit(), rec->credit + rec->debit));
            return details;
        }
    case ConfirmedRole:
        return rec->status.status == TransactionStatus::Status::Confirming || rec->status.status == TransactionStatus::Status::Confirmed;
    case FormattedAmountRole:
        // Used for copy/export, so don't include separators
        return formatTxAmount(rec);
    case StatusRole:
        return rec->status.status;
    case MaturesInRole:
        return rec->status.matures_in;
    }
    return QVariant();
}

QVariant TransactionTableModel::headerData(int section, Qt::Orientation orientation, int role) const
{
    if (orientation == Qt::Horizontal && section >= 0 && section < columnCount({}))
    {
        if(role == Qt::DisplayRole)
        {
            return columns[section];
        }
        else if (role == Qt::TextAlignmentRole)
        {
            return column_alignments[section];
        } else if (role == Qt::ToolTipRole)
        {
            switch(section)
            {
            case Status:
                return tr("Transaction status. Hover over this field to show number of confirmations.");
            case Date:
                return tr("Date and time that the transaction was received.");
            case Type:
                return tr("Type of transaction.");
            case ToAddress:
                return tr("User-defined intent/purpose of the transaction.");
            case Amount:
                return tr("Amount removed from or added to balance.");
            }
        }
    }
    return QVariant();
}

QModelIndex TransactionTableModel::index(int row, int column, const QModelIndex &parent) const
{
    if (!hasIndex(row, column, parent)) return {};
    return createIndex(row, column);
}

void TransactionTableModel::updateDisplayUnit()
{
    // emit dataChanged to update Amount column with the current unit
    updateAmountColumnTitle();
    if (priv->size() == 0) return;
    Q_EMIT dataChanged(index(0, Amount), index(priv->size()-1, Amount));
}

void TransactionTablePriv::NotifyTransactionChanged(const Txid &hash, ChangeType status)
{
    TransactionNotification notification(hash, status);

    LOCK(m_notification_mutex);
    if (m_stopping) return;
    if (!m_loaded || m_loading)
    {
        vQueueNotifications.push_back(notification);
        return;
    }
    notification.invoke(parent);
}

void TransactionTablePriv::DispatchNotifications()
{
    if (!m_loaded || m_loading) return;

    // Serialize event posting with the immediate path so newer notifications
    // cannot overtake this batch. Delivery occurs later on the model thread.
    if (vQueueNotifications.size() > 10) { // prevent balloon spam, show maximum 10 balloons
        bool invoked = QMetaObject::invokeMethod(parent, "setProcessingQueuedTransactions", Qt::QueuedConnection, Q_ARG(bool, true));
        assert(invoked);
    }
    for (size_t i = 0; i < vQueueNotifications.size(); ++i)
    {
        if (vQueueNotifications.size() > 10 && vQueueNotifications.size() - i == 10) {
            bool invoked = QMetaObject::invokeMethod(parent, "setProcessingQueuedTransactions", Qt::QueuedConnection, Q_ARG(bool, false));
            assert(invoked);
        }

        vQueueNotifications[i].invoke(parent);
    }
    vQueueNotifications.clear();
}

void TransactionTableModel::subscribeToCoreSignals()
{
    // Connect signals to vault
    m_handler_transaction_changed = vaultModel->vault().handleTransactionChanged([model = priv](const Txid& hash, ChangeType status) {
        model->NotifyTransactionChanged(hash, status);
    });
    m_handler_show_progress = vaultModel->vault().handleShowProgress([model = priv](const std::string&, int progress) {
        model->SetProgress(progress);
    });
}

void TransactionTableModel::unsubscribeFromCoreSignals()
{
    // Disconnect signals from vault
    m_handler_transaction_changed->disconnect();
    m_handler_show_progress->disconnect();
}
