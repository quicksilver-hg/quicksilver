// Copyright (c) 2011-2021 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef QUICKSILVER_QT_RECENTREQUESTSTABLEMODEL_H
#define QUICKSILVER_QT_RECENTREQUESTSTABLEMODEL_H

#include <qt/sendcoinsrecipient.h>

#include <cstdint>
#include <limits>
#include <string>

#include <QAbstractTableModel>
#include <QStringList>
#include <QDateTime>

class VaultModel;

class RecentRequestEntry
{
public:
    RecentRequestEntry() : nVersion(RecentRequestEntry::CURRENT_VERSION) {}

    //! Version 1 stored the date as 32-bit unsigned seconds, which wraps on
    //! 2106-02-07. Version 2 keeps that slot, written clamped to the uint32_t
    //! range, and appends the int64_t seconds after the recipient, so an older
    //! reader still parses the record and ignores the trailing bytes (F-709).
    static const int CURRENT_VERSION = 2;
    //! The version the record was read as. A version 1 record keeps 1 here and is
    //! written as CURRENT_VERSION only when it is next saved.
    int nVersion;
    int64_t id{0};
    QDateTime date;
    SendCoinsRecipient recipient;

    //! The date as a version 1 reader sees it: seconds clamped to uint32_t.
    static uint32_t ClampedDateV1(int64_t secs)
    {
        if (secs < 0) return 0;
        if (secs > int64_t{std::numeric_limits<uint32_t>::max()}) return std::numeric_limits<uint32_t>::max();
        return static_cast<uint32_t>(secs);
    }

    SERIALIZE_METHODS(RecentRequestEntry, obj) {
        // Every write is CURRENT_VERSION; a read takes the stored version.
        int version{CURRENT_VERSION};
        uint32_t date_v1{0};
        int64_t date_secs{0};
        SER_WRITE(obj, date_secs = obj.date.toSecsSinceEpoch());
        SER_WRITE(obj, date_v1 = ClampedDateV1(date_secs));
        READWRITE(version, obj.id, date_v1, obj.recipient);
        if (version >= 2) {
            if constexpr (decltype(ser_action)::ForRead()) {
                // A record cut off before the appended int64_t keeps its row
                // with the 32-bit date rather than failing the whole read.
                if (s.empty()) {
                    date_secs = date_v1;
                } else {
                    s >> date_secs;
                }
            } else {
                READWRITE(date_secs);
            }
        } else {
            // Only a read reaches this branch.
            SER_READ(obj, date_secs = date_v1);
        }
        SER_READ(obj, obj.date = QDateTime::fromSecsSinceEpoch(date_secs));
        SER_READ(obj, obj.nVersion = version);
    }
};

class RecentRequestEntryLessThan
{
public:
    RecentRequestEntryLessThan(int nColumn, Qt::SortOrder fOrder):
        column(nColumn), order(fOrder) {}
    bool operator()(const RecentRequestEntry& left, const RecentRequestEntry& right) const;

private:
    int column;
    Qt::SortOrder order;
};

/** Model for list of recently generated payment requests / quicksilver: URIs.
 * Part of vault model.
 */
class RecentRequestsTableModel: public QAbstractTableModel
{
    Q_OBJECT

public:
    explicit RecentRequestsTableModel(VaultModel *parent);
    ~RecentRequestsTableModel();

    enum ColumnIndex {
        Date = 0,
        Label = 1,
        Message = 2,
        Amount = 3,
        NUMBER_OF_COLUMNS
    };

    /** @name Methods overridden from QAbstractTableModel
        @{*/
    int rowCount(const QModelIndex &parent) const override;
    int columnCount(const QModelIndex &parent) const override;
    QVariant data(const QModelIndex &index, int role) const override;
    QVariant headerData(int section, Qt::Orientation orientation, int role) const override;
    QModelIndex index(int row, int column, const QModelIndex &parent = QModelIndex()) const override;
    bool removeRows(int row, int count, const QModelIndex &parent = QModelIndex()) override;
    Qt::ItemFlags flags(const QModelIndex &index) const override;
    void sort(int column, Qt::SortOrder order = Qt::AscendingOrder) override;
    /*@}*/

    const RecentRequestEntry &entry(int row) const { return list[row]; }
    //! Stores a new request and lists it. False when the vault refused the write.
    bool addNewRequest(const SendCoinsRecipient &recipient);
    //! Loads one stored request. False when the record does not read.
    bool addNewRequest(const std::string &recipient);
    void addNewRequest(RecentRequestEntry &recipient);

public Q_SLOTS:
    void updateDisplayUnit();

private:
    VaultModel *vaultModel;
    QStringList columns;
    QList<RecentRequestEntry> list;
    int64_t nReceiveRequestsMaxId{0};

    /** Updates the column title to "Amount (DisplayUnit)" and emits headerDataChanged() signal for table headers to react. */
    void updateAmountColumnTitle();
    /** Gets title for amount column including current display unit if optionsModel reference available. */
    QString getAmountTitle();
};

#endif // QUICKSILVER_QT_RECENTREQUESTSTABLEMODEL_H
