// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef QUICKSILVER_AGENT_ALLOTMENTSTORE_H
#define QUICKSILVER_AGENT_ALLOTMENTSTORE_H

#include <agent/allotmentpolicy.h>
#include <uint256.h>
#include <util/fs.h>
#include <util/fs_helpers.h>
#include <util/result.h>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace agent {

//! The agent's day: whole UTC days since the epoch. The agent's daily limit
//! (SpentTodayFromActivities) and the vault's (F-661, vault/spend.cpp) share it.
inline constexpr int64_t SECONDS_PER_UTC_DAY{86400};

inline constexpr uint64_t MAX_ALLOTMENT_RECEIPTS{1'000'000};
inline constexpr uint64_t MAX_ALLOTMENT_RECEIPT_ACTIVITIES{2'000'000};
inline constexpr uint64_t MAX_ALLOTMENT_PENDING_SPENDS{10'000};

//! How many blocks past the last block a pending spend could be mined in
//! (PendingSpendLastHeight) the agent's header tip must be before checkpending
//! releases it unmined, so a short reorg cannot bring it back.
inline constexpr int PENDING_SPEND_RELEASE_DEPTH{6};

//! How many confirmations the block holding a pending spend must have in the
//! header chain before checkpending settles it. Until then the spend stays pending
//! (inputs reserved, counted today, change not spendable) and checkpending looks
//! for it again on every run, so a reorg that drops its block leaves it pending
//! instead of settled. The same reorg horizon as PENDING_SPEND_RELEASE_DEPTH.
inline constexpr int PENDING_SPEND_SETTLE_DEPTH{6};

//! The record caps a receipt store is saved and loaded under. Save refuses what
//! load would refuse, so a store that saves always loads. Tests pass smaller caps.
struct AllotmentStoreLimits {
    uint64_t max_receipts{MAX_ALLOTMENT_RECEIPTS};
    uint64_t max_activities{MAX_ALLOTMENT_RECEIPT_ACTIVITIES};
    uint64_t max_pending_spends{MAX_ALLOTMENT_PENDING_SPENDS};
};

enum class AllotmentStoreResult {
    OK,
    FILE_NOT_FOUND,
    FILE_OPEN_FAILED,
    FILE_WRITE_FAILED,
    FILE_COMMIT_FAILED,
    FILE_RENAME_FAILED,
    DESERIALIZE_FAILED,
    BAD_MAGIC,
    BAD_VERSION,
    BAD_ACTIVITY,
    BAD_GENESIS,
    TOO_MANY_RECEIPTS,
    TOO_MANY_ACTIVITIES,
    BAD_PENDING_SPEND,
    TOO_MANY_PENDING_SPENDS,
};

enum class AllotmentReceiptActivityType : uint8_t {
    IMPORTED = 0,
    SPENT = 1,
    CHANGE = 2,
};

struct AllotmentReceiptActivity {
    AllotmentReceiptActivityType type{AllotmentReceiptActivityType::IMPORTED};
    std::string funding_address;
    AllotmentFundingOutputArtifact funding_output;
    int64_t event_time{0};
    std::string related_txid;
    std::string payment_id;
    std::string label;
    std::string memo;
    std::string payer;
};

/**
 * A spend `spend` signed that has not been seen mined yet (F-662). Its inputs
 * stay in the receipt list but are reserved: no other request may select them, and
 * the spend counts against the daily limit from the moment it is signed. Nothing
 * is recorded as spent and its change is not spendable until `checkpending` finds
 * the spend in a block; `checkpending` releases it once its proof has expired
 * unmined, and `cancelpending` releases it on the operator's word.
 */
struct AllotmentPendingSpend {
    std::string txid;
    std::string funding_address;
    //! The proof's anchor height (the transaction's nAnchorHeight).
    int32_t anchor_height{0};
    //! When it was signed. The spend's SPENT and CHANGE activity carry this time,
    //! so it counts against the same UTC day before and after it is mined.
    int64_t signed_time{0};
    std::vector<AllotmentFundingOutputArtifact> inputs;
    //! Change back to the funding address; amount 0 when the spend has none.
    uint32_t change_vout{0};
    CAmount change_amount{0};
};

struct AllotmentReceiptStoreData {
    std::vector<AllotmentPaymentReceiptArtifact> receipts;
    std::vector<AllotmentReceiptActivity> activities;
    std::vector<AllotmentPendingSpend> pending;
};

struct AllotmentReceiptStoreLoadResult {
    AllotmentStoreResult status;
    std::vector<AllotmentPaymentReceiptArtifact> receipts;
    std::vector<AllotmentReceiptActivity> activities;
    std::vector<AllotmentPendingSpend> pending;

    bool ok() const { return status == AllotmentStoreResult::OK; }
};

struct AllotmentReceiptDirectoryScanResult {
    size_t scanned_files{0};
    size_t imported_receipts{0};
    AllotmentReceiptStoreData store;
};

const char* AllotmentStoreResultString(AllotmentStoreResult status);
const char* AllotmentReceiptActivityTypeString(AllotmentReceiptActivityType type);

/** Hold the receipt store directory lock until the process exits. */
util::LockResult LockReceiptStoreDirectory(const fs::path& directory);

//! Writes a uniquely named temp file beside `path` and renames it over `path`; the
//! temp file is removed on any failure. TOO_MANY_RECEIPTS / TOO_MANY_ACTIVITIES
//! when the data exceeds `limits`, before anything is written.
AllotmentStoreResult SaveAllotmentReceiptStore(const AllotmentReceiptStoreData& data,
                                         const fs::path& path,
                                         const uint256& genesis_hash,
                                         const AllotmentStoreLimits& limits = {});
AllotmentStoreResult SaveAllotmentPaymentReceipts(const std::vector<AllotmentPaymentReceiptArtifact>& receipts,
                                            const fs::path& path,
                                            const uint256& genesis_hash);
//! FILE_OPEN_FAILED, not an exception, when `path` cannot even be probed.
AllotmentReceiptStoreLoadResult LoadAllotmentPaymentReceipts(const fs::path& path,
                                                       const uint256& expected_genesis_hash,
                                                       const AllotmentStoreLimits& limits = {});
util::Result<AllotmentReceiptStoreData> LoadAllotmentReceiptStore(const fs::path& path,
                                                            std::string_view expected_chain,
                                                            const uint256& expected_genesis_hash);
util::Result<size_t> AddAllotmentPaymentReceipts(std::vector<AllotmentPaymentReceiptArtifact>& stored_receipts,
                                              const std::vector<AllotmentPaymentReceiptArtifact>& receipts,
                                              std::vector<AllotmentPaymentReceiptArtifact>* added_receipts = nullptr);
util::Result<size_t> AddAllotmentPaymentReceipts(AllotmentReceiptStoreData& store,
                                              const std::vector<AllotmentPaymentReceiptArtifact>& receipts,
                                              std::vector<AllotmentPaymentReceiptArtifact>* added_receipts = nullptr);
util::Result<AllotmentReceiptDirectoryScanResult> ScanAllotmentPaymentReceiptDirectory(const fs::path& directory,
                                                                                 const fs::path& store_path,
                                                                                 std::string_view expected_chain,
                                                                                 const uint256& expected_genesis_hash);

//! Drop consumed and reserved outpoints from a bundle and union remaining receipts
//! onto it. Spent outpoints are taken from SPENT activity, not from the live receipt
//! list, so a desktop-exported bundle cannot resurrect a UTXO the ledger already
//! spent; the inputs of a pending spend are reserved the same way until it settles.
util::Result<void> ApplyPaymentReceiptsToBundle(AllotmentPolicyBundleArtifact& bundle,
                                                const std::vector<AllotmentPaymentReceiptArtifact>& receipts,
                                                const std::vector<AllotmentReceiptActivity>& activities,
                                                const std::vector<AllotmentPendingSpend>& pending = {});

//! Sum today's allotment spends from the receipt ledger. A spend is the SPENT
//! input total minus matching CHANGE for the same related_txid, so change is
//! not counted against the daily guardrail. `now` is unix time; "today" is the
//! UTC calendar day. Activities for other funding addresses are ignored.
util::Result<CAmount> SpentTodayFromActivities(const std::vector<AllotmentReceiptActivity>& activities,
                                               std::string_view funding_address,
                                               int64_t now);

//! SpentTodayFromActivities plus every pending spend for `funding_address` signed
//! today (its inputs minus its change), so a spend counts against the daily limit
//! from the moment it is signed until it is released.
util::Result<CAmount> SpentTodayFromStore(const AllotmentReceiptStoreData& store,
                                          std::string_view funding_address,
                                          int64_t now);

//! Record a signed spend as pending. Refuses a txid that is already pending and an
//! input that is already spent or reserved by another pending spend.
util::Result<void> ReserveAllotmentSpend(AllotmentReceiptStoreData& store, AllotmentPendingSpend spend);

//! The pending spend with this txid, or nullptr.
const AllotmentPendingSpend* FindPendingSpend(const AllotmentReceiptStoreData& store, std::string_view txid);

//! The spend was seen mined PENDING_SPEND_SETTLE_DEPTH deep: remove its input receipts, record SPENT for them and,
//! when it has change, store the change receipt and record CHANGE, all at the
//! spend's signed_time; then drop it from the pending list. Returns the change
//! receipt, if any. An error when no spend with this txid is pending, or when a
//! stored receipt for the change disagrees with it (nothing is changed then).
util::Result<std::optional<AllotmentPaymentReceiptArtifact>> SettlePendingSpend(AllotmentReceiptStoreData& store,
                                                                               std::string_view txid,
                                                                               std::string_view chain,
                                                                               std::string_view genesis_hash);

//! Drop a pending spend without recording anything: its inputs become selectable
//! again and it no longer counts against the daily limit. False when no spend with
//! this txid is pending.
bool ReleasePendingSpend(AllotmentReceiptStoreData& store, std::string_view txid);

//! The first and last heights of a block that can hold a spend anchored at
//! `anchor_height`: a block at height H checks the anchor against its parent, so
//! H runs from anchor + 1 to anchor + max_anchor_age + 1 (CheckTxAnchor).
int64_t PendingSpendFirstHeight(const AllotmentPendingSpend& spend);
int64_t PendingSpendLastHeight(const AllotmentPendingSpend& spend, int max_anchor_age);

//! The header tip height at which a spend found in the block at `mined_height`
//! has PENDING_SPEND_SETTLE_DEPTH confirmations and may be settled.
int64_t PendingSpendSettleHeight(int mined_height);

//! True once the header tip is PENDING_SPEND_RELEASE_DEPTH blocks past the last
//! height the spend could be mined at. Only then may a spend that was not found in
//! any block of its window be released.
bool PendingSpendExpired(const AllotmentPendingSpend& spend, int tip_height, int max_anchor_age);

size_t RemoveSpentReceipts(std::vector<AllotmentPaymentReceiptArtifact>& receipts,
                           const std::vector<AllotmentFundingOutputArtifact>& spent_outputs,
                           std::vector<AllotmentPaymentReceiptArtifact>* removed_receipts = nullptr);

void AppendSpentActivities(AllotmentReceiptStoreData& store,
                           std::string_view funding_address,
                           const std::vector<AllotmentFundingOutputArtifact>& spent_outputs,
                           const std::vector<AllotmentPaymentReceiptArtifact>& spent_receipts,
                           int64_t event_time,
                           std::string_view related_txid);

} // namespace agent

#endif // QUICKSILVER_AGENT_ALLOTMENTSTORE_H
