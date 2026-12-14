// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <agent/allotmentstore.h>

#include <consensus/amount.h>
#include <streams.h>
#include <tinyformat.h>
#include <random.h>
#include <util/fs_helpers.h>
#include <util/readwritefile.h>
#include <util/result.h>
#include <util/strencodings.h>
#include <util/translation.h>

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <system_error>
#include <map>
#include <set>
#include <string>
#include <utility>

namespace agent {
namespace {

constexpr uint32_t ALLOTMENT_RECEIPT_STORE_MAGIC{0x47525351}; // "QSRG" in little-endian streams.
//! Version 4 adds the pending-spend list (F-662). Versions 1-3 still load: v3 is what
//! mainnet agents up to 0.1.x write. An older agent refuses a v4 store (bad-version)
//! instead of misreading it.
constexpr uint32_t ALLOTMENT_RECEIPT_STORE_VERSION{4};
constexpr uint32_t ALLOTMENT_RECEIPT_STORE_MIN_VERSION{1};
constexpr size_t MAX_PAYMENT_RECEIPT_FILE_SIZE{1'000'000};

using FundingOutpointKey = std::pair<std::string, uint32_t>;

//! A header count is only a claim until the records behind it have been read, so
//! a corrupt count must not size an allocation; the vectors grow as records arrive.
constexpr uint64_t MAX_STORE_RESERVE{1024};

//! A temp name of its own per save, so two writers never share one and a stale
//! file from a crashed run cannot block the next save.
fs::path UniqueTempPath(const fs::path& path)
{
    return path + strprintf(".new-%016x", FastRandomContext().rand64()).c_str();
}

AllotmentStoreResult WriteReceiptStoreFile(const AllotmentReceiptStoreData& data,
                                           const fs::path& temp_path,
                                           const fs::path& path,
                                           const uint256& genesis_hash)
{
    AutoFile file{fsbridge::fopen(temp_path, "wb")};
    if (file.IsNull()) return AllotmentStoreResult::FILE_OPEN_FAILED;

    try {
        file << ALLOTMENT_RECEIPT_STORE_MAGIC;
        file << ALLOTMENT_RECEIPT_STORE_VERSION;
        file << genesis_hash;
        file << static_cast<uint64_t>(data.receipts.size());
        for (const AllotmentPaymentReceiptArtifact& receipt : data.receipts) {
            file << receipt.chain;
            file << receipt.genesis_hash;
            file << receipt.funding_address;
            file << receipt.funding_output.txid;
            file << receipt.funding_output.vout;
            file << receipt.funding_output.amount;
            file << receipt.received_time;
            file << receipt.payment_id;
            file << receipt.label;
            file << receipt.memo;
            file << receipt.payer;
        }
        file << static_cast<uint64_t>(data.activities.size());
        for (const AllotmentReceiptActivity& activity : data.activities) {
            const uint8_t type{static_cast<uint8_t>(activity.type)};
            file << type;
            file << activity.funding_address;
            file << activity.funding_output.txid;
            file << activity.funding_output.vout;
            file << activity.funding_output.amount;
            file << activity.event_time;
            file << activity.related_txid;
            file << activity.payment_id;
            file << activity.label;
            file << activity.memo;
            file << activity.payer;
        }
        file << static_cast<uint64_t>(data.pending.size());
        for (const AllotmentPendingSpend& spend : data.pending) {
            file << spend.txid;
            file << spend.funding_address;
            file << spend.anchor_height;
            file << spend.signed_time;
            file << static_cast<uint64_t>(spend.inputs.size());
            for (const AllotmentFundingOutputArtifact& input : spend.inputs) {
                file << input.txid;
                file << input.vout;
                file << input.amount;
            }
            file << spend.change_vout;
            file << spend.change_amount;
        }

        if (!file.Commit()) return AllotmentStoreResult::FILE_COMMIT_FAILED;
        if (file.fclose() != 0) return AllotmentStoreResult::FILE_COMMIT_FAILED;
        if (!RenameOver(temp_path, path)) return AllotmentStoreResult::FILE_RENAME_FAILED;
    } catch (const std::exception&) {
        return AllotmentStoreResult::FILE_WRITE_FAILED;
    }
    if (path.has_parent_path()) DirectoryCommit(path.parent_path());
    return AllotmentStoreResult::OK;
}

std::set<FundingOutpointKey> SpentOutpoints(const std::vector<AllotmentReceiptActivity>& activities,
                                            std::string_view funding_address)
{
    std::set<FundingOutpointKey> spent;
    for (const AllotmentReceiptActivity& activity : activities) {
        if (activity.type != AllotmentReceiptActivityType::SPENT) continue;
        if (activity.funding_address != funding_address) continue;
        spent.emplace(activity.funding_output.txid, activity.funding_output.vout);
    }
    return spent;
}

std::set<FundingOutpointKey> PendingOutpoints(const std::vector<AllotmentPendingSpend>& pending,
                                              std::string_view funding_address)
{
    std::set<FundingOutpointKey> reserved;
    for (const AllotmentPendingSpend& spend : pending) {
        if (spend.funding_address != funding_address) continue;
        for (const AllotmentFundingOutputArtifact& input : spend.inputs) {
            reserved.emplace(input.txid, input.vout);
        }
    }
    return reserved;
}

//! The inputs total minus the change, or nullopt when an amount is out of range,
//! there are no inputs, or the change is not less than the inputs.
std::optional<CAmount> PendingSpendAmount(const AllotmentPendingSpend& spend)
{
    if (spend.inputs.empty()) return std::nullopt;
    CAmount inputs{0};
    for (const AllotmentFundingOutputArtifact& input : spend.inputs) {
        if (input.amount <= 0 || !MoneyRange(input.amount) || input.amount > MAX_MONEY - inputs) return std::nullopt;
        inputs += input.amount;
    }
    if (spend.change_amount < 0 || spend.change_amount >= inputs) return std::nullopt;
    return inputs - spend.change_amount;
}

bool PendingSpendIsValid(const AllotmentPendingSpend& spend)
{
    return spend.txid.size() == 64 && IsHex(spend.txid) && !spend.funding_address.empty() &&
           spend.anchor_height >= 0 && PendingSpendAmount(spend).has_value();
}

AllotmentReceiptStoreLoadResult LoadResult(AllotmentStoreResult status,
                                        std::vector<AllotmentPaymentReceiptArtifact> receipts = {},
                                        std::vector<AllotmentReceiptActivity> activities = {},
                                        std::vector<AllotmentPendingSpend> pending = {})
{
    return {status, std::move(receipts), std::move(activities), std::move(pending)};
}

AllotmentReceiptActivity ImportedActivity(const AllotmentPaymentReceiptArtifact& receipt)
{
    return {
        .type = AllotmentReceiptActivityType::IMPORTED,
        .funding_address = receipt.funding_address,
        .funding_output = receipt.funding_output,
        .event_time = receipt.received_time,
        .related_txid = {},
        .payment_id = receipt.payment_id,
        .label = receipt.label,
        .memo = receipt.memo,
        .payer = receipt.payer,
    };
}

} // namespace

const char* AllotmentStoreResultString(AllotmentStoreResult status)
{
    switch (status) {
    case AllotmentStoreResult::OK:
        return "ok";
    case AllotmentStoreResult::FILE_NOT_FOUND:
        return "file-not-found";
    case AllotmentStoreResult::FILE_OPEN_FAILED:
        return "file-open-failed";
    case AllotmentStoreResult::FILE_WRITE_FAILED:
        return "file-write-failed";
    case AllotmentStoreResult::FILE_COMMIT_FAILED:
        return "file-commit-failed";
    case AllotmentStoreResult::FILE_RENAME_FAILED:
        return "file-rename-failed";
    case AllotmentStoreResult::DESERIALIZE_FAILED:
        return "deserialize-failed";
    case AllotmentStoreResult::BAD_MAGIC:
        return "bad-magic";
    case AllotmentStoreResult::BAD_VERSION:
        return "bad-version";
    case AllotmentStoreResult::BAD_ACTIVITY:
        return "bad-activity";
    case AllotmentStoreResult::BAD_GENESIS:
        return "bad-genesis";
    case AllotmentStoreResult::TOO_MANY_RECEIPTS:
        return "too-many-receipts";
    case AllotmentStoreResult::TOO_MANY_ACTIVITIES:
        return "too-many-activities";
    case AllotmentStoreResult::BAD_PENDING_SPEND:
        return "bad-pending-spend";
    case AllotmentStoreResult::TOO_MANY_PENDING_SPENDS:
        return "too-many-pending-spends";
    } // no default case, so the compiler can warn on missing enum values
    assert(false);
    return "unknown";
}

const char* AllotmentReceiptActivityTypeString(AllotmentReceiptActivityType type)
{
    switch (type) {
    case AllotmentReceiptActivityType::IMPORTED:
        return "imported";
    case AllotmentReceiptActivityType::SPENT:
        return "spent";
    case AllotmentReceiptActivityType::CHANGE:
        return "change";
    } // no default case, so the compiler can warn on missing enum values
    assert(false);
    return "unknown";
}

util::LockResult LockReceiptStoreDirectory(const fs::path& directory)
{
    return util::LockDirectory(directory, ".lock");
}

AllotmentStoreResult SaveAllotmentReceiptStore(const AllotmentReceiptStoreData& data,
                                         const fs::path& path,
                                         const uint256& genesis_hash,
                                         const AllotmentStoreLimits& limits)
{
    // The loader refuses a store past these caps, so refuse to write one: a store
    // that saves must load.
    if (data.receipts.size() > limits.max_receipts) return AllotmentStoreResult::TOO_MANY_RECEIPTS;
    if (data.activities.size() > limits.max_activities) return AllotmentStoreResult::TOO_MANY_ACTIVITIES;
    if (data.pending.size() > limits.max_pending_spends) return AllotmentStoreResult::TOO_MANY_PENDING_SPENDS;
    for (const AllotmentPendingSpend& spend : data.pending) {
        if (!PendingSpendIsValid(spend) || spend.inputs.size() > limits.max_receipts) return AllotmentStoreResult::BAD_PENDING_SPEND;
    }

    const fs::path temp_path{UniqueTempPath(path)};
    const AllotmentStoreResult result{WriteReceiptStoreFile(data, temp_path, path, genesis_hash)};
    if (result != AllotmentStoreResult::OK) {
        std::error_code ignored;
        fs::remove(temp_path, ignored);
    }
    return result;
}

AllotmentStoreResult SaveAllotmentPaymentReceipts(const std::vector<AllotmentPaymentReceiptArtifact>& receipts,
                                            const fs::path& path,
                                            const uint256& genesis_hash)
{
    return SaveAllotmentReceiptStore({.receipts = receipts, .activities = {}, .pending = {}}, path, genesis_hash);
}

AllotmentReceiptStoreLoadResult LoadAllotmentPaymentReceipts(const fs::path& path,
                                                       const uint256& expected_genesis_hash,
                                                       const AllotmentStoreLimits& limits)
{
    if (path.empty()) return LoadResult(AllotmentStoreResult::FILE_NOT_FOUND);
    // A permission or path error is a result here, not an exception.
    bool exists{false};
    try {
        exists = fs::exists(path);
    } catch (const fs::filesystem_error&) {
        return LoadResult(AllotmentStoreResult::FILE_OPEN_FAILED);
    }
    if (!exists) return LoadResult(AllotmentStoreResult::FILE_NOT_FOUND);

    AutoFile file{fsbridge::fopen(path, "rb")};
    if (file.IsNull()) return LoadResult(AllotmentStoreResult::FILE_OPEN_FAILED);

    try {
        uint32_t magic{0};
        uint32_t version{0};
        uint256 stored_genesis;
        uint64_t receipt_count{0};

        file >> magic;
        file >> version;
        file >> stored_genesis;
        file >> receipt_count;

        if (magic != ALLOTMENT_RECEIPT_STORE_MAGIC) return LoadResult(AllotmentStoreResult::BAD_MAGIC);
        if (version < ALLOTMENT_RECEIPT_STORE_MIN_VERSION || version > ALLOTMENT_RECEIPT_STORE_VERSION) return LoadResult(AllotmentStoreResult::BAD_VERSION);
        if (stored_genesis != expected_genesis_hash) return LoadResult(AllotmentStoreResult::BAD_GENESIS);
        if (receipt_count > limits.max_receipts) return LoadResult(AllotmentStoreResult::TOO_MANY_RECEIPTS);

        std::vector<AllotmentPaymentReceiptArtifact> receipts;
        receipts.reserve(std::min(receipt_count, MAX_STORE_RESERVE));
        for (uint64_t i{0}; i < receipt_count; ++i) {
            AllotmentPaymentReceiptArtifact receipt;
            file >> receipt.chain;
            file >> receipt.genesis_hash;
            file >> receipt.funding_address;
            file >> receipt.funding_output.txid;
            file >> receipt.funding_output.vout;
            file >> receipt.funding_output.amount;
            file >> receipt.received_time;
            if (version >= 3) {
                file >> receipt.payment_id;
                file >> receipt.label;
                file >> receipt.memo;
                file >> receipt.payer;
            }
            receipts.push_back(std::move(receipt));
        }
        std::vector<AllotmentReceiptActivity> activities;
        if (version >= 2) {
            uint64_t activity_count{0};
            file >> activity_count;
            if (activity_count > limits.max_activities) return LoadResult(AllotmentStoreResult::TOO_MANY_ACTIVITIES);
            activities.reserve(std::min(activity_count, MAX_STORE_RESERVE));
            for (uint64_t i{0}; i < activity_count; ++i) {
                uint8_t type{0};
                AllotmentReceiptActivity activity;
                file >> type;
                file >> activity.funding_address;
                file >> activity.funding_output.txid;
                file >> activity.funding_output.vout;
                file >> activity.funding_output.amount;
                file >> activity.event_time;
                file >> activity.related_txid;
                if (version >= 3) {
                    file >> activity.payment_id;
                    file >> activity.label;
                    file >> activity.memo;
                    file >> activity.payer;
                }
                if (type == static_cast<uint8_t>(AllotmentReceiptActivityType::SPENT)) {
                    activity.type = AllotmentReceiptActivityType::SPENT;
                } else if (type == static_cast<uint8_t>(AllotmentReceiptActivityType::CHANGE)) {
                    activity.type = AllotmentReceiptActivityType::CHANGE;
                } else if (type == static_cast<uint8_t>(AllotmentReceiptActivityType::IMPORTED)) {
                    activity.type = AllotmentReceiptActivityType::IMPORTED;
                } else {
                    return LoadResult(AllotmentStoreResult::BAD_ACTIVITY);
                }
                activities.push_back(std::move(activity));
            }
        }
        std::vector<AllotmentPendingSpend> pending;
        if (version >= 4) {
            uint64_t pending_count{0};
            file >> pending_count;
            if (pending_count > limits.max_pending_spends) return LoadResult(AllotmentStoreResult::TOO_MANY_PENDING_SPENDS);
            pending.reserve(std::min(pending_count, MAX_STORE_RESERVE));
            for (uint64_t i{0}; i < pending_count; ++i) {
                AllotmentPendingSpend spend;
                file >> spend.txid;
                file >> spend.funding_address;
                file >> spend.anchor_height;
                file >> spend.signed_time;
                uint64_t input_count{0};
                file >> input_count;
                if (input_count > limits.max_receipts) return LoadResult(AllotmentStoreResult::BAD_PENDING_SPEND);
                spend.inputs.reserve(std::min(input_count, MAX_STORE_RESERVE));
                for (uint64_t j{0}; j < input_count; ++j) {
                    AllotmentFundingOutputArtifact input;
                    file >> input.txid;
                    file >> input.vout;
                    file >> input.amount;
                    spend.inputs.push_back(std::move(input));
                }
                file >> spend.change_vout;
                file >> spend.change_amount;
                if (!PendingSpendIsValid(spend)) return LoadResult(AllotmentStoreResult::BAD_PENDING_SPEND);
                pending.push_back(std::move(spend));
            }
        }
        return LoadResult(AllotmentStoreResult::OK, std::move(receipts), std::move(activities), std::move(pending));
    } catch (const std::exception&) {
        return LoadResult(AllotmentStoreResult::DESERIALIZE_FAILED);
    }
}

util::Result<AllotmentReceiptStoreData> LoadAllotmentReceiptStore(const fs::path& path,
                                                            std::string_view expected_chain,
                                                            const uint256& expected_genesis_hash)
{
    AllotmentReceiptStoreLoadResult loaded{LoadAllotmentPaymentReceipts(path, expected_genesis_hash)};
    if (loaded.status == AllotmentStoreResult::FILE_NOT_FOUND) {
        return AllotmentReceiptStoreData{};
    }
    if (!loaded.ok()) {
        return util::Error{Untranslated(strprintf("Could not load receipt store %s: %s", fs::PathToString(path), AllotmentStoreResultString(loaded.status)))};
    }
    for (const AllotmentPaymentReceiptArtifact& receipt : loaded.receipts) {
        if (receipt.chain != expected_chain || receipt.genesis_hash != expected_genesis_hash.ToString()) {
            return util::Error{Untranslated("Agent allotment receipt store contains a receipt for a different chain.")};
        }
    }
    return AllotmentReceiptStoreData{
        .receipts = std::move(loaded.receipts),
        .activities = std::move(loaded.activities),
        .pending = std::move(loaded.pending),
    };
}

util::Result<size_t> AddAllotmentPaymentReceipts(std::vector<AllotmentPaymentReceiptArtifact>& stored_receipts,
                                              const std::vector<AllotmentPaymentReceiptArtifact>& receipts,
                                              std::vector<AllotmentPaymentReceiptArtifact>* added_receipts)
{
    size_t added{0};
    for (const AllotmentPaymentReceiptArtifact& receipt : receipts) {
        const auto duplicate{std::find_if(stored_receipts.begin(), stored_receipts.end(), [&](const auto& stored) {
            return stored.funding_output.txid == receipt.funding_output.txid && stored.funding_output.vout == receipt.funding_output.vout;
        })};
        if (duplicate != stored_receipts.end()) {
            if (duplicate->funding_address != receipt.funding_address || duplicate->funding_output.amount != receipt.funding_output.amount) {
                return util::Error{Untranslated("Agent allotment payment receipt duplicates a stored funding output with different metadata.")};
            }
            continue;
        }
        stored_receipts.push_back(receipt);
        if (added_receipts) added_receipts->push_back(receipt);
        ++added;
    }
    return added;
}

util::Result<size_t> AddAllotmentPaymentReceipts(AllotmentReceiptStoreData& store,
                                              const std::vector<AllotmentPaymentReceiptArtifact>& receipts,
                                              std::vector<AllotmentPaymentReceiptArtifact>* added_receipts)
{
    std::vector<AllotmentPaymentReceiptArtifact> unspent_receipts;
    unspent_receipts.reserve(receipts.size());
    for (const AllotmentPaymentReceiptArtifact& receipt : receipts) {
        const auto spent{std::find_if(store.activities.begin(), store.activities.end(), [&](const AllotmentReceiptActivity& activity) {
            return activity.type == AllotmentReceiptActivityType::SPENT &&
                   activity.funding_output.txid == receipt.funding_output.txid &&
                   activity.funding_output.vout == receipt.funding_output.vout;
        })};
        if (spent == store.activities.end()) {
            unspent_receipts.push_back(receipt);
            continue;
        }
        if (spent->funding_address != receipt.funding_address || spent->funding_output.amount != receipt.funding_output.amount) {
            return util::Error{Untranslated("Agent allotment payment receipt duplicates a spent funding output with different metadata.")};
        }
    }
    return AddAllotmentPaymentReceipts(store.receipts, unspent_receipts, added_receipts);
}

util::Result<AllotmentReceiptDirectoryScanResult> ScanAllotmentPaymentReceiptDirectory(const fs::path& directory,
                                                                                 const fs::path& store_path,
                                                                                 std::string_view expected_chain,
                                                                                 const uint256& expected_genesis_hash)
{
    std::vector<fs::path> receipt_files;
    try {
        if (fs::exists(directory)) {
            if (!fs::is_directory(directory)) {
                return util::Error{Untranslated(strprintf("Payment receipt inbox %s is not a directory.", fs::PathToString(directory)))};
            }
            for (const auto& entry : fs::directory_iterator(directory)) {
                if (!entry.is_regular_file() || entry.path().extension() != ".json") continue;
                receipt_files.push_back(entry.path());
            }
            std::sort(receipt_files.begin(), receipt_files.end());
        }
    } catch (const fs::filesystem_error& error) {
        return util::Error{Untranslated(strprintf("Could not scan payment receipt inbox %s: %s", fs::PathToString(directory), error.what()))};
    }

    std::vector<AllotmentPaymentReceiptArtifact> decoded_receipts;
    decoded_receipts.reserve(receipt_files.size());
    for (const fs::path& path : receipt_files) {
        const auto [ok, contents]{ReadBinaryFile(path, MAX_PAYMENT_RECEIPT_FILE_SIZE)};
        if (!ok) {
            return util::Error{Untranslated(strprintf("Could not read payment receipt file %s.", fs::PathToString(path)))};
        }
        const std::string json{util::TrimString(contents)};
        if (json.empty()) {
            return util::Error{Untranslated(strprintf("Payment receipt file %s is empty.", fs::PathToString(path)))};
        }
        auto receipt{DecodeAllotmentPaymentReceipt(json, expected_chain, expected_genesis_hash.ToString())};
        if (!receipt) {
            return util::Error{Untranslated(strprintf("Payment receipt file %s: %s", fs::PathToString(path), util::ErrorString(receipt).original))};
        }
        decoded_receipts.push_back(std::move(*receipt));
    }

    auto store{LoadAllotmentReceiptStore(store_path, expected_chain, expected_genesis_hash)};
    if (!store) return util::Error{util::ErrorString(store)};

    std::vector<AllotmentPaymentReceiptArtifact> added_receipts;
    auto added{AddAllotmentPaymentReceipts(*store, decoded_receipts, &added_receipts)};
    if (!added) return util::Error{util::ErrorString(added)};

    for (const AllotmentPaymentReceiptArtifact& receipt : added_receipts) {
        store->activities.push_back(ImportedActivity(receipt));
    }
    if (*added > 0) {
        const fs::path parent_path{store_path.parent_path()};
        // A permission or path error is reported, not thrown.
        if (!parent_path.empty()) {
            bool parent_ok{false};
            try {
                fs::create_directories(parent_path);
                parent_ok = fs::is_directory(parent_path);
            } catch (const fs::filesystem_error&) {
            }
            if (!parent_ok) {
                return util::Error{Untranslated(strprintf("Could not create agent receipt store directory %s.", fs::PathToString(parent_path)))};
            }
        }
        const AllotmentStoreResult saved{SaveAllotmentReceiptStore(*store, store_path, expected_genesis_hash)};
        if (saved != AllotmentStoreResult::OK) {
            return util::Error{Untranslated(strprintf("Could not write receipt store %s: %s", fs::PathToString(store_path), AllotmentStoreResultString(saved)))};
        }
    }

    return AllotmentReceiptDirectoryScanResult{
        .scanned_files = receipt_files.size(),
        .imported_receipts = *added,
        .store = std::move(*store),
    };
}

util::Result<void> ApplyPaymentReceiptsToBundle(AllotmentPolicyBundleArtifact& bundle,
                                                const std::vector<AllotmentPaymentReceiptArtifact>& receipts,
                                                const std::vector<AllotmentReceiptActivity>& activities,
                                                const std::vector<AllotmentPendingSpend>& pending)
{
    const std::set<FundingOutpointKey> spent{SpentOutpoints(activities, bundle.funding_address)};
    const std::set<FundingOutpointKey> reserved{PendingOutpoints(pending, bundle.funding_address)};

    bundle.funding_outputs.erase(std::remove_if(bundle.funding_outputs.begin(), bundle.funding_outputs.end(),
                                                [&](const AllotmentFundingOutputArtifact& output) {
                                                    return spent.contains({output.txid, output.vout}) ||
                                                           reserved.contains({output.txid, output.vout});
                                                }),
                                 bundle.funding_outputs.end());

    std::set<FundingOutpointKey> seen_outputs;
    for (const AllotmentFundingOutputArtifact& output : bundle.funding_outputs) {
        seen_outputs.emplace(output.txid, output.vout);
    }

    for (const AllotmentPaymentReceiptArtifact& receipt : receipts) {
        if (receipt.funding_address != bundle.funding_address) continue;
        const FundingOutpointKey key{receipt.funding_output.txid, receipt.funding_output.vout};
        if (spent.contains(key)) {
            const auto spent_activity{std::find_if(activities.begin(), activities.end(), [&](const AllotmentReceiptActivity& activity) {
                return activity.type == AllotmentReceiptActivityType::SPENT &&
                       activity.funding_address == receipt.funding_address &&
                       activity.funding_output.txid == receipt.funding_output.txid &&
                       activity.funding_output.vout == receipt.funding_output.vout;
            })};
            if (spent_activity != activities.end() &&
                (spent_activity->funding_output.amount != receipt.funding_output.amount)) {
                return util::Error{Untranslated("Agent allotment payment receipt duplicates a spent funding output with a different amount.")};
            }
            continue;
        }
        if (reserved.contains(key)) continue;
        const auto duplicate{std::find_if(bundle.funding_outputs.begin(), bundle.funding_outputs.end(), [&](const auto& output) {
            return output.txid == receipt.funding_output.txid && output.vout == receipt.funding_output.vout;
        })};
        if (!seen_outputs.insert(key).second) {
            if (duplicate != bundle.funding_outputs.end() && duplicate->amount != receipt.funding_output.amount) {
                return util::Error{Untranslated("Agent allotment payment receipt duplicates a funding output with a different amount.")};
            }
            continue;
        }
        bundle.funding_outputs.push_back(receipt.funding_output);
    }

    CAmount funding_output_total{0};
    for (const AllotmentFundingOutputArtifact& output : bundle.funding_outputs) {
        if (output.amount <= 0 || !MoneyRange(output.amount) || output.amount > MAX_MONEY - funding_output_total) {
            return util::Error{Untranslated("Agent allotment payment receipt funding output total is out of range.")};
        }
        funding_output_total += output.amount;
    }
    if (funding_output_total > bundle.policy_request.policy.funding_limit) {
        return util::Error{Untranslated("Agent allotment payment receipt funding output total exceeds the policy funding limit.")};
    }
    bundle.policy_request.funding_available = funding_output_total;
    return {};
}

util::Result<CAmount> SpentTodayFromActivities(const std::vector<AllotmentReceiptActivity>& activities,
                                               std::string_view funding_address,
                                               int64_t now)
{
    const int64_t today{now / SECONDS_PER_UTC_DAY};

    struct SpendGroup {
        CAmount inputs{0};
        CAmount change{0};
        bool has_spent{false};
    };
    std::map<std::string, SpendGroup> by_spend;
    CAmount ungrouped{0};

    auto add_amount = [](CAmount& total, CAmount amount) -> util::Result<void> {
        if (amount < 0 || !MoneyRange(amount) || !MoneyRange(total + amount)) {
            return util::Error{Untranslated("Agent receipt ledger spent-today total is out of range.")};
        }
        total += amount;
        return {};
    };

    for (const AllotmentReceiptActivity& activity : activities) {
        if (activity.funding_address != funding_address) continue;
        if (activity.type == AllotmentReceiptActivityType::SPENT) {
            if (activity.event_time / SECONDS_PER_UTC_DAY != today) continue;
            if (activity.related_txid.empty()) {
                if (auto added{add_amount(ungrouped, activity.funding_output.amount)}; !added) {
                    return util::Error{util::ErrorString(added)};
                }
                continue;
            }
            SpendGroup& group{by_spend[activity.related_txid]};
            if (auto added{add_amount(group.inputs, activity.funding_output.amount)}; !added) {
                return util::Error{util::ErrorString(added)};
            }
            group.has_spent = true;
        } else if (activity.type == AllotmentReceiptActivityType::CHANGE && !activity.related_txid.empty()) {
            SpendGroup& group{by_spend[activity.related_txid]};
            if (auto added{add_amount(group.change, activity.funding_output.amount)}; !added) {
                return util::Error{util::ErrorString(added)};
            }
        }
    }

    CAmount spent_today{ungrouped};
    for (const auto& [txid, group] : by_spend) {
        if (!group.has_spent) continue;
        if (group.change > group.inputs) {
            return util::Error{Untranslated("Agent receipt ledger change exceeds spent inputs for a spend.")};
        }
        if (auto added{add_amount(spent_today, group.inputs - group.change)}; !added) {
            return util::Error{util::ErrorString(added)};
        }
    }
    return spent_today;
}

util::Result<CAmount> SpentTodayFromStore(const AllotmentReceiptStoreData& store,
                                          std::string_view funding_address,
                                          int64_t now)
{
    auto spent_today{SpentTodayFromActivities(store.activities, funding_address, now)};
    if (!spent_today) return spent_today;
    const int64_t today{now / SECONDS_PER_UTC_DAY};
    CAmount total{*spent_today};
    for (const AllotmentPendingSpend& spend : store.pending) {
        if (spend.funding_address != funding_address) continue;
        if (spend.signed_time / SECONDS_PER_UTC_DAY != today) continue;
        const std::optional<CAmount> amount{PendingSpendAmount(spend)};
        if (!amount || *amount > MAX_MONEY - total) {
            return util::Error{Untranslated("Agent receipt ledger spent-today total is out of range.")};
        }
        total += *amount;
    }
    return total;
}

util::Result<void> ReserveAllotmentSpend(AllotmentReceiptStoreData& store, AllotmentPendingSpend spend)
{
    if (!PendingSpendIsValid(spend)) {
        return util::Error{Untranslated("Agent pending spend is malformed.")};
    }
    if (FindPendingSpend(store, spend.txid) != nullptr) {
        return util::Error{Untranslated(strprintf("Agent spend %s is already pending.", spend.txid))};
    }
    const std::set<FundingOutpointKey> spent{SpentOutpoints(store.activities, spend.funding_address)};
    const std::set<FundingOutpointKey> reserved{PendingOutpoints(store.pending, spend.funding_address)};
    for (const AllotmentFundingOutputArtifact& input : spend.inputs) {
        const FundingOutpointKey key{input.txid, input.vout};
        if (spent.contains(key) || reserved.contains(key)) {
            return util::Error{Untranslated(strprintf("Funding output %s:%u is already spent or reserved by a pending spend.", input.txid, input.vout))};
        }
    }
    store.pending.push_back(std::move(spend));
    return {};
}

const AllotmentPendingSpend* FindPendingSpend(const AllotmentReceiptStoreData& store, std::string_view txid)
{
    const auto it{std::find_if(store.pending.begin(), store.pending.end(), [&](const AllotmentPendingSpend& spend) {
        return spend.txid == txid;
    })};
    return it == store.pending.end() ? nullptr : &*it;
}

util::Result<std::optional<AllotmentPaymentReceiptArtifact>> SettlePendingSpend(AllotmentReceiptStoreData& store,
                                                                               std::string_view txid,
                                                                               std::string_view chain,
                                                                               std::string_view genesis_hash)
{
    const auto it{std::find_if(store.pending.begin(), store.pending.end(), [&](const AllotmentPendingSpend& spend) {
        return spend.txid == txid;
    })};
    if (it == store.pending.end()) {
        return util::Error{Untranslated(strprintf("No agent spend %s is pending.", std::string{txid}))};
    }
    const AllotmentPendingSpend spend{*it};

    std::optional<AllotmentPaymentReceiptArtifact> change_receipt;
    if (spend.change_amount > 0) {
        change_receipt = AllotmentPaymentReceiptArtifact{
            .chain = std::string{chain},
            .genesis_hash = std::string{genesis_hash},
            .funding_address = spend.funding_address,
            .funding_output = {.txid = spend.txid, .vout = spend.change_vout, .amount = spend.change_amount},
            .received_time = spend.signed_time,
            .payment_id = {},
            .label = {},
            .memo = {},
            .payer = {},
        };
        // A receipt for the change may already be stored (the desktop can save receipts
        // for the allotment's outputs); it must agree.
        if (auto added{AddAllotmentPaymentReceipts(store.receipts, {*change_receipt})}; !added) {
            return util::Error{util::ErrorString(added)};
        }
    }

    std::vector<AllotmentPaymentReceiptArtifact> spent_receipts;
    RemoveSpentReceipts(store.receipts, spend.inputs, &spent_receipts);
    AppendSpentActivities(store, spend.funding_address, spend.inputs, spent_receipts, spend.signed_time, spend.txid);
    if (change_receipt) {
        // The stored copy keeps any metadata an earlier import gave it.
        const auto stored{std::find_if(store.receipts.begin(), store.receipts.end(), [&](const AllotmentPaymentReceiptArtifact& receipt) {
            return receipt.funding_output.txid == spend.txid && receipt.funding_output.vout == spend.change_vout;
        })};
        assert(stored != store.receipts.end());
        AllotmentReceiptActivity activity{ImportedActivity(*stored)};
        activity.type = AllotmentReceiptActivityType::CHANGE;
        activity.event_time = spend.signed_time;
        activity.related_txid = spend.txid;
        store.activities.push_back(std::move(activity));
    }
    store.pending.erase(std::find_if(store.pending.begin(), store.pending.end(), [&](const AllotmentPendingSpend& pending) {
        return pending.txid == spend.txid;
    }));
    return change_receipt;
}

bool ReleasePendingSpend(AllotmentReceiptStoreData& store, std::string_view txid)
{
    const auto old_size{store.pending.size()};
    store.pending.erase(std::remove_if(store.pending.begin(), store.pending.end(), [&](const AllotmentPendingSpend& spend) {
                            return spend.txid == txid;
                        }),
                        store.pending.end());
    return store.pending.size() != old_size;
}

int64_t PendingSpendFirstHeight(const AllotmentPendingSpend& spend)
{
    return int64_t{spend.anchor_height} + 1;
}

int64_t PendingSpendLastHeight(const AllotmentPendingSpend& spend, int max_anchor_age)
{
    return int64_t{spend.anchor_height} + max_anchor_age + 1;
}

int64_t PendingSpendSettleHeight(int mined_height)
{
    return int64_t{mined_height} + PENDING_SPEND_SETTLE_DEPTH - 1;
}

bool PendingSpendExpired(const AllotmentPendingSpend& spend, int tip_height, int max_anchor_age)
{
    return int64_t{tip_height} >= PendingSpendLastHeight(spend, max_anchor_age) + PENDING_SPEND_RELEASE_DEPTH;
}

size_t RemoveSpentReceipts(std::vector<AllotmentPaymentReceiptArtifact>& receipts,
                           const std::vector<AllotmentFundingOutputArtifact>& spent_outputs,
                           std::vector<AllotmentPaymentReceiptArtifact>* removed_receipts)
{
    size_t removed{0};
    for (const AllotmentFundingOutputArtifact& output : spent_outputs) {
        const auto old_size{receipts.size()};
        if (removed_receipts) {
            for (const auto& receipt : receipts) {
                if (receipt.funding_output.txid == output.txid && receipt.funding_output.vout == output.vout) {
                    removed_receipts->push_back(receipt);
                }
            }
        }
        receipts.erase(std::remove_if(receipts.begin(), receipts.end(), [&](const auto& receipt) {
                           return receipt.funding_output.txid == output.txid && receipt.funding_output.vout == output.vout;
                       }),
                       receipts.end());
        removed += old_size - receipts.size();
    }
    return removed;
}

void AppendSpentActivities(AllotmentReceiptStoreData& store,
                           std::string_view funding_address,
                           const std::vector<AllotmentFundingOutputArtifact>& spent_outputs,
                           const std::vector<AllotmentPaymentReceiptArtifact>& spent_receipts,
                           int64_t event_time,
                           std::string_view related_txid)
{
    for (const AllotmentFundingOutputArtifact& output : spent_outputs) {
        const auto receipt{std::find_if(spent_receipts.begin(), spent_receipts.end(), [&](const auto& candidate) {
            return candidate.funding_output.txid == output.txid && candidate.funding_output.vout == output.vout;
        })};
        AllotmentReceiptActivity activity{
            .type = AllotmentReceiptActivityType::SPENT,
            .funding_address = std::string{funding_address},
            .funding_output = output,
            .event_time = event_time,
            .related_txid = std::string{related_txid},
            .payment_id = {},
            .label = {},
            .memo = {},
            .payer = {},
        };
        if (receipt != spent_receipts.end()) {
            activity.funding_address = receipt->funding_address;
            activity.funding_output = receipt->funding_output;
            activity.payment_id = receipt->payment_id;
            activity.label = receipt->label;
            activity.memo = receipt->memo;
            activity.payer = receipt->payer;
        }
        store.activities.push_back(std::move(activity));
    }
}

} // namespace agent
