// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <vault/vaultdb.h>

#include <common/system.h>
#include <hash.h>
#include <key_io.h>
#include <protocol.h>
#include <script/script.h>
#include <serialize.h>
#include <slhdsakey.h>
#include <support/cleanse.h>
#include <sync.h>
#include <util/bip32.h>
#include <util/check.h>
#include <util/fs.h>
#include <util/time.h>
#include <util/translation.h>
#include <vault/sqlite.h>
#include <vault/vault.h>

#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace vault {
namespace DBKeys {
const std::string ACTIVEEXTERNALSPK{"activeexternalspk"};
const std::string ACTIVEINTERNALSPK{"activeinternalspk"};
const std::string BESTBLOCK{"bestblock"};
const std::string DESTDATA{"destdata"};
const std::string FLAGS{"flags"};
const std::string LOCKED_UTXO{"lockedutxo"};
const std::string MASTER_KEY{"mkey"};
const std::string MINVERSION{"minversion"};
const std::string NAME{"name"};
const std::string ORDERPOSNEXT{"orderposnext"};
const std::string PURPOSE{"purpose"};
const std::string SETTINGS{"settings"};
const std::string TX{"tx"};
const std::string VERSION{"version"};
const std::string VAULTDESCRIPTOR{"vaultdescriptor"};
const std::string VAULTDESCRIPTORCACHE{"vaultdescriptorcache"};
const std::string VAULTDESCRIPTORLHCACHE{"vaultdescriptorlhcache"};
const std::string VAULTDESCRIPTORSLHCACHE{"vaultdescriptorslhcache"};
const std::string VAULTDESCRIPTORCKEY{"vaultdescriptorckey"};
const std::string VAULTDESCRIPTORKEY{"vaultdescriptorkey"};
const std::string VAULTDESCRIPTORSLHCKEY{"vaultdescriptorslhckey"};
const std::string VAULTDESCRIPTORSLHKEY{"vaultdescriptorslhkey"};
} // namespace DBKeys

//
// VaultBatch
//

bool VaultBatch::WriteName(const std::string& strAddress, const std::string& strName)
{
    return WriteIC(std::make_pair(DBKeys::NAME, strAddress), strName);
}

bool VaultBatch::EraseName(const std::string& strAddress)
{
    // This should only be used for sending addresses, never for receiving addresses,
    // receiving addresses must always have an address book entry if they're not change return.
    return EraseIC(std::make_pair(DBKeys::NAME, strAddress));
}

bool VaultBatch::WritePurpose(const std::string& strAddress, const std::string& strPurpose)
{
    return WriteIC(std::make_pair(DBKeys::PURPOSE, strAddress), strPurpose);
}

bool VaultBatch::ErasePurpose(const std::string& strAddress)
{
    return EraseIC(std::make_pair(DBKeys::PURPOSE, strAddress));
}

bool VaultBatch::WriteTx(const CVaultTx& wtx)
{
    return WriteIC(std::make_pair(DBKeys::TX, wtx.GetHash()), wtx);
}

bool VaultBatch::EraseTx(Txid hash)
{
    return EraseIC(std::make_pair(DBKeys::TX, hash));
}

bool VaultBatch::WriteMasterKey(unsigned int nID, const CMasterKey& kMasterKey)
{
    return WriteIC(std::make_pair(DBKeys::MASTER_KEY, nID), kMasterKey, true);
}

bool VaultBatch::WriteBestBlock(const CBlockLocator& locator)
{
    return WriteIC(DBKeys::BESTBLOCK, locator);
}

bool VaultBatch::ReadBestBlock(CBlockLocator& locator)
{
    return m_batch->Read(DBKeys::BESTBLOCK, locator);
}

bool VaultBatch::WriteBackupRecorded(bool recorded)
{
    return WriteIC(std::make_pair(DBKeys::SETTINGS, std::string{"backup_recorded"}), recorded);
}

bool VaultBatch::ReadBackupRecorded(bool& recorded)
{
    return m_batch->Read(std::make_pair(DBKeys::SETTINGS, std::string{"backup_recorded"}), recorded);
}

bool VaultBatch::WriteBackupRecord(const BackupRecord& record)
{
    return WriteIC(std::make_pair(DBKeys::SETTINGS, std::string{"backup_check"}), record);
}

bool VaultBatch::ReadBackupRecord(BackupRecord& record)
{
    return m_batch->Read(std::make_pair(DBKeys::SETTINGS, std::string{"backup_check"}), record);
}

bool VaultBatch::EraseBackupState()
{
    return EraseIC(std::make_pair(DBKeys::SETTINGS, std::string{"backup_check"})) &&
           EraseIC(std::make_pair(DBKeys::SETTINGS, std::string{"backup_recorded"}));
}

bool VaultBatch::ReadBackupIdentity(BackupIdentity& identity)
{
    return vault::ReadBackupIdentity(*m_batch, identity);
}

uint256 BackupIdentity::Fingerprint() const
{
    HashWriter hasher{};
    hasher << descriptor_ids << active_spkms << master_keys;
    return hasher.GetSHA256();
}

//! Visit every record under one key type. False if the cursor cannot be made or a read fails.
template <typename Visit>
static bool ForEachRecord(DatabaseBatch& batch, const std::string& type, Visit visit)
{
    DataStream prefix;
    prefix << type;
    std::unique_ptr<DatabaseCursor> cursor{batch.GetNewPrefixCursor(prefix)};
    if (!cursor) return false;
    DataStream key;
    DataStream value;
    while (true) {
        const DatabaseCursor::Status status{cursor->Next(key, value)};
        if (status == DatabaseCursor::Status::DONE) return true;
        if (status == DatabaseCursor::Status::FAIL) return false;
        std::string record_type;
        key >> record_type;
        if (record_type != type) return false;
        visit(key, value);
    }
}

bool ReadBackupIdentity(DatabaseBatch& batch, BackupIdentity& identity)
{
    identity.ClearSensitive();
    identity = BackupIdentity{};
    try {
        if (!ForEachRecord(batch, DBKeys::VAULTDESCRIPTOR, [&](DataStream& key, DataStream&) {
                uint256 id;
                key >> id;
                identity.descriptor_ids.insert(id);
            })) {
            return false;
        }
        for (const auto& [type, internal] : {std::pair{DBKeys::ACTIVEEXTERNALSPK, false}, std::pair{DBKeys::ACTIVEINTERNALSPK, true}}) {
            if (!ForEachRecord(batch, type, [&, internal = internal](DataStream& key, DataStream& value) {
                    uint8_t output_type;
                    key >> output_type;
                    uint256 id;
                    value >> id;
                    identity.active_spkms[{internal, output_type}] = id;
                })) {
                return false;
            }
        }
        if (!ForEachRecord(batch, DBKeys::MASTER_KEY, [&](DataStream& key, DataStream& value) {
                unsigned int id;
                key >> id;
                const auto bytes{std::span{value}};
                identity.master_keys[id] = std::vector<unsigned char>{UCharCast(bytes.data()), UCharCast(bytes.data()) + bytes.size()};
            })) {
            return false;
        }
        if (!ForEachRecord(batch, DBKeys::VAULTDESCRIPTORCKEY, [&](DataStream& key, DataStream& value) {
                if (identity.crypted_key) return;
                uint256 desc_id;
                CPubKey pubkey;
                key >> desc_id >> pubkey;
                std::vector<unsigned char> secret;
                value >> secret;
                identity.crypted_key.emplace(pubkey, std::move(secret));
            })) {
            return false;
        }
    } catch (const std::exception&) {
        return false;
    }
    return true;
}

bool VaultBatch::WriteAgentAllotmentRecords(const std::vector<AgentAllotmentRecord>& records)
{
    return WriteIC(std::make_pair(DBKeys::SETTINGS, std::string{"agent_allotment_records"}), records);
}

bool VaultBatch::ReadAgentAllotmentRecords(std::vector<AgentAllotmentRecord>& records)
{
    return ReadAgentAllotmentRecordsClassified(records) == AllotmentRecordsRead::OK;
}

VaultBatch::AllotmentRecordsRead VaultBatch::ReadAgentAllotmentRecordsClassified(std::vector<AgentAllotmentRecord>& records)
{
    const AllotmentRecordsRead status{ReadAllAgentAllotmentRecords(records)};
    std::erase_if(records, [](const AgentAllotmentRecord& record) { return !IsSLHAllotmentDescriptorText(record.funding_descriptor); });
    return status;
}

/**
 * F-726 (owner ruling 2026-12-23, 8a): the co-sign flow is gone, and its allotments had a tr()
 * funding descriptor, which the load drops (DropTaprootDescriptors). An allotment whose funding
 * descriptor is not slh() is dropped with it, with one log line, so no record names a descriptor
 * the vault no longer holds. slh() allotments are left as they are.
 */
void VaultBatch::DropNonSLHAllotments(CVault* pvault)
{
    std::vector<AgentAllotmentRecord> records;
    if (ReadAllAgentAllotmentRecords(records) != AllotmentRecordsRead::OK) return;
    std::vector<AgentAllotmentRecord> dropped;
    std::erase_if(records, [&](const AgentAllotmentRecord& record) {
        if (IsSLHAllotmentDescriptorText(record.funding_descriptor)) return false;
        dropped.push_back(record);
        return true;
    });
    if (dropped.empty()) return;
    const bool erased{WriteAgentAllotmentRecords(records)};
    for (const AgentAllotmentRecord& record : dropped) {
        if (erased) {
            pvault->VaultLogPrintf("Removed allotment %s: its funding descriptor %s is not slh()", record.id, record.funding_descriptor);
        } else {
            pvault->VaultLogPrintf("Ignored allotment %s: its funding descriptor %s is not slh(); it could not be removed from the vault file", record.id, record.funding_descriptor);
        }
    }
}

VaultBatch::AllotmentRecordsRead VaultBatch::ReadAllAgentAllotmentRecords(std::vector<AgentAllotmentRecord>& records)
{
    records.clear();
    DataStream raw{};
    const auto status{m_batch->ReadRaw(std::make_pair(DBKeys::SETTINGS, std::string{"agent_allotment_records"}), raw)};
    if (status == DatabaseBatch::ReadStatus::kMissing) return AllotmentRecordsRead::MISSING;
    if (status == DatabaseBatch::ReadStatus::kFailed) return AllotmentRecordsRead::READ_ERROR;
    try {
        DataStream probe{raw};
        if (ReadCompactSize(probe) != 0) {
            int32_t version;
            probe >> version;
            if (version == 1) return AllotmentRecordsRead::LEGACY;
            if (version > AgentAllotmentRecord::CURRENT_VERSION) return AllotmentRecordsRead::NEWER;
        }
        raw >> records;
        if (!raw.empty()) {
            records.clear();
            return AllotmentRecordsRead::CORRUPT;
        }
    } catch (const std::exception&) {
        records.clear();
        return AllotmentRecordsRead::CORRUPT;
    }
    return AllotmentRecordsRead::OK;
}

bool VaultBatch::HasAgentAllotmentRecords()
{
    return m_batch->Exists(std::make_pair(DBKeys::SETTINGS, std::string{"agent_allotment_records"}));
}

bool VaultBatch::WriteOrderPosNext(int64_t nOrderPosNext)
{
    return WriteIC(DBKeys::ORDERPOSNEXT, nOrderPosNext);
}

bool VaultBatch::WriteMinVersion(int nVersion)
{
    return WriteIC(DBKeys::MINVERSION, nVersion);
}

bool VaultBatch::WriteActiveScriptPubKeyMan(uint8_t type, const uint256& id, bool internal)
{
    std::string key = internal ? DBKeys::ACTIVEINTERNALSPK : DBKeys::ACTIVEEXTERNALSPK;
    return WriteIC(make_pair(key, type), id);
}

bool VaultBatch::EraseActiveScriptPubKeyMan(uint8_t type, bool internal)
{
    const std::string key{internal ? DBKeys::ACTIVEINTERNALSPK : DBKeys::ACTIVEEXTERNALSPK};
    return EraseIC(make_pair(key, type));
}

bool VaultBatch::WriteDescriptorKey(const uint256& desc_id, const CPubKey& pubkey, const CPrivKey& privkey)
{
    // hash pubkey/privkey to accelerate vault load
    std::vector<unsigned char> key;
    key.reserve(pubkey.size() + privkey.size());
    key.insert(key.end(), pubkey.begin(), pubkey.end());
    key.insert(key.end(), privkey.begin(), privkey.end());
    const uint256 checksum{Hash(key)};
    memory_cleanse(key.data(), key.size());

    return WriteIC(std::make_pair(DBKeys::VAULTDESCRIPTORKEY, std::make_pair(desc_id, pubkey)), std::make_pair(privkey, checksum), false);
}

bool VaultBatch::WriteCryptedDescriptorKey(const uint256& desc_id, const CPubKey& pubkey, const std::vector<unsigned char>& secret)
{
    if (!WriteIC(std::make_pair(DBKeys::VAULTDESCRIPTORCKEY, std::make_pair(desc_id, pubkey)), secret, false)) {
        return false;
    }
    return EraseIC(std::make_pair(DBKeys::VAULTDESCRIPTORKEY, std::make_pair(desc_id, pubkey)));
}

bool VaultBatch::WriteSLHDSADescriptorKey(const uint256& desc_id, const uint256& pubkey, const CKeyingMaterial& seed)
{
    // The same check as WriteDescriptorKey's: a hash of the public key and the seed.
    CKeyingMaterial to_hash{pubkey.begin(), pubkey.end()};
    to_hash.insert(to_hash.end(), seed.begin(), seed.end());
    const uint256 checksum{Hash(to_hash)};
    return WriteIC(std::make_pair(DBKeys::VAULTDESCRIPTORSLHKEY, std::make_pair(desc_id, pubkey)), std::make_pair(seed, checksum), false);
}

bool VaultBatch::WriteCryptedSLHDSADescriptorKey(const uint256& desc_id, const uint256& pubkey, const std::vector<unsigned char>& crypted_seed)
{
    if (!WriteIC(std::make_pair(DBKeys::VAULTDESCRIPTORSLHCKEY, std::make_pair(desc_id, pubkey)), crypted_seed, false)) {
        return false;
    }
    return EraseIC(std::make_pair(DBKeys::VAULTDESCRIPTORSLHKEY, std::make_pair(desc_id, pubkey)));
}

bool VaultBatch::WriteDescriptor(const uint256& desc_id, const VaultDescriptor& descriptor)
{
    return WriteIC(make_pair(DBKeys::VAULTDESCRIPTOR, desc_id), descriptor);
}

bool VaultBatch::WriteDescriptorDerivedCache(const CExtPubKey& xpub, const uint256& desc_id, uint32_t key_exp_index, uint32_t der_index)
{
    std::vector<unsigned char> ser_xpub(BIP32_EXTKEY_SIZE);
    xpub.Encode(ser_xpub.data());
    return WriteIC(std::make_pair(std::make_pair(DBKeys::VAULTDESCRIPTORCACHE, desc_id), std::make_pair(key_exp_index, der_index)), ser_xpub);
}

bool VaultBatch::WriteDescriptorParentCache(const CExtPubKey& xpub, const uint256& desc_id, uint32_t key_exp_index)
{
    std::vector<unsigned char> ser_xpub(BIP32_EXTKEY_SIZE);
    xpub.Encode(ser_xpub.data());
    return WriteIC(std::make_pair(std::make_pair(DBKeys::VAULTDESCRIPTORCACHE, desc_id), key_exp_index), ser_xpub);
}

bool VaultBatch::WriteDescriptorLastHardenedCache(const CExtPubKey& xpub, const uint256& desc_id, uint32_t key_exp_index)
{
    std::vector<unsigned char> ser_xpub(BIP32_EXTKEY_SIZE);
    xpub.Encode(ser_xpub.data());
    return WriteIC(std::make_pair(std::make_pair(DBKeys::VAULTDESCRIPTORLHCACHE, desc_id), key_exp_index), ser_xpub);
}

bool VaultBatch::WriteDescriptorSLHDSACache(const uint256& pubkey, const uint256& desc_id, uint32_t key_exp_index, uint32_t der_index)
{
    return WriteIC(std::make_pair(std::make_pair(DBKeys::VAULTDESCRIPTORSLHCACHE, desc_id), std::make_pair(key_exp_index, der_index)), pubkey);
}

bool VaultBatch::WriteDescriptorCacheItems(const uint256& desc_id, const DescriptorCache& cache)
{
    for (const auto& parent_xpub_pair : cache.GetCachedParentExtPubKeys()) {
        if (!WriteDescriptorParentCache(parent_xpub_pair.second, desc_id, parent_xpub_pair.first)) {
            return false;
        }
    }
    for (const auto& derived_xpub_map_pair : cache.GetCachedDerivedExtPubKeys()) {
        for (const auto& derived_xpub_pair : derived_xpub_map_pair.second) {
            if (!WriteDescriptorDerivedCache(derived_xpub_pair.second, desc_id, derived_xpub_map_pair.first, derived_xpub_pair.first)) {
                return false;
            }
        }
    }
    for (const auto& lh_xpub_pair : cache.GetCachedLastHardenedExtPubKeys()) {
        if (!WriteDescriptorLastHardenedCache(lh_xpub_pair.second, desc_id, lh_xpub_pair.first)) {
            return false;
        }
    }
    for (const auto& [key_exp_index, by_index] : cache.GetCachedDerivedSLHDSAPubKeys()) {
        for (const auto& [der_index, pubkey] : by_index) {
            if (!WriteDescriptorSLHDSACache(pubkey, desc_id, key_exp_index, der_index)) {
                return false;
            }
        }
    }
    return true;
}

bool VaultBatch::WriteLockedUTXO(const COutPoint& output)
{
    return WriteIC(std::make_pair(DBKeys::LOCKED_UTXO, std::make_pair(output.hash, output.n)), uint8_t{'1'});
}

bool VaultBatch::EraseLockedUTXO(const COutPoint& output)
{
    return EraseIC(std::make_pair(DBKeys::LOCKED_UTXO, std::make_pair(output.hash, output.n)));
}

bool LoadEncryptionKey(CVault* pvault, DataStream& ssKey, DataStream& ssValue, std::string& strErr)
{
    LOCK(pvault->cs_vault);
    try {
        // Master encryption key is loaded into only the vault and not any of the ScriptPubKeyMans.
        unsigned int nID;
        ssKey >> nID;
        CMasterKey kMasterKey;
        ssValue >> kMasterKey;
        if(pvault->mapMasterKeys.count(nID) != 0)
        {
            strErr = strprintf("Error reading vault database: duplicate CMasterKey id %u", nID);
            return false;
        }
        pvault->mapMasterKeys[nID] = kMasterKey;
        if (pvault->nMasterKeyMaxID < nID)
            pvault->nMasterKeyMaxID = nID;

    } catch (const std::exception& e) {
        if (strErr.empty()) {
            strErr = e.what();
        }
        return false;
    }
    return true;
}

static DBErrors LoadVaultFlags(CVault* pvault, DatabaseBatch& batch) EXCLUSIVE_LOCKS_REQUIRED(pvault->cs_vault)
{
    AssertLockHeld(pvault->cs_vault);
    uint64_t flags;
    if (batch.Read(DBKeys::FLAGS, flags)) {
        if (!pvault->LoadVaultFlags(flags)) {
            pvault->VaultLogPrintf("loaded ok=0 reason=unknown-nontolerable-flags");
            return DBErrors::TOO_NEW;
        }
    }
    return DBErrors::LOAD_OK;
}

struct LoadResult
{
    DBErrors m_result{DBErrors::LOAD_OK};
    int m_records{0};
};

using LoadFunc = std::function<DBErrors(CVault* pvault, DataStream& key, DataStream& value, std::string& err)>;
static LoadResult LoadRecords(CVault* pvault, DatabaseBatch& batch, const std::string& key, DataStream& prefix, LoadFunc load_func)
{
    LoadResult result;
    DataStream ssKey;
    DataStream ssValue{};

    Assume(!prefix.empty());
    std::unique_ptr<DatabaseCursor> cursor = batch.GetNewPrefixCursor(prefix);
    if (!cursor) {
        pvault->VaultLogPrintf("loaded ok=0 reason=cursor-failed record=%s", key);
        result.m_result = DBErrors::CORRUPT;
        return result;
    }

    while (true) {
        DatabaseCursor::Status status = cursor->Next(ssKey, ssValue);
        if (status == DatabaseCursor::Status::DONE) {
            break;
        } else if (status == DatabaseCursor::Status::FAIL) {
            pvault->VaultLogPrintf("loaded ok=0 reason=record-read-failed record=%s", key);
            result.m_result = DBErrors::CORRUPT;
            return result;
        }
        std::string type;
        ssKey >> type;
        if (type != key) {
            result.m_result = DBErrors::CORRUPT;
            return result;
        }
        std::string error;
        DBErrors record_res = load_func(pvault, ssKey, ssValue, error);
        if (record_res != DBErrors::LOAD_OK) {
            pvault->VaultLogPrintf("loaded ok=0 detail=%s", error);
        }
        result.m_result = std::max(result.m_result, record_res);
        ++result.m_records;
    }
    return result;
}

static LoadResult LoadRecords(CVault* pvault, DatabaseBatch& batch, const std::string& key, LoadFunc load_func)
{
    DataStream prefix;
    prefix << key;
    return LoadRecords(pvault, batch, key, prefix, load_func);
}

template<typename... Args>
static DataStream PrefixStream(const Args&... args)
{
    DataStream prefix;
    SerializeMany(prefix, args...);
    return prefix;
}

/**
 * F-726 (owner ruling 2026-12-21): this build has no tr() descriptor. A vault made before D5
 * holds tr() descriptor records, for which no output was ever created. Drop each one on load,
 * recognised by its text without parsing it: its descriptor record, its key and cache records,
 * and any active-ScriptPubKeyMan record that names it. Returns the ids of the dropped descriptors;
 * the loader skips them even when the vault file cannot be written (a read-only open).
 */
static std::set<uint256> DropTaprootDescriptors(CVault* pvault, DatabaseBatch& batch) EXCLUSIVE_LOCKS_REQUIRED(pvault->cs_vault)
{
    AssertLockHeld(pvault->cs_vault);
    std::vector<std::pair<uint256, std::string>> found;
    if (!ForEachRecord(batch, DBKeys::VAULTDESCRIPTOR, [&](DataStream& key, DataStream& value) {
            uint256 id;
            key >> id;
            std::string descriptor_str;
            DataStream peek{value};
            peek >> descriptor_str;
            if (IsTaprootDescriptorText(descriptor_str)) found.emplace_back(id, std::move(descriptor_str));
        })) {
        return {};
    }
    if (found.empty()) return {};

    std::set<uint256> dropped;
    for (const auto& [id, descriptor_str] : found) dropped.insert(id);

    std::vector<std::pair<std::string, uint8_t>> active;
    for (const auto& spk_key : {DBKeys::ACTIVEEXTERNALSPK, DBKeys::ACTIVEINTERNALSPK}) {
        if (!ForEachRecord(batch, spk_key, [&](DataStream& key, DataStream& value) {
                uint8_t output_type;
                key >> output_type;
                uint256 id;
                value >> id;
                if (dropped.contains(id)) active.emplace_back(spk_key, output_type);
            })) {
            active.clear();
        }
    }

    const bool began{batch.TxnBegin()};
    bool erased{began};
    for (const auto& [id, descriptor_str] : found) {
        for (const auto& type : {DBKeys::VAULTDESCRIPTOR, DBKeys::VAULTDESCRIPTORCACHE, DBKeys::VAULTDESCRIPTORLHCACHE,
                                 DBKeys::VAULTDESCRIPTORSLHCACHE, DBKeys::VAULTDESCRIPTORKEY, DBKeys::VAULTDESCRIPTORCKEY,
                                 DBKeys::VAULTDESCRIPTORSLHKEY, DBKeys::VAULTDESCRIPTORSLHCKEY}) {
            if (!erased) break;
            DataStream prefix;
            prefix << type << id;
            erased = batch.ErasePrefix(prefix);
        }
    }
    for (const auto& [spk_key, output_type] : active) {
        if (!erased) break;
        erased = batch.Erase(std::make_pair(spk_key, output_type));
    }
    if (erased) {
        erased = batch.TxnCommit();
    } else if (began) {
        batch.TxnAbort();
    }

    for (const auto& [id, descriptor_str] : found) {
        if (erased) {
            pvault->VaultLogPrintf("Removed tr() descriptor %s: tr() descriptors are no longer supported", descriptor_str);
        } else {
            pvault->VaultLogPrintf("Ignored tr() descriptor %s: tr() descriptors are no longer supported; it could not be removed from the vault file", descriptor_str);
        }
    }
    return dropped;
}

static DBErrors LoadDescriptorVaultRecords(CVault* pvault, DatabaseBatch& batch, int last_client, const std::set<uint256>& dropped) EXCLUSIVE_LOCKS_REQUIRED(pvault->cs_vault)
{
    AssertLockHeld(pvault->cs_vault);

    // Load descriptor record
    int num_keys = 0;
    int num_ckeys= 0;
    LoadResult desc_res = LoadRecords(pvault, batch, DBKeys::VAULTDESCRIPTOR,
        [&batch, &num_keys, &num_ckeys, &last_client, &dropped] (CVault* pvault, DataStream& key, DataStream& value, std::string& strErr) {
        DBErrors result = DBErrors::LOAD_OK;

        uint256 id;
        key >> id;
        if (dropped.contains(id)) return DBErrors::LOAD_OK;
        VaultDescriptor desc;
        try {
            value >> desc;
        } catch (const std::ios_base::failure& e) {
            strErr = strprintf("Error: Unrecognized descriptor found in vault %s. ", pvault->GetName());
            strErr += (last_client > CLIENT_VERSION) ? "The vault might had been created on a newer version. " :
                    "The database might be corrupted or the software version is not compatible with one of your vault descriptors. ";
            strErr += "Please try running the latest software version";
            // Also include error details
            strErr = strprintf("%s\nDetails: %s", strErr, e.what());
            return DBErrors::UNKNOWN_DESCRIPTOR;
        }
        DescriptorScriptPubKeyMan& spkm = pvault->LoadDescriptorScriptPubKeyMan(id, desc);

        // Prior to doing anything with this spkm, verify ID compatibility
        if (id != spkm.GetID()) {
            strErr = "The descriptor ID calculated by the vault differs from the one in DB";
            return DBErrors::CORRUPT;
        }

        DescriptorCache cache;

        // Get key cache for this descriptor
        DataStream prefix = PrefixStream(DBKeys::VAULTDESCRIPTORCACHE, id);
        LoadResult key_cache_res = LoadRecords(pvault, batch, DBKeys::VAULTDESCRIPTORCACHE, prefix,
            [&id, &cache] (CVault* pvault, DataStream& key, DataStream& value, std::string& err) {
            bool parent = true;
            uint256 desc_id;
            uint32_t key_exp_index;
            uint32_t der_index;
            key >> desc_id;
            if (desc_id != id) return DBErrors::CORRUPT;
            key >> key_exp_index;

            // if the der_index exists, it's a derived xpub
            try
            {
                key >> der_index;
                parent = false;
            }
            catch (...) {}

            std::vector<unsigned char> ser_xpub(BIP32_EXTKEY_SIZE);
            value >> ser_xpub;
            if (ser_xpub.size() != BIP32_EXTKEY_SIZE) return DBErrors::CORRUPT;
            CExtPubKey xpub;
            xpub.Decode(ser_xpub.data());
            if (parent) {
                cache.CacheParentExtPubKey(key_exp_index, xpub);
            } else {
                cache.CacheDerivedExtPubKey(key_exp_index, der_index, xpub);
            }
            return DBErrors::LOAD_OK;
        });
        result = std::max(result, key_cache_res.m_result);

        // Get last hardened cache for this descriptor
        prefix = PrefixStream(DBKeys::VAULTDESCRIPTORLHCACHE, id);
        LoadResult lh_cache_res = LoadRecords(pvault, batch, DBKeys::VAULTDESCRIPTORLHCACHE, prefix,
            [&id, &cache] (CVault* pvault, DataStream& key, DataStream& value, std::string& err) {
            uint256 desc_id;
            uint32_t key_exp_index;
            key >> desc_id;
            if (desc_id != id) return DBErrors::CORRUPT;
            key >> key_exp_index;

            std::vector<unsigned char> ser_xpub(BIP32_EXTKEY_SIZE);
            value >> ser_xpub;
            if (ser_xpub.size() != BIP32_EXTKEY_SIZE) return DBErrors::CORRUPT;
            CExtPubKey xpub;
            xpub.Decode(ser_xpub.data());
            cache.CacheLastHardenedExtPubKey(key_exp_index, xpub);
            return DBErrors::LOAD_OK;
        });
        result = std::max(result, lh_cache_res.m_result);

        // Get the SLH-DSA public keys derived for this descriptor (F-724)
        prefix = PrefixStream(DBKeys::VAULTDESCRIPTORSLHCACHE, id);
        LoadResult slh_cache_res = LoadRecords(pvault, batch, DBKeys::VAULTDESCRIPTORSLHCACHE, prefix,
            [&id, &cache] (CVault* pvault, DataStream& key, DataStream& value, std::string& err) {
            uint256 desc_id;
            uint32_t key_exp_index;
            uint32_t der_index;
            key >> desc_id;
            if (desc_id != id) return DBErrors::CORRUPT;
            key >> key_exp_index >> der_index;
            uint256 pubkey;
            value >> pubkey;
            cache.CacheDerivedSLHDSAPubKey(key_exp_index, der_index, pubkey);
            return DBErrors::LOAD_OK;
        });
        result = std::max(result, slh_cache_res.m_result);

        // Set the cache for this descriptor
        auto spk_man = (DescriptorScriptPubKeyMan*)pvault->GetScriptPubKeyMan(id);
        if (!spk_man) return DBErrors::CORRUPT;
        spk_man->SetCache(cache);

        // Get unencrypted keys
        prefix = PrefixStream(DBKeys::VAULTDESCRIPTORKEY, id);
        LoadResult key_res = LoadRecords(pvault, batch, DBKeys::VAULTDESCRIPTORKEY, prefix,
            [&id, &spk_man] (CVault* pvault, DataStream& key, DataStream& value, std::string& strErr) {
            uint256 desc_id;
            CPubKey pubkey;
            key >> desc_id;
            assert(desc_id == id);
            key >> pubkey;
            if (!pubkey.IsValid())
            {
                strErr = "Error reading vault database: descriptor unencrypted key CPubKey corrupt";
                return DBErrors::CORRUPT;
            }
            CKey privkey;
            CPrivKey pkey;
            struct CleansePrivKey {
                CPrivKey& bytes;
                ~CleansePrivKey() { memory_cleanse(bytes.data(), bytes.size()); }
            } cleanse_privkey{pkey};
            uint256 hash;

            value >> pkey;
            value >> hash;

            // hash pubkey/privkey to accelerate vault load
            std::vector<unsigned char> to_hash;
            struct CleanseHashInput {
                std::vector<unsigned char>& bytes;
                ~CleanseHashInput() { memory_cleanse(bytes.data(), bytes.size()); }
            } cleanse_hash_input{to_hash};
            to_hash.reserve(pubkey.size() + pkey.size());
            to_hash.insert(to_hash.end(), pubkey.begin(), pubkey.end());
            to_hash.insert(to_hash.end(), pkey.begin(), pkey.end());

            if (Hash(to_hash) != hash)
            {
                strErr = "Error reading vault database: descriptor unencrypted key CPubKey/CPrivKey corrupt";
                return DBErrors::CORRUPT;
            }

            if (!privkey.Load(pkey, pubkey, true))
            {
                strErr = "Error reading vault database: descriptor unencrypted key CPrivKey corrupt";
                return DBErrors::CORRUPT;
            }
            spk_man->AddKey(pubkey.GetID(), privkey);
            return DBErrors::LOAD_OK;
        });
        result = std::max(result, key_res.m_result);
        num_keys = key_res.m_records;

        // Get encrypted keys
        prefix = PrefixStream(DBKeys::VAULTDESCRIPTORCKEY, id);
        LoadResult ckey_res = LoadRecords(pvault, batch, DBKeys::VAULTDESCRIPTORCKEY, prefix,
            [&id, &spk_man] (CVault* pvault, DataStream& key, DataStream& value, std::string& err) {
            uint256 desc_id;
            CPubKey pubkey;
            key >> desc_id;
            assert(desc_id == id);
            key >> pubkey;
            if (!pubkey.IsValid())
            {
                err = "Error reading vault database: descriptor encrypted key CPubKey corrupt";
                return DBErrors::CORRUPT;
            }
            std::vector<unsigned char> privkey;
            value >> privkey;

            spk_man->AddCryptedKey(pubkey.GetID(), pubkey, privkey);
            return DBErrors::LOAD_OK;
        });
        result = std::max(result, ckey_res.m_result);
        num_ckeys = ckey_res.m_records;

        // F-724: single SLH-DSA keys, unencrypted (the 48-byte seed) and encrypted
        prefix = PrefixStream(DBKeys::VAULTDESCRIPTORSLHKEY, id);
        LoadResult slh_key_res = LoadRecords(pvault, batch, DBKeys::VAULTDESCRIPTORSLHKEY, prefix,
            [&id, &spk_man] (CVault* pvault, DataStream& key, DataStream& value, std::string& err) {
            uint256 desc_id;
            uint256 pubkey;
            key >> desc_id;
            assert(desc_id == id);
            key >> pubkey;
            CKeyingMaterial seed;
            uint256 hash;
            value >> seed;
            value >> hash;
            CKeyingMaterial to_hash{pubkey.begin(), pubkey.end()};
            to_hash.insert(to_hash.end(), seed.begin(), seed.end());
            if (seed.size() != slhdsa::SEED_SIZE || Hash(to_hash) != hash) {
                err = "Error reading vault database: SLH-DSA key corrupt";
                return DBErrors::CORRUPT;
            }
            SLHDSAKey slh_key{SLHDSAKey::FromSeed(std::span<const unsigned char, slhdsa::SEED_SIZE>{seed.data(), slhdsa::SEED_SIZE})};
            if (slh_key.GetPubKey() != pubkey) {
                err = "Error reading vault database: SLH-DSA key does not match its public key";
                return DBErrors::CORRUPT;
            }
            spk_man->AddSLHDSAKey(slh_key);
            return DBErrors::LOAD_OK;
        });
        result = std::max(result, slh_key_res.m_result);
        num_keys += slh_key_res.m_records;

        prefix = PrefixStream(DBKeys::VAULTDESCRIPTORSLHCKEY, id);
        LoadResult slh_ckey_res = LoadRecords(pvault, batch, DBKeys::VAULTDESCRIPTORSLHCKEY, prefix,
            [&id, &spk_man] (CVault* pvault, DataStream& key, DataStream& value, std::string& err) {
            uint256 desc_id;
            uint256 pubkey;
            key >> desc_id;
            assert(desc_id == id);
            key >> pubkey;
            std::vector<unsigned char> crypted_seed;
            value >> crypted_seed;
            if (!spk_man->AddCryptedSLHDSAKey(pubkey, crypted_seed)) {
                err = "Error reading vault database: SLH-DSA key both encrypted and unencrypted";
                return DBErrors::CORRUPT;
            }
            return DBErrors::LOAD_OK;
        });
        result = std::max(result, slh_ckey_res.m_result);
        num_ckeys += slh_ckey_res.m_records;

        return result;
    });

    if (desc_res.m_result <= DBErrors::NONCRITICAL_ERROR) {
        // Only log if there are no critical errors
        pvault->VaultLogPrintf("loaded descriptors=%u keys_plaintext=%u keys_encrypted=%u keys_total=%u",
               desc_res.m_records, num_keys, num_ckeys, num_keys + num_ckeys);
    }

    return desc_res.m_result;
}

/**
 * F-726 (owner ruling 2026-12-23, 8b): an earlier version could hold address book entries for an
 * address this build cannot decode (P2TR, P2SH, P2WSH, unknown witness). Drop each such address on
 * load: its name, purpose and destination-data records, with one log line for the address. Returns
 * the dropped address strings; the loader skips them even when the vault file cannot be written.
 */
static std::set<std::string> DropUndecodableAddresses(CVault* pvault, DatabaseBatch& batch) EXCLUSIVE_LOCKS_REQUIRED(pvault->cs_vault)
{
    AssertLockHeld(pvault->cs_vault);
    std::set<std::string> found;
    for (const auto& type : {DBKeys::NAME, DBKeys::PURPOSE, DBKeys::DESTDATA}) {
        if (!ForEachRecord(batch, type, [&](DataStream& key, DataStream&) {
                std::string address;
                key >> address;
                if (!IsValidDestination(DecodeDestination(address))) found.insert(std::move(address));
            })) {
            return {};
        }
    }
    if (found.empty()) return {};

    const bool began{batch.TxnBegin()};
    bool erased{began};
    for (const std::string& address : found) {
        for (const auto& type : {DBKeys::NAME, DBKeys::PURPOSE}) {
            if (!erased) break;
            erased = batch.Erase(std::make_pair(type, address));
        }
        if (!erased) break;
        DataStream prefix;
        prefix << DBKeys::DESTDATA << address;
        erased = batch.ErasePrefix(prefix);
    }
    if (erased) {
        erased = batch.TxnCommit();
    } else if (began) {
        batch.TxnAbort();
    }

    for (const std::string& address : found) {
        if (erased) {
            pvault->VaultLogPrintf("Removed address book entry %s: the address no longer decodes", address);
        } else {
            pvault->VaultLogPrintf("Ignored address book entry %s: the address no longer decodes; it could not be removed from the vault file", address);
        }
    }
    return found;
}

static DBErrors LoadAddressBookRecords(CVault* pvault, DatabaseBatch& batch) EXCLUSIVE_LOCKS_REQUIRED(pvault->cs_vault)
{
    AssertLockHeld(pvault->cs_vault);
    DBErrors result = DBErrors::LOAD_OK;
    const std::set<std::string> dropped{DropUndecodableAddresses(pvault, batch)};

    // Load name record
    LoadResult name_res = LoadRecords(pvault, batch, DBKeys::NAME,
        [&dropped] (CVault* pvault, DataStream& key, DataStream& value, std::string& err) EXCLUSIVE_LOCKS_REQUIRED(pvault->cs_vault) {
        std::string strAddress;
        key >> strAddress;
        if (dropped.contains(strAddress)) return DBErrors::LOAD_OK;
        std::string label;
        value >> label;
        pvault->m_address_book[DecodeDestination(strAddress)].SetLabel(label);
        return DBErrors::LOAD_OK;
    });
    result = std::max(result, name_res.m_result);

    // Load purpose record
    LoadResult purpose_res = LoadRecords(pvault, batch, DBKeys::PURPOSE,
        [&dropped] (CVault* pvault, DataStream& key, DataStream& value, std::string& err) EXCLUSIVE_LOCKS_REQUIRED(pvault->cs_vault) {
        std::string strAddress;
        key >> strAddress;
        if (dropped.contains(strAddress)) return DBErrors::LOAD_OK;
        std::string purpose_str;
        value >> purpose_str;
        std::optional<AddressPurpose> purpose{PurposeFromString(purpose_str)};
        if (!purpose) {
            pvault->VaultLogPrintf("loaded purpose=%s address=%s warn=nonstandard-purpose", purpose_str, strAddress);
        }
        pvault->m_address_book[DecodeDestination(strAddress)].purpose = purpose;
        return DBErrors::LOAD_OK;
    });
    result = std::max(result, purpose_res.m_result);

    // A name record can outlive its purpose record: an archive restores addresses whose
    // purpose was never recorded, and a purpose string this build does not recognise
    // loads as unset above. Settle it here so every labelled entry carries a purpose and
    // readers do not each invent their own answer. Change entries keep none -- the
    // absent label is what makes them change.
    for (auto& [dest, entry] : pvault->m_address_book) {
        if (entry.IsChange() || entry.purpose.has_value()) continue;
        entry.purpose = pvault->IsMine(dest) != ISMINE_NO ? AddressPurpose::RECEIVE : AddressPurpose::SEND;
    }

    // Load destination data record
    LoadResult dest_res = LoadRecords(pvault, batch, DBKeys::DESTDATA,
        [&dropped] (CVault* pvault, DataStream& key, DataStream& value, std::string& err) EXCLUSIVE_LOCKS_REQUIRED(pvault->cs_vault) {
        std::string strAddress, strKey, strValue;
        key >> strAddress;
        if (dropped.contains(strAddress)) return DBErrors::LOAD_OK;
        key >> strKey;
        value >> strValue;
        const CTxDestination& dest{DecodeDestination(strAddress)};
        if (strKey.compare("used") == 0) {
            // Load "used" key indicating if an IsMine address has
            // previously been spent from with avoid_reuse option enabled.
            // The strValue is not used for anything currently, but could
            // hold more information in the future. Current values are just
            // "1" or "p" for present (which was written prior to
            // f5ba424cd44619d9b9be88b8593d69a7ba96db26).
            pvault->LoadAddressPreviouslySpent(dest);
        } else if (strKey.starts_with("rr")) {
            // Load "rr##" keys where ## is a decimal number, and strValue
            // is a serialized RecentRequestEntry object.
            pvault->LoadAddressReceiveRequest(dest, strKey.substr(2), strValue);
        }
        return DBErrors::LOAD_OK;
    });
    result = std::max(result, dest_res.m_result);

    return result;
}

static DBErrors LoadTxRecords(CVault* pvault, DatabaseBatch& batch) EXCLUSIVE_LOCKS_REQUIRED(pvault->cs_vault)
{
    AssertLockHeld(pvault->cs_vault);
    DBErrors result = DBErrors::LOAD_OK;

    // Load tx record
    LoadResult tx_res = LoadRecords(pvault, batch, DBKeys::TX,
        [] (CVault* pvault, DataStream& key, DataStream& value, std::string& err) EXCLUSIVE_LOCKS_REQUIRED(pvault->cs_vault) {
        DBErrors result = DBErrors::LOAD_OK;
        Txid hash;
        key >> hash;
        // LoadToVault call below creates a new CVaultTx that fill_wtx
        // callback fills with transaction metadata.
        auto fill_wtx = [&](CVaultTx& wtx, bool new_tx) {
            if(!new_tx) {
                // There's some corruption here since the tx we just tried to load was already in the vault.
                err = "Error: Corrupt transaction found. This can be fixed by removing transactions from vault and rescanning.";
                result = DBErrors::CORRUPT;
                return false;
            }
            value >> wtx;
            if (wtx.GetHash() != hash)
                return false;

            if (wtx.nOrderPos == -1) {
                err = "Transaction record is missing its vault order position";
                result = DBErrors::CORRUPT;
                return false;
            }

            return true;
        };
        if (!pvault->LoadToVault(hash, fill_wtx)) {
            // Use std::max as fill_wtx may have already set result to CORRUPT
            result = std::max(result, DBErrors::NEED_RESCAN);
        }
        return result;
    });
    result = std::max(result, tx_res.m_result);

    // Load locked utxo record
    LoadResult locked_utxo_res = LoadRecords(pvault, batch, DBKeys::LOCKED_UTXO,
        [] (CVault* pvault, DataStream& key, DataStream& value, std::string& err) EXCLUSIVE_LOCKS_REQUIRED(pvault->cs_vault) {
        Txid hash;
        uint32_t n;
        key >> hash;
        key >> n;
        pvault->LockCoin(COutPoint(hash, n));
        return DBErrors::LOAD_OK;
    });
    result = std::max(result, locked_utxo_res.m_result);

    // Load orderposnext record
    // Note: There should only be one ORDERPOSNEXT record with nothing trailing the type
    LoadResult order_pos_res = LoadRecords(pvault, batch, DBKeys::ORDERPOSNEXT,
        [] (CVault* pvault, DataStream& key, DataStream& value, std::string& err) EXCLUSIVE_LOCKS_REQUIRED(pvault->cs_vault) {
        try {
            value >> pvault->nOrderPosNext;
        } catch (const std::exception& e) {
            err = e.what();
            return DBErrors::NONCRITICAL_ERROR;
        }
        return DBErrors::LOAD_OK;
    });
    result = std::max(result, order_pos_res.m_result);

    // After loading all tx records, abandon any coinbase that is no longer in the active chain.
    // This could happen during an external vault load, or if the user replaced the chain data.
    for (auto& [id, wtx] : pvault->mapVault) {
        if (wtx.IsCoinBase() && wtx.isInactive()) {
            pvault->AbandonTransaction(wtx);
        }
    }

    return result;
}

static DBErrors LoadActiveSPKMs(CVault* pvault, DatabaseBatch& batch, const std::set<uint256>& dropped) EXCLUSIVE_LOCKS_REQUIRED(pvault->cs_vault)
{
    AssertLockHeld(pvault->cs_vault);
    DBErrors result = DBErrors::LOAD_OK;

    // Load spk records
    std::set<std::pair<OutputType, bool>> seen_spks;
    for (const auto& spk_key : {DBKeys::ACTIVEEXTERNALSPK, DBKeys::ACTIVEINTERNALSPK}) {
        LoadResult spkm_res = LoadRecords(pvault, batch, spk_key,
            [&seen_spks, &spk_key, &dropped] (CVault* pvault, DataStream& key, DataStream& value, std::string& strErr) {
            uint8_t output_type;
            key >> output_type;
            uint256 id;
            value >> id;
            if (dropped.contains(id)) return DBErrors::LOAD_OK;

            bool internal = spk_key == DBKeys::ACTIVEINTERNALSPK;
            const std::optional<OutputType> type{OutputTypeFromStored(output_type)};
            if (!type) {
                strErr = strprintf("Unknown stored address type %d for ScriptPubKeyMan %s", output_type, id.ToString());
                return DBErrors::CORRUPT;
            }
            auto [it, insert] = seen_spks.emplace(*type, internal);
            if (!insert) {
                strErr = "Multiple ScriptpubKeyMans specified for a single type";
                return DBErrors::CORRUPT;
            }
            pvault->LoadActiveScriptPubKeyMan(id, *type, /*internal=*/internal);
            return DBErrors::LOAD_OK;
        });
        result = std::max(result, spkm_res.m_result);
    }
    return result;
}

static DBErrors LoadMinVersion(CVault* pvault, DatabaseBatch& batch) EXCLUSIVE_LOCKS_REQUIRED(pvault->cs_vault)
{
    AssertLockHeld(pvault->cs_vault);
    int nMinVersion = 0;
    if (batch.Read(DBKeys::MINVERSION, nMinVersion)) {
        pvault->VaultLogPrintf("loaded vault_file_version=%d", nMinVersion);
        if (nMinVersion > VAULT_FILE_VERSION) {
            return DBErrors::TOO_NEW;
        }
        pvault->LoadMinVersion(nMinVersion);
    }
    return DBErrors::LOAD_OK;
}

static DBErrors LoadDecryptionKeys(CVault* pvault, DatabaseBatch& batch) EXCLUSIVE_LOCKS_REQUIRED(pvault->cs_vault)
{
    AssertLockHeld(pvault->cs_vault);

    // Load decryption key (mkey) records
    LoadResult mkey_res = LoadRecords(pvault, batch, DBKeys::MASTER_KEY,
        [] (CVault* pvault, DataStream& key, DataStream& value, std::string& err) {
        if (!LoadEncryptionKey(pvault, key, value, err)) {
            return DBErrors::CORRUPT;
        }
        return DBErrors::LOAD_OK;
    });
    return mkey_res.m_result;
}

DBErrors VaultBatch::LoadVault(CVault* pvault)
{
    DBErrors result = DBErrors::LOAD_OK;

    LOCK(pvault->cs_vault);

    // Last client version to open this vault
    int last_client = CLIENT_VERSION;
    bool has_last_client = m_batch->Read(DBKeys::VERSION, last_client);
    if (has_last_client) pvault->VaultLogPrintf("loaded last_client_version=%d", last_client);

    try {
        if ((result = LoadMinVersion(pvault, *m_batch)) != DBErrors::LOAD_OK) return result;

        // Load vault flags, so they are known when processing other records.
        // The FLAGS key is absent during vault creation.
        if ((result = LoadVaultFlags(pvault, *m_batch)) != DBErrors::LOAD_OK) return result;

        if (pvault->IsVaultFlagSet(VAULT_FLAG_EXTERNAL_SIGNER)) {
            pvault->VaultLogPrintf("loaded ok=0 reason=external-signer-support-not-compiled");
            return DBErrors::EXTERNAL_SIGNER_SUPPORT_REQUIRED;
        }

        // Drop tr() descriptors (F-726), then load descriptors
        const std::set<uint256> dropped{DropTaprootDescriptors(pvault, *m_batch)};
        result = std::max(LoadDescriptorVaultRecords(pvault, *m_batch, last_client, dropped), result);
        // Early return if there are unknown descriptors. Later loading of ACTIVEINTERNALSPK and ACTIVEEXTERNALEXPK
        // may reference the unknown descriptor's ID which can result in a misleading corruption error
        // when in reality the vault is simply too new.
        if (result == DBErrors::UNKNOWN_DESCRIPTOR) return result;

        // Load address book
        result = std::max(LoadAddressBookRecords(pvault, *m_batch), result);

        // Drop allotments whose funding descriptor is not slh() (F-726)
        DropNonSLHAllotments(pvault);

        // Load tx records
        result = std::max(LoadTxRecords(pvault, *m_batch), result);

        // Load SPKMs
        result = std::max(LoadActiveSPKMs(pvault, *m_batch, dropped), result);

        // Load decryption keys
        result = std::max(LoadDecryptionKeys(pvault, *m_batch), result);
    } catch (const std::exception& e) {
        // S0197-A-05: say what failed, rather than only that the vault is corrupt.
        pvault->VaultLogPrintf("loaded ok=0 reason=exception what=%s", e.what());
        result = DBErrors::CORRUPT;
    } catch (...) {
        // Exceptions that can be ignored or treated as non-critical are handled by the individual loading functions.
        // Any uncaught exceptions will be caught here and treated as critical.
        result = DBErrors::CORRUPT;
    }

    // Any vault corruption at all: skip any rewriting or
    // upgrading, we don't want to make it worse.
    if (result != DBErrors::LOAD_OK)
        return result;

    if (pvault->IsVaultFlagSet(VAULT_FLAG_DISABLE_PRIVATE_KEYS) && pvault->HasEncryptionKeys()) {
        pvault->VaultLogPrintf("loaded ok=0 reason=encryption-keys-with-private-keys-disabled");
        return DBErrors::CORRUPT;
    }

    // The version record is advisory. A read-only open (quicksilver-vault info) cannot
    // write it, and a vault last written by another client must still load there.
    if ((!has_last_client || last_client != CLIENT_VERSION) && !m_batch->Write(DBKeys::VERSION, CLIENT_VERSION)) {
        pvault->VaultLogPrintf("loaded version_record_written=0");
    }

    return result;
}

static bool RunWithinTxn(VaultBatch& batch, std::string_view process_desc, const std::function<bool(VaultBatch&)>& func)
{
    if (!batch.TxnBegin()) {
        LogDebug(HgLog::VAULTDB, "Error: cannot create db txn for %s\n", process_desc);
        return false;
    }

    bool succeeded{false};
    try {
        succeeded = func(batch);
    } catch (const std::exception& e) {
        LogDebug(HgLog::VAULTDB, "Error: %s threw: %s\n", process_desc, e.what());
    } catch (...) {
        LogDebug(HgLog::VAULTDB, "Error: %s threw\n", process_desc);
    }
    if (!succeeded) {
        LogDebug(HgLog::VAULTDB, "Error: %s failed\n", process_desc);
        if (!batch.TxnAbort()) LogDebug(HgLog::VAULTDB, "Error: cannot abort db txn for %s\n", process_desc);
        return false;
    }

    if (!batch.TxnCommit()) {
        LogDebug(HgLog::VAULTDB, "Error: cannot commit db txn for %s\n", process_desc);
        if (!batch.TxnAbort()) LogDebug(HgLog::VAULTDB, "Error: cannot abort db txn for %s\n", process_desc);
        return false;
    }

    // All good
    return true;
}

bool RunWithinTxn(VaultDatabase& database, std::string_view process_desc, const std::function<bool(VaultBatch&)>& func)
{
    VaultBatch batch(database);
    return RunWithinTxn(batch, process_desc, func);
}

bool VaultBatch::WriteAddressPreviouslySpent(const CTxDestination& dest, bool previously_spent)
{
    auto key{std::make_pair(DBKeys::DESTDATA, std::make_pair(EncodeDestination(dest), std::string("used")))};
    return previously_spent ? WriteIC(key, std::string("1")) : EraseIC(key);
}

bool VaultBatch::WriteAddressReceiveRequest(const CTxDestination& dest, const std::string& id, const std::string& receive_request)
{
    return WriteIC(std::make_pair(DBKeys::DESTDATA, std::make_pair(EncodeDestination(dest), "rr" + id)), receive_request);
}

bool VaultBatch::EraseAddressReceiveRequest(const CTxDestination& dest, const std::string& id)
{
    return EraseIC(std::make_pair(DBKeys::DESTDATA, std::make_pair(EncodeDestination(dest), "rr" + id)));
}

bool VaultBatch::EraseAddressData(const CTxDestination& dest)
{
    DataStream prefix;
    prefix << DBKeys::DESTDATA << EncodeDestination(dest);
    return m_batch->ErasePrefix(prefix);
}

bool VaultBatch::WriteVaultFlags(const uint64_t flags)
{
    return WriteIC(DBKeys::FLAGS, flags);
}

bool VaultBatch::TxnBegin()
{
    return m_batch->TxnBegin();
}

bool VaultBatch::TxnCommit()
{
    bool res = m_batch->TxnCommit();
    if (res) {
        for (const auto& listener : m_txn_listeners) {
            if (listener.on_commit) listener.on_commit();
        }
        // txn finished, clear listeners
        m_txn_listeners.clear();
    }
    return res;
}

bool VaultBatch::TxnAbort()
{
    bool res = m_batch->TxnAbort();
    if (res) {
        for (const auto& listener : m_txn_listeners) {
            if (listener.on_abort) listener.on_abort();
        }
        // txn finished, clear listeners
        m_txn_listeners.clear();
    }
    return res;
}

void VaultBatch::RegisterTxnListener(const DbTxnListener& l)
{
    assert(m_batch->HasActiveTxn());
    m_txn_listeners.emplace_back(l);
}

std::unique_ptr<VaultDatabase> MakeDatabase(const fs::path& path, const DatabaseOptions& options, DatabaseStatus& status, bilingual_str& error)
{
    bool exists;
    try {
        exists = fs::symlink_status(path).type() != fs::file_type::not_found;
    } catch (const fs::filesystem_error& e) {
        error = Untranslated(strprintf("Failed to access database path '%s': %s", fs::PathToString(path), fsbridge::get_filesystem_error_message(e)));
        status = DatabaseStatus::FAILED_BAD_PATH;
        return nullptr;
    }

    std::optional<DatabaseFormat> format;
    if (exists) {
        if (IsSQLiteFile(SQLiteDataFile(path))) {
            format = DatabaseFormat::SQLITE;
        }
    } else if (options.require_existing) {
        error = Untranslated(strprintf("Failed to load database path '%s'. Path does not exist.", fs::PathToString(path)));
        status = DatabaseStatus::FAILED_NOT_FOUND;
        return nullptr;
    }

    if (!format && options.require_existing) {
        // A SQLite vault that another network made is not damaged: say whose it is.
        if (const auto app_id{exists ? ReadSQLiteApplicationId(SQLiteDataFile(path)) : std::nullopt}) {
            error = Untranslated(strprintf("Failed to load database path '%s'. %s", fs::PathToString(path), WrongNetworkVaultReason(*app_id)));
            status = DatabaseStatus::FAILED_WRONG_NETWORK;
            return nullptr;
        }
        error = Untranslated(strprintf("Failed to load database path '%s'. Data is not in recognized format.", fs::PathToString(path)));
        status = DatabaseStatus::FAILED_BAD_FORMAT;
        return nullptr;
    }

    if (format && options.require_create) {
        error = Untranslated(strprintf("Failed to create database path '%s'. Database already exists.", fs::PathToString(path)));
        status = DatabaseStatus::FAILED_ALREADY_EXISTS;
        return nullptr;
    }

    // A db already exists so format is set, but options also specifies the format, so make sure they agree
    if (format && options.require_format && format != options.require_format) {
        error = Untranslated(strprintf("Failed to load database path '%s'. Data is not in required format.", fs::PathToString(path)));
        status = DatabaseStatus::FAILED_BAD_FORMAT;
        return nullptr;
    }

    // Format is not set when a db doesn't already exist, so use the format specified by the options if it is set.
    if (!format && options.require_format) format = options.require_format;

    // If the format is not specified or detected, choose the only supported vault format.
    if (!format) format = DatabaseFormat::SQLITE;

    if (format == DatabaseFormat::SQLITE) {
        return MakeSQLiteDatabase(path, options, status, error);
    }

    error = Untranslated(strprintf("Failed to open database path '%s'. Data is not in supported SQLite vault format.", fs::PathToString(path)));
    status = DatabaseStatus::FAILED_BAD_FORMAT;
    return nullptr;
}
} // namespace vault
