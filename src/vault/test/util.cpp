// Copyright (c) 2021-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <vault/test/util.h>

#include <chain.h>
#include <key.h>
#include <key_io.h>
#include <streams.h>
#include <tinyformat.h>
#include <test/util/pq.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>
#include <validationinterface.h>
#include <vault/context.h>
#include <vault/vault.h>
#include <vault/vaultdb.h>

#include <memory>
#include <stdexcept>

namespace vault {
namespace {
std::unique_ptr<CVault> CreateSyncedVault(interfaces::Chain& chain, CChain& cchain, const CKey& key, const pq_test::PQKey* pq_key)
{
    auto vault = std::make_unique<CVault>(&chain, "", CreateMockableVaultDatabase());
    {
        LOCK2(vault->cs_vault, ::cs_main);
        vault->SetLastBlockProcessed(cchain.Height(), cchain.Tip()->GetBlockHash());
    }
    {
        LOCK(vault->cs_vault);
        vault->SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
        vault->SetupDescriptorScriptPubKeyMans();

        std::string error;
        // F-726: the key's P2PKH and P2WPKH outputs (combo() is gone; P2PK pays no vault).
        for (const std::string func : {"pkh", "wpkh"}) {
            FlatSigningProvider provider;
            auto descs = Parse(func + "(" + EncodeSecret(key) + ")", provider, error, /* require_checksum=*/ false);
            assert(descs.size() == 1);
            VaultDescriptor w_desc(std::move(descs.at(0)), 0, 0, 1, 1);
            if (!vault->AddVaultDescriptor(w_desc, provider, "", false)) assert(false);
        }
        if (pq_key) {
            // The private single-key form is the key's 48-byte seed, the first bytes of its secret key.
            FlatSigningProvider pq_provider;
            const std::span<const unsigned char> seed{pq_key->sk.data(), slhdsa::SEED_SIZE};
            auto pq_descs = Parse("slh(" + HexStr(seed) + ")", pq_provider, error, /*require_checksum=*/false);
            assert(pq_descs.size() == 1);
            VaultDescriptor pq_desc(std::move(pq_descs.at(0)), 0, 0, 1, 1);
            if (!vault->AddVaultDescriptor(pq_desc, pq_provider, "", false)) assert(false);
        }
    }
    VaultRescanReserver reserver(*vault);
    reserver.reserve();
    CVault::ScanResult result = vault->ScanForVaultTransactions(cchain.Genesis()->GetBlockHash(), /*start_height=*/0, /*max_height=*/{}, reserver, /*fUpdate=*/false, /*save_progress=*/false);
    assert(result.status == CVault::ScanResult::SUCCESS);
    assert(result.last_scanned_block == cchain.Tip()->GetBlockHash());
    assert(*result.last_scanned_height == cchain.Height());
    assert(result.last_failed_block.IsNull());
    return vault;
}
} // namespace

std::unique_ptr<CVault> CreateSyncedVault(interfaces::Chain& chain, CChain& cchain, const CKey& key)
{
    return CreateSyncedVault(chain, cchain, key, /*pq_key=*/nullptr);
}

std::unique_ptr<CVault> CreateSyncedVault(interfaces::Chain& chain, CChain& cchain, const CKey& key, const pq_test::PQKey& pq_key)
{
    return CreateSyncedVault(chain, cchain, key, &pq_key);
}

std::shared_ptr<CVault> TestLoadVault(std::unique_ptr<VaultDatabase> database, VaultContext& context, uint64_t create_flags)
{
    bilingual_str error;
    std::vector<bilingual_str> warnings;
    // Shared with the vault fuzz harnesses and benches, so the signature stays;
    // a failure throws with the reason rather than returning a null that the
    // next line would dereference (S0208-A-04).
    if (!database) throw std::runtime_error("TestLoadVault: no database");
    auto vault = CVault::Create(context, "", std::move(database), create_flags, error, warnings);
    if (!vault) throw std::runtime_error("TestLoadVault: CVault::Create failed: " + error.original);
    NotifyVaultLoaded(context, vault);
    if (context.chain) {
        vault->postInitProcess();
    }
    return vault;
}

std::shared_ptr<CVault> TestLoadVault(VaultContext& context)
{
    DatabaseOptions options;
    options.create_flags = VAULT_FLAG_DESCRIPTORS;
    DatabaseStatus status;
    bilingual_str error;
    std::vector<bilingual_str> warnings;
    auto database = MakeVaultDatabase("", options, status, error);
    if (!database) {
        throw std::runtime_error(strprintf("TestLoadVault: MakeVaultDatabase failed (status %d): %s", static_cast<int>(status), error.original));
    }
    return TestLoadVault(std::move(database), context, options.create_flags);
}

void TestUnloadVault(std::shared_ptr<CVault>&& vault)
{
    // Calls SyncWithValidationInterfaceQueue
    vault->chain().waitForNotificationsIfTipChanged({});
    vault->m_chain_notifications_handler.reset();
    WaitForDeleteVault(std::move(vault));
}

std::unique_ptr<VaultDatabase> DuplicateMockDatabase(VaultDatabase& database)
{
    return std::make_unique<MockableDatabase>(dynamic_cast<MockableDatabase&>(database).m_records);
}

std::string getnewaddress(CVault& w)
{
    constexpr auto output_type = OutputType::BECH32;
    return EncodeDestination(getNewDestination(w, output_type));
}

CTxDestination getNewDestination(CVault& w, OutputType output_type)
{
    return *Assert(w.GetNewDestination(output_type, ""));
}

MockableCursor::MockableCursor(const MockableData& records, bool pass, Span<const std::byte> prefix)
{
    m_pass = pass;
    std::tie(m_cursor, m_cursor_end) = records.equal_range(BytePrefix{prefix});
}

DatabaseCursor::Status MockableCursor::Next(DataStream& key, DataStream& value)
{
    if (!m_pass) {
        return Status::FAIL;
    }
    if (m_cursor == m_cursor_end) {
        return Status::DONE;
    }
    key.clear();
    value.clear();
    const auto& [key_data, value_data] = *m_cursor;
    key.write(key_data);
    value.write(value_data);
    m_cursor++;
    return Status::MORE;
}

bool MockableBatch::ReadKey(DataStream&& key, DataStream& value)
{
    return ReadKeyStatus(std::move(key), value) == ReadStatus::kFound;
}

DatabaseBatch::ReadStatus MockableBatch::ReadKeyStatus(DataStream&& key, DataStream& value)
{
    if (!m_pass) {
        return ReadStatus::kFailed;
    }
    SerializeData key_data{key.begin(), key.end()};
    if (m_allotment_read_error && *m_allotment_read_error) {
        DataStream allotment_key{};
        allotment_key << std::make_pair(DBKeys::SETTINGS, std::string{"agent_allotment_records"});
        if (key_data == SerializeData{allotment_key.begin(), allotment_key.end()}) return ReadStatus::kFailed;
    }
    const auto& it = m_records.find(key_data);
    if (it == m_records.end()) {
        return ReadStatus::kMissing;
    }
    value.clear();
    value.write(it->second);
    return ReadStatus::kFound;
}

bool MockableBatch::WriteKey(DataStream&& key, DataStream&& value, bool overwrite)
{
    if (!m_pass) {
        return false;
    }
    if (m_fail_master_key_write && *m_fail_master_key_write) {
        DataStream probe{key};
        std::string type;
        probe >> type;
        if (type == DBKeys::MASTER_KEY) return false;
    }
    if (m_fail_write_types && !m_fail_write_types->empty()) {
        DataStream probe{key};
        std::string type;
        probe >> type;
        if (m_fail_write_types->contains(type)) return false;
    }
    if (m_counters && !m_txn_active) ++m_counters->implicit;
    SerializeData key_data{key.begin(), key.end()};
    SerializeData value_data{value.begin(), value.end()};
    auto [it, inserted] = m_records.emplace(key_data, value_data);
    if (!inserted && overwrite) { // Overwrite if requested
        it->second = value_data;
        inserted = true;
    }
    return inserted;
}

bool MockableBatch::EraseKey(DataStream&& key)
{
    if (!m_pass) {
        return false;
    }
    if (m_fail_descriptor_key_erase && *m_fail_descriptor_key_erase) {
        DataStream probe{key};
        std::string type;
        probe >> type;
        if (type == DBKeys::VAULTDESCRIPTORKEY) return false;
    }
    SerializeData key_data{key.begin(), key.end()};
    m_records.erase(key_data);
    return true;
}

bool MockableBatch::HasKey(DataStream&& key)
{
    if (!m_pass) {
        return false;
    }
    SerializeData key_data{key.begin(), key.end()};
    return m_records.count(key_data) > 0;
}

bool MockableBatch::ErasePrefix(Span<const std::byte> prefix)
{
    if (!m_pass) {
        return false;
    }
    auto it = m_records.begin();
    while (it != m_records.end()) {
        auto& key = it->first;
        if (key.size() < prefix.size() || std::search(key.begin(), key.end(), prefix.begin(), prefix.end()) != key.begin()) {
            it++;
            continue;
        }
        it = m_records.erase(it);
    }
    return true;
}

std::unique_ptr<VaultDatabase> CreateMockableVaultDatabase(MockableData records)
{
    return std::make_unique<MockableDatabase>(records);
}

MockableDatabase& GetMockableDatabase(CVault& vault)
{
    return dynamic_cast<MockableDatabase&>(vault.GetDatabase());
}

vault::ScriptPubKeyMan* CreateDescriptor(CVault& keystore, const std::string& desc_str, const bool success)
{
    keystore.SetVaultFlag(VAULT_FLAG_DESCRIPTORS);

    FlatSigningProvider keys;
    std::string error;
    auto parsed_descs = Parse(desc_str, keys, error, false);
    Assert(success == (!parsed_descs.empty()));
    if (!success) return nullptr;
    auto& desc = parsed_descs.at(0);

    const int64_t range_start = 0, range_end = 1, next_index = 0, timestamp = 1;

    VaultDescriptor w_desc(std::move(desc), timestamp, range_start, range_end, next_index);

    LOCK(keystore.cs_vault);

    return Assert(keystore.AddVaultDescriptor(w_desc, keys,/*label=*/"", /*internal=*/false));
};
} // namespace vault
