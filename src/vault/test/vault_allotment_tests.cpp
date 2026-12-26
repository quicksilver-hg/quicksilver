// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// F-724 (D7): an agent allotment is a single-key witness v2 address, slh(A). The vault makes A
// from fresh random bytes, keeps a copy, and the agent signs alone; old tr(V,multi_a(2,A,C))
// allotments still load.

#include <addresstype.h>
#include <bech32.h>
#include <hash.h>
#include <agent/allotmentspend.h>
#include <chainparams.h>
#include <coins.h>
#include <key.h>
#include <key_io.h>
#include <outputtype.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <script/descriptor.h>
#include <script/interpreter.h>
#include <script/sign.h>
#include <streams.h>
#include <test/util/logging.h>
#include <test/util/setup_common.h>
#include <tinyformat.h>
#include <util/strencodings.h>
#include <vault/scriptpubkeyman.h>
#include <vault/test/util.h>
#include <vault/vault.h>
#include <vault/vaultdb.h>

#include <boost/test/unit_test.hpp>

#include <map>
#include <string>
#include <vector>

namespace vault {
namespace {

//! Sandbox with the post-quantum fork at height 10.
struct AllotmentSetup : public TestingSetup {
    AllotmentSetup() : TestingSetup{ChainType::SANDBOX, {.extra_args = {"-testactivationheight=pqfork@10"}}} {}
};

constexpr int FORK_HEIGHT{10};
const SecureString PASSPHRASE{"allotment passphrase"};

void SetNextHeight(CVault& vault, int next_height)
{
    LOCK(vault.cs_vault);
    vault.SetLastBlockProcessed(next_height - 1, uint256::ONE);
}

void MakeDescriptorVault(CVault& vault)
{
    LOCK(vault.cs_vault);
    vault.SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
    vault.SetupDescriptorScriptPubKeyMans();
}

uint256 AllotmentKey(const AgentAllotmentRecord& record)
{
    BOOST_REQUIRE(record.funding_descriptor.starts_with("slh("));
    const std::vector<unsigned char> bytes{ParseHex(record.funding_descriptor.substr(4, 64))};
    return uint256{Span{bytes}};
}

//! The private string of the descriptor that holds the allotment's address.
std::string PrivateDescriptor(const CVault& vault, const AgentAllotmentRecord& record)
{
    const CScript script{GetScriptForDestination(DecodeDestination(record.funding_address))};
    // cs_vault before cs_desc_man, as every caller of GetDescriptorString takes them.
    LOCK(vault.cs_vault);
    for (ScriptPubKeyMan* spkm : vault.GetScriptPubKeyMans(script)) {
        std::string out;
        if (auto* desc{dynamic_cast<DescriptorScriptPubKeyMan*>(spkm)}; desc && desc->GetDescriptorString(out, /*priv=*/true)) return out;
    }
    return {};
}

//! Sign a spend of one coin at the allotment's address with the vault alone, and check it.
void CheckVaultSignsAllotmentSpend(const CVault& vault, const AgentAllotmentRecord& record)
{
    const CScript script{GetScriptForDestination(DecodeDestination(record.funding_address))};
    CMutableTransaction tx;
    const COutPoint prevout{Txid::FromUint256(uint256::ONE), 0};
    tx.vin.emplace_back(prevout);
    tx.vout.emplace_back(COIN, GetScriptForDestination(WitnessV0KeyHash{GenerateRandomKey().GetPubKey()}));
    // F-623: a DEFAULT v2 signature covers the proof-of-work tail, so the vault signs only a proved
    // transaction. No proof is checked here; any ground-looking tail will do.
    tx.nAnchorHeight = FORK_HEIGHT;
    tx.nPowNonce = 1;
    for (uint32_t i = 0; i < tx.nCycle.size(); ++i) tx.nCycle[i] = i + 1;
    std::map<COutPoint, Coin> coins{{prevout, Coin{CTxOut{COIN, script}, FORK_HEIGHT, /*fCoinBaseIn=*/false}}};
    std::map<int, bilingual_str> errors;
    BOOST_REQUIRE(WITH_LOCK(vault.cs_vault, return vault.SignTransaction(tx, coins, SIGHASH_DEFAULT, errors)));
    BOOST_REQUIRE_EQUAL(tx.vin[0].scriptWitness.stack.size(), 1U);
    BOOST_CHECK_EQUAL(tx.vin[0].scriptWitness.stack[0].size(), SLHDSA_SIGNATURE_SIZE);
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{coins.at(prevout).out});
    ScriptError serror;
    BOOST_CHECK(VerifyScript(tx.vin[0].scriptSig, script, &tx.vin[0].scriptWitness, STANDARD_SCRIPT_VERIFY_FLAGS,
                             MutableTransactionSignatureChecker{&tx, 0, COIN, txdata, MissingDataBehavior::FAIL}, &serror));
    BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_OK);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(vault_allotment_tests, AllotmentSetup)

BOOST_AUTO_TEST_CASE(allotment_is_slh_with_a_fresh_key_the_vault_keeps)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    vault.m_keypool_size = 2;
    MakeDescriptorVault(vault);
    SetNextHeight(vault, FORK_HEIGHT);

    const auto first{vault.RecordAgentAllotmentSetup("first", COIN, COIN / 4)};
    const auto second{vault.RecordAgentAllotmentSetup("second", COIN, 0)};
    BOOST_REQUIRE(first && second);
    // slh(A): the funding address is a witness v2 program, A itself.
    const CTxDestination dest{DecodeDestination(first->funding_address)};
    BOOST_REQUIRE(std::holds_alternative<WitnessV2SLHDSA>(dest));
    BOOST_CHECK(std::get<WitnessV2SLHDSA>(dest).GetPubKey() == AllotmentKey(*first));
    BOOST_CHECK(first->funding_descriptor == "slh(" + HexStr(AllotmentKey(*first)) + ")" + first->funding_descriptor.substr(first->funding_descriptor.size() - 9));
    // Fresh random keys: two allotments never share A, and A is none of the vault's own slh() keys.
    BOOST_CHECK(AllotmentKey(*first) != AllotmentKey(*second));
    for (bool internal : {false, true}) {
        auto* spkm{dynamic_cast<DescriptorScriptPubKeyMan*>(vault.GetScriptPubKeyMan(OutputType::SLHDSA, internal))};
        BOOST_REQUIRE(spkm);
        BOOST_CHECK(!spkm->GetScriptPubKeys().contains(GetScriptForDestination(dest)));
    }

    // The vault keeps a copy: it owns the address, its private descriptor holds A's 48-byte seed,
    // and it signs a spend alone.
    BOOST_CHECK_EQUAL(WITH_LOCK(vault.cs_vault, return vault.IsMine(dest)), ISMINE_SPENDABLE);
    const std::string priv{PrivateDescriptor(vault, *first)};
    BOOST_REQUIRE(priv.starts_with("slh("));
    BOOST_CHECK_EQUAL(priv.find(')') - 4, 96U);
    CheckVaultSignsAllotmentSpend(vault, *first);

    // The private form parses back to the same key.
    FlatSigningProvider keys;
    std::string error;
    const auto parsed{Parse(priv, keys, error, /*require_checksum=*/true)};
    BOOST_REQUIRE_EQUAL(parsed.size(), 1U);
    BOOST_CHECK(keys.slh_keys.contains(AllotmentKey(*first)));
}

BOOST_AUTO_TEST_CASE(allotment_key_is_encrypted_and_survives_reload)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    vault.m_keypool_size = 2;
    MakeDescriptorVault(vault);
    SetNextHeight(vault, FORK_HEIGHT);
    BOOST_REQUIRE(vault.EncryptVault(PASSPHRASE));
    BOOST_REQUIRE(vault.Unlock(PASSPHRASE));
    const auto record{vault.RecordAgentAllotmentSetup("encrypted", COIN, 0)};
    BOOST_REQUIRE(record);

    // Only the encrypted record of A's seed is in the file.
    const auto& records{GetMockableDatabase(vault).m_records};
    bool crypted{false};
    for (const auto& [key, value] : records) {
        DataStream stream{key};
        std::string type;
        stream >> type;
        BOOST_CHECK(type != DBKeys::VAULTDESCRIPTORSLHKEY);
        if (type == DBKeys::VAULTDESCRIPTORSLHCKEY) crypted = true;
    }
    BOOST_CHECK(crypted);

    // A copy of the file loads, refuses to sign while locked, and signs once unlocked.
    CVault loaded(m_node.chain.get(), "", DuplicateMockDatabase(vault.GetDatabase()));
    BOOST_REQUIRE_EQUAL(loaded.LoadVault(), DBErrors::LOAD_OK);
    SetNextHeight(loaded, FORK_HEIGHT);
    BOOST_CHECK(loaded.IsLocked());
    BOOST_CHECK(PrivateDescriptor(loaded, *record).empty());
    BOOST_REQUIRE(loaded.Unlock(PASSPHRASE));
    CheckVaultSignsAllotmentSpend(loaded, *record);
}

BOOST_AUTO_TEST_CASE(agent_signs_a_v2_spend_alone)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    vault.m_keypool_size = 2;
    MakeDescriptorVault(vault);
    SetNextHeight(vault, FORK_HEIGHT);
    const auto record{vault.RecordAgentAllotmentSetup("signer", COIN, COIN / 2)};
    BOOST_REQUIRE(record);

    const auto bundle{vault.ExportAgentAllotmentPolicyBundle(vault.AgentAllotmentPolicyRequest(*record, COIN))};
    BOOST_REQUIRE_MESSAGE(bundle, util::ErrorString(bundle).original);
    BOOST_CHECK(bundle->bundle_json.find("\"type\":\"quicksilver.agent_allotment_bundle\"") != std::string::npos);
    BOOST_CHECK_EQUAL(bundle->agent_secret.size(), 96U);

    auto context{agent::ImportAllotmentBundle(bundle->bundle_json, Params().GetChainTypeString(), Params().GenesisBlock().GetHash().ToString())};
    BOOST_REQUIRE_MESSAGE(context, util::ErrorString(context).original);
    const COutPoint prevout{Txid::FromUint256(uint256::ONE), 1};
    // D4: the agent pays only slhdsa addresses, whatever the height, anchor or none (F-726).
    const CTxDestination secp_destination{WitnessV0KeyHash{GenerateRandomKey().GetPubKey()}};
    const auto refused{agent::CreateSignedAllotmentSpend(*context,
                                                         agent::AllotmentSpendRequest{
                                                             .prevout = prevout,
                                                             .prevout_value = COIN,
                                                             .destination = secp_destination,
                                                             .spend_amount = COIN / 4,
                                                             .spent_today = 0,
                                                             .prove = false,
                                                         },
                                                         Params().GetConsensus())};
    BOOST_REQUIRE(!refused);
    BOOST_CHECK_EQUAL(util::ErrorString(refused).original, strprintf("Only slhdsa addresses are accepted. %s is not one.", EncodeDestination(secp_destination)));
    const CTxDestination destination{WitnessV2SLHDSA{uint256::ONE}};
    auto spend{agent::CreateSignedAllotmentSpend(*context,
                                                 agent::AllotmentSpendRequest{
                                                     .prevout = prevout,
                                                     .prevout_value = COIN,
                                                     .destination = destination,
                                                     .spend_amount = COIN / 4,
                                                     .spent_today = 0,
                                                     .prove = false,
                                                 },
                                                 Params().GetConsensus())};
    BOOST_REQUIRE_MESSAGE(spend, util::ErrorString(spend).original);
    const CTransaction& tx{spend->transaction};
    BOOST_REQUIRE_EQUAL(tx.vin.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.vout.size(), 2U);
    BOOST_CHECK_EQUAL(spend->change_amount, 3 * COIN / 4);
    const CScript funding_script{GetScriptForDestination(DecodeDestination(record->funding_address))};
    BOOST_CHECK(tx.vout[1].scriptPubKey == funding_script);
    // One witness element, the 7,856-byte signature: the v2 weight the proof is priced on.
    BOOST_REQUIRE_EQUAL(tx.vin[0].scriptWitness.stack.size(), 1U);
    BOOST_CHECK_EQUAL(tx.vin[0].scriptWitness.stack[0].size(), SLHDSA_SIGNATURE_SIZE);
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{CTxOut{COIN, funding_script}});
    ScriptError serror;
    BOOST_CHECK(VerifyScript(tx.vin[0].scriptSig, funding_script, &tx.vin[0].scriptWitness, STANDARD_SCRIPT_VERIFY_FLAGS,
                             TransactionSignatureChecker{&tx, 0, COIN, txdata, MissingDataBehavior::FAIL}, &serror));
    BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_OK);

    // The agent enforces the daily limit itself.
    auto over{agent::CreateSignedAllotmentSpend(*context,
                                                agent::AllotmentSpendRequest{
                                                    .prevout = prevout,
                                                    .prevout_value = COIN,
                                                    .destination = destination,
                                                    .spend_amount = COIN / 4,
                                                    .spent_today = COIN / 2,
                                                    .prove = false,
                                                },
                                                Params().GetConsensus())};
    BOOST_CHECK(!over);
}

BOOST_AUTO_TEST_CASE(output_paid_to_allotment_is_locked_on_arrival)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    vault.m_keypool_size = 2;
    MakeDescriptorVault(vault);
    SetNextHeight(vault, FORK_HEIGHT);
    const auto record{vault.RecordAgentAllotmentSetup("locks", COIN, 0)};
    BOOST_REQUIRE(record);
    const CTxDestination own{*Assert(vault.GetNewDestination(OutputType::SLHDSA, ""))};

    // An agent spend seen on the chain: change back to the allotment, and a payment to the vault.
    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    tx.vout.emplace_back(COIN / 2, GetScriptForDestination(own));
    tx.vout.emplace_back(COIN / 2, GetScriptForDestination(DecodeDestination(record->funding_address)));
    const CTransactionRef ptx{MakeTransactionRef(tx)};
    BOOST_REQUIRE(vault.AddToVault(ptx, TxStateInRelayPool{}));
    LOCK(vault.cs_vault);
    BOOST_CHECK(!vault.IsLockedCoin(COutPoint{ptx->GetHash(), 0}));
    BOOST_CHECK(vault.IsLockedCoin(COutPoint{ptx->GetHash(), 1}));
}

BOOST_AUTO_TEST_CASE(non_slh_allotment_dropped_on_load)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    vault.m_keypool_size = 2;
    MakeDescriptorVault(vault);
    SetNextHeight(vault, FORK_HEIGHT);
    const auto kept{vault.RecordAgentAllotmentSetup("current", COIN, 0)};
    BOOST_REQUIRE(kept);

    // What an earlier version wrote for the removed co-sign flow: tr(V,multi_a(2,A,C)), and its
    // record. F-726: this build has no tr() (and no P2TR address), so both are written as text.
    const auto xonly{[] { return HexStr(Span{GenerateRandomKey().GetPubKey()}.subspan(1, 32)); }};
    const std::string body{"tr(" + xonly() + ",multi_a(2," + xonly() + "," + xonly() + "))"};
    const std::string desc_text{body + "#" + GetDescriptorChecksum(body)};
    const uint256 desc_id{Hash(desc_text)};
    std::vector<unsigned char> program_5bit{1};
    const std::vector<unsigned char> program(32, 0x11);
    ConvertBits<8, 5, true>([&](unsigned char c) { program_5bit.push_back(c); }, program.begin(), program.end());
    AgentAllotmentRecord old;
    old.id = "agent-7";
    old.label = "old";
    old.funding_limit = COIN;
    old.funding_address = bech32::Encode(bech32::Encoding::BECH32M, Params().Bech32HRP(), program_5bit);
    old.funding_descriptor = desc_text;
    {
        LOCK(vault.cs_vault);
        auto batch{GetMockableDatabase(vault).MakeBatch()};
        BOOST_REQUIRE(batch->Write(std::make_pair(DBKeys::VAULTDESCRIPTOR, desc_id),
                                   std::make_pair(desc_text, std::make_pair(uint64_t{0}, std::make_pair(int32_t{0}, std::make_pair(int32_t{0}, int32_t{0}))))));
        batch.reset();
        BOOST_REQUIRE(VaultBatch{vault.GetDatabase()}.WriteAgentAllotmentRecords({old, *kept}));
    }

    // F-726 (owner ruling 2026-12-23, 8a): the vault loads; the tr() descriptor and the allotment
    // whose funding descriptor is not slh() are dropped, the allotment with one log line. The slh()
    // allotment is untouched.
    const std::string line{"Removed allotment agent-7: its funding descriptor " + desc_text + " is not slh()"};
    int logged{0};
    CVault loaded(m_node.chain.get(), "", DuplicateMockDatabase(vault.GetDatabase()));
    {
        DebugLogHelper counter(line, [&](const std::string* s) {
            if (s) ++logged;
            return false;
        });
        BOOST_REQUIRE_EQUAL(loaded.LoadVault(), DBErrors::LOAD_OK);
    }
    BOOST_CHECK_EQUAL(logged, 1);
    const auto check_only_kept{[&](const CVault& v) {
        const auto records{v.ListAgentAllotmentRecords()};
        BOOST_REQUIRE_EQUAL(records.size(), 1U);
        BOOST_CHECK_EQUAL(records[0].id, kept->id);
        BOOST_CHECK_EQUAL(records[0].funding_descriptor, kept->funding_descriptor);
        BOOST_CHECK_EQUAL(records[0].funding_address, kept->funding_address);
        for (const auto* spkm : v.GetAllScriptPubKeyMans()) {
            const auto* desc_spkm{dynamic_cast<const DescriptorScriptPubKeyMan*>(spkm)};
            BOOST_REQUIRE(desc_spkm);
            BOOST_CHECK(!WITH_LOCK(desc_spkm->cs_desc_man, return desc_spkm->GetVaultDescriptor().descriptor->ToString()).starts_with("tr("));
        }
    }};
    check_only_kept(loaded);
    // Gone from the vault file, not only hidden: the stored records hold the slh() allotment alone.
    {
        std::vector<AgentAllotmentRecord> all;
        BOOST_REQUIRE(GetMockableDatabase(loaded).MakeBatch()->Read(std::make_pair(DBKeys::SETTINGS, std::string{"agent_allotment_records"}), all));
        BOOST_REQUIRE_EQUAL(all.size(), 1U);
        BOOST_CHECK_EQUAL(all[0].id, kept->id);
    }

    // After a reload nothing is left to drop, and the slh() allotment still exports its bundle.
    CVault reloaded(m_node.chain.get(), "", DuplicateMockDatabase(loaded.GetDatabase()));
    {
        DebugLogHelper none("Removed allotment", [&](const std::string* s) {
            BOOST_CHECK_MESSAGE(!s, "an allotment was dropped again on reload");
            return false;
        });
        BOOST_REQUIRE_EQUAL(reloaded.LoadVault(), DBErrors::LOAD_OK);
    }
    SetNextHeight(reloaded, FORK_HEIGHT);
    check_only_kept(reloaded);
    const auto records{reloaded.ListAgentAllotmentRecords()};
    const auto bundle{reloaded.ExportAgentAllotmentPolicyBundle(reloaded.AgentAllotmentPolicyRequest(records[0], 0))};
    BOOST_CHECK_MESSAGE(bundle, util::ErrorString(bundle).original);
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace vault
