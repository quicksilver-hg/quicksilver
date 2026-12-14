// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// F-724 (D7): an agent allotment is a single-key witness v2 address, slh(A). The vault makes A
// from fresh random bytes, keeps a copy, and the agent signs alone; old tr(V,multi_a(2,A,C))
// allotments still load.

#include <addresstype.h>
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
#include <test/util/setup_common.h>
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
    BOOST_CHECK(VerifyScript(tx.vin[0].scriptSig, script, &tx.vin[0].scriptWitness, STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_PQ,
                             MutableTransactionSignatureChecker{&tx, 0, COIN, txdata, MissingDataBehavior::FAIL}, &serror));
    BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_OK);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(vault_allotment_tests, AllotmentSetup)

BOOST_AUTO_TEST_CASE(allotment_refused_before_fork)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    MakeDescriptorVault(vault);
    SetNextHeight(vault, FORK_HEIGHT - 1);
    const auto refused{vault.RecordAgentAllotmentSetup("early", COIN, 0)};
    BOOST_REQUIRE(!refused);
    BOOST_CHECK_EQUAL(util::ErrorString(refused).original, "Agent allotments cannot be created before the post-quantum fork height (10).");
    BOOST_CHECK(vault.ListAgentAllotmentRecords().empty());

    SetNextHeight(vault, FORK_HEIGHT);
    BOOST_CHECK(vault.RecordAgentAllotmentSetup("at fork", COIN, 0));
}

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
    const CTxDestination destination{WitnessV0KeyHash{GenerateRandomKey().GetPubKey()}};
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
    BOOST_CHECK(VerifyScript(tx.vin[0].scriptSig, funding_script, &tx.vin[0].scriptWitness, STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_PQ,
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

BOOST_AUTO_TEST_CASE(old_cosign_allotment_still_loads)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    vault.m_keypool_size = 2;
    MakeDescriptorVault(vault);
    SetNextHeight(vault, FORK_HEIGHT);

    // What an earlier version wrote: tr(V,multi_a(2,A,C)) with all three keys, and its record.
    const std::string desc_str{"tr(" + EncodeSecret(GenerateRandomKey()) + ",multi_a(2," + EncodeSecret(GenerateRandomKey()) + "," + EncodeSecret(GenerateRandomKey()) + "))"};
    FlatSigningProvider keys;
    std::string error;
    auto parsed{Parse(desc_str, keys, error, /*require_checksum=*/false)};
    BOOST_REQUIRE_EQUAL(parsed.size(), 1U);
    std::vector<CScript> scripts;
    FlatSigningProvider out;
    BOOST_REQUIRE(parsed[0]->Expand(0, keys, scripts, out));
    CTxDestination dest;
    BOOST_REQUIRE(ExtractDestination(scripts.at(0), dest));
    AgentAllotmentRecord record;
    record.id = "agent-1";
    record.label = "old";
    record.funding_limit = COIN;
    record.funding_address = EncodeDestination(dest);
    record.funding_descriptor = parsed[0]->ToString();
    {
        LOCK(vault.cs_vault);
        VaultDescriptor w_desc{std::move(parsed[0]), /*creation_time=*/0, /*range_start=*/0, /*range_end=*/0, /*next_index=*/0};
        BOOST_REQUIRE(vault.AddVaultDescriptor(w_desc, keys, "agent:old", /*internal=*/false));
        BOOST_REQUIRE(VaultBatch{vault.GetDatabase()}.WriteAgentAllotmentRecords({record}));
    }

    CVault loaded(m_node.chain.get(), "", DuplicateMockDatabase(vault.GetDatabase()));
    BOOST_REQUIRE_EQUAL(loaded.LoadVault(), DBErrors::LOAD_OK);
    SetNextHeight(loaded, FORK_HEIGHT);
    const auto records{loaded.ListAgentAllotmentRecords()};
    BOOST_REQUIRE_EQUAL(records.size(), 1U);
    BOOST_CHECK_EQUAL(records[0].funding_descriptor, record.funding_descriptor);
    // Its keys are in the vault, so its coins can be swept with a normal send.
    BOOST_CHECK_EQUAL(WITH_LOCK(loaded.cs_vault, return loaded.IsMine(dest)), ISMINE_SPENDABLE);
    // It is not handed to an agent again.
    const auto bundle{loaded.ExportAgentAllotmentPolicyBundle(loaded.AgentAllotmentPolicyRequest(records[0], 0))};
    BOOST_REQUIRE(!bundle);
    BOOST_CHECK(util::ErrorString(bundle).original.starts_with("This allotment was made for the co-sign flow"));
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace vault
