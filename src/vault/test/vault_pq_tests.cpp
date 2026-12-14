// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// F-724: the vault's slh() descriptors, their look-ahead, the default address and change types
// before and after the post-quantum fork height, and the upgrade of a vault made before them.

#include <addresstype.h>
#include <coins.h>
#include <key.h>
#include <key_io.h>
#include <outputtype.h>
#include <primitives/transaction.h>
#include <script/descriptor.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>
#include <util/time.h>
#include <vault/scriptpubkeyman.h>
#include <vault/spend.h>
#include <vault/test/util.h>
#include <vault/vault.h>
#include <vault/vaultdb.h>

#include <boost/test/unit_test.hpp>

#include <chrono>
#include <map>
#include <string>
#include <vector>

namespace vault {
namespace {

//! Sandbox with the post-quantum fork at height 10 and the secp256k1 sunset at 20.
struct PQVaultSetup : public TestingSetup {
    PQVaultSetup() : TestingSetup{ChainType::SANDBOX, {.extra_args = {"-testactivationheight=pqfork@10", "-testactivationheight=secpsunset@20"}}} {}
};

constexpr int FORK_HEIGHT{10};

//! The seed of the derivation vector in doc/design/slhdsa-key-derivation.md.
CExtKey VectorMaster()
{
    const std::vector<unsigned char> seed{ParseHex("000102030405060708090a0b0c0d0e0f")};
    CExtKey master;
    master.SetSeed(MakeByteSpan(seed));
    return master;
}

//! Move the vault's idea of the tip so that the next block is at next_height.
void SetNextHeight(CVault& vault, int next_height)
{
    LOCK(vault.cs_vault);
    vault.SetLastBlockProcessed(next_height - 1, uint256::ONE);
}

std::string DescriptorString(const ScriptPubKeyMan* spkm)
{
    const auto* desc_spkm{dynamic_cast<const DescriptorScriptPubKeyMan*>(spkm)};
    BOOST_REQUIRE(desc_spkm);
    return WITH_LOCK(desc_spkm->cs_desc_man, return desc_spkm->GetVaultDescriptor().descriptor->ToString());
}

int64_t ElapsedMs(SteadyClock::time_point start)
{
    return Ticks<std::chrono::milliseconds>(SteadyClock::now() - start);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(vault_pq_tests, PQVaultSetup)

BOOST_AUTO_TEST_CASE(new_vault_defaults_before_and_after_fork)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    SetNextHeight(vault, FORK_HEIGHT - 1);
    const auto create_start{SteadyClock::now()};
    {
        LOCK(vault.cs_vault);
        vault.SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
        vault.SetupDescriptorScriptPubKeyMans();
    }
    BOOST_TEST_MESSAGE("vault creation before the fork: " << ElapsedMs(create_start) << " ms");

    // A new vault has slh() receive and change descriptors next to pkh() and wpkh().
    for (bool internal : {false, true}) {
        const auto* slh{vault.GetScriptPubKeyMan(OutputType::SLHDSA, internal)};
        BOOST_REQUIRE(slh);
        BOOST_CHECK(DescriptorString(slh).starts_with("slh("));
        BOOST_CHECK_NE(DescriptorString(slh).find(internal ? "/360h/1h/0h/1h/*h)" : "/360h/1h/0h/0h/*h)"), std::string::npos);
        BOOST_CHECK(vault.GetScriptPubKeyMan(OutputType::BECH32, internal));
        BOOST_CHECK(vault.GetScriptPubKeyMan(OutputType::BASE58, internal));
        // Before the fork the look-ahead is not made: nothing can be paid to it.
        BOOST_CHECK_EQUAL(slh->GetKeyPoolSize(), 0U);
    }
    // Not even by an explicit refill (keypoolrefill), which would otherwise spend about 94 ms a
    // key on keys that cannot be used before the fork.
    BOOST_CHECK(vault.TopUpKeyPool(5));
    for (bool internal : {false, true}) {
        BOOST_CHECK_EQUAL(vault.GetScriptPubKeyMan(OutputType::SLHDSA, internal)->GetKeyPoolSize(), 0U);
        BOOST_CHECK_EQUAL(vault.GetScriptPubKeyMan(OutputType::BECH32, internal)->GetKeyPoolSize(), DEFAULT_KEYPOOL_SIZE);
    }

    // Before the fork: bech32 by default, and no slhdsa address or change.
    const CTxDestination wpkh{WitnessV0KeyHash{GenerateRandomKey().GetPubKey()}};
    const std::vector<CRecipient> to_wpkh{{wpkh, COIN}};
    BOOST_CHECK(!vault.IsPQActive());
    BOOST_CHECK(vault.GetDefaultAddressType() == OutputType::BECH32);
    BOOST_CHECK(vault.TransactionChangeType(std::nullopt, to_wpkh) == OutputType::BECH32);
    const auto refused{vault.GetNewDestination(OutputType::SLHDSA, "")};
    BOOST_REQUIRE(!refused);
    BOOST_CHECK_NE(util::ErrorString(refused).original.find("post-quantum fork height (10)"), std::string::npos);
    BOOST_CHECK(!vault.GetNewChangeDestination(OutputType::SLHDSA));

    // From the fork: slhdsa by default for addresses and change.
    SetNextHeight(vault, FORK_HEIGHT);
    BOOST_CHECK(vault.IsPQActive());
    const auto topup_start{SteadyClock::now()};
    BOOST_CHECK(vault.TopUpKeyPool());
    BOOST_TEST_MESSAGE("slh() look-ahead at the fork, both chains: " << ElapsedMs(topup_start) << " ms");
    for (bool internal : {false, true}) {
        // -keypool's default of 1,000 is capped at the slh() look-ahead.
        BOOST_CHECK_EQUAL(vault.GetScriptPubKeyMan(OutputType::SLHDSA, internal)->GetKeyPoolSize(), static_cast<unsigned int>(SLHDSA_KEYPOOL_SIZE));
        BOOST_CHECK_EQUAL(vault.GetScriptPubKeyMan(OutputType::BECH32, internal)->GetKeyPoolSize(), DEFAULT_KEYPOOL_SIZE);
    }
    BOOST_CHECK(vault.GetDefaultAddressType() == OutputType::SLHDSA);
    BOOST_CHECK(vault.TransactionChangeType(std::nullopt, to_wpkh) == OutputType::SLHDSA);
    const auto address{vault.GetNewDestination(vault.GetDefaultAddressType(), "")};
    BOOST_REQUIRE(address);
    BOOST_CHECK(std::holds_alternative<WitnessV2SLHDSA>(*address));
    BOOST_CHECK(EncodeDestination(*address).starts_with("shg1z")); // sandbox prefix, witness version 2
    const auto change{vault.GetNewChangeDestination(vault.TransactionChangeType(std::nullopt, to_wpkh))};
    BOOST_REQUIRE(change);
    BOOST_CHECK(std::holds_alternative<WitnessV2SLHDSA>(*change));
    // Handing out an address tops up first and then takes one key, as for every descriptor: the
    // look-ahead is one short of its target until the next top-up.
    BOOST_CHECK_EQUAL(vault.GetScriptPubKeyMan(OutputType::SLHDSA, false)->GetKeyPoolSize(), static_cast<unsigned int>(SLHDSA_KEYPOOL_SIZE - 1));
    BOOST_CHECK_EQUAL(vault.GetScriptPubKeyMan(OutputType::BECH32, false)->GetKeyPoolSize(), DEFAULT_KEYPOOL_SIZE);

    // D8: from the fork slhdsa is the only type. An explicit -changetype or -addresstype of another
    // type is ignored, and a new address or change of another type is refused.
    BOOST_CHECK(vault.TransactionChangeType(OutputType::BECH32, to_wpkh) == OutputType::SLHDSA);
    vault.m_default_address_type = OutputType::BECH32;
    vault.m_address_type_explicit = true;
    BOOST_CHECK(vault.GetDefaultAddressType() == OutputType::SLHDSA);
    const auto other{vault.GetNewDestination(OutputType::BECH32, "")};
    BOOST_REQUIRE(!other);
    BOOST_CHECK_NE(util::ErrorString(other).original.find("Error: Only slhdsa addresses are accepted."), std::string::npos);
    BOOST_CHECK(!vault.GetNewChangeDestination(OutputType::BECH32));
    vault.m_default_address_type = OutputType::BASE58;
    BOOST_CHECK(vault.TransactionChangeType(std::nullopt, to_wpkh) == OutputType::SLHDSA);
    // Before the fork the explicit choice is honoured.
    SetNextHeight(vault, FORK_HEIGHT - 1);
    BOOST_CHECK(vault.GetDefaultAddressType() == OutputType::BASE58);
    BOOST_CHECK(vault.TransactionChangeType(OutputType::BECH32, to_wpkh) == OutputType::BECH32);
    BOOST_CHECK(vault.TransactionChangeType(std::nullopt, to_wpkh) == OutputType::BASE58);
    BOOST_CHECK(vault.GetNewDestination(OutputType::BECH32, ""));

    // The sunset follows its own height.
    BOOST_CHECK(!vault.IsSecpSunsetActive());
    SetNextHeight(vault, 20);
    BOOST_CHECK(vault.IsSecpSunsetActive());
}

BOOST_AUTO_TEST_CASE(keypool_target_follows_keypool_when_smaller)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    vault.m_keypool_size = 3;
    SetNextHeight(vault, FORK_HEIGHT);
    {
        LOCK(vault.cs_vault);
        vault.SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
        vault.SetupDescriptorScriptPubKeyMans();
    }
    for (bool internal : {false, true}) {
        BOOST_CHECK_EQUAL(vault.GetScriptPubKeyMan(OutputType::SLHDSA, internal)->GetKeyPoolSize(), 3U);
    }
    // An explicit refill size is honoured. cs_vault before cs_desc_man, as the vault's own callers
    // of TopUp take them.
    WITH_LOCK(vault.cs_vault, BOOST_CHECK(vault.GetScriptPubKeyMan(OutputType::SLHDSA, false)->TopUp(5)));
    BOOST_CHECK_EQUAL(vault.GetScriptPubKeyMan(OutputType::SLHDSA, false)->GetKeyPoolSize(), 5U);
}

BOOST_AUTO_TEST_CASE(existing_vault_upgrade_adds_descriptors_once)
{
    // A vault made before this change: pkh() and wpkh() only, from the vector seed.
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    vault.m_keypool_size = 2;
    SetNextHeight(vault, FORK_HEIGHT);
    const CExtKey master{VectorMaster()};
    {
        LOCK(vault.cs_vault);
        vault.SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
        VaultBatch batch(vault.GetDatabase());
        for (bool internal : {false, true}) {
            for (OutputType type : {OutputType::BASE58, OutputType::BECH32}) {
                vault.SetupDescriptorScriptPubKeyMan(batch, master, type, internal);
            }
        }
    }
    BOOST_REQUIRE(!vault.GetScriptPubKeyMan(OutputType::SLHDSA, false));
    const size_t before{vault.GetAllScriptPubKeyMans().size()};
    BOOST_CHECK_EQUAL(before, 4U);

    BOOST_CHECK(vault.MaybeAddSLHDSADescriptors());
    BOOST_CHECK_EQUAL(vault.GetAllScriptPubKeyMans().size(), before + 2);
    for (bool internal : {false, true}) {
        const auto* slh{vault.GetScriptPubKeyMan(OutputType::SLHDSA, internal)};
        BOOST_REQUIRE(slh);
        BOOST_CHECK(DescriptorString(slh).starts_with("slh(" + EncodeExtPubKey(master.Neuter()) + (internal ? "/360h/1h/0h/1h/*h)" : "/360h/1h/0h/0h/*h)")));
    }
    // Once: a second call, as at the next load or unlock, adds nothing.
    BOOST_CHECK(!vault.MaybeAddSLHDSADescriptors());
    BOOST_CHECK_EQUAL(vault.GetAllScriptPubKeyMans().size(), before + 2);

    // The first receiving key is the derivation vector's (m/360h/1h/0h/0h/0h).
    const auto dest{vault.GetNewDestination(OutputType::SLHDSA, "")};
    BOOST_REQUIRE(dest);
    const auto* v2{std::get_if<WitnessV2SLHDSA>(&*dest)};
    BOOST_REQUIRE(v2);
    BOOST_CHECK_EQUAL(HexStr(Span{v2->GetPubKey().begin(), 32}), "65707f672498194c14aaa0f0b5e0043dc6711f84f1d1c6b104278300302e5a74");
}

BOOST_AUTO_TEST_CASE(upgrade_skips_vaults_without_their_seed)
{
    // No private keys: nothing to derive from.
    CVault watch_only(m_node.chain.get(), "", CreateMockableVaultDatabase());
    {
        LOCK(watch_only.cs_vault);
        watch_only.SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
        watch_only.SetVaultFlag(VAULT_FLAG_DISABLE_PRIVATE_KEYS);
    }
    BOOST_CHECK(!watch_only.MaybeAddSLHDSADescriptors());
    BOOST_CHECK(!watch_only.GetScriptPubKeyMan(OutputType::SLHDSA, false));

    // A wpkh() descriptor whose key is not a master key: the vault's seed path cannot be rebuilt.
    CVault imported(m_node.chain.get(), "", CreateMockableVaultDatabase());
    CExtKey child{VectorMaster()};
    BOOST_REQUIRE(child.Derive(child, 84 | 0x80000000U));
    auto* spkm{CreateDescriptor(imported, "wpkh(" + EncodeExtKey(child) + "/0/*)", /*success=*/true)};
    imported.AddActiveScriptPubKeyMan(spkm->GetID(), OutputType::BECH32, /*internal=*/false);
    BOOST_CHECK(!imported.MaybeAddSLHDSADescriptors());
    BOOST_CHECK(!imported.GetScriptPubKeyMan(OutputType::SLHDSA, false));
}

BOOST_AUTO_TEST_CASE(vault_signs_v2_inputs)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    vault.m_keypool_size = 4;
    SetNextHeight(vault, FORK_HEIGHT);
    {
        LOCK(vault.cs_vault);
        vault.SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
        vault.SetupDescriptorScriptPubKeyMans();
    }
    // Three coins on three of the vault's v2 addresses, spent together.
    CMutableTransaction tx;
    std::map<COutPoint, Coin> coins;
    for (uint32_t i = 0; i < 3; ++i) {
        const auto dest{vault.GetNewDestination(OutputType::SLHDSA, "")};
        BOOST_REQUIRE(dest);
        const COutPoint prevout{Txid::FromUint256(uint256::ONE), i};
        coins.emplace(prevout, Coin{CTxOut{COIN, GetScriptForDestination(*dest)}, /*nHeightIn=*/FORK_HEIGHT, /*fCoinBaseIn=*/false});
        tx.vin.emplace_back(prevout);
    }
    tx.vout.emplace_back(3 * COIN, GetScriptForDestination(WitnessV0KeyHash{GenerateRandomKey().GetPubKey()}));
    // F-623: a v2 signature commits to the proof-of-work tail, so the vault signs only a proved
    // transaction. No proof is checked here; any ground-looking tail will do.
    tx.nAnchorHeight = FORK_HEIGHT;
    tx.nPowNonce = 1;
    for (uint32_t i = 0; i < tx.nCycle.size(); ++i) tx.nCycle[i] = i + 1;

    std::map<int, bilingual_str> errors;
    const auto start{SteadyClock::now()};
    BOOST_REQUIRE(WITH_LOCK(vault.cs_vault, return vault.SignTransaction(tx, coins, SIGHASH_DEFAULT, errors)));
    BOOST_TEST_MESSAGE("vault signing, 3 v2 inputs: " << ElapsedMs(start) << " ms");
    BOOST_CHECK(errors.empty());
    PrecomputedTransactionData txdata;
    std::vector<CTxOut> spent;
    for (const auto& in : tx.vin) spent.push_back(coins.at(in.prevout).out);
    txdata.Init(tx, std::vector<CTxOut>{spent});
    for (unsigned int i = 0; i < tx.vin.size(); ++i) {
        BOOST_REQUIRE_EQUAL(tx.vin[i].scriptWitness.stack.size(), 1U);
        BOOST_CHECK_EQUAL(tx.vin[i].scriptWitness.stack[0].size(), SLHDSA_SIGNATURE_SIZE);
        ScriptError serror;
        BOOST_CHECK(VerifyScript(tx.vin[i].scriptSig, spent[i].scriptPubKey, &tx.vin[i].scriptWitness, STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_PQ,
                                 MutableTransactionSignatureChecker{&tx, i, spent[i].nValue, txdata, MissingDataBehavior::FAIL}, &serror));
        BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_OK);
    }
}

// F-623: a DEFAULT or ALL signature on a v2 input commits to the proof-of-work tail. Made before the
// proof, it is dead on arrival, so the vault refuses to make it and says why. An ANYONECANPAY|ALL
// signature does not commit to the tail, so the vault still makes that one.
BOOST_AUTO_TEST_CASE(vault_refuses_v2_signature_before_proof)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    vault.m_keypool_size = 4;
    SetNextHeight(vault, FORK_HEIGHT);
    {
        LOCK(vault.cs_vault);
        vault.SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
        vault.SetupDescriptorScriptPubKeyMans();
    }
    const auto dest{vault.GetNewDestination(OutputType::SLHDSA, "")};
    BOOST_REQUIRE(dest);
    const COutPoint prevout{Txid::FromUint256(uint256::ONE), 0};
    const std::map<COutPoint, Coin> coins{{prevout, Coin{CTxOut{COIN, GetScriptForDestination(*dest)}, /*nHeightIn=*/FORK_HEIGHT, /*fCoinBaseIn=*/false}}};
    CMutableTransaction unproved;
    unproved.vin.emplace_back(prevout);
    unproved.vout.emplace_back(COIN, GetScriptForDestination(*dest));

    for (const int sighash : {int{SIGHASH_DEFAULT}, int{SIGHASH_ALL}}) {
        CMutableTransaction tx{unproved};
        std::map<int, bilingual_str> errors;
        BOOST_CHECK(!WITH_LOCK(vault.cs_vault, return vault.SignTransaction(tx, coins, sighash, errors)));
        BOOST_REQUIRE_EQUAL(errors.size(), 1U);
        BOOST_CHECK_EQUAL(errors.at(0).original, "The transfer has no proof-of-work yet, and a slhdsa signature covers it. Prove the transfer, then sign it.");
        BOOST_CHECK(tx.vin[0].scriptWitness.IsNull());
    }

    CMutableTransaction acp{unproved};
    std::map<int, bilingual_str> errors;
    BOOST_CHECK(WITH_LOCK(vault.cs_vault, return vault.SignTransaction(acp, coins, SIGHASH_ANYONECANPAY | SIGHASH_ALL, errors)));
    BOOST_CHECK(errors.empty());
    BOOST_REQUIRE_EQUAL(acp.vin[0].scriptWitness.stack.size(), 1U);
    BOOST_CHECK_EQUAL(acp.vin[0].scriptWitness.stack[0].size(), SLHDSA_SIGNATURE_SIZE + 1);
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace vault
