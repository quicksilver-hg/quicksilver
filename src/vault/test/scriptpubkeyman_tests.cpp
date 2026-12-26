// Copyright (c) 2020-2021 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <key.h>
#include <key_io.h>
#include <test/util/setup_common.h>
#include <script/solver.h>
#include <vault/scriptpubkeyman.h>
#include <vault/vault.h>
#include <vault/vaultdb.h>
#include <vault/vaultutil.h>
#include <vault/test/util.h>

#include <boost/test/unit_test.hpp>

namespace vault {
BOOST_FIXTURE_TEST_SUITE(scriptpubkeyman_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(encrypt_checks_crypted_descriptor_key_write)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    const CKey key{GenerateRandomKey()};
    auto* manager{dynamic_cast<DescriptorScriptPubKeyMan*>(CreateDescriptor(vault, "wpkh(" + EncodeSecret(key) + ")", true))};
    BOOST_REQUIRE(manager != nullptr);
    GetMockableDatabase(vault).m_fail_descriptor_key_erase = true;
    CKeyingMaterial master_key(VAULT_CRYPTO_KEY_SIZE, 1);
    VaultBatch batch{vault.GetDatabase()};
    BOOST_CHECK(!manager->Encrypt(master_key, &batch));
}

// S0191-A-05: a write failure part way through Encrypt must leave the manager
// as it was, so a retry (after the caller aborts its DB transaction) succeeds.
// Mutation: fill m_map_crypted_keys inside the loop again; the retry then
// fails at the "already encrypted" check.
BOOST_AUTO_TEST_CASE(encrypt_failure_leaves_manager_retryable)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    const CKey key{GenerateRandomKey()};
    auto* manager{dynamic_cast<DescriptorScriptPubKeyMan*>(CreateDescriptor(vault, "wpkh(" + EncodeSecret(key) + ")", true))};
    BOOST_REQUIRE(manager != nullptr);
    CKeyingMaterial master_key(VAULT_CRYPTO_KEY_SIZE, 1);

    GetMockableDatabase(vault).m_fail_write_types = {"vaultdescriptorckey"};
    {
        VaultBatch batch{vault.GetDatabase()};
        BOOST_CHECK(!manager->Encrypt(master_key, &batch));
    }
    // Still unencrypted: the private key is available in the clear.
    const auto provider{manager->GetPrivateSigningProvider(GetScriptForDestination(WitnessV0KeyHash(key.GetPubKey())))};
    BOOST_CHECK(provider && provider->HaveKey(key.GetPubKey().GetID()));

    GetMockableDatabase(vault).m_fail_write_types.clear();
    VaultBatch batch{vault.GetDatabase()};
    BOOST_CHECK(manager->Encrypt(master_key, &batch));
}

// S0201-A-01: a failed write leaves the in-memory lock set as it was.
// Mutation: insert into setLockedCoins before the write again.
BOOST_AUTO_TEST_CASE(lock_coin_failed_write_leaves_coin_unlocked)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    const COutPoint outpoint{Txid::FromUint256(uint256::ONE), 0};
    LOCK(vault.cs_vault);
    GetMockableDatabase(vault).m_fail_write_types = {"lockedutxo"};
    {
        VaultBatch batch{vault.GetDatabase()};
        BOOST_CHECK(!vault.LockCoin(outpoint, &batch));
    }
    BOOST_CHECK(!vault.IsLockedCoin(outpoint));
    GetMockableDatabase(vault).m_fail_write_types.clear();
    VaultBatch batch{vault.GetDatabase()};
    BOOST_CHECK(vault.LockCoin(outpoint, &batch));
    BOOST_CHECK(vault.IsLockedCoin(outpoint));
}

// S0204-A-04: a vault flag changes in memory only after its write succeeded.
// Mutation: assign m_vault_flags before the write in SetVaultFlagWithDB or UnsetVaultFlagWithDB.
BOOST_AUTO_TEST_CASE(vault_flag_change_with_a_failed_write_leaves_the_flag_as_it_was)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    GetMockableDatabase(vault).m_fail_write_types = {"flags"};
    BOOST_CHECK_THROW(vault.SetVaultFlag(VAULT_FLAG_AVOID_REUSE), std::runtime_error);
    BOOST_CHECK(!vault.IsVaultFlagSet(VAULT_FLAG_AVOID_REUSE));

    GetMockableDatabase(vault).m_fail_write_types.clear();
    vault.SetVaultFlag(VAULT_FLAG_AVOID_REUSE);
    BOOST_CHECK(vault.IsVaultFlagSet(VAULT_FLAG_AVOID_REUSE));

    GetMockableDatabase(vault).m_fail_write_types = {"flags"};
    BOOST_CHECK_THROW(vault.UnsetVaultFlag(VAULT_FLAG_AVOID_REUSE), std::runtime_error);
    BOOST_CHECK(vault.IsVaultFlagSet(VAULT_FLAG_AVOID_REUSE));
}

// S0198-C-03: a key the descriptor parser refuses is reported with the parser's
// reason, not as an unexplained std::out_of_range from an empty result.
BOOST_AUTO_TEST_CASE(generate_descriptor_from_an_unusable_key_says_why)
{
    CExtKey master;
    master.SetSeed(std::array<std::byte, 32>{});
    // Encodes, but the parser refuses it: a depth-0 key must have child number 0.
    CExtPubKey refused{master.Neuter()};
    refused.nChild = 1;
    BOOST_CHECK_EXCEPTION(GenerateVaultDescriptor(refused, OutputType::BECH32, /*internal=*/false), std::runtime_error,
                          [](const std::runtime_error& e) { return std::string{e.what()}.starts_with("GenerateVaultDescriptor: "); });

    // Control: the same key, as derived, still yields a descriptor.
    const VaultDescriptor desc{GenerateVaultDescriptor(master.Neuter(), OutputType::BECH32, /*internal=*/false)};
    BOOST_CHECK(desc.descriptor);
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace vault
