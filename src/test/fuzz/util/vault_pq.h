// Copyright (c) 2024-present The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef QUICKSILVER_TEST_FUZZ_UTIL_VAULT_PQ_H
#define QUICKSILVER_TEST_FUZZ_UTIL_VAULT_PQ_H

#include <addresstype.h>
#include <outputtype.h>
#include <script/descriptor.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <tinyformat.h>
#include <util/check.h>
#include <vault/coincontrol.h>
#include <vault/spend.h>
#include <vault/test/util.h>
#include <vault/vault.h>
#include <vault/vaultdb.h>

#include <memory>
#include <string>
#include <vector>

namespace vault {

/**
 * A vault for fuzzing on the post-quantum chain (F-726): it holds slh() receive and change
 * descriptors, as every vault does from the fork (D8 allows only witness v2 outputs).
 *
 * Deriving an slh() key costs about 94 ms, so the keys are derived once, when the target
 * initialises: PQVaultImage makes the vault, derives KEYS keys on each descriptor and keeps its
 * database. Each iteration loads a fresh vault from a copy of that database, with a look-ahead of
 * one, so it derives no key until it has used KEYS - 1 of one descriptor's; it pays to the
 * derived scripts and limits how many new destinations it asks for. Nothing is signed: coins are
 * added as confirmed transactions, and spends are built without signatures.
 */
struct PQVaultImage {
    static constexpr int64_t KEYS{12};
    std::unique_ptr<VaultDatabase> database;
    //! The scripts the vault derived, receive and change.
    std::vector<CScript> scripts;

    PQVaultImage(interfaces::Chain& chain, const std::string& name, const std::string& seed_insecure)
    {
        auto vault{std::make_shared<CVault>(&chain, name, CreateMockableVaultDatabase())};
        {
            LOCK(vault->cs_vault);
            vault->SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
            auto height{*Assert(chain.getHeight())};
            vault->SetLastBlockProcessed(height, chain.getBlockHash(height));
        }
        vault->m_keypool_size = KEYS;
        for (bool internal : {true, false}) {
            const auto descriptor{strprintf("slh(%s/360h/1h/0h/%dh/*h)", seed_insecure, int{internal})};
            FlatSigningProvider keys;
            std::string error;
            auto parsed_desc = std::move(Parse(descriptor, keys, error, /*require_checksum=*/false).at(0));
            Assert(parsed_desc);
            Assert(error.empty());
            VaultDescriptor w_desc{std::move(parsed_desc), /*creation_time=*/0, /*range_start=*/0, /*range_end=*/0, /*next_index=*/0};
            LOCK(vault->cs_vault);
            auto spk_manager{vault->AddVaultDescriptor(w_desc, keys, /*label=*/"", internal)};
            Assert(spk_manager);
            vault->AddActiveScriptPubKeyMan(spk_manager->GetID(), OutputType::SLHDSA, internal);
        }
        for (bool internal : {true, false}) {
            auto* spkm{Assert(vault->GetScriptPubKeyMan(OutputType::SLHDSA, internal))};
            Assert(spkm->GetKeyPoolSize() == static_cast<unsigned int>(KEYS));
            for (const CScript& script : spkm->GetScriptPubKeys()) scripts.push_back(script);
        }
        Assert(scripts.size() == 2 * KEYS);
        database = DuplicateMockDatabase(vault->GetDatabase());
    }
};

struct PQFuzzedVault {
    //! New destinations an iteration may ask a vault for: fewer than KEYS, so none is derived.
    static constexpr int MAX_NEW_DESTINATIONS{PQVaultImage::KEYS / 2};
    const PQVaultImage& image;
    std::shared_ptr<CVault> vault;
    int new_destinations{0};

    PQFuzzedVault(interfaces::Chain& chain, const std::string& name, const PQVaultImage& image_in) : image{image_in}
    {
        vault = std::make_shared<CVault>(&chain, name, DuplicateMockDatabase(*image.database));
        vault->m_keypool_size = 1;
        Assert(vault->LoadVault() == DBErrors::LOAD_OK);
        {
            LOCK(vault->cs_vault);
            auto height{*Assert(chain.getHeight())};
            vault->SetLastBlockProcessed(height, chain.getBlockHash(height));
        }
    }

    //! Whether the vault may hand out another new destination without deriving a key.
    bool MayAskNew() { return new_destinations < MAX_NEW_DESTINATIONS && ++new_destinations; }

    CTxDestination GetDestination(FuzzedDataProvider& fuzzed_data_provider)
    {
        auto type{fuzzed_data_provider.PickValueInArray(OUTPUT_TYPES)};
        if (type != OutputType::SLHDSA) {
            // The mirror of D8: the vault makes no address or change of another type.
            Assert(vault->RefuseType(type));
            Assert(!vault->GetNewDestination(type, ""));
            Assert(!vault->GetNewChangeDestination(type));
        } else if (MayAskNew()) {
            LOCK(vault->cs_vault);
            if (fuzzed_data_provider.ConsumeBool()) {
                return *Assert(vault->GetNewDestination(type, ""));
            } else {
                return *Assert(vault->GetNewChangeDestination(type));
            }
        }
        CTxDestination dest;
        Assert(ExtractDestination(PickValue(fuzzed_data_provider, image.scripts), dest));
        return dest;
    }
    CScript GetScriptPubKey(FuzzedDataProvider& fuzzed_data_provider) { return GetScriptForDestination(GetDestination(fuzzed_data_provider)); }
    void FundTx(FuzzedDataProvider& fuzzed_data_provider, CMutableTransaction tx)
    {
        std::vector<CRecipient> recipients;
        for (size_t idx = 0; idx < tx.vout.size(); idx++) {
            const CTxOut& tx_out = tx.vout[idx];
            CTxDestination dest;
            ExtractDestination(tx_out.scriptPubKey, dest);
            CRecipient recipient = {dest, tx_out.nValue};
            recipients.push_back(recipient);
        }
        CCoinControl coin_control;
        coin_control.m_allow_other_inputs = fuzzed_data_provider.ConsumeBool();
        CallOneOf(
            fuzzed_data_provider, [&] { coin_control.destChange = GetDestination(fuzzed_data_provider); },
            [&] { coin_control.m_change_type.emplace(fuzzed_data_provider.PickValueInArray(OUTPUT_TYPES)); },
            [&] { /* no op (leave uninitialized) */ });
        // Change without a destination reserves a new one.
        if (std::holds_alternative<CNoDestination>(coin_control.destChange) && !MayAskNew()) {
            coin_control.destChange = GetDestination(fuzzed_data_provider);
        }
        coin_control.m_include_unsafe_inputs = fuzzed_data_provider.ConsumeBool();
        // Add solving data (m_external_provider and SelectExternal)?

        int change_position{fuzzed_data_provider.ConsumeIntegralInRange<int>(-1, tx.vout.size() - 1)};
        // Clear tx.vout since it is not meant to be used now that we are passing outputs directly.
        // This sets us up for a future PR to completely remove tx from the function signature in favor of passing inputs directly
        tx.vout.clear();
        (void)FundTransaction(*vault, tx, recipients, change_position, /*lockUnspents=*/false, coin_control);
    }
};
} // namespace vault

#endif // QUICKSILVER_TEST_FUZZ_UTIL_VAULT_PQ_H
