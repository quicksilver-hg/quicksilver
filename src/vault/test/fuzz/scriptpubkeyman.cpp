// Copyright (c) 2023-present The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <chainparams.h>
#include <coins.h>
#include <common/signmessage.h>
#include <key.h>
#include <primitives/transaction.h>
#include <psqt.h>
#include <script/descriptor.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/signingprovider.h>
#include <sync.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <test/fuzz/util/descriptor.h>
#include <test/util/setup_common.h>
#include <util/check.h>
#include <util/time.h>
#include <util/translation.h>
#include <validation.h>
#include <vault/crypter.h>
#include <vault/scriptpubkeyman.h>
#include <vault/test/util.h>
#include <vault/types.h>
#include <vault/vault.h>
#include <vault/vaultdb.h>
#include <vault/vaultutil.h>

#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <variant>

namespace vault {
namespace {
const TestingSetup* g_setup;

//! The converter of mocked descriptors, needs to be initialized when the target is.
MockedDescriptorConverter MOCKED_DESC_CONVERTER;

void initialize_spkm()
{
    static const auto testing_setup{MakeNoLogFileContext<const TestingSetup>()};
    g_setup = testing_setup.get();
    SelectParams(ChainType::MAIN);
    MOCKED_DESC_CONVERTER.Init();
}

/**
 * Key derivation is expensive. Deriving deep derivation paths take a lot of compute and we'd rather spend time
 * elsewhere in this target, like on actually fuzzing the DescriptorScriptPubKeyMan. So rule out strings which could
 * correspond to a descriptor containing a too large derivation path.
 */
static bool TooDeepDerivPath(std::string_view desc)
{
    const FuzzBufferType desc_buf{reinterpret_cast<const unsigned char *>(desc.data()), desc.size()};
    return HasDeepDerivPath(desc_buf);
}

static std::optional<std::pair<VaultDescriptor, FlatSigningProvider>> CreateVaultDescriptor(FuzzedDataProvider& fuzzed_data_provider)
{
    const std::string mocked_descriptor{fuzzed_data_provider.ConsumeRandomLengthString()};
    if (TooDeepDerivPath(mocked_descriptor)) return {};
    const auto desc_str{MOCKED_DESC_CONVERTER.GetDescriptor(mocked_descriptor)};
    if (!desc_str.has_value()) return std::nullopt;

    FlatSigningProvider keys;
    std::string error;
    std::vector<std::unique_ptr<Descriptor>> parsed_descs = Parse(desc_str.value(), keys, error, false);
    if (parsed_descs.empty()) return std::nullopt;

    VaultDescriptor w_desc{std::move(parsed_descs.at(0)), /*creation_time=*/0, /*range_start=*/0, /*range_end=*/1, /*next_index=*/1};
    return std::make_pair(w_desc, keys);
}

static DescriptorScriptPubKeyMan* CreateDescriptor(VaultDescriptor& vault_desc, FlatSigningProvider& keys, CVault& keystore)
{
    LOCK(keystore.cs_vault);
    keystore.AddVaultDescriptor(vault_desc, keys, /*label=*/"", /*internal=*/false);
    return keystore.GetDescriptorScriptPubKeyMan(vault_desc);
};

FUZZ_TARGET(scriptpubkeyman, .init = initialize_spkm)
{
    SeedRandomStateForTest(SeedRand::ZEROS);
    FuzzedDataProvider fuzzed_data_provider{buffer.data(), buffer.size()};
    SetMockTime(std::chrono::seconds{ConsumeTime(fuzzed_data_provider)});
    const auto& node{g_setup->m_node};
    Chainstate& chainstate{node.chainman->ActiveChainstate()};
    std::unique_ptr<CVault> vault_ptr{std::make_unique<CVault>(node.chain.get(), "", CreateMockableVaultDatabase())};
    CVault& vault{*vault_ptr};
    {
        LOCK(vault.cs_vault);
        vault.SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
        vault.SetLastBlockProcessed(chainstate.m_chain.Height(), chainstate.m_chain.Tip()->GetBlockHash());
        vault.m_keypool_size = 1;
    }

    auto vault_desc{CreateVaultDescriptor(fuzzed_data_provider)};
    if (!vault_desc.has_value()) return;
    auto spk_manager{CreateDescriptor(vault_desc->first, vault_desc->second, vault)};
    if (spk_manager == nullptr) return;

    if (fuzzed_data_provider.ConsumeBool()) {
        auto vault_desc{CreateVaultDescriptor(fuzzed_data_provider)};
        if (!vault_desc.has_value()) {
            return;
        }
        std::string error;
        if (spk_manager->CanUpdateToVaultDescriptor(vault_desc->first, error)) {
            auto new_spk_manager{CreateDescriptor(vault_desc->first, vault_desc->second, vault)};
            if (new_spk_manager != nullptr) spk_manager = new_spk_manager;
        }
    }

    // S0212-C-03: also run against an encrypted, locked vault. Encryption is
    // after the descriptors are added, as a user would encrypt an existing vault.
    // The state is the one EncryptVault leaves, built without its timed key
    // derivation (CalibrateDeriveIterations, aimed at VAULT_KDF_TARGET) or its strong-random
    // master key and seed, so each input is cheap and replays byte for byte: the
    // master key, salt and new seed come from the fuzz input, and the passphrase key
    // takes one derivation round.
    const SecureString passphrase{"fuzz passphrase"};
    const bool locked{fuzzed_data_provider.ConsumeBool()};
    if (locked) {
        const auto master_bytes{ConsumeFixedLengthByteVector(fuzzed_data_provider, VAULT_CRYPTO_KEY_SIZE)};
        const CKeyingMaterial master_key{master_bytes.begin(), master_bytes.end()};
        CMasterKey master;
        master.vchSalt = ConsumeFixedLengthByteVector(fuzzed_data_provider, VAULT_CRYPTO_SALT_SIZE);
        master.nDeriveIterations = 1;
        CCrypter crypter;
        assert(crypter.SetKeyFromPassphrase(passphrase, master.vchSalt, master.nDeriveIterations));
        assert(crypter.Encrypt(master_key, master.vchCryptedKey));
        {
            LOCK(vault.cs_vault);
            VaultBatch batch{vault.GetDatabase()};
            vault.mapMasterKeys[++vault.nMasterKeyMaxID] = master;
            assert(batch.WriteMasterKey(vault.nMasterKeyMaxID, master));
            for (ScriptPubKeyMan* spkm : vault.GetAllScriptPubKeyMans()) {
                assert(spkm->Encrypt(master_key, &batch));
            }
        }
        // EncryptVault then unlocks with the passphrase, which checks the master key
        // against every manager, and sets up descriptors from a new seed.
        assert(vault.IsLocked());
        assert(vault.Unlock(passphrase));
        {
            LOCK(vault.cs_vault);
            const auto seed{ConsumeFixedLengthByteVector(fuzzed_data_provider, 32)};
            CExtKey seed_key;
            seed_key.SetSeed(MakeByteSpan(seed));
            VaultBatch batch{vault.GetDatabase()};
            vault.SetupDescriptorScriptPubKeyMans(batch, seed_key);
        }
        assert(vault.Lock());
        assert(vault.IsLocked());
    }

    bool good_data{true};
    LIMITED_WHILE(good_data && fuzzed_data_provider.ConsumeBool(), 20) {
        CallOneOf(
            fuzzed_data_provider,
            [&] {
                const CScript script{ConsumeScript(fuzzed_data_provider)};
                auto is_mine{spk_manager->IsMine(script)};
                if (is_mine == isminetype::ISMINE_SPENDABLE) {
                    assert(spk_manager->GetScriptPubKeys().count(script));
                }
            },
            [&] {
                auto spks{spk_manager->GetScriptPubKeys()};
                for (const CScript& spk : spks) {
                    assert(spk_manager->IsMine(spk) == ISMINE_SPENDABLE);
                    CTxDestination dest;
                    bool extract_dest{ExtractDestination(spk, dest)};
                    if (extract_dest) {
                        const std::string msg{fuzzed_data_provider.ConsumeRandomLengthString()};
                        PKHash pk_hash{std::get_if<PKHash>(&dest) && fuzzed_data_provider.ConsumeBool() ?
                                           *std::get_if<PKHash>(&dest) :
                                           PKHash{ConsumeUInt160(fuzzed_data_provider)}};
                        std::string str_sig;
                        const SigningResult signed_msg{spk_manager->SignMessage(msg, pk_hash, str_sig)};
                        // No private key is reachable while the vault is locked.
                        if (locked) assert(signed_msg != SigningResult::OK);
                        (void)spk_manager->GetMetadata(dest);
                    }
                }
            },
            [&] {
                auto spks{spk_manager->GetScriptPubKeys()};
                if (!spks.empty()) {
                    auto& spk{PickValue(fuzzed_data_provider, spks)};
                    VaultBatch batch{vault.GetDatabase()};
                    (void)spk_manager->MarkUnusedAddresses(batch, spk);
                }
            },
            [&] {
                LOCK(spk_manager->cs_desc_man);
                auto vault_desc{spk_manager->GetVaultDescriptor()};
                if (vault_desc.descriptor->IsSingleType()) {
                    auto output_type{vault_desc.descriptor->GetOutputType()};
                    if (output_type.has_value()) {
                        auto dest{spk_manager->GetNewDestination(*output_type)};
                        if (dest) {
                            assert(IsValidDestination(*dest));
                            assert(spk_manager->IsHDEnabled());
                        }
                    }
                }
            },
            [&] {
                CMutableTransaction tx_to;
                const std::optional<CMutableTransaction> opt_tx_to{ConsumeDeserializable<CMutableTransaction>(fuzzed_data_provider, TX_WITH_WITNESS)};
                if (!opt_tx_to) {
                    good_data = false;
                    return;
                }
                tx_to = *opt_tx_to;

                std::map<COutPoint, Coin> coins{ConsumeCoins(fuzzed_data_provider)};
                const int sighash{fuzzed_data_provider.ConsumeIntegral<int>()};
                std::map<int, bilingual_str> input_errors;
                (void)spk_manager->SignTransaction(tx_to, coins, sighash, input_errors);
            },
            [&] {
                std::optional<PartiallySignedQuicksilverTransaction> opt_psqt{ConsumeDeserializable<PartiallySignedQuicksilverTransaction>(fuzzed_data_provider)};
                if (!opt_psqt) {
                    good_data = false;
                    return;
                }
                auto psqt{*opt_psqt};
                const PrecomputedTransactionData txdata{PrecomputePSQTData(psqt)};
                const int sighash_type{fuzzed_data_provider.ConsumeIntegralInRange<int>(0, 150)};
                auto sign  = fuzzed_data_provider.ConsumeBool();
                auto bip32derivs = fuzzed_data_provider.ConsumeBool();
                auto finalize = fuzzed_data_provider.ConsumeBool();
                (void)spk_manager->FillPSQT(psqt, txdata, sighash_type, sign, bip32derivs, nullptr, finalize);
            }
        );
    }

    std::string descriptor;
    const bool priv{fuzzed_data_provider.ConsumeBool()};
    const bool described{spk_manager->GetDescriptorString(descriptor, priv)};
    // A locked vault cannot write out a private descriptor that holds keys.
    if (locked && priv && spk_manager->HavePrivateKeys()) assert(!described);
    (void)spk_manager->GetEndRange();
    (void)spk_manager->GetKeyPoolSize();
}

} // namespace
} // namespace vault
