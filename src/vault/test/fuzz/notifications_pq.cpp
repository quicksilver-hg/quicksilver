// Copyright (c) 2021-present The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Block notifications for two vaults on the post-quantum chain (F-726): the sandbox chain's default
// fork heights, so the vaults hold slh() descriptors and the blocks pay their witness v2 scripts
// (D8). Replaces vault_notifications, whose vaults held pkh/wpkh/tr descriptors on a chain without
// the fork. The vault checks no signature when it reads a block, so the blocks' transactions are
// unsigned; the vaults' keys are derived once, in init (PQVaultImage).

#include <addresstype.h>
#include <consensus/amount.h>
#include <interfaces/chain.h>
#include <kernel/chain.h>
#include <outputtype.h>
#include <policy/policy.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/descriptor.h>
#include <script/script.h>
#include <script/signingprovider.h>
#include <sync.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <test/fuzz/util/vault_pq.h>
#include <test/util/setup_common.h>
#include <tinyformat.h>
#include <uint256.h>
#include <util/check.h>
#include <util/result.h>
#include <util/time.h>
#include <util/translation.h>
#include <vault/coincontrol.h>
#include <vault/context.h>
#include <vault/receive.h>
#include <vault/spend.h>
#include <vault/test/util.h>
#include <vault/vault.h>
#include <vault/vaultutil.h>

#include <cstddef>
#include <cstdint>
#include <limits>
#include <numeric>
#include <set>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace vault {
namespace {
const TestingSetup* g_setup;
const PQVaultImage* g_image_a;
const PQVaultImage* g_image_b;

void initialize_setup()
{
    static const auto testing_setup = MakeNoLogFileContext<const TestingSetup>(ChainType::SANDBOX, {.extra_args = {"-txpownocycle"}});
    g_setup = testing_setup.get();
    static const PQVaultImage image_a{
        *g_setup->m_node.chain,
        "fuzzed_vault_a",
        "sqrv1wkfAGt6m8urozK3u8rQGJ72EqcN9rDXqwoNKuMbZBLKbk2gy9dhmzErD84KDNHrwCCAuaGSbvN6zrNDaMdDHrgCWAvwiiq6MLYENBN553A",
    };
    static const PQVaultImage image_b{
        *g_setup->m_node.chain,
        "fuzzed_vault_b",
        "sqrv1wkfAGt6m8urrBotaKQQjGJxsRom6W1fRRbcfrCLyFJ9ZpPFMKd7qyrZoPC8C9MNhipy6BckCkCikcBJpCsqtzu7bPipinLhsgiHppNejUM",
    };
    g_image_a = &image_a;
    g_image_b = &image_b;
}

FUZZ_TARGET(vault_notifications_pq, .init = initialize_setup)
{
    SeedRandomStateForTest(SeedRand::ZEROS);
    FuzzedDataProvider fuzzed_data_provider{buffer.data(), buffer.size()};
    SetMockTime(std::chrono::seconds{ConsumeTime(fuzzed_data_provider)});
    // The total amount, to be distributed to the vaults a and b in txs
    // without fee. Thus, the balance of the vaults should always equal the
    // total amount.
    const auto total_amount{ConsumeMoney(fuzzed_data_provider, /*max=*/MAX_MONEY / 100000)};
    PQFuzzedVault a{*g_setup->m_node.chain, "fuzzed_vault_a", *g_image_a};
    PQFuzzedVault b{*g_setup->m_node.chain, "fuzzed_vault_b", *g_image_b};

    // Keep track of all coins in this test.
    // Each tuple in the chain represents the coins and the block created with
    // those coins. Once the block is mined, the next tuple will have an empty
    // block and the freshly mined coins.
    using Coins = std::set<std::tuple<CAmount, COutPoint>>;
    std::vector<std::tuple<Coins, CBlock>> chain;
    {
        // Add the initial entry
        chain.emplace_back();
        auto& [coins, block]{chain.back()};
        coins.emplace(total_amount, COutPoint{Txid::FromUint256(uint256::ONE), 1});
    }
    LIMITED_WHILE(fuzzed_data_provider.ConsumeBool(), 20)
    {
        bool disconnected{false};
        CallOneOf(
            fuzzed_data_provider,
            [&] {
                auto& [coins_orig, block]{chain.back()};
                // Copy the coins for this block and consume all of them
                Coins coins = coins_orig;
                // A real block starts with its coinbase. The vault treats vtx[0] as the coinbase
                // when a block is disconnected, so the harness must put one there.
                if (block.vtx.empty()) {
                    CMutableTransaction coinbase;
                    coinbase.vin.emplace_back(COutPoint{});
                    coinbase.vout.emplace_back(0, CScript{} << OP_RETURN);
                    block.vtx.emplace_back(MakeTransactionRef(coinbase));
                }
                while (!coins.empty()) {
                    // Create a new tx
                    CMutableTransaction tx{};
                    // Add some coins as inputs to it
                    auto num_inputs{fuzzed_data_provider.ConsumeIntegralInRange<int>(1, coins.size())};
                    CAmount in{0};
                    while (num_inputs-- > 0) {
                        const auto& [coin_amt, coin_outpoint]{*coins.begin()};
                        in += coin_amt;
                        tx.vin.emplace_back(coin_outpoint);
                        coins.erase(coins.begin());
                    }
                    // Create some outputs spending all inputs, without fee
                    LIMITED_WHILE(in > 0 && fuzzed_data_provider.ConsumeBool(), 10)
                    {
                        const auto out_value{ConsumeMoney(fuzzed_data_provider, in)};
                        in -= out_value;
                        auto& vault{fuzzed_data_provider.ConsumeBool() ? a : b};
                        tx.vout.emplace_back(out_value, vault.GetScriptPubKey(fuzzed_data_provider));
                    }
                    // Spend the remaining input value, if any
                    auto& vault{fuzzed_data_provider.ConsumeBool() ? a : b};
                    tx.vout.emplace_back(in, vault.GetScriptPubKey(fuzzed_data_provider));
                    // Add tx to block
                    block.vtx.emplace_back(MakeTransactionRef(tx));
                    // Check that funding the tx doesn't crash the vault
                    a.FundTx(fuzzed_data_provider, tx);
                    b.FundTx(fuzzed_data_provider, tx);
                }
                // Mine block
                const uint256& hash = block.GetHash();
                interfaces::BlockInfo info{hash};
                info.prev_hash = &block.hashPrevBlock;
                info.height = chain.size();
                info.data = &block;
                // Ensure that no blocks are skipped by the vault by setting the chain's accumulated
                // time to the maximum value. This ensures that the vault's birth time is always
                // earlier than this maximum time.
                info.chain_time_max = std::numeric_limits<unsigned int>::max();
                a.vault->blockConnected(info);
                b.vault->blockConnected(info);
                // Store the coins for the next block
                Coins coins_new;
                for (const auto& tx : block.vtx) {
                    if (tx->IsCoinBase()) continue; // pays no vault
                    uint32_t i{0};
                    for (const auto& out : tx->vout) {
                        coins_new.emplace(out.nValue, COutPoint{tx->GetHash(), i++});
                    }
                }
                chain.emplace_back(coins_new, CBlock{});
            },
            [&] {
                if (chain.size() <= 1) return; // The first entry can't be removed
                auto& [coins, block]{chain[chain.size() - 2]};
                if (block.vtx.empty()) return; // Can only disconnect if the block was submitted first
                // Disconnect block
                const uint256& hash = block.GetHash();
                interfaces::BlockInfo info{hash};
                info.prev_hash = &block.hashPrevBlock;
                info.height = chain.size() - 1;
                info.data = &block;
                a.vault->blockDisconnected(info);
                b.vault->blockDisconnected(info);
                for (const auto& tx : block.vtx) {
                    for (auto* vault : {a.vault.get(), b.vault.get()}) {
                        LOCK(vault->cs_vault);
                        const auto it = vault->mapVault.find(tx->GetHash());
                        if (it != vault->mapVault.end()) assert(it->second.isInactive());
                    }
                }
                chain.pop_back();
                block.SetNull();
                disconnected = true;
            });
        const auto balance_a{GetBalance(*a.vault)};
        const auto balance_b{GetBalance(*b.vault)};
        // On every iteration, a disconnect included, the two vaults never show more than exists.
        // Revived transactions that spend the same coins count once: only the set from the most
        // recently disconnected block is pending (F-698).
        assert(balance_a.m_mine_trusted + balance_b.m_mine_trusted +
                   balance_a.m_mine_untrusted_pending + balance_b.m_mine_untrusted_pending <=
               total_amount);
        assert(balance_a.m_mine_immature == 0 && balance_b.m_mine_immature == 0);
        // Once a block has been mined since the last disconnect, every coin is confirmed: the total is
        // trusted and nothing is pending (S0212-B-02). Right after a disconnect the total can fall
        // short, not exceed: the harness has no relay pool, and the vault counts a disconnected
        // transaction as pending only when it spends the vault's own coins (receive.cpp GetBalance,
        // F-579), so value paid by the other vault waits for a block to confirm it again.
        if (!disconnected && chain.size() > 1) {
            assert(total_amount == balance_a.m_mine_trusted + balance_b.m_mine_trusted);
            assert(balance_a.m_mine_untrusted_pending == 0 && balance_b.m_mine_untrusted_pending == 0);
        }
    }
}
} // namespace
} // namespace vault
