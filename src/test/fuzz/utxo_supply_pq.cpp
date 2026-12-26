// Copyright (c) 2020 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The supply on the post-quantum chain (F-726), the sandbox chain's default fork heights: from the
// fork an output is witness v2 or OP_RETURN (D8) and a spend carries an SLH-DSA signature. Replaces
// utxo_total_supply, whose blocks paid and spent bare OP_TRUE outputs. All signing is done once, in
// the shared init (PQTxGraph); an iteration builds blocks on the graph's tip from those
// transactions, from altered or unsigned ones, and from coinbases that claim more or less than the
// subsidy and the per-transaction mint, mines them, reorganises them away, and checks that the
// UTXO set holds exactly the supply the blocks were allowed to issue.

#include <chainparams.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <kernel/coinstats.h>
#include <node/miner.h>
#include <pow.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <test/fuzz/util/pq_txgraph.h>
#include <test/fuzz/util/relaypool.h>
#include <test/util/mining.h>
#include <test/util/setup_common.h>
#include <util/check.h>
#include <util/time.h>
#include <validation.h>
#include <validationinterface.h>

#include <utility>
#include <vector>

namespace {

const TestingSetup* g_setup;
const PQTxGraph* g_graph;
//! Makes every block an iteration mines unique (PrepareUniqueBlock).
uint64_t g_block_nonce{0};
//! How far above the graph's tip an iteration may mine: inside nMaxAnchorAge (20 on sandbox), so
//! the graph's transactions stay anchored.
constexpr int MAX_BLOCKS_ABOVE_GRAPH{10};

kernel::CCoinsStats UtxoStats()
{
    auto& chainman{*Assert(g_setup->m_node.chainman)};
    LOCK(chainman.GetMutex());
    chainman.ActiveChainstate().ForceFlushStateToDisk();
    return *Assert(kernel::ComputeUTXOStats(kernel::CoinStatsHashType::MUHASH, &chainman.ActiveChainstate().CoinsDB(), chainman.m_blockman, {}));
}

void initialize_utxo_supply_pq()
{
    static const auto testing_setup = MakeNoLogFileContext<const TestingSetup>(ChainType::SANDBOX, {.extra_args = {"-txpownocycle"}});
    g_setup = testing_setup.get();
    static PQTxGraph graph;
    graph.Build(g_setup->m_node);
    g_graph = &graph;
    // Blocks the iterations roll back return their transactions to no pool, and each block is
    // assembled empty.
    static_cast<DummyChainState&>(g_setup->m_node.chainman->ActiveChainstate()).SetRelayPool(nullptr);
    g_setup->m_node.validation_signals->SyncWithValidationInterfaceQueue();
    // The chain the graph was built on issued its subsidies and nothing else: its blocks were
    // mined empty, so they claim no per-transaction mint.
    CAmount issued{0};
    for (int height{1}; height <= graph.tip->nHeight; ++height) issued += GetBlockSubsidy(height, Params().GetConsensus());
    Assert(UtxoStats().total_amount == issued);
}

FUZZ_TARGET(utxo_supply_pq, .init = initialize_utxo_supply_pq)
{
    SeedRandomStateForTest(SeedRand::ZEROS);
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());
    const auto& node{g_setup->m_node};
    auto& chainman{*Assert(node.chainman)};
    Chainstate& chainstate{chainman.ActiveChainstate()};
    const Consensus::Params& consensus{Params().GetConsensus()};
    const auto Tip = [&] { return WITH_LOCK(chainman.GetMutex(), return chainman.ActiveChain().Tip()); };
    Assert(Tip() == g_graph->tip);
    SetMockTime(std::chrono::seconds{ConsumeTime(fuzzed_data_provider, g_graph->tip->GetMedianTimePast() + 1, /*max=*/4'000'000'000)});

    const kernel::CCoinsStats initial_stats{UtxoStats()};
    /** The utxo stats at the chain tip */
    kernel::CCoinsStats utxo_stats{initial_stats};
    /** The amount the chain may have issued: the UTXO set's total must equal it */
    CAmount circulation{*initial_stats.total_amount};
    /** For each block this iteration mined: the stats and circulation before it */
    std::vector<std::pair<kernel::CCoinsStats, CAmount>> before_block;

    /** The block this fuzzer is working on, on the tip */
    auto current_block{PrepareUniqueBlock(chainstate, nullptr, g_graph->script, ++g_block_nonce)};
    const auto NextBlock = [&] { current_block = PrepareUniqueBlock(chainstate, nullptr, g_graph->script, ++g_block_nonce); };
    const auto UpdateUtxoStats = [&] {
        utxo_stats = UtxoStats();
        // Check that miner can't print more money than they are allowed to
        Assert(utxo_stats.total_amount == circulation);
    };

    // Limit to avoid timeout, but enough to mine past every graph transaction and to reorganise.
    LIMITED_WHILE(fuzzed_data_provider.remaining_bytes(), 2'00)
    {
        CallOneOf(
            fuzzed_data_provider,
            [&] {
                // Append one of the graph's transactions to the current block
                current_block->vtx.push_back(PickValue(fuzzed_data_provider, g_graph->txs));
            },
            [&] {
                // Append a transaction the block may not hold: an unsigned spend forwarding a coin
                // (from the graph or a coinbase, mature or not), with no fee
                CMutableTransaction tx;
                const COutPoint outpoint{fuzzed_data_provider.ConsumeBool() ? PickValue(fuzzed_data_provider, g_graph->outpoints) :
                                         fuzzed_data_provider.ConsumeBool() ? PickValue(fuzzed_data_provider, g_graph->mature_coinbases) :
                                                                              PickValue(fuzzed_data_provider, g_graph->immature_coinbases)};
                tx.vin.emplace_back(outpoint);
                const auto coin{WITH_LOCK(chainman.GetMutex(), return chainstate.CoinsTip().GetCoin(outpoint))};
                tx.vout.emplace_back(coin ? coin->out.nValue : 0, g_graph->script);
                if (fuzzed_data_provider.ConsumeBool()) ProveFuzzTxPow(tx, Tip());
                current_block->vtx.push_back(MakeTransactionRef(tx));
            },
            [&] {
                // Repeat a transaction already in the block (CVE-2018-17144)
                if (current_block->vtx.size() < 2) return;
                current_block->vtx.push_back(PickValue(fuzzed_data_provider, current_block->vtx));
            },
            [&] {
                // Tamper with the coinbase's height: BIP34 refuses the block
                CMutableTransaction coinbase{*current_block->vtx.front()};
                coinbase.vin.at(0).scriptSig = CScript() << fuzzed_data_provider.ConsumeIntegralInRange<int64_t>(0, Tip()->nHeight) << OP_0;
                current_block->vtx.front() = MakeTransactionRef(coinbase);
            },
            [&] {
                // Append the current block to the active chain. The coinbase claims the subsidy and
                // the mint the block's proven transactions allow, or less, or one cinnabar more.
                if (Tip()->nHeight >= g_graph->tip->nHeight + MAX_BLOCKS_ABOVE_GRAPH) {
                    NextBlock();
                    return;
                }
                const int height{Tip()->nHeight + 1};
                const CAmount subsidy{GetBlockSubsidy(height, consensus)};
                const CAmount mint_allowance{GetBlockMintAllowance(*current_block, consensus, Tip())};
                Assert(mint_allowance != MINT_ALLOWANCE_INVALID);
                const CAmount claim_delta{fuzzed_data_provider.ConsumeBool() ? 0 :
                                          fuzzed_data_provider.ConsumeBool() ? 1 :
                                                                               -fuzzed_data_provider.ConsumeIntegralInRange<CAmount>(0, subsidy)};
                CMutableTransaction coinbase{*current_block->vtx.front()};
                coinbase.vout.at(0).nValue = subsidy + mint_allowance + claim_delta;
                current_block->vtx.front() = MakeTransactionRef(coinbase);
                node::RegenerateCommitments(*current_block, chainman);
                const auto prev_utxo_stats = utxo_stats;
                const bool was_valid = !MineBlock(node, current_block).IsNull();
                if (was_valid) {
                    // A valid block never claims more than its subsidy and mint
                    Assert(claim_delta <= 0);
                    before_block.emplace_back(prev_utxo_stats, circulation);
                    circulation += subsidy + mint_allowance + claim_delta;
                }

                UpdateUtxoStats();

                if (!was_valid) {
                    // utxo stats must not change
                    Assert(prev_utxo_stats.hash == utxo_stats.hash);
                }
                NextBlock();
            },
            [&] {
                // Reorganise the tip away: the UTXO set returns to what it was before the block
                if (before_block.empty()) return;
                CBlockIndex* tip{WITH_LOCK(chainman.GetMutex(), return chainman.ActiveChain().Tip())};
                BlockValidationState state;
                Assert(chainstate.InvalidateBlock(state, tip));
                const auto& [stats, amount]{before_block.back()};
                circulation = amount;
                UpdateUtxoStats();
                Assert(utxo_stats.hash == stats.hash);
                before_block.pop_back();
                NextBlock();
            });
    }

    // Roll the chain back to the graph's tip: the UTXO set is the one the iteration started from.
    g_graph->RollBack(chainstate);
    circulation = *initial_stats.total_amount;
    UpdateUtxoStats();
    Assert(utxo_stats.hash == initial_stats.hash);
    node.validation_signals->SyncWithValidationInterfaceQueue();
}
} // namespace
