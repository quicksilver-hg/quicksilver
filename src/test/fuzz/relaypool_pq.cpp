// Copyright (c) 2021-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The relay pool on the post-quantum chain (F-726): the sandbox chain's default fork heights, so every
// output is witness v2 or OP_RETURN (D8) and every spend carries an SLH-DSA signature. All signing is
// done once, in the shared init (PQTxGraph); an iteration fuzzes which of those transactions it
// submits and in what order, the relay pool's options, mock time, block assembly, mining, reorgs
// and removals. Replaces tx_pool and tx_pool_standard, which fuzzed anyone-can-spend coins that D8
// refuses.

#include <consensus/validation.h>
#include <node/context.h>
#include <node/miner.h>
#include <node/relaypool_args.h>
#include <policy/policy.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <test/fuzz/util/pq_txgraph.h>
#include <test/fuzz/util/relaypool.h>
#include <test/util/mining.h>
#include <test/util/setup_common.h>
#include <test/util/txrelaypool.h>
#include <txrelaypool.h>
#include <util/check.h>
#include <util/translation.h>
#include <validation.h>
#include <validationinterface.h>

#include <set>
#include <vector>

using node::NodeContext;
using util::ToString;

namespace {

const TestingSetup* g_setup;
const PQTxGraph* g_graph;
//! Makes every block an iteration mines unique (PrepareUniqueBlock).
uint64_t g_block_nonce{0};
//! How far above the graph's tip an iteration may mine: well inside nMaxAnchorAge (20 on sandbox),
//! so the graph's transactions stay anchored.
constexpr int MAX_BLOCKS_ABOVE_GRAPH{8};

void initialize_relaypool_pq()
{
    static const auto testing_setup = MakeNoLogFileContext<const TestingSetup>(ChainType::SANDBOX, {.extra_args = {"-txpownocycle"}});
    g_setup = testing_setup.get();
    static PQTxGraph graph;
    graph.Build(g_setup->m_node);
    g_graph = &graph;
    // Each iteration attaches its own relay pool; between iterations the chainstate has none, so
    // the blocks an iteration rolls back return their transactions to no pool.
    static_cast<DummyChainState&>(g_setup->m_node.chainman->ActiveChainstate()).SetRelayPool(nullptr);
    g_setup->m_node.validation_signals->SyncWithValidationInterfaceQueue();
}

struct TransactionsDelta final : public CValidationInterface {
    std::set<CTransactionRef>& m_removed;
    std::set<CTransactionRef>& m_added;

    explicit TransactionsDelta(std::set<CTransactionRef>& r, std::set<CTransactionRef>& a)
        : m_removed{r}, m_added{a} {}

    void TransactionAddedToRelayPool(const CTransactionRef& tx, uint64_t /* relaypool_sequence */) override
    {
        Assert(m_added.insert(tx).second);
    }

    void TransactionRemovedFromRelayPool(const CTransactionRef& tx, RelayPoolRemovalReason reason, uint64_t /* relaypool_sequence */) override
    {
        Assert(m_removed.insert(tx).second);
    }
};

//! Mock time after the tip's median time past. The ceiling leaves room above it: an iteration mines
//! blocks at the mock time, and the median of those must stay below the ceiling (tx_pool, which mined
//! no block, used the largest block time).
constexpr int64_t MAX_MOCK_TIME{4'000'000'000};

void MockTime(FuzzedDataProvider& fuzzed_data_provider, const Chainstate& chainstate)
{
    const auto time = ConsumeTime(fuzzed_data_provider,
                                  WITH_LOCK(::cs_main, return chainstate.m_chain.Tip()->GetMedianTimePast()) + 1,
                                  MAX_MOCK_TIME);
    SetMockTime(std::chrono::seconds{time});
}

//! The options tx_pool fuzzed, set through the arguments RelayPoolOptionsForTest reads.
void SetRelayPoolConstraints(ArgsManager& args, FuzzedDataProvider& fuzzed_data_provider)
{
    args.ForceSetArg("-limitancestorcount",
                     ToString(fuzzed_data_provider.ConsumeIntegralInRange<unsigned>(0, 50)));
    args.ForceSetArg("-limitancestorsize",
                     ToString(fuzzed_data_provider.ConsumeIntegralInRange<unsigned>(0, 202)));
    args.ForceSetArg("-limitdescendantcount",
                     ToString(fuzzed_data_provider.ConsumeIntegralInRange<unsigned>(0, 50)));
    args.ForceSetArg("-limitdescendantsize",
                     ToString(fuzzed_data_provider.ConsumeIntegralInRange<unsigned>(0, 202)));
    args.ForceSetArg("-maxrelaypool",
                     ToString(fuzzed_data_provider.ConsumeIntegralInRange<unsigned>(0, 200)));
    args.ForceSetArg("-relaypoolexpiry",
                     ToString(fuzzed_data_provider.ConsumeIntegralInRange<unsigned>(0, 999)));
}

std::unique_ptr<CTxRelayPool> MakeRelayPool(FuzzedDataProvider& fuzzed_data_provider, const NodeContext& node)
{
    // Take the default options for tests (the limits come from SetRelayPoolConstraints)...
    CTxRelayPool::Options relaypool_opts{RelayPoolOptionsForTest(node)};
    relaypool_opts.check_ratio = 1;
    relaypool_opts.require_standard = fuzzed_data_provider.ConsumeBool();

    // ...and construct a CTxRelayPool from it
    bilingual_str error;
    auto relaypool{std::make_unique<CTxRelayPool>(std::move(relaypool_opts), error)};
    // ... ignore the error since it might be beneficial to fuzz even when the
    // relaypool size is unreasonably small
    Assert(error.empty() || error.original.starts_with("-maxrelaypool must be at least "));
    return relaypool;
}

void CheckATMPInvariants(const RelayPoolAcceptResult& res, bool txid_in_relaypool, bool wtxid_in_relaypool)
{
    switch (res.m_result_type) {
    case RelayPoolAcceptResult::ResultType::VALID:
    {
        Assert(txid_in_relaypool);
        Assert(wtxid_in_relaypool);
        Assert(res.m_state.IsValid());
        Assert(!res.m_state.IsInvalid());
        Assert(res.m_vsize);
        break;
    }
    case RelayPoolAcceptResult::ResultType::INVALID:
    {
        // It may be already in the relaypool (txn-already-in-relaypool and similar).
        Assert(!res.m_state.IsValid());
        Assert(res.m_state.IsInvalid());

        Assert(!res.m_vsize);
        break;
    }
    }
}

/** The feeless supply invariant (tx_pool_standard's): no transaction pays a fee, so across the
 * graph's outpoints the coins that exist in the chain or the pool and that no pool transaction
 * spends always hold exactly the value the graph was funded with, whatever was submitted, mined,
 * reorganised or removed. */
void CheckGraphSupply(Chainstate& chainstate, const CTxRelayPool& tx_pool)
{
    LOCK2(::cs_main, tx_pool.cs);
    CCoinsViewRelayPool view{&chainstate.CoinsTip(), tx_pool};
    CAmount total{0};
    for (const auto& outpoint : g_graph->outpoints) {
        if (tx_pool.isSpent(outpoint)) continue;
        if (const auto coin{view.GetCoin(outpoint)}) total += coin->out.nValue;
    }
    Assert(total == g_graph->FundingTotal());
}

/** A transaction to submit: mostly one of the graph's, else one that must be refused: a graph
 * transaction altered after it was signed, or one the fuzzer builds (unsigned, unproven). */
CTransactionRef PickTx(FuzzedDataProvider& fuzzed_data_provider)
{
    const auto& graph_tx{PickValue(fuzzed_data_provider, g_graph->txs)};
    switch (fuzzed_data_provider.ConsumeIntegralInRange<int>(0, 7)) {
    case 0: {
        // Drop the signature.
        CMutableTransaction tx{*graph_tx};
        tx.vin.at(0).scriptWitness.SetNull();
        return MakeTransactionRef(tx);
    }
    case 1: {
        // Move value between outputs, or out of the transaction: both break the signature.
        CMutableTransaction tx{*graph_tx};
        tx.vout.at(0).nValue -= 1;
        if (fuzzed_data_provider.ConsumeBool()) tx.vout.emplace_back(1, g_graph->script);
        return MakeTransactionRef(tx);
    }
    case 2: {
        // Another transaction's signature.
        CMutableTransaction tx{*graph_tx};
        tx.vin.at(0).scriptWitness = PickValue(fuzzed_data_provider, g_graph->txs)->vin.at(0).scriptWitness;
        return MakeTransactionRef(tx);
    }
    case 3: {
        std::vector<Txid> txids;
        for (const auto& outpoint : g_graph->outpoints) txids.push_back(outpoint.hash);
        for (const auto& outpoint : g_graph->immature_coinbases) txids.push_back(outpoint.hash);
        txids.push_back(Txid::FromUint256(ConsumeUInt256(fuzzed_data_provider)));
        return MakeTransactionRef(ConsumeTransaction(fuzzed_data_provider, txids));
    }
    default:
        return graph_tx;
    }
}

/** Mine a block assembled from the pool, at most MAX_BLOCKS_ABOVE_GRAPH above the graph's tip. A
 * template is a valid block: mining it must extend the chain. */
void MinePoolBlock(FuzzedDataProvider& fuzzed_data_provider, Chainstate& chainstate, CTxRelayPool& tx_pool)
{
    const auto& node = g_setup->m_node;
    auto block{PrepareUniqueBlock(chainstate, &tx_pool, g_graph->script, ++g_block_nonce,
                                  fuzzed_data_provider.ConsumeIntegralInRange<size_t>(4'000, MAX_BLOCK_WEIGHT))};
    Assert(block->vtx.size() >= 1);
    if (WITH_LOCK(::cs_main, return chainstate.m_chain.Height()) >= g_graph->tip->nHeight + MAX_BLOCKS_ABOVE_GRAPH) return;
    node::RegenerateCommitments(*block, *node.chainman);
    Assert(!MineBlock(node, block).IsNull());
    // A mined transaction leaves the pool.
    for (const auto& tx : block->vtx) Assert(!tx_pool.exists(GenTxid::Txid(tx->GetHash())));
}

//! Disconnect the tip, if it is above the graph's: its transactions return to the pool.
void ReorgTip(Chainstate& chainstate)
{
    CBlockIndex* tip{WITH_LOCK(::cs_main, return chainstate.m_chain.Tip())};
    if (tip->nHeight <= g_graph->tip->nHeight) return;
    BlockValidationState state;
    Assert(chainstate.InvalidateBlock(state, tip));
    Assert(WITH_LOCK(::cs_main, return chainstate.m_chain.Tip()) == tip->pprev);
}

void RemoveOne(FuzzedDataProvider& fuzzed_data_provider, CTxRelayPool& tx_pool)
{
    const auto info_all = tx_pool.infoAll();
    if (info_all.empty()) return;
    const auto& tx_to_remove = *PickValue(fuzzed_data_provider, info_all).tx;
    WITH_LOCK(tx_pool.cs, tx_pool.removeRecursive(tx_to_remove, RelayPoolRemovalReason::BLOCK /* dummy */));
    assert(tx_pool.size() < info_all.size());
}

void CheckPool(Chainstate& chainstate, CTxRelayPool& tx_pool)
{
    WITH_LOCK(::cs_main, tx_pool.check(chainstate.CoinsTip(), chainstate.m_chain.Height() + 1));
    CheckGraphSupply(chainstate, tx_pool);
}

/** tx_pool's Finish: check the pool, assemble a template, remove a transaction; then roll the chain
 * back to the graph's tip, with the pool still attached, and detach it. */
void Finish(FuzzedDataProvider& fuzzed_data_provider, CTxRelayPool& tx_pool, Chainstate& chainstate)
{
    CheckPool(chainstate, tx_pool);
    {
        node::BlockAssembler::Options options;
        options.nBlockMaxWeight = fuzzed_data_provider.ConsumeIntegralInRange(0U, MAX_BLOCK_WEIGHT);
        options.coinbase_output_script = g_graph->script;
        auto assembler = node::BlockAssembler{chainstate, &tx_pool, options};
        auto block_template = assembler.CreateNewBlock();
        Assert(block_template->block.vtx.size() >= 1);
    }
    RemoveOne(fuzzed_data_provider, tx_pool);
    CheckPool(chainstate, tx_pool);
    g_graph->RollBack(chainstate);
    CheckPool(chainstate, tx_pool);
    static_cast<DummyChainState&>(chainstate).SetRelayPool(nullptr);
    g_setup->m_node.validation_signals->SyncWithValidationInterfaceQueue();
}

//! tx_pool and tx_pool_standard: one transaction at a time, through ATMP.
void SubmitOne(FuzzedDataProvider& fuzzed_data_provider, Chainstate& chainstate, CTxRelayPool& tx_pool)
{
    const auto& node = g_setup->m_node;
    const CTransactionRef tx{PickTx(fuzzed_data_provider)};
    std::set<Txid> in_pool_before;
    for (const auto& info : tx_pool.infoAll()) in_pool_before.insert(info.tx->GetHash());

    // Remember all removed and added transactions
    std::set<CTransactionRef> removed;
    std::set<CTransactionRef> added;
    auto txr = std::make_shared<TransactionsDelta>(removed, added);
    node.validation_signals->RegisterSharedValidationInterface(txr);
    const bool bypass_limits = fuzzed_data_provider.ConsumeBool();

    const auto res = WITH_LOCK(::cs_main, return AcceptToMemoryPool(chainstate, tx, GetTime<std::chrono::seconds>().count(), bypass_limits, /*test_accept=*/false));
    const bool accepted = res.m_result_type == RelayPoolAcceptResult::ResultType::VALID;
    node.validation_signals->SyncWithValidationInterfaceQueue();
    node.validation_signals->UnregisterSharedValidationInterface(txr);

    bool txid_in_relaypool = tx_pool.exists(GenTxid::Txid(tx->GetHash()));
    bool wtxid_in_relaypool = tx_pool.exists(GenTxid::Wtxid(tx->GetWitnessHash()));
    CheckATMPInvariants(res, txid_in_relaypool, wtxid_in_relaypool);

    Assert(accepted != added.empty());
    if (accepted) {
        Assert(added.size() == 1);
        Assert(tx == *added.begin());
    } else {
        // Do not consider rejected transaction removed
        removed.erase(tx);
    }
    // Only a transaction that was in the pool can leave it (evicted by the size limit).
    for (const auto& removed_tx : removed) Assert(in_pool_before.contains(removed_tx->GetHash()));
}

void RunIteration(FuzzedDataProvider& fuzzed_data_provider)
{
    const auto& node = g_setup->m_node;
    auto& chainstate{static_cast<DummyChainState&>(node.chainman->ActiveChainstate())};
    Assert(WITH_LOCK(::cs_main, return chainstate.m_chain.Tip()) == g_graph->tip);

    MockTime(fuzzed_data_provider, chainstate);
    SetRelayPoolConstraints(*node.args, fuzzed_data_provider);
    auto tx_pool_{MakeRelayPool(fuzzed_data_provider, node)};
    CTxRelayPool& tx_pool = *tx_pool_;
    chainstate.SetRelayPool(&tx_pool);

    LIMITED_WHILE(fuzzed_data_provider.ConsumeBool(), 300)
    {
        CallOneOf(
            fuzzed_data_provider,
            [&] { SubmitOne(fuzzed_data_provider, chainstate, tx_pool); },
            [&] { SubmitOne(fuzzed_data_provider, chainstate, tx_pool); },
            [&] { MockTime(fuzzed_data_provider, chainstate); },
            [&] { MinePoolBlock(fuzzed_data_provider, chainstate, tx_pool); },
            [&] { ReorgTip(chainstate); },
            [&] { RemoveOne(fuzzed_data_provider, tx_pool); });
        CheckPool(chainstate, tx_pool);
    }
    Finish(fuzzed_data_provider, tx_pool, chainstate);
}

FUZZ_TARGET(relaypool_pq_tx, .init = initialize_relaypool_pq)
{
    SeedRandomStateForTest(SeedRand::ZEROS);
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());
    RunIteration(fuzzed_data_provider);
}
} // namespace
