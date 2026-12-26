// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef QUICKSILVER_TEST_FUZZ_UTIL_PQ_TXGRAPH_H
#define QUICKSILVER_TEST_FUZZ_UTIL_PQ_TXGRAPH_H

#include <chain.h>
#include <coins.h>
#include <consensus/amount.h>
#include <crypto/slhdsa/slhdsa.h>
#include <node/context.h>
#include <node/miner.h>
#include <consensus/consensus.h>
#include <consensus/validation.h>
#include <txrelaypool.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <sync.h>
#include <test/fuzz/util/txpow.h>
#include <test/util/mining.h>
#include <test/util/pq.h>
#include <util/check.h>
#include <validation.h>

#include <algorithm>
#include <map>
#include <memory>
#include <vector>

/**
 * A fixed set of witness v2 transactions for the post-quantum relay pool and supply fuzz targets
 * (F-726). From the post-quantum fork an output is witness v2 or OP_RETURN (D8), and a v2 spend
 * carries an SLH-DSA signature, which costs about 0.65 s to make. So every signature is made once,
 * when the target initialises: the coinbases pay one key's witness v2 script, and each transaction
 * is proved over a placeholder witness of the signature's size, then signed, since a
 * SIGHASH_DEFAULT signature commits the proof-of-work tail (F-623). An iteration only chooses which
 * of these transactions it submits or mines, and in what order.
 *
 * Every transaction is anchored at the tip the graph was built on, so it stays valid while the
 * chain is at most nMaxAnchorAge blocks above that tip. An iteration that mines blocks rolls them
 * back before it ends (PQTxGraph::RollBack).
 */
struct PQTxGraph {
    pq_test::PQKey key;
    CScript script;
    //! The tip the transactions are anchored at.
    const CBlockIndex* tip{nullptr};
    //! Coinbases the chain made, spendable at tip + 1 or not yet.
    std::vector<COutPoint> mature_coinbases;
    std::vector<COutPoint> immature_coinbases;
    //! Every signed transaction, parents before children.
    std::vector<CTransactionRef> txs;
    //! The confirmed coins the graph spends, and their values. Their sum is the value every state
    //! of chain and pool holds across the graph's outputs, as no transaction pays a fee.
    std::map<COutPoint, CAmount> funding;
    //! Every outpoint the graph spends or makes.
    std::vector<COutPoint> outpoints;

    //! Prove tx over placeholder witnesses of the signature's size, then sign each input.
    void ProveAndSign(CMutableTransaction& tx, const std::vector<CTxOut>& spent) const
    {
        for (auto& in : tx.vin) in.scriptWitness.stack = {std::vector<unsigned char>(slhdsa::SIGNATURE_SIZE)};
        ProveFuzzTxPow(tx, tip);
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{spent}, /*force=*/true);
        for (unsigned int i{0}; i < tx.vin.size(); ++i) {
            uint256 hash;
            Assert(SignatureHashPQ(hash, tx, i, SIGHASH_DEFAULT, txdata, MissingDataBehavior::FAIL));
            tx.vin[i].scriptWitness.stack = {pq_test::PQSign(key, hash, SIGHASH_DEFAULT)};
        }
    }

    //! Build a transaction spending `inputs` (with their spent outputs) into num_out outputs to the
    //! key's script, splitting the value exactly (feeless), and sign it.
    CTransactionRef Spend(const std::vector<std::pair<COutPoint, CTxOut>>& inputs, unsigned int num_out, uint32_t locktime = 0) const
    {
        CMutableTransaction tx;
        tx.nLockTime = locktime;
        std::vector<CTxOut> spent;
        CAmount in{0};
        for (const auto& [outpoint, txout] : inputs) {
            tx.vin.emplace_back(outpoint);
            spent.push_back(txout);
            in += txout.nValue;
        }
        for (unsigned int i{0}; i < num_out; ++i) {
            tx.vout.emplace_back(in / num_out + (i == 0 ? in % num_out : 0), script);
        }
        ProveAndSign(tx, spent);
        return MakeTransactionRef(tx);
    }

    static std::pair<COutPoint, CTxOut> Out(const CTransactionRef& tx, uint32_t n) { return {COutPoint{tx->GetHash(), n}, tx->vout.at(n)}; }

    /**
     * Mine COINBASE_MATURITY + 12 blocks paying the key, then sign the graph (20 signatures):
     * - a chain a1 -> a2 -> a3 -> a4, and a3x, a second spend of a2 that conflicts with a3;
     * - a fan-out f (one input, three outputs), its children g1..g3, and the fan-in h, which spends
     *   g1 and g2;
     * - d1 and d2, two spends of one confirmed coin;
     * - a parent p with two outputs, its child q spending both, and q2 spending p's second output
     *   and a confirmed coin (q and q2 conflict);
     * - two lone spends s1 and s2.
     */
    void Build(const node::NodeContext& node)
    {
        key = pq_test::MakePQKey(/*tweak=*/11);
        script = pq_test::V2Script(key);
        node::BlockAssembler::Options options;
        options.coinbase_output_script = script;
        for (int i{0}; i < COINBASE_MATURITY + 12; ++i) {
            const COutPoint coinbase{MineBlock(node, options)};
            Assert(!coinbase.IsNull());
            // The coinbase at height i + 1 can be spent at the next height, COINBASE_MATURITY + 13,
            // once COINBASE_MATURITY blocks have passed: i <= 12.
            if (i < 12) mature_coinbases.push_back(coinbase);
            if (i > 12) immature_coinbases.push_back(coinbase);
        }
        Chainstate& chainstate{node.chainman->ActiveChainstate()};
        std::vector<std::pair<COutPoint, CTxOut>> coins;
        {
            LOCK(::cs_main);
            tip = chainstate.m_chain.Tip();
            for (const auto& outpoint : mature_coinbases) coins.emplace_back(outpoint, chainstate.CoinsTip().AccessCoin(outpoint).out);
        }
        const auto add = [&](const CTransactionRef& tx) {
            txs.push_back(tx);
            for (const auto& in : tx->vin) {
                for (const auto& [outpoint, txout] : coins) {
                    if (in.prevout == outpoint) funding.emplace(outpoint, txout.nValue);
                }
            }
            return tx;
        };
        const auto a1{add(Spend({coins[0]}, 1))};
        const auto a2{add(Spend({Out(a1, 0)}, 1))};
        const auto a3{add(Spend({Out(a2, 0)}, 1))};
        const auto a4{add(Spend({Out(a3, 0)}, 1))};
        const auto a3x{add(Spend({Out(a2, 0)}, 2))};
        const auto f{add(Spend({coins[1]}, 3))};
        const auto g1{add(Spend({Out(f, 0)}, 1))};
        const auto g2{add(Spend({Out(f, 1)}, 1))};
        const auto g3{add(Spend({Out(f, 2)}, 1))};
        const auto h{add(Spend({Out(g1, 0), Out(g2, 0)}, 1))};
        const auto d1{add(Spend({coins[2]}, 1))};
        const auto d2{add(Spend({coins[2]}, 2))};
        const auto p{add(Spend({coins[3]}, 2))};
        const auto q{add(Spend({Out(p, 0), Out(p, 1)}, 1))};
        const auto q2{add(Spend({Out(p, 1), coins[4]}, 1))};
        add(Spend({coins[5]}, 1));
        add(Spend({coins[6]}, 2));
        for (const auto& tx : txs) {
            for (const auto& in : tx->vin) outpoints.push_back(in.prevout);
            for (uint32_t i{0}; i < tx->vout.size(); ++i) outpoints.emplace_back(tx->GetHash(), i);
        }
        std::sort(outpoints.begin(), outpoints.end());
        outpoints.erase(std::unique(outpoints.begin(), outpoints.end()), outpoints.end());
    }

    CAmount FundingTotal() const
    {
        CAmount total{0};
        for (const auto& [outpoint, value] : funding) total += value;
        return total;
    }

    //! Invalidate every block above the graph's tip, so the next iteration starts from it.
    void RollBack(Chainstate& chainstate) const
    {
        CBlockIndex* first{WITH_LOCK(::cs_main, return chainstate.m_chain.Height() > tip->nHeight ? chainstate.m_chain[tip->nHeight + 1] : nullptr)};
        if (first) {
            BlockValidationState state;
            Assert(chainstate.InvalidateBlock(state, first));
        }
        Assert(WITH_LOCK(::cs_main, return chainstate.m_chain.Tip()) == tip);
    }
};

/** A block template on chainstate's tip from relaypool (none: an empty one), whose coinbase
 * scriptSig carries `nonce`: a block an earlier iteration mined and rolled back stays invalid, so
 * each block an iteration mines must differ from all of those. */
inline std::shared_ptr<CBlock> PrepareUniqueBlock(Chainstate& chainstate, const CTxRelayPool* relaypool, const CScript& coinbase_script,
                                                 uint64_t nonce, size_t max_weight = MAX_BLOCK_WEIGHT)
{
    node::BlockAssembler::Options options;
    options.coinbase_output_script = coinbase_script;
    options.nBlockMaxWeight = max_weight;
    auto block{std::make_shared<CBlock>(node::BlockAssembler{chainstate, relaypool, options}.CreateNewBlock()->block)};
    CMutableTransaction coinbase{*block->vtx.at(0)};
    coinbase.vin.at(0).scriptSig << static_cast<int64_t>(nonce);
    block->vtx.at(0) = MakeTransactionRef(std::move(coinbase));
    return block;
}

#endif // QUICKSILVER_TEST_FUZZ_UTIL_PQ_TXGRAPH_H
