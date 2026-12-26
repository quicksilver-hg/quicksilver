// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef QUICKSILVER_TEST_UTIL_PQ_CHAIN_H
#define QUICKSILVER_TEST_UTIL_PQ_CHAIN_H

// A sandbox chain with the PQ fork and the secp256k1 sunset at chosen heights, and helpers to prove,
// sign, build and check blocks on it (pq_chain_tests, spent_output_type_tests).

#include <arith_uint256.h>
#include <chainparams.h>
#include <consensus/validation.h>
#include <crypto/cuckatoo/cuckatoo.h>
#include <node/miner.h>
#include <pow.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <test/util/mining.h>
#include <test/util/pq.h>
#include <test/util/setup_common.h>
#include <txrelaypool.h>
#include <validation.h>

#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace pq_test {

struct PQChainSetup : public TestChain100Setup {
    PQChainSetup() : PQChainSetup{{"-testactivationheight=pqfork@103", "-testactivationheight=secpsunset@106"}} {}
    explicit PQChainSetup(std::vector<const char*> extra_args) : TestChain100Setup{ChainType::SANDBOX, {.extra_args = std::move(extra_args)}} {}

    int Height()
    {
        LOCK(cs_main);
        return m_node.chainman->ActiveChain().Height();
    }

    //! Attach a tx proof of work anchored at the tip, or anchor_depth blocks below it
    //! (as CreateValidRelayPoolTransaction does). With max_proof_hash, keep the first cycle whose
    //! proof hash is also at most that: more work than a proof that met it, at the same size.
    void ProveAtTip(CMutableTransaction& tx, int anchor_depth = 0, const std::optional<uint256>& max_proof_hash = std::nullopt)
    {
        LOCK(cs_main);
        const CBlockIndex* tip{Assert(Assert(m_node.chainman->ActiveChain().Tip())->GetAncestor(m_node.chainman->ActiveChain().Height() - anchor_depth))};
        tx.nAnchorHeight = static_cast<uint32_t>(tip->nHeight);
        const auto pre{CTransaction(tx).PowPreimage(tip->GetBlockHash())};
        // An 8 KB SLH-DSA spend owes more work than one cycle at the all-ones target, so keep
        // the first cycle whose proof hash meets this transaction's own target.
        arith_uint256 target{UintToArith256(GetTxPowTarget(m_node.chainman->GetConsensus(), tip, CTransaction(tx)))};
        if (max_proof_hash) target = std::min(target, UintToArith256(*max_proof_hash));
        cuckatoo::Cycle cycle{};
        uint32_t nonce{0};
        Assert(cuckatoo::CuckatooSolveBytes(pre.data(), pre.size(), m_node.chainman->GetConsensus().nTxEdgeBits, 0, 1u << 20, cycle, nonce,
                                            /*cpu_fallback=*/true, {}, {}, nullptr, nullptr,
                                            [&](const cuckatoo::Cycle& c, uint32_t) { return UintToArith256(cuckatoo::CuckatooProofHash(c)) <= target; }));
        tx.nCycle = cycle;
        tx.nPowNonce = nonce;
    }

    //! Prove (in place, so the txid is the one the pool sees) and submit.
    RelayPoolAcceptResult Submit(CMutableTransaction& tx, int anchor_depth = 0)
    {
        ProveAtTip(tx, anchor_depth);
        return SubmitProven(tx);
    }

    //! Submit as it is: a v2 spend is proved before it is signed (F-623), so proving it here would
    //! break its signature.
    RelayPoolAcceptResult SubmitProven(const CMutableTransaction& tx)
    {
        return WITH_LOCK(cs_main, return m_node.chainman->ProcessTransaction(MakeTransactionRef(tx)));
    }

    //! F-623: grind first, then sign input 0 (a v2 output of k). The proof is ground against a witness
    //! the signature's exact size (an SLH-DSA signature has a fixed size), and the signature, which
    //! commits to the finished tail, then takes its place, so the proof still meets its target.
    void ProveThenSignV2(CMutableTransaction& tx, const PQKey& k, const CTxOut& spent, int anchor_depth = 0, uint8_t hash_type = SIGHASH_DEFAULT)
    {
        tx.vin[0].scriptWitness.stack = {Bytes(SLHDSA_SIGNATURE_SIZE + (hash_type == SIGHASH_DEFAULT ? 0 : 1), 0)};
        ProveAtTip(tx, anchor_depth);
        tx.vin[0].scriptWitness.stack = {PQSign(k, PQSighash(tx, spent, hash_type), hash_type)};
    }

    bool InPool(const CMutableTransaction& tx)
    {
        LOCK(m_node.relaypool->cs);
        return m_node.relaypool->exists(GenTxid::Txid(tx.GetHash()));
    }

    //! The coinbase pays OP_RETURN: valid on both sides of the fork (D8).
    void MineEmpty() { CreateAndProcessBlock({}, CScript() << OP_RETURN); }

    //! A solved block on the tip carrying txns, its coinbase paying coinbase_spk. The assembler checks
    //! its own block, so it builds with an OP_RETURN coinbase that is replaced afterwards.
    CBlock BuildBlock(const std::vector<CMutableTransaction>& txns, const CScript& coinbase_spk)
    {
        CBlock block{CreateBlock({}, CScript() << OP_RETURN, m_node.chainman->ActiveChainstate())};
        CMutableTransaction coinbase{*block.vtx[0]};
        coinbase.vout[0].scriptPubKey = coinbase_spk;
        block.vtx[0] = MakeTransactionRef(std::move(coinbase));
        for (const auto& tx : txns) block.vtx.push_back(MakeTransactionRef(tx));
        node::RegenerateCommitments(block, *m_node.chainman);
        SolveBlockPoW(block, m_node.chainman->GetConsensus());
        return block;
    }

    //! TestBlockValidity on the tip: the reject reason, or "" when the block is valid.
    std::string BlockReject(const CBlock& block)
    {
        LOCK(cs_main);
        BlockValidationState state;
        TestBlockValidity(state, Params(), m_node.chainman->ActiveChainstate(), block, m_node.chainman->ActiveChain().Tip());
        return state.IsValid() ? "" : state.GetRejectReason();
    }

    bool Process(const CBlock& block)
    {
        return m_node.chainman->ProcessNewBlock(std::make_shared<const CBlock>(block), /*force_processing=*/true, /*min_pow_checked=*/true, nullptr);
    }
};

} // namespace pq_test

#endif // QUICKSILVER_TEST_UTIL_PQ_CHAIN_H
