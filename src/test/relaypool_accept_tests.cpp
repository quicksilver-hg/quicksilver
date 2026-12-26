// Copyright (c) 2021-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <arith_uint256.h>
#include <chainparams.h>
#include <consensus/validation.h>
#include <crypto/cuckatoo/cuckatoo.h>
#include <crypto/slhdsa/slhdsa.h>
#include <policy/policy.h>
#include <pow.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <test/util/pq.h>
#include <test/util/setup_common.h>
#include <test/util/txrelaypool.h>
#include <txrelaypool.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <map>
#include <string>
#include <vector>

struct RelayPoolAcceptTest : TestChain100Setup {
    explicit RelayPoolAcceptTest(TestOpts opts = {})
        : TestChain100Setup{ChainType::SANDBOX, std::move(opts)}
    {
        // Every spend carries a per-tx Cuckatoo proof. Opt into trivial-but-real per-tx PoW:
        // the cycle solve is skipped, but the per-tx target and anchor checks still apply
        // (see ProveTxPow). This matches the miner_tests / validation_block_tests fixtures.
        const_cast<Consensus::Params&>(Params().GetConsensus()).fTxPowNoCycle = true;
    }

    //! From the post-quantum fork (height 1 here) every output is a witness v2 SLH-DSA program or
    //! OP_RETURN (D8), so the tests' locking scripts are v2 scripts of keys registered here, which
    //! SignSpend looks up by the script an input spends. coinbasePQKey's script (the coinbases') is one.
    std::map<CScript, pq_test::PQKey> m_pq_keys{{pq_test::V2Script(coinbasePQKey), coinbasePQKey}};
    unsigned char m_next_pq_tweak{2};
    //! A witness v2 script of a fresh SLH-DSA key.
    CScript NewPQScript()
    {
        const pq_test::PQKey key{pq_test::MakePQKey(m_next_pq_tweak++)};
        CScript script{pq_test::V2Script(key)};
        m_pq_keys.emplace(script, key);
        return script;
    }

    //! An unsigned spend of `input_tx`:`vout` paying its full value to `out_spk`. The input carries a
    //! placeholder witness the size of the signature it will get: the work a transaction owes grows
    //! with its size, so the proof is ground before signing, over the final size.
    static CMutableTransaction BuildSpend(const CTransactionRef& input_tx, uint32_t vout, const CScript& out_spk)
    {
        CMutableTransaction mtx;
        mtx.vin.emplace_back(COutPoint(input_tx->GetHash(), vout));
        mtx.vin.back().scriptWitness.stack = {std::vector<unsigned char>(slhdsa::SIGNATURE_SIZE)};
        mtx.vout = {CTxOut{input_tx->vout[vout].nValue, out_spk}}; // in == out
        return mtx;
    }

    //! Sign the input of mtx (it spends a registered v2 script of `input_tx`) with SLH-DSA. The
    //! signature commits the PoW tail (F-623), so call this after the proof is set.
    void SignSpend(CMutableTransaction& mtx, const CTransactionRef& input_tx)
    {
        const CTxOut& spent{input_tx->vout.at(mtx.vin[0].prevout.n)};
        PrecomputedTransactionData txdata;
        txdata.Init(mtx, std::vector<CTxOut>{spent}, /*force=*/true);
        uint256 hash;
        BOOST_REQUIRE(SignatureHashPQ(hash, mtx, 0, SIGHASH_DEFAULT, txdata, MissingDataBehavior::FAIL));
        mtx.vin[0].scriptWitness.stack = {pq_test::PQSign(m_pq_keys.at(spent.scriptPubKey), hash, SIGHASH_DEFAULT)};
    }

    // Anchor `tx` to the active tip and grind a cheap Cuckatoo cycle whose proof hash is at
    // most the per-tx target shifted right by `strength_shift`. The proof tail is committed by
    // the witness v2 signature, so sign AFTER this (SignSpend).
    void ProveTxPow(CMutableTransaction& tx, unsigned int strength_shift) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        const CBlockIndex* tip{m_node.chainman->ActiveChain().Tip()};
        tx.nAnchorHeight = tip->nHeight;
        const arith_uint256 target{UintToArith256(GetTxPowTarget(Params().GetConsensus(), tip, CTransaction(tx))) >> strength_shift};
        for (uint32_t i = 0; i < tx.nCycle.size(); ++i) tx.nCycle[i] = i + 1;
        while (UintToArith256(cuckatoo::CuckatooProofHash(tx.nCycle)) > target) {
            tx.nCycle[0] += static_cast<uint32_t>(tx.nCycle.size());
        }
    }

    // A feeless (in == out) tx spending `input_tx`:`vout` to one output paying the full
    // input value to `out_spk`, with an anchored per-tx proof, signed with SLH-DSA.
    // strength_shift 0 gives a bare proof; 4 gives actual work >= 16x the per-tx target, so
    // the tx out-ranks a bare-proof conflict under replace-by-surplus-work.
    CTransactionRef MakeFeelessTx(const CTransactionRef& input_tx, uint32_t vout, const CScript& out_spk,
                                  unsigned int strength_shift) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        CMutableTransaction mtx{BuildSpend(input_tx, vout, out_spk)};
        ProveTxPow(mtx, strength_shift);
        SignSpend(mtx, input_tx);
        return MakeTransactionRef(mtx);
    }

    CTransactionRef MakeFeelessProvenTx(const CTransactionRef& input_tx, uint32_t vout,
                                        const CScript& out_spk) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        return MakeFeelessTx(input_tx, vout, out_spk, /*strength_shift=*/0);
    }

    CTransactionRef MakeFeelessHighSurplusTx(const CTransactionRef& input_tx, uint32_t vout,
                                             const CScript& out_spk) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        return MakeFeelessTx(input_tx, vout, out_spk, /*strength_shift=*/4);
    }

    // A feeless tx that FAILS its own per-tx PoW gate: a stale anchor (height 0, far outside
    // the recency window at a matured-chain tip) is rejected with "bad-txns-pow-anchor"
    // before the cycle is even examined.
    CTransactionRef MakeFeelessStaleAnchorTx(const CTransactionRef& input_tx, uint32_t vout,
                                             const CScript& out_spk) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        CMutableTransaction mtx{BuildSpend(input_tx, vout, out_spk)};
        mtx.nAnchorHeight = 0; // stale: outside the per-tx anchor recency window
        SignSpend(mtx, input_tx);
        return MakeTransactionRef(mtx);
    }
};

BOOST_FIXTURE_TEST_SUITE(relaypool_accept_tests, RelayPoolAcceptTest)

// F-137: a per-tx anchor miss is TIP-RELATIVE, and must not be punishable.
//
// CheckTxAnchor fails for three reasons, and not one of them means "these bytes are
// invalid forever": the anchor is ahead of OUR tip (we are behind and will catch up),
// the anchor has aged out of the recency window (it was valid until recently), or the
// anchor height resolves to a block on a branch we do not have. In all three the very
// same transaction is valid to a peer at a different height.
//
// Classifying that TX_CONSENSUS made MaybePunishNodeForTx discourage the relaying peer
// (see the TX_CONSENSUS arm in src/net_processing.cpp), so a node a few blocks behind
// the tip banned honest peers for relaying valid payments -- worst exactly when heights
// are most ragged, which is at launch. TX_PREMATURE_SPEND is the enum's own name for
// tip-relative validity and falls through that switch's no-punish arm.
//
// The consensus verdict is unchanged and lives where it belongs: ConnectBlock runs
// CheckTxAnchor against pindex->pprev and still rejects the BLOCK. Relay leniency here
// buys no leniency there.
BOOST_AUTO_TEST_CASE(stale_anchor_rejection_is_not_bannable)
{
    mineBlocks(3);
    LOCK(cs_main);

    const CScript spk{NewPQScript()};
    CTransactionRef tx_stale = MakeFeelessStaleAnchorTx(/*input_tx=*/m_coinbase_txns[0], /*vout=*/0, /*out_spk=*/spk);

    const RelayPoolAcceptResult result = m_node.chainman->ProcessTransaction(tx_stale);
    BOOST_REQUIRE(result.m_result_type == RelayPoolAcceptResult::ResultType::INVALID);
    BOOST_CHECK_EQUAL(result.m_state.GetRejectReason(), "bad-txns-pow-anchor");
    // The whole point of the flag: this must NOT be a result that MaybePunishNodeForTx
    // discourages a peer for.
    BOOST_CHECK_EQUAL(result.m_state.GetResult(), TxValidationResult::TX_PREMATURE_SPEND);
    BOOST_CHECK(!m_node.relaypool->exists(GenTxid::Txid(tx_stale->GetHash())));
}

BOOST_AUTO_TEST_CASE(replacement_by_surplus_work)
{
    // Replace-by-surplus-work: a conflict replaces the incumbent only by out-ranking it in
    // surplus per-tx work. A failed replacement is TX_RELAYPOOL_POLICY (F-739): it fails on
    // its own work, and nothing sent with it can change that, so it is an ordinary policy
    // rejection.
    mineBlocks(5);
    LOCK(::cs_main);
    CTxRelayPool& pool{*Assert(m_node.relaypool)};
    const size_t pool_size_start{WITH_LOCK(pool.cs, return pool.size())};

    const CScript spk_a{NewPQScript()};
    const CScript spk_b{NewPQScript()};
    const CScript spk_c{NewPQScript()};

    // A high-surplus incumbent is not replaced by a bare-proof conflict.
    CTransactionRef tx_incumbent{MakeFeelessHighSurplusTx(m_coinbase_txns[0], 0, spk_a)};
    BOOST_REQUIRE(m_node.chainman->ProcessTransaction(tx_incumbent).m_result_type == RelayPoolAcceptResult::ResultType::VALID);
    CTransactionRef tx_low{MakeFeelessProvenTx(m_coinbase_txns[0], 0, spk_c)};
    const RelayPoolAcceptResult res_low{m_node.chainman->ProcessTransaction(tx_low)};
    BOOST_CHECK(res_low.m_result_type == RelayPoolAcceptResult::ResultType::INVALID);
    BOOST_CHECK_EQUAL(res_low.m_state.GetResult(), TxValidationResult::TX_RELAYPOOL_POLICY);
    BOOST_CHECK_EQUAL(res_low.m_state.GetRejectReason(), "insufficient surplus work");
    BOOST_CHECK(pool.exists(GenTxid::Txid(tx_incumbent->GetHash())));
    BOOST_CHECK(!pool.exists(GenTxid::Txid(tx_low->GetHash())));

    // A bare-proof incumbent is replaced by a high-surplus conflict, one for one.
    CTransactionRef tx_bare{MakeFeelessProvenTx(m_coinbase_txns[1], 0, spk_a)};
    BOOST_REQUIRE(m_node.chainman->ProcessTransaction(tx_bare).m_result_type == RelayPoolAcceptResult::ResultType::VALID);
    CTransactionRef tx_rich{MakeFeelessHighSurplusTx(m_coinbase_txns[1], 0, spk_b)};
    const RelayPoolAcceptResult res_rich{m_node.chainman->ProcessTransaction(tx_rich)};
    BOOST_REQUIRE(res_rich.m_result_type == RelayPoolAcceptResult::ResultType::VALID);
    BOOST_REQUIRE_EQUAL(res_rich.m_replaced_transactions.size(), 1U);
    BOOST_CHECK(res_rich.m_replaced_transactions.front()->GetHash() == tx_bare->GetHash());
    BOOST_CHECK(!pool.exists(GenTxid::Txid(tx_bare->GetHash())));
    BOOST_CHECK(pool.exists(GenTxid::Txid(tx_rich->GetHash())));
    BOOST_CHECK_EQUAL(WITH_LOCK(pool.cs, return pool.size()), pool_size_start + 2);
}

BOOST_AUTO_TEST_CASE(replacement_at_full_chain_limit)
{
    // F-739: with the child carve-out gone, a full chain takes no further transaction. The
    // single-conflict allowance in PreChecks still lets the last transaction of a full chain
    // be replaced by more work: without it the replacement is counted as one descendant too
    // many, as if its conflict were not about to leave.
    mineBlocks(5);
    LOCK(::cs_main);
    CTxRelayPool& pool{*Assert(m_node.relaypool)};
    BOOST_REQUIRE_EQUAL(pool.m_opts.limits.ancestor_count, int64_t{DEFAULT_ANCESTOR_LIMIT});
    BOOST_REQUIRE_EQUAL(pool.m_opts.limits.descendant_count, int64_t{DEFAULT_DESCENDANT_LIMIT});

    const CScript chain_spk{NewPQScript()};

    // A chain of DEFAULT_DESCENDANT_LIMIT unconfirmed transactions off one coinbase.
    std::vector<CTransactionRef> chain;
    CTransactionRef parent{m_coinbase_txns[0]};
    for (unsigned int i = 0; i < DEFAULT_DESCENDANT_LIMIT; ++i) {
        CTransactionRef tx{MakeFeelessProvenTx(parent, 0, chain_spk)};
        const RelayPoolAcceptResult res{m_node.chainman->ProcessTransaction(tx)};
        BOOST_REQUIRE_MESSAGE(res.m_result_type == RelayPoolAcceptResult::ResultType::VALID,
                              "chain tx " << i << ": " << res.m_state.ToString());
        chain.push_back(tx);
        parent = tx;
    }
    const CTransactionRef& last{chain.back()};
    const CTransactionRef& before_last{chain[chain.size() - 2]};

    // The chain is full: one more child of the last transaction is refused.
    CTransactionRef tx_extra{MakeFeelessHighSurplusTx(last, 0, chain_spk)};
    const RelayPoolAcceptResult res_extra{m_node.chainman->ProcessTransaction(tx_extra)};
    BOOST_CHECK(res_extra.m_result_type == RelayPoolAcceptResult::ResultType::INVALID);
    BOOST_CHECK_EQUAL(res_extra.m_state.GetResult(), TxValidationResult::TX_RELAYPOOL_POLICY);
    BOOST_CHECK_EQUAL(res_extra.m_state.GetRejectReason(), "too-long-relaypool-chain");
    BOOST_CHECK(!pool.exists(GenTxid::Txid(tx_extra->GetHash())));

    // Replacing the last transaction by more work is accepted.
    const CScript other_spk{NewPQScript()};
    CTransactionRef tx_replacement{MakeFeelessHighSurplusTx(before_last, 0, other_spk)};
    const RelayPoolAcceptResult res_replacement{m_node.chainman->ProcessTransaction(tx_replacement)};
    BOOST_REQUIRE_MESSAGE(res_replacement.m_result_type == RelayPoolAcceptResult::ResultType::VALID,
                          res_replacement.m_state.ToString());
    BOOST_REQUIRE_EQUAL(res_replacement.m_replaced_transactions.size(), 1U);
    BOOST_CHECK(res_replacement.m_replaced_transactions.front()->GetHash() == last->GetHash());
    BOOST_CHECK(!pool.exists(GenTxid::Txid(last->GetHash())));
    BOOST_CHECK(pool.exists(GenTxid::Txid(tx_replacement->GetHash())));
    LOCK(pool.cs);
    const auto root{pool.GetIter(chain.front()->GetHash())};
    BOOST_REQUIRE(root.has_value());
    BOOST_CHECK_EQUAL((*root)->GetCountWithDescendants(), uint64_t{DEFAULT_DESCENDANT_LIMIT});
}

struct TinyRelayPoolSetup : RelayPoolAcceptTest {
    static constexpr int64_t TINY_POOL_BYTES{20'000};
    TinyRelayPoolSetup() : RelayPoolAcceptTest{{.relaypool_max_size_bytes = TINY_POOL_BYTES}} {}
};

BOOST_FIXTURE_TEST_CASE(full_pool_rejection_is_relaypool_policy, TinyRelayPoolSetup)
{
    // F-155: a tx that LimitRelayPoolSize trimmed straight away is a TX_RELAYPOOL_POLICY
    // "relaypool full" rejection.
    mineBlocks(20);
    LOCK(::cs_main);
    CTxRelayPool& pool{*Assert(m_node.relaypool)};
    BOOST_REQUIRE_EQUAL(pool.m_opts.max_size_bytes, TINY_POOL_BYTES);

    const CScript dest{NewPQScript()};

    std::vector<CTransactionRef> incumbents;
    CTransactionRef probe_input;
    for (const auto& coinbase : m_coinbase_txns) {
        CTransactionRef tx{MakeFeelessHighSurplusTx(/*input_tx=*/coinbase, /*vout=*/0,
                                                    /*out_spk=*/dest)};
        const RelayPoolAcceptResult res{m_node.chainman->ProcessTransaction(tx)};
        if (res.m_result_type == RelayPoolAcceptResult::ResultType::VALID) {
            incumbents.push_back(std::move(tx));
            continue;
        }
        const std::string reason{res.m_state.GetRejectReason()};
        if (reason == "bad-txns-premature-spend-of-coinbase") continue;
        BOOST_REQUIRE_EQUAL(reason, "relaypool full");
        probe_input = coinbase;
        break;
    }
    BOOST_REQUIRE_MESSAGE(probe_input, "tiny pool never filled; max_size_bytes plumbing did not take effect");
    BOOST_REQUIRE(!incumbents.empty());

    CTransactionRef probe{MakeFeelessProvenTx(/*input_tx=*/probe_input, /*vout=*/0,
                                             /*out_spk=*/dest)};
    const RelayPoolAcceptResult probe_res{m_node.chainman->ProcessTransaction(probe)};
    BOOST_CHECK_EQUAL(probe_res.m_state.GetResult(), TxValidationResult::TX_RELAYPOOL_POLICY);
    BOOST_CHECK_EQUAL(probe_res.m_state.GetRejectReason(), "relaypool full");
    BOOST_CHECK(!pool.exists(GenTxid::Txid(probe->GetHash())));
    BOOST_CHECK(pool.exists(GenTxid::Txid(incumbents.front()->GetHash())));
}

BOOST_AUTO_TEST_SUITE_END()
