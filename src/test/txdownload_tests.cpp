// Copyright (c) 2011-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/slhdsa/slhdsa.h>
#include <chainparams.h>
#include <consensus/validation.h>
#include <net_processing.h>
#include <node/txdownloadman_impl.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <test/util/pq.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <validation.h>

#include <algorithm>
#include <array>
#include <map>
#include <vector>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(txdownload_tests, TestingSetup)

struct TxDownloadTestSetup : TestChain100Setup {
    TxDownloadTestSetup()
    {
        const_cast<Consensus::Params&>(Params().GetConsensus()).fTxPowNoCycle = true;
    }

    void ProveTxPowAtTip(CMutableTransaction& tx)
    {
        LOCK(::cs_main);
        ProveTxPowForTest(tx, *Assert(m_node.chainman->ActiveChain().Tip()), Params().GetConsensus());
    }

    //! F-726: a transaction spending `inputs` (each a coinbasePQKey witness v2 output, with the coin it
    //! spends) to `outputs`, its PoW proved at the tip over a placeholder witness of the signature's size
    //! (the work owed depends on the size). With `sign`, each input is then signed with SLH-DSA, since the
    //! signature commits the PoW tail (F-623). Without it the placeholder stays: for a transaction the
    //! test only hands to the download manager, which never checks its scripts.
    CTransactionRef MakeSpend(const std::vector<std::pair<COutPoint, CTxOut>>& inputs, const std::vector<CTxOut>& outputs, bool sign)
    {
        CMutableTransaction mtx;
        std::map<COutPoint, Coin> coins;
        for (const auto& [outpoint, spent] : inputs) {
            mtx.vin.emplace_back(outpoint);
            mtx.vin.back().scriptWitness.stack = {std::vector<unsigned char>(slhdsa::SIGNATURE_SIZE)};
            coins.emplace(outpoint, Coin{spent, /*nHeightIn=*/1, /*fCoinBaseIn=*/false});
        }
        mtx.vout = outputs;
        ProveTxPowAtTip(mtx);
        if (sign) Assert(SignPQInputs(mtx, coins).size() == mtx.vin.size());
        return MakeTransactionRef(mtx);
    }
};

struct Behaviors {
    bool m_txid_in_rejects;
    bool m_wtxid_in_rejects;
    bool m_keep_for_compact;
    bool m_ignore_inv_txid;
    bool m_ignore_inv_wtxid;

    // Constructor. We are passing and casting ints because they are more readable in a table (see expected_behaviors).
    Behaviors(bool txid_rejects, bool wtxid_rejects, bool keep, bool txid_inv, bool wtxid_inv) :
        m_txid_in_rejects(txid_rejects),
        m_wtxid_in_rejects(wtxid_rejects),
        m_keep_for_compact(keep),
        m_ignore_inv_txid(txid_inv),
        m_ignore_inv_wtxid(wtxid_inv)
    {}

    void CheckEqual(const Behaviors& other, bool segwit)
    {
        BOOST_CHECK_EQUAL(other.m_wtxid_in_rejects,       m_wtxid_in_rejects);
        BOOST_CHECK_EQUAL(other.m_keep_for_compact,       m_keep_for_compact);
        BOOST_CHECK_EQUAL(other.m_ignore_inv_wtxid,       m_ignore_inv_wtxid);

        // false negatives for nonsegwit transactions, since txid == wtxid.
        if (segwit) {
            BOOST_CHECK_EQUAL(other.m_txid_in_rejects,        m_txid_in_rejects);
            BOOST_CHECK_EQUAL(other.m_ignore_inv_txid,        m_ignore_inv_txid);
        }
    }
};

// Map from failure reason to expected behavior for a segwit tx that fails
// Txid and Wtxid are assumed to be different here. For a nonsegwit transaction, use the wtxid results.
static std::map<TxValidationResult, Behaviors> expected_behaviors{
    {TxValidationResult::TX_CONSENSUS,               {/*txid_rejects*/0,/*wtxid_rejects*/1,/*keep*/1,/*txid_inv*/0,/*wtxid_inv*/1}},
    {TxValidationResult::TX_INPUTS_NOT_STANDARD,     {                1,                 1,        1,            1,             1}},
    {TxValidationResult::TX_NOT_STANDARD,            {                0,                 1,        1,            0,             1}},
    {TxValidationResult::TX_MISSING_INPUTS,          {                0,                 0,        1,            0,             1}},
    {TxValidationResult::TX_PREMATURE_SPEND,         {                0,                 1,        1,            0,             1}},
    {TxValidationResult::TX_WITNESS_MUTATED,         {                0,                 1,        1,            0,             1}},
    {TxValidationResult::TX_WITNESS_STRIPPED,        {                0,                 0,        0,            0,             0}},
    {TxValidationResult::TX_CONFLICT,                {                0,                 1,        1,            0,             1}},
    {TxValidationResult::TX_RELAYPOOL_POLICY,        {                0,                 1,        1,            0,             1}},
    {TxValidationResult::TX_NO_RELAYPOOL,            {                0,                 1,        1,            0,             1}},
};

static bool CheckOrphanBehavior(node::TxDownloadManagerImpl& txdownload_impl, const CTransactionRef& tx, const node::RejectedTxTodo& ret, std::string& err_msg,
                                bool expect_orphan, bool expect_keep, std::vector<Txid> expected_parents)
{
    if (expect_orphan != txdownload_impl.m_orphanage.HaveTx(tx->GetWitnessHash())) {
        err_msg = strprintf("unexpectedly %s tx in orphanage", expect_orphan ? "did not find" : "found");
        return false;
    }
    if (expect_keep != ret.m_should_add_extra_compact_tx) {
        err_msg = strprintf("unexpectedly returned %s add to vExtraTxnForCompact", expect_keep ? "should not" : "should");
        return false;
    }
    if (expected_parents.size() != ret.m_unique_parents.size()) {
        err_msg = strprintf("expected %u unique_parents, got %u", expected_parents.size(), ret.m_unique_parents.size());
        return false;
    }
    // The identities matter, not just the count: the caller hands them to AddKnownTx.
    std::vector<Txid> got{ret.m_unique_parents};
    std::sort(expected_parents.begin(), expected_parents.end());
    std::sort(got.begin(), got.end());
    if (expected_parents != got) {
        err_msg = "unique_parents holds the expected count but not the expected txids";
        return false;
    }
    return true;
}

static CTransactionRef CreatePlaceholderTx(bool segwit)
{
    // Each tx returned from here spends the previous one.
    static Txid prevout_hash{};

    CMutableTransaction mtx;
    mtx.vin.emplace_back(prevout_hash, 0);
    // This makes txid != wtxid
    if (segwit) mtx.vin[0].scriptWitness.stack.push_back({1});
    mtx.vout.emplace_back(COIN / 100, CScript());
    auto ptx = MakeTransactionRef(mtx);
    prevout_hash = ptx->GetHash();
    return ptx;
}

BOOST_FIXTURE_TEST_CASE(tx_rejection_types, TxDownloadTestSetup)
{
    CTxRelayPool& pool = *Assert(m_node.relaypool);
    FastRandomContext det_rand{true};
    node::TxDownloadOptions DEFAULT_OPTS{pool, det_rand, DEFAULT_MAX_ORPHAN_TRANSACTIONS, true};

    // A new TxDownloadManagerImpl is created for each tx so we can just reuse the same one.
    TxValidationState state;
    NodeId nodeid{0};
    std::chrono::microseconds now{GetTime<std::chrono::seconds>().count()};
    node::TxDownloadConnectionInfo connection_info{/*m_preferred=*/false, /*m_relay_permissions=*/false, /*m_wtxid_relay=*/true};

    for (const auto segwit_parent : {true, false}) {
        for (const auto segwit_child : {true, false}) {
            const auto ptx_parent = CreatePlaceholderTx(segwit_parent);
            const auto ptx_child = CreatePlaceholderTx(segwit_child);
            const auto& parent_txid = ptx_parent->GetHash().ToUint256();
            const auto& parent_wtxid = ptx_parent->GetWitnessHash().ToUint256();
            const auto& child_txid = ptx_child->GetHash().ToUint256();
            const auto& child_wtxid = ptx_child->GetWitnessHash().ToUint256();

            for (const auto& [result, expected_behavior] : expected_behaviors) {
                node::TxDownloadManagerImpl txdownload_impl{DEFAULT_OPTS};
                txdownload_impl.ConnectedPeer(nodeid, connection_info);
                // Parent failure
                state.Invalid(result, "");
                const auto& [keep, unique_txids] = txdownload_impl.RelayPoolRejectedTx(ptx_parent, state, nodeid, /*first_time_failure=*/true);

                // No distinction between txid and wtxid caching for nonsegwit transactions, so only test these specific
                // behaviors for segwit transactions.
                Behaviors actual_behavior{
                    /*txid_rejects=*/txdownload_impl.RecentRejectsFilter().contains(parent_txid),
                    /*wtxid_rejects=*/txdownload_impl.RecentRejectsFilter().contains(parent_wtxid),
                    /*keep=*/keep,
                    /*txid_inv=*/txdownload_impl.AddTxAnnouncement(nodeid, GenTxid::Txid(ptx_parent->GetHash()), now),
                    /*wtxid_inv=*/txdownload_impl.AddTxAnnouncement(nodeid, GenTxid::Wtxid(ptx_parent->GetWitnessHash()), now),
                };
                BOOST_TEST_MESSAGE("Testing behavior for " << result << (segwit_parent ? " segwit " : " nonsegwit"));
                actual_behavior.CheckEqual(expected_behavior, /*segwit=*/segwit_parent);

                // Later, a child of this transaction fails for missing inputs
                state.Invalid(TxValidationResult::TX_MISSING_INPUTS, "");
                txdownload_impl.RelayPoolRejectedTx(ptx_child, state, nodeid, /*first_time_failure=*/true);

                // If parent (by txid) was rejected, child is too.
                const bool parent_txid_rejected{segwit_parent ? expected_behavior.m_txid_in_rejects : expected_behavior.m_wtxid_in_rejects};
                BOOST_CHECK_EQUAL(parent_txid_rejected, txdownload_impl.RecentRejectsFilter().contains(child_txid));
                BOOST_CHECK_EQUAL(parent_txid_rejected, txdownload_impl.RecentRejectsFilter().contains(child_wtxid));

                // Unless rejected, the child should be in orphanage.
                BOOST_CHECK_EQUAL(!parent_txid_rejected, txdownload_impl.m_orphanage.HaveTx(ptx_child->GetWitnessHash()));
            }
        }
    }
}

BOOST_FIXTURE_TEST_CASE(handle_missing_inputs, TxDownloadTestSetup)
{
    CTxRelayPool& pool = *Assert(m_node.relaypool);
    FastRandomContext det_rand{true};
    node::TxDownloadOptions DEFAULT_OPTS{pool, det_rand, DEFAULT_MAX_ORPHAN_TRANSACTIONS, true};
    NodeId nodeid{1};
    node::TxDownloadConnectionInfo DEFAULT_CONN{/*m_preferred=*/false, /*m_relay_permissions=*/false, /*m_wtxid_relay=*/true};

    // We need mature coinbases
    mineBlocks(20);

    // Transactions with missing inputs are treated differently depending on how much we know about
    // their parents.
    // From the post-quantum fork every output is witness v2 (D8): pay coinbasePQKey's script.
    const CScript destination{pq_test::V2Script(coinbasePQKey)};

    TxValidationState state_orphan;
    state_orphan.Invalid(TxValidationResult::TX_MISSING_INPUTS, "");

    // Transactions are not all submitted to relaypool. Conserve the number of m_coinbase_txns we
    // consume, and only increment this index number when we would conflict with an existing
    // relaypool transaction.
    size_t coinbase_idx{0};

    for (int decisions = 0; decisions < (1 << 3); ++decisions) {
        // Each bit of decisions tells us whether the parent is in a particular cache.
        // It is possible for a transaction to be in multiple caches.
        const bool parent_recent_rej(decisions & 1);
        const bool parent_recent_conf((decisions >> 1) & 1);
        const bool parent_in_relaypool((decisions >> 2) & 1);

        // Only a parent that goes into the relaypool is validated, so only it is signed.
        const auto& coinbase_tx{m_coinbase_txns[coinbase_idx]};
        auto single_parent = MakeSpend({{COutPoint{coinbase_tx->GetHash(), 0}, coinbase_tx->vout[0]}},
                                       {CTxOut{coinbase_tx->vout[0].nValue, destination}}, /*sign=*/parent_in_relaypool);

        auto orphan = MakeSpend({{COutPoint{single_parent->GetHash(), 0}, single_parent->vout[0]}},
                                {CTxOut{single_parent->vout[0].nValue, destination}}, /*sign=*/false);

        node::TxDownloadManagerImpl txdownload_impl{DEFAULT_OPTS};
        txdownload_impl.ConnectedPeer(nodeid, DEFAULT_CONN);

        if (parent_recent_rej) txdownload_impl.RecentRejectsFilter().insert(single_parent->GetHash().ToUint256());
        if (parent_recent_conf) txdownload_impl.RecentConfirmedTransactionsFilter().insert(single_parent->GetHash().ToUint256());
        if (parent_in_relaypool) {
            const auto relaypool_result = WITH_LOCK(::cs_main, return m_node.chainman->ProcessTransaction(single_parent));
            BOOST_CHECK(relaypool_result.m_result_type == RelayPoolAcceptResult::ResultType::VALID);
            coinbase_idx += 1;
            assert(coinbase_idx < m_coinbase_txns.size());
        }

        // Whether or not the transaction is added as an orphan depends solely on whether or not
        // its parent is in RecentRejectsFilter.
        const bool expect_keep_orphan = !parent_recent_rej;
        std::vector<Txid> expected_parents;
        if (!(parent_recent_rej || parent_recent_conf || parent_in_relaypool)) expected_parents.push_back(single_parent->GetHash());
        // If we don't expect to keep the orphan then expected_parents is empty.
        // !expect_keep_orphan => expected_parents.empty()
        BOOST_CHECK(expect_keep_orphan || expected_parents.empty());
        const auto ret = txdownload_impl.RelayPoolRejectedTx(orphan, state_orphan, nodeid, /*first_time_failure=*/true);
        std::string err_msg;
        const bool ok = CheckOrphanBehavior(txdownload_impl, orphan, ret, err_msg,
                                            /*expect_orphan=*/expect_keep_orphan, /*expect_keep=*/true, /*expected_parents=*/expected_parents);
        BOOST_CHECK_MESSAGE(ok, err_msg);
    }

    // Orphan with multiple parents
    {
        std::vector<CTransactionRef> parents;
        std::vector<Txid> all_parent_txids;
        int32_t num_parents{24};
        CAmount total_parent_value{0};
        for (int32_t i = 0; i < num_parents; ++i) {
            assert(coinbase_idx < m_coinbase_txns.size());
            const auto coinbase_tx = m_coinbase_txns[coinbase_idx++];
            auto ptx_parent = MakeSpend({{COutPoint{coinbase_tx->GetHash(), 0}, coinbase_tx->vout[0]}},
                                        {CTxOut{coinbase_tx->vout[0].nValue, destination}}, /*sign=*/false);
            parents.emplace_back(ptx_parent);
            all_parent_txids.push_back(ptx_parent->GetHash());
            total_parent_value += ptx_parent->vout[0].nValue;
        }

        // Send all coins to 1 output.
        std::vector<std::pair<COutPoint, CTxOut>> orphan_inputs;
        for (const auto& parent : parents) orphan_inputs.emplace_back(COutPoint{parent->GetHash(), 0}, parent->vout[0]);
        auto orphan = MakeSpend(orphan_inputs, {CTxOut{total_parent_value, destination}}, /*sign=*/false);

        // All parents unknown
        {
            node::TxDownloadManagerImpl txdownload_impl{DEFAULT_OPTS};
            txdownload_impl.ConnectedPeer(nodeid, DEFAULT_CONN);

            const auto ret_unknown = txdownload_impl.RelayPoolRejectedTx(orphan, state_orphan, nodeid, /*first_time_failure=*/true);
            std::string err_msg;
            const bool ok = CheckOrphanBehavior(txdownload_impl, orphan, ret_unknown, err_msg,
                                                /*expect_orphan=*/true, /*expect_keep=*/true, /*expected_parents=*/all_parent_txids);
            BOOST_CHECK_MESSAGE(ok, err_msg);
        }

        // 1 parent unknown, the rest are confirmed
        {
            node::TxDownloadManagerImpl txdownload_impl{DEFAULT_OPTS};
            txdownload_impl.ConnectedPeer(nodeid, DEFAULT_CONN);

            for (int32_t i = 1; i < num_parents; ++i) {
                txdownload_impl.RecentConfirmedTransactionsFilter().insert(parents[i]->GetHash().ToUint256());
            }
            const std::vector<Txid> expected_parents{parents[0]->GetHash()};

            const auto ret_1unknown_conf = txdownload_impl.RelayPoolRejectedTx(orphan, state_orphan, nodeid, /*first_time_failure=*/true);
            std::string err_msg;
            const bool ok = CheckOrphanBehavior(txdownload_impl, orphan, ret_1unknown_conf, err_msg,
                                                /*expect_orphan=*/true, /*expect_keep=*/true, /*expected_parents=*/expected_parents);
            BOOST_CHECK_MESSAGE(ok, err_msg);
        }

        // 1 parent in RecentRejectsFilter, the rest are unknown
        {
            node::TxDownloadManagerImpl txdownload_impl{DEFAULT_OPTS};
            txdownload_impl.ConnectedPeer(nodeid, DEFAULT_CONN);

            txdownload_impl.RecentRejectsFilter().insert(parents[0]->GetHash().ToUint256());

            const auto ret_1rejected = txdownload_impl.RelayPoolRejectedTx(orphan, state_orphan, nodeid, /*first_time_failure=*/true);
            std::string err_msg;
            const bool ok = CheckOrphanBehavior(txdownload_impl, orphan, ret_1rejected, err_msg,
                                                /*expect_orphan=*/false, /*expect_keep=*/true, /*expected_parents=*/{});
            BOOST_CHECK_MESSAGE(ok, err_msg);
        }
    }

    // Orphan with multiple inputs spending from a single parent
    {
        assert(coinbase_idx < m_coinbase_txns.size());
        const auto coinbase_tx = m_coinbase_txns[coinbase_idx];
        const CAmount first_output{coinbase_tx->vout[0].nValue / 2};
        const CAmount second_output{coinbase_tx->vout[0].nValue - first_output};
        auto parent_2outputs = MakeSpend({{COutPoint{coinbase_tx->GetHash(), 0}, coinbase_tx->vout[0]}},
                                         {CTxOut{first_output, destination}, CTxOut{second_output, destination}}, /*sign=*/false);

        auto orphan = MakeSpend({{COutPoint{parent_2outputs->GetHash(), 0}, parent_2outputs->vout[0]},
                                 {COutPoint{parent_2outputs->GetHash(), 1}, parent_2outputs->vout[1]}},
                                {CTxOut{parent_2outputs->vout[0].nValue + parent_2outputs->vout[1].nValue, destination}}, /*sign=*/false);
        // Parent is unknown. Inputs will find it twice, but it counts as 1 parent.
        {
            node::TxDownloadManagerImpl txdownload_impl{DEFAULT_OPTS};
            txdownload_impl.ConnectedPeer(nodeid, DEFAULT_CONN);

            const auto ret_2inputs = txdownload_impl.RelayPoolRejectedTx(orphan, state_orphan, nodeid, /*first_time_failure=*/true);
            std::string err_msg;
            const bool ok = CheckOrphanBehavior(txdownload_impl, orphan, ret_2inputs, err_msg,
                                                /*expect_orphan=*/true, /*expect_keep=*/true, /*expected_parents=*/{parent_2outputs->GetHash()});
            BOOST_CHECK_MESSAGE(ok, err_msg);
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
