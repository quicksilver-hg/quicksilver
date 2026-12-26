// Copyright (c) 2017-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <index/txindex.h>
#include <interfaces/chain.h>
#include <test/util/index.h>
#include <test/util/pq.h>
#include <test/util/setup_common.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

BOOST_AUTO_TEST_SUITE(txindex_tests)

BOOST_FIXTURE_TEST_CASE(txindex_initial_sync, TestChain100Setup)
{
    TxIndex txindex(interfaces::MakeChain(m_node), 1 << 20, true);
    BOOST_REQUIRE(txindex.Init());

    CTransactionRef tx_disk;
    uint256 block_hash;

    // Transaction should not be found in the index before it is started.
    for (const auto& txn : m_coinbase_txns) {
        BOOST_CHECK(!txindex.FindTx(txn->GetHash(), block_hash, tx_disk));
    }

    // BlockUntilSyncedToCurrentChain should return false before txindex is started.
    BOOST_CHECK(!txindex.BlockUntilSyncedToCurrentChain());

    BOOST_REQUIRE(txindex.StartBackgroundSync());

    // Allow tx index to catch up with the block index.
    IndexWaitSynced(txindex, *Assert(m_node.shutdown_signal));

    // Check that txindex excludes genesis block transactions.
    const CBlock& genesis_block = Params().GenesisBlock();
    for (const auto& txn : genesis_block.vtx) {
        BOOST_CHECK(!txindex.FindTx(txn->GetHash(), block_hash, tx_disk));
    }

    // Check that txindex has all txs that were in the chain before it started.
    for (const auto& txn : m_coinbase_txns) {
        if (!txindex.FindTx(txn->GetHash(), block_hash, tx_disk)) {
            BOOST_ERROR("FindTx failed");
        } else if (tx_disk->GetHash() != txn->GetHash()) {
            BOOST_ERROR("Read incorrect tx");
        }
    }

    // Check that new transactions in new blocks make it into the index.
    for (int i = 0; i < 10; i++) {
        CScript coinbase_script_pub_key = pq_test::V2Script(coinbasePQKey);
        std::vector<CMutableTransaction> no_txns;
        const CBlock& block = CreateAndProcessBlock(no_txns, coinbase_script_pub_key);
        const CTransaction& txn = *block.vtx[0];

        BOOST_CHECK(txindex.BlockUntilSyncedToCurrentChain());
        if (!txindex.FindTx(txn.GetHash(), block_hash, tx_disk)) {
            BOOST_ERROR("FindTx failed");
        } else if (tx_disk->GetHash() != txn.GetHash()) {
            BOOST_ERROR("Read incorrect tx");
        }
        BOOST_CHECK_EQUAL(block_hash, block.GetHash());
    }

    // S0373-B-01: a transaction after the coinbase sits at a nonzero offset in its block, and FindTx
    // returns the containing block's hash as well as the transaction.
    {
        // Sandbox test chain: the anchored per-tx proof is checked without a Cuckatoo cycle, as in
        // mining_anchor_tests and txvalidationcache_tests.
        const_cast<Consensus::Params&>(Params().GetConsensus()).fTxPowNoCycle = true;
        const CTransactionRef& input{m_coinbase_txns[0]};
        const CScript dest{pq_test::V2Script(coinbasePQKey)};
        const COutPoint prevout{input->GetHash(), 0};
        CMutableTransaction spend{CreateValidTransaction({input}, {prevout}, /*input_height=*/1,
                                                         {coinbaseKey}, {CTxOut{input->vout[0].nValue, dest}})};
        WITH_LOCK(::cs_main, ProveTxPowForTest(spend, *Assert(m_node.chainman->ActiveChain().Tip()), Params().GetConsensus()));
        // The witness v2 signature commits the PoW tail just set: sign again.
        BOOST_REQUIRE_EQUAL(SignPQInputs(spend, {{prevout, Coin{input->vout[0], /*nHeightIn=*/1, /*fCoinBaseIn=*/true}}}).size(), 1U);
        const CTransaction spend_tx{spend};
        const CBlock block{CreateAndProcessBlock({spend}, dest)};
        BOOST_REQUIRE_EQUAL(block.vtx.size(), 2U);
        BOOST_REQUIRE(block.vtx[1]->GetHash() == spend_tx.GetHash());
        BOOST_CHECK(txindex.BlockUntilSyncedToCurrentChain());
        BOOST_REQUIRE(txindex.FindTx(spend_tx.GetHash(), block_hash, tx_disk));
        BOOST_CHECK(tx_disk->GetWitnessHash() == spend_tx.GetWitnessHash());
        BOOST_CHECK_EQUAL(block_hash, block.GetHash());
    }

    // It is not safe to stop and destroy the index until it finishes handling
    // the last BlockConnected notification. The BlockUntilSyncedToCurrentChain()
    // call above is sufficient to ensure this, but the
    // SyncWithValidationInterfaceQueue() call below is also needed to ensure
    // TSAN always sees the test thread waiting for the notification thread, and
    // avoid potential false positive reports.
    m_node.validation_signals->SyncWithValidationInterfaceQueue();

    // shutdown sequence (c.f. Shutdown() in init.cpp)
    txindex.Stop();
}

BOOST_AUTO_TEST_SUITE_END()
