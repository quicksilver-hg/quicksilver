// Copyright (c) 2020-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <chainparams.h>
#include <common/args.h>
#include <dbwrapper.h>
#include <index/coinstatsindex.h>
#include <interfaces/chain.h>
#include <kernel/coinstats.h>
#include <test/util/index.h>
#include <test/util/setup_common.h>
#include <test/util/validation.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

BOOST_AUTO_TEST_SUITE(coinstatsindex_tests)

BOOST_FIXTURE_TEST_CASE(coinstatsindex_initial_sync, TestChain100Setup)
{
    CoinStatsIndex coin_stats_index{interfaces::MakeChain(m_node), 1 << 20, true};
    BOOST_REQUIRE(coin_stats_index.Init());

    const CBlockIndex* block_index;
    {
        LOCK(cs_main);
        block_index = m_node.chainman->ActiveChain().Tip();
    }

    // CoinStatsIndex should not be found before it is started.
    BOOST_CHECK(!coin_stats_index.LookUpStats(*block_index));

    // BlockUntilSyncedToCurrentChain should return false before CoinStatsIndex
    // is started.
    BOOST_CHECK(!coin_stats_index.BlockUntilSyncedToCurrentChain());

    BOOST_REQUIRE(coin_stats_index.StartBackgroundSync());

    IndexWaitSynced(coin_stats_index, *Assert(m_node.shutdown_signal));

    // Check that CoinStatsIndex works for genesis block.
    const CBlockIndex* genesis_block_index;
    {
        LOCK(cs_main);
        genesis_block_index = m_node.chainman->ActiveChain().Genesis();
    }
    BOOST_CHECK(coin_stats_index.LookUpStats(*genesis_block_index));

    // Check that CoinStatsIndex updates with new blocks.
    BOOST_CHECK(coin_stats_index.LookUpStats(*block_index));

    const CScript script_pub_key{CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG};
    std::vector<CMutableTransaction> noTxns;
    CreateAndProcessBlock(noTxns, script_pub_key);

    // Let the CoinStatsIndex to catch up again.
    BOOST_CHECK(coin_stats_index.BlockUntilSyncedToCurrentChain());

    const CBlockIndex* new_block_index;
    {
        LOCK(cs_main);
        new_block_index = m_node.chainman->ActiveChain().Tip();
    }
    BOOST_CHECK(coin_stats_index.LookUpStats(*new_block_index));

    BOOST_CHECK(block_index != new_block_index);

    // It is not safe to stop and destroy the index until it finishes handling
    // the last BlockConnected notification. The BlockUntilSyncedToCurrentChain()
    // call above is sufficient to ensure this, but the
    // SyncWithValidationInterfaceQueue() call below is also needed to ensure
    // TSAN always sees the test thread waiting for the notification thread, and
    // avoid potential false positive reports.
    m_node.validation_signals->SyncWithValidationInterfaceQueue();

    // Shutdown sequence (c.f. Shutdown() in init.cpp)
    coin_stats_index.Stop();
}

// Test shutdown between BlockConnected and ChainStateFlushed notifications,
// make sure index is not corrupted and is able to reload.
BOOST_FIXTURE_TEST_CASE(coinstatsindex_unclean_shutdown, TestChain100Setup)
{
    Chainstate& chainstate = Assert(m_node.chainman)->ActiveChainstate();
    const CChainParams& params = Params();

    // The UTXO set at the committed tip, computed without the index. The block
    // connected below goes only to a scratch view and to the index, so the
    // active chain and its coins stay at this tip. The flush queues a ChainStateFlushed notification; drain it before
    // returning, so it cannot reach an index registered (or stopped) later.
    const auto utxo_stats_at_active_tip = [&] {
        std::optional<kernel::CCoinsStats> stats;
        {
            LOCK(cs_main);
            chainstate.ForceFlushStateToDisk();
            stats = kernel::ComputeUTXOStats(kernel::CoinStatsHashType::MUHASH, &chainstate.CoinsDB(), m_node.chainman->m_blockman);
        }
        m_node.validation_signals->SyncWithValidationInterfaceQueue();
        return stats;
    };
    const auto check_index_matches = [](const char* what, const kernel::CCoinsStats& indexed, const kernel::CCoinsStats& expected) {
        BOOST_TEST_CONTEXT(what)
        {
            BOOST_CHECK_EQUAL(indexed.hash, expected.hash);
            BOOST_CHECK_EQUAL(indexed.nTransactionOutputs, expected.nTransactionOutputs);
            BOOST_CHECK_EQUAL(indexed.nBogoSize, expected.nBogoSize);
            BOOST_REQUIRE(indexed.total_amount && expected.total_amount);
            BOOST_CHECK_EQUAL(*indexed.total_amount, *expected.total_amount);
        }
    };
    const CBlockIndex* const committed_tip{WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE_EQUAL(committed_tip->nHeight, 100);
    const auto committed_stats{utxo_stats_at_active_tip()};
    BOOST_REQUIRE(committed_stats);
    uint256 uncommitted_hash;
    {
        CoinStatsIndex index{interfaces::MakeChain(m_node), 1 << 20};
        BOOST_REQUIRE(index.Init());
        BOOST_REQUIRE(index.StartBackgroundSync());
        IndexWaitSynced(index, *Assert(m_node.shutdown_signal));
        std::shared_ptr<const CBlock> new_block;
        CBlockIndex* new_block_index = nullptr;
        {
            const CScript script_pub_key{CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG};
            const CBlock block = this->CreateBlock({}, script_pub_key, chainstate);

            new_block = std::make_shared<CBlock>(block);

            LOCK(cs_main);
            BlockValidationState state;
            BOOST_REQUIRE(CheckBlock(block, state, params.GetConsensus()));
            BOOST_REQUIRE(m_node.chainman->AcceptBlock(new_block, state, &new_block_index, true, nullptr, nullptr, true));
            BOOST_REQUIRE(new_block_index != nullptr);
            CCoinsViewCache view(&chainstate.CoinsTip());
            BOOST_REQUIRE(chainstate.ConnectBlock(block, state, new_block_index, view));
            uncommitted_hash = block.GetHash();
        }
        // Send block connected notification, then stop the index without
        // sending a chainstate flushed notification. Prior to #24138, this
        // would cause the index to be corrupted and fail to reload.
        ValidationInterfaceTest::BlockConnected(index, new_block, new_block_index);
        index.Stop();
    }

    {
        CoinStatsIndex index{interfaces::MakeChain(m_node), 1 << 20};
        BOOST_REQUIRE(index.Init());
        // Make sure the index can be loaded.
        BOOST_REQUIRE(index.StartBackgroundSync());
        IndexWaitSynced(index, *Assert(m_node.shutdown_signal));

        // The reloaded index resumes from the committed tip (height 100), not
        // from the block whose BlockConnected was never followed by a flush.
        const IndexSummary summary{index.GetSummary()};
        BOOST_CHECK(summary.synced);
        BOOST_CHECK_EQUAL(summary.best_block_height, 100);
        BOOST_CHECK_EQUAL(summary.best_block_hash, committed_tip->GetBlockHash());
        BOOST_CHECK(summary.best_block_hash != uncommitted_hash);

        // Its row for the committed tip matches the UTXO set computed without it.
        const auto indexed_committed{index.LookUpStats(*committed_tip)};
        BOOST_REQUIRE(indexed_committed);
        check_index_matches("committed tip h100", *indexed_committed, *committed_stats);

        // The running state recovered at reload carries on correctly: the next
        // connected block's row matches the UTXO set at the new tip.
        const CScript script_pub_key{CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG};
        CreateAndProcessBlock({}, script_pub_key);
        BOOST_REQUIRE(index.BlockUntilSyncedToCurrentChain());
        m_node.validation_signals->SyncWithValidationInterfaceQueue();
        const CBlockIndex* const next_tip{WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip())};
        BOOST_REQUIRE_EQUAL(next_tip->nHeight, 101);
        const auto next_stats{utxo_stats_at_active_tip()};
        BOOST_REQUIRE(next_stats);
        BOOST_CHECK(next_stats->hash != committed_stats->hash);
        const auto indexed_next{index.LookUpStats(*next_tip)};
        BOOST_REQUIRE(indexed_next);
        check_index_matches("next tip h101", *indexed_next, *next_stats);
        index.Stop();
    }
}

BOOST_FIXTURE_TEST_CASE(coinstatsindex_requires_current_database_version, TestChain100Setup)
{
    {
        CoinStatsIndex index{interfaces::MakeChain(m_node), 1 << 20};
        BOOST_REQUIRE(index.Init());
        BOOST_REQUIRE(index.StartBackgroundSync());
        IndexWaitSynced(index, *Assert(m_node.shutdown_signal));
        index.Stop();
    }

    // A fresh index writes its semantic format version alongside its committed
    // best block. Removing the marker reproduces a database created before
    // Frame-B mint allowances were included in the cumulative reward totals.
    {
        const fs::path db_path{gArgs.GetDataDirNet() / "indexes" / "coinstats" / "db"};
        CDBWrapper db{DBParams{.path = db_path, .cache_bytes = 1 << 20}};
        uint8_t version{0};
        BOOST_REQUIRE(db.Read(uint8_t{'V'}, version));
        BOOST_CHECK_EQUAL(version, 2);
        BOOST_REQUIRE(db.Erase(uint8_t{'V'}));
    }

    {
        CoinStatsIndex old_index{interfaces::MakeChain(m_node), 1 << 20};
        BOOST_CHECK(!old_index.Init());
    }

    // The production -reindex path passes f_wipe=true and rebuilds the index
    // from block data using the current accounting rules.
    CoinStatsIndex rebuilt_index{interfaces::MakeChain(m_node), 1 << 20, false, true};
    BOOST_REQUIRE(rebuilt_index.Init());
    BOOST_REQUIRE(rebuilt_index.StartBackgroundSync());
    IndexWaitSynced(rebuilt_index, *Assert(m_node.shutdown_signal));
    rebuilt_index.Stop();
}

BOOST_FIXTURE_TEST_CASE(coinstatsindex_reports_mint_allowance, TestChain100Setup)
{
    CoinStatsIndex index{interfaces::MakeChain(m_node), 1 << 20, true};
    BOOST_REQUIRE(index.Init());
    BOOST_REQUIRE(index.StartBackgroundSync());
    IndexWaitSynced(index, *Assert(m_node.shutdown_signal));

    const auto& coinbase = m_coinbase_txns.front();
    const auto& output = coinbase->vout.front();
    const auto tx = CreateValidRelayPoolTransaction(
        // P2PK is no longer relayed (F-677): pay the same key's P2WPKH.
        coinbase, 0, 1, coinbaseKey, GetScriptForDestination(WitnessV0KeyHash(coinbaseKey.GetPubKey())), output.nValue, /*submit=*/true);
    CreateAndProcessBlock({tx}, output.scriptPubKey);
    m_node.validation_signals->SyncWithValidationInterfaceQueue();

    const auto* tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    const auto stats = index.LookUpStats(*tip);
    BOOST_REQUIRE(stats);
    BOOST_CHECK_EQUAL(stats->total_mint_allowance, Params().GetConsensus().nTxPowMint);
    index.Stop();
}

BOOST_AUTO_TEST_SUITE_END()
