// Copyright (c) 2023 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
#include <boost/test/unit_test.hpp>
#include <core_memusage.h>
#include <kernel/disconnected_transactions.h>
#include <memusage.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <test/util/setup_common.h>

#include <limits>
#include <list>
#include <utility>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(disconnected_transactions, TestChain100Setup)

//! Tests that DisconnectedBlockTransactions limits its own memory properly
BOOST_AUTO_TEST_CASE(disconnectpool_memory_limits)
{
    // Use the coinbase transactions from TestChain100Setup. It doesn't matter whether these
    // transactions would realistically be in a block together, they just need distinct txids and
    // uniform size for this test to work.
    std::vector<CTransactionRef> block_vtx(m_coinbase_txns);
    BOOST_REQUIRE_EQUAL(block_vtx.size(), 100);

    // Roughly estimate sizes to sanity check that DisconnectedBlockTransactions::DynamicMemoryUsage
    // is within an expected range.

    // Overhead for the hashmap depends on number of buckets
    std::unordered_map<uint256, CTransaction*, SaltedTxidHasher> temp_map;
    temp_map.reserve(1);
    const size_t MAP_1{memusage::DynamicUsage(temp_map)};
    temp_map.reserve(100);
    const size_t MAP_100{memusage::DynamicUsage(temp_map)};

    const size_t TX_USAGE{RecursiveDynamicUsage(block_vtx.front())};
    for (const auto& tx : block_vtx)
        BOOST_CHECK_EQUAL(RecursiveDynamicUsage(tx), TX_USAGE);

    // Our overall formula is unordered map overhead + usage per entry.
    // Implementations may vary, but we're trying to guess the usage of data structures.
    const size_t ENTRY_USAGE_ESTIMATE{
        TX_USAGE
        // list entry: 2 pointers (next pointer and prev pointer) + element itself
        + memusage::MallocUsage((2 * sizeof(void*)) + sizeof(decltype(block_vtx)::value_type))
        // unordered map: 1 pointer for the hashtable + key and value
        + memusage::MallocUsage(sizeof(void*) + sizeof(decltype(temp_map)::key_type)
                                + sizeof(decltype(temp_map)::value_type))};

    // DisconnectedBlockTransactions that's just big enough for 1 transaction.
    {
        DisconnectedBlockTransactions disconnectpool{MAP_1 + ENTRY_USAGE_ESTIMATE};
        // Add just 2 (and not all 100) transactions to keep the unordered map's hashtable overhead
        // to a minimum and avoid all (instead of all but 1) transactions getting evicted.
        std::vector<CTransactionRef> two_txns({block_vtx.at(0), block_vtx.at(1)});
        auto evicted_txns{disconnectpool.AddTransactionsFromBlock(two_txns)};
        BOOST_CHECK(disconnectpool.DynamicMemoryUsage() <= MAP_1 + ENTRY_USAGE_ESTIMATE);

        // Only 1 transaction can be kept
        BOOST_REQUIRE_EQUAL(1, evicted_txns.size());
        // Transactions are added from back to front and eviction is FIFO.
        BOOST_CHECK_EQUAL(block_vtx.at(1), evicted_txns.front());

        disconnectpool.clear();
    }

    // DisconnectedBlockTransactions with a comfortable maximum memory usage so that nothing is evicted.
    // Record usage so we can check size limiting in the next test.
    size_t usage_full{0};
    {
        const size_t USAGE_100_OVERESTIMATE{MAP_100 + ENTRY_USAGE_ESTIMATE * 100};
        DisconnectedBlockTransactions disconnectpool{USAGE_100_OVERESTIMATE};
        auto evicted_txns{disconnectpool.AddTransactionsFromBlock(block_vtx)};
        BOOST_CHECK_EQUAL(evicted_txns.size(), 0);
        BOOST_CHECK(disconnectpool.DynamicMemoryUsage() <= USAGE_100_OVERESTIMATE);

        usage_full = disconnectpool.DynamicMemoryUsage();

        disconnectpool.clear();
    }

    // DisconnectedBlockTransactions that's just a little too small for all of the transactions.
    {
        const size_t MAX_MEMUSAGE_99{usage_full - sizeof(void*)};
        DisconnectedBlockTransactions disconnectpool{MAX_MEMUSAGE_99};
        auto evicted_txns{disconnectpool.AddTransactionsFromBlock(block_vtx)};
        BOOST_CHECK(disconnectpool.DynamicMemoryUsage() <= MAX_MEMUSAGE_99);

        // Only 1 transaction needed to be evicted
        BOOST_REQUIRE_EQUAL(1, evicted_txns.size());

        // Transactions are added from back to front and eviction is FIFO.
        // The last transaction of block_vtx should be the first to be evicted.
        BOOST_CHECK_EQUAL(block_vtx.back(), evicted_txns.front());

        disconnectpool.clear();
    }
}

// S0076-B-06: removeForBlock drops only the named transactions and releases their usage; take() returns
// the queue in reorg order (each block's transactions reversed, blocks in the order they were added)
// and leaves the pool empty.
BOOST_AUTO_TEST_CASE(disconnectpool_remove_and_take)
{
    // Two queued transactions of different sizes, so that a removal charged twice, or charged with
    // the other transaction's size, changes the usage drop.
    const auto make_tx{[](size_t outputs, size_t script_len) {
        CMutableTransaction mtx;
        mtx.vin.resize(1);
        mtx.vin[0].prevout = COutPoint{Txid::FromUint256(uint256::ONE), 0};
        mtx.vin[0].scriptSig = CScript() << std::vector<unsigned char>(script_len, 0x51);
        mtx.vout.resize(outputs);
        for (size_t i{0}; i < outputs; ++i) mtx.vout[i].nValue = static_cast<CAmount>(i + 1);
        return MakeTransactionRef(std::move(mtx));
    }};
    const CTransactionRef small_tx{make_tx(1, 10)};
    const CTransactionRef big_tx{make_tx(3, 200)};
    BOOST_REQUIRE(RecursiveDynamicUsage(small_tx) != RecursiveDynamicUsage(big_tx));

    std::vector<CTransactionRef> higher_block(m_coinbase_txns.begin(), m_coinbase_txns.begin() + 5);
    std::vector<CTransactionRef> lower_block(m_coinbase_txns.begin() + 5, m_coinbase_txns.begin() + 10);
    higher_block[2] = small_tx;
    lower_block[1] = big_tx;
    DisconnectedBlockTransactions disconnectpool{std::numeric_limits<size_t>::max()};
    BOOST_CHECK(disconnectpool.AddTransactionsFromBlock(higher_block).empty());
    BOOST_CHECK(disconnectpool.AddTransactionsFromBlock(lower_block).empty());
    BOOST_REQUIRE_EQUAL(disconnectpool.size(), 10U);
    const size_t full_usage{disconnectpool.DynamicMemoryUsage()};

    // A block that confirms the two queued transactions and one that was never queued.
    disconnectpool.removeForBlock({small_tx, big_tx, m_coinbase_txns[50]});
    BOOST_CHECK_EQUAL(disconnectpool.size(), 8U);
    // The usage drops by exactly the two transactions plus one list node and one map node each: the
    // map's bucket array does not shrink on erase.
    const size_t node_usage{
        memusage::MallocUsage(sizeof(memusage::list_node<CTransactionRef>)) +
        memusage::MallocUsage(sizeof(memusage::unordered_node<std::pair<const uint256, std::list<CTransactionRef>::iterator>>))};
    BOOST_CHECK_EQUAL(full_usage - disconnectpool.DynamicMemoryUsage(),
                      RecursiveDynamicUsage(small_tx) + RecursiveDynamicUsage(big_tx) + 2 * node_usage);
    // Removing the same transactions again changes nothing.
    const size_t after_remove{disconnectpool.DynamicMemoryUsage()};
    disconnectpool.removeForBlock({small_tx, big_tx});
    BOOST_CHECK_EQUAL(disconnectpool.size(), 8U);
    BOOST_CHECK_EQUAL(disconnectpool.DynamicMemoryUsage(), after_remove);

    const std::vector<CTransactionRef> expected{higher_block[4], higher_block[3], higher_block[1], higher_block[0],
                                                lower_block[4], lower_block[3], lower_block[2], lower_block[0]};
    const std::list<CTransactionRef> taken{disconnectpool.take()};
    BOOST_CHECK_EQUAL_COLLECTIONS(taken.begin(), taken.end(), expected.begin(), expected.end());
    BOOST_CHECK_EQUAL(disconnectpool.size(), 0U);
    BOOST_CHECK(disconnectpool.take().empty());
    // The drained pool accepts the same transactions again (their txid index was cleared too).
    BOOST_CHECK(disconnectpool.AddTransactionsFromBlock(higher_block).empty());
    BOOST_CHECK_EQUAL(disconnectpool.size(), 5U);
    disconnectpool.clear();
}

BOOST_AUTO_TEST_SUITE_END()
