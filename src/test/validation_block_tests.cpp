// Copyright (c) 2018-present The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <boost/test/unit_test.hpp>

#include <chainparams.h>
#include <test/util/mining.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <crypto/cuckatoo/cuckatoo.h>
#include <node/miner.h>
#include <pow.h>
#include <random.h>
#include <test/util/random.h>
#include <crypto/slhdsa/slhdsa.h>
#include <test/util/pq.h>
#include <test/util/setup_common.h>
#include <util/time.h>
#include <validation.h>
#include <validationinterface.h>

#include <atomic>
#include <thread>

using node::BlockAssembler;

namespace validation_block_tests {
struct MinerTestingSetup : public TestingSetup {
    MinerTestingSetup() : TestingSetup{ChainType::SANDBOX} {}
    //! F-726: from the post-quantum fork (height 1 here) every output is a witness v2 SLH-DSA program or
    //! OP_RETURN (D8). The coinbase reward pays m_key's v2 script, so a spend is signed with SLH-DSA.
    const pq_test::PQKey m_key{pq_test::MakePQKey(/*tweak=*/1)};
    const CScript m_spk{pq_test::V2Script(m_key)};
    std::shared_ptr<CBlock> Block(const uint256& prev_hash);
    std::shared_ptr<const CBlock> GoodBlock(const uint256& prev_hash);
    std::shared_ptr<const CBlock> BadBlock(const uint256& prev_hash);
    std::shared_ptr<CBlock> FinalizeBlock(std::shared_ptr<CBlock> pblock);
    void BuildChain(const uint256& root, int height, const unsigned int invalid_rate, const unsigned int branch_rate, const unsigned int max_size, std::vector<std::shared_ptr<const CBlock>>& blocks);
};
} // namespace validation_block_tests

// Grind a valid per-tx Cuckatoo proof into `mtx`, bound to the anchor block `anchor`. Sets
// mtx.nAnchorHeight to the anchor's height so that relaypool/block validation resolves the same
// anchor (per-transaction PoW anchor). The work a transaction owes grows with its size, so mtx's
// witness must already have its final size; a witness v2 spend (a 7,856-byte signature) may need
// more than the first cycle.
static void GrindProof(CMutableTransaction& mtx, const CBlockIndex& anchor, const Consensus::Params& consensus)
{
    mtx.nAnchorHeight = static_cast<uint32_t>(anchor.nHeight);
    const auto pre = CTransaction(mtx).PowPreimage(anchor.GetBlockHash());
    const uint256 target{GetTxPowTarget(consensus, &anchor, CTransaction(mtx))};
    cuckatoo::Cycle cyc{};
    uint32_t won = 0;
    uint32_t start = 0;
    do {
        BOOST_REQUIRE(cuckatoo::CuckatooSolveBytes(pre.data(), pre.size(), consensus.nTxEdgeBits, start, 1u << 20, cyc, won));
        start = won + 1;
    } while (UintToArith256(cuckatoo::CuckatooProofHash(cyc)) > UintToArith256(target));
    mtx.nCycle = cyc;
    mtx.nPowNonce = won;
}

// Sign input 0 of mtx, which spends `spent` (a witness v2 output of key), with SLH-DSA
// (SIGHASH_DEFAULT). The signature commits the PoW tail, so call this after GrindProof (F-623).
static void SignPQInput(CMutableTransaction& mtx, const CTxOut& spent, const pq_test::PQKey& key)
{
    const uint256 hash{pq_test::PQSighash(mtx, spent, SIGHASH_DEFAULT)};
    mtx.vin[0].scriptWitness.stack = {pq_test::PQSign(key, hash, SIGHASH_DEFAULT)};
}

BOOST_FIXTURE_TEST_SUITE(validation_block_tests, MinerTestingSetup)

struct TestSubscriber final : public CValidationInterface {
    uint256 m_expected_tip;

    explicit TestSubscriber(uint256 tip) : m_expected_tip(tip) {}

    void UpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork, bool fInitialDownload) override
    {
        BOOST_CHECK_EQUAL(m_expected_tip, pindexNew->GetBlockHash());
    }

    void BlockConnected(const std::shared_ptr<const CBlock>& block, const CBlockIndex* pindex) override
    {
        BOOST_CHECK_EQUAL(m_expected_tip, block->hashPrevBlock);
        BOOST_CHECK_EQUAL(m_expected_tip, pindex->pprev->GetBlockHash());

        m_expected_tip = block->GetHash();
    }

    void BlockDisconnected(const std::shared_ptr<const CBlock>& block, const CBlockIndex* pindex) override
    {
        BOOST_CHECK_EQUAL(m_expected_tip, block->GetHash());
        BOOST_CHECK_EQUAL(m_expected_tip, pindex->GetBlockHash());

        m_expected_tip = block->hashPrevBlock;
    }
};

std::shared_ptr<CBlock> MinerTestingSetup::Block(const uint256& prev_hash)
{
    static int i = 0;
    static uint64_t time = Params().GenesisBlock().nTime;

    BlockAssembler::Options options;
    options.coinbase_output_script = CScript{} << OP_RETURN << i++;
    auto ptemplate = BlockAssembler{m_node.chainman->ActiveChainstate(), m_node.relaypool.get(), options}.CreateNewBlock();
    auto pblock = std::make_shared<CBlock>(ptemplate->block);
    pblock->hashPrevBlock = prev_hash;
    pblock->nTime = ++time;

    // Make the coinbase transaction with two outputs:
    // One zero-value OP_RETURN with a unique number to make sure that blocks at the same height can have a different hash
    // Another one that has the coinbase reward in m_key's witness v2 script (F-726: D8 refuses the P2WSH OP_TRUE it was)
    const int height{WITH_LOCK(::cs_main, return m_node.chainman->m_blockman.LookupBlockIndex(prev_hash)->nHeight + 1)};
    CMutableTransaction txCoinbase(*pblock->vtx[0]);
    txCoinbase.vout.resize(2);
    txCoinbase.vout[1].scriptPubKey = m_spk;
    // BlockAssembler valued the coinbase for the active tip+1 (genesis+1 here, since
    // BuildChain only submits headers and never connects), but this block is
    // repositioned onto prev_hash at `height`. Under the tail-subsidy ramp the
    // subsidy shrinks every block, so reusing the tip+1 value at any greater height
    // over-pays and ConnectBlock rejects it (bad-cb-amount). Re-value the reward
    // output for the block's actual height.
    txCoinbase.vout[1].nValue = GetBlockSubsidy(height, Params().GetConsensus());
    txCoinbase.vout[0].nValue = 0;
    txCoinbase.vin[0].scriptWitness.SetNull();
    // Always pad with OP_0 at the end to avoid bad-cb-length error
    txCoinbase.vin[0].scriptSig = CScript{} << height << OP_0;
    pblock->vtx[0] = MakeTransactionRef(std::move(txCoinbase));

    return pblock;
}

std::shared_ptr<CBlock> MinerTestingSetup::FinalizeBlock(std::shared_ptr<CBlock> pblock)
{
    const CBlockIndex* prev_block{WITH_LOCK(::cs_main, return m_node.chainman->m_blockman.LookupBlockIndex(pblock->hashPrevBlock))};
    m_node.chainman->GenerateCoinbaseCommitment(*pblock, prev_block);

    pblock->hashMerkleRoot = BlockMerkleRoot(*pblock);

    SolveBlockPoW(*pblock, Params().GetConsensus());

    // submit block header, so that miner can get the block height from the
    // global state and the node has the topology of the chain
    BlockValidationState ignored;
    BOOST_CHECK(Assert(m_node.chainman)->ProcessNewBlockHeaders({{pblock->GetBlockHeader()}}, true, ignored));

    return pblock;
}

// construct a valid block
std::shared_ptr<const CBlock> MinerTestingSetup::GoodBlock(const uint256& prev_hash)
{
    return FinalizeBlock(Block(prev_hash));
}

// construct an invalid block (but with a valid header)
std::shared_ptr<const CBlock> MinerTestingSetup::BadBlock(const uint256& prev_hash)
{
    auto pblock = Block(prev_hash);

    CMutableTransaction coinbase_spend;
    coinbase_spend.vin.emplace_back(COutPoint(pblock->vtx[0]->GetHash(), 0), CScript(), 0);
    coinbase_spend.vout.push_back(pblock->vtx[0]->vout[0]);

    CTransactionRef tx = MakeTransactionRef(coinbase_spend);
    pblock->vtx.push_back(tx);

    auto ret = FinalizeBlock(pblock);
    return ret;
}

// NOLINTNEXTLINE(misc-no-recursion)
void MinerTestingSetup::BuildChain(const uint256& root, int height, const unsigned int invalid_rate, const unsigned int branch_rate, const unsigned int max_size, std::vector<std::shared_ptr<const CBlock>>& blocks)
{
    if (height <= 0 || blocks.size() >= max_size) return;

    bool gen_invalid = m_rng.randrange(100U) < invalid_rate;
    bool gen_fork = m_rng.randrange(100U) < branch_rate;

    const std::shared_ptr<const CBlock> pblock = gen_invalid ? BadBlock(root) : GoodBlock(root);
    blocks.push_back(pblock);
    if (!gen_invalid) {
        BuildChain(pblock->GetHash(), height - 1, invalid_rate, branch_rate, max_size, blocks);
    }

    if (gen_fork) {
        blocks.push_back(GoodBlock(root));
        BuildChain(blocks.back()->GetHash(), height - 1, invalid_rate, branch_rate, max_size, blocks);
    }
}

BOOST_AUTO_TEST_CASE(processnewblock_signals_ordering)
{
    // build a large-ish chain that's likely to have some forks
    std::vector<std::shared_ptr<const CBlock>> blocks;
    while (blocks.size() < 50) {
        blocks.clear();
        BuildChain(Params().GenesisBlock().GetHash(), 100, 15, 10, 500, blocks);
    }

    bool ignored;
    // Connect the genesis block and drain any outstanding events
    BOOST_CHECK(Assert(m_node.chainman)->ProcessNewBlock(std::make_shared<CBlock>(Params().GenesisBlock()), true, true, &ignored));
    m_node.validation_signals->SyncWithValidationInterfaceQueue();

    // subscribe to events (this subscriber will validate event ordering)
    const CBlockIndex* initial_tip = nullptr;
    {
        LOCK(cs_main);
        initial_tip = m_node.chainman->ActiveChain().Tip();
    }
    auto sub = std::make_shared<TestSubscriber>(initial_tip->GetBlockHash());
    m_node.validation_signals->RegisterSharedValidationInterface(sub);

    // create a bunch of threads that repeatedly process a block generated above at random
    // this will create parallelism and randomness inside validation - the ValidationInterface
    // will subscribe to events generated during block validation and assert on ordering invariance
    std::vector<std::thread> threads;
    threads.reserve(10);
    for (int i = 0; i < 10; i++) {
        threads.emplace_back([&]() {
            bool ignored;
            FastRandomContext insecure;
            for (int i = 0; i < 1000; i++) {
                const auto& block = blocks[insecure.randrange(blocks.size() - 1)];
                Assert(m_node.chainman)->ProcessNewBlock(block, true, true, &ignored);
            }

            // to make sure that eventually we process the full chain - do it here
            for (const auto& block : blocks) {
                if (block->vtx.size() == 1) {
                    bool processed = Assert(m_node.chainman)->ProcessNewBlock(block, true, true, &ignored);
                    assert(processed);
                }
            }
        });
    }

    for (auto& t : threads) {
        t.join();
    }
    m_node.validation_signals->SyncWithValidationInterfaceQueue();

    m_node.validation_signals->UnregisterSharedValidationInterface(sub);

    LOCK(cs_main);
    BOOST_CHECK_EQUAL(sub->m_expected_tip, m_node.chainman->ActiveChain().Tip()->GetBlockHash());
}

/**
 * Test that relaypool updates happen atomically with reorgs.
 *
 * This prevents RPC clients, among others, from retrieving immediately-out-of-date relaypool data
 * during large reorgs.
 *
 * The test verifies this by creating a chain of `num_txs` blocks, matures their coinbases, and then
 * submits txns spending from their coinbase to the relaypool. A fork chain is then processed,
 * invalidating the txns and evicting them from the relaypool.
 *
 * We verify that the relaypool updates atomically by polling it continuously
 * from another thread during the reorg and checking that its size only changes
 * once. The size changing exactly once indicates that the polling thread's
 * view of the relaypool is either consistent with the chain state before reorg,
 * or consistent with the chain state after the reorg, and not just consistent
 * with some intermediate state during the reorg.
 */
BOOST_AUTO_TEST_CASE(relaypool_locks_reorg)
{
    bool ignored;
    auto ProcessBlock = [&](std::shared_ptr<const CBlock> block) -> bool {
        return Assert(m_node.chainman)->ProcessNewBlock(block, /*force_processing=*/true, /*min_pow_checked=*/true, /*new_block=*/&ignored);
    };

    // Process all mined blocks
    BOOST_REQUIRE(ProcessBlock(std::make_shared<CBlock>(Params().GenesisBlock())));
    auto last_mined = GoodBlock(Params().GenesisBlock().GetHash());
    BOOST_REQUIRE(ProcessBlock(last_mined));

    // Run the test multiple times
    for (int test_runs = 3; test_runs > 0; --test_runs) {
        BOOST_CHECK_EQUAL(last_mined->GetHash(), WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain().Tip()->GetBlockHash()));

        // Later on split from here
        const uint256 split_hash{last_mined->hashPrevBlock};

        // Create a bunch of transactions to spend the miner rewards of the
        // most recent blocks. Feeless: these are (out == in), so the spend
        // copies the coinbase reward output verbatim with nothing skimmed off as
        // a fee. per-transaction PoW anchor: their per-tx PoW is ground later (below), once the anchor
        // block they will point at exists.
        std::vector<CMutableTransaction> mtxs;
        for (int num_txs = 22; num_txs > 0; --num_txs) {
            CMutableTransaction mtx;
            mtx.vin.emplace_back(COutPoint{last_mined->vtx[0]->GetHash(), 1}, CScript{});
            // A placeholder of the signature's size until the proof is ground (the work owed depends on it).
            mtx.vin[0].scriptWitness.stack = {std::vector<unsigned char>(slhdsa::SIGNATURE_SIZE)};
            mtx.vout.push_back(last_mined->vtx[0]->vout[1]);
            mtxs.push_back(std::move(mtx));

            last_mined = GoodBlock(last_mined->GetHash());
            BOOST_REQUIRE(ProcessBlock(last_mined));
        }

        // Mature the inputs of the txs
        for (int j = COINBASE_MATURITY; j > 0; --j) {
            last_mined = GoodBlock(last_mined->GetHash());
            BOOST_REQUIRE(ProcessBlock(last_mined));
        }

        // per-transaction PoW anchor: every non-coinbase tx needs a recent, on-branch anchor and a
        // valid per-tx Cuckatoo proof to enter the relaypool. Anchor all spends to
        // the current tip (the newest in-window block, height H) and grind each
        // proof against that tip's block hash now that the chain exists.
        std::vector<CTransactionRef> txs;
        {
            LOCK(cs_main);
            const CBlockIndex* tip = m_node.chainman->ActiveChain().Tip();
            for (CMutableTransaction& mtx : mtxs) {
                GrindProof(mtx, *tip, Params().GetConsensus());
                // Feeless: the spend pays the coinbase reward output verbatim, so it is also the spent output.
                SignPQInput(mtx, mtx.vout[0], m_key);
                txs.push_back(MakeTransactionRef(mtx));
            }
        }

        // Mine a reorg (and hold it back) before adding the txs to the relaypool
        const uint256 tip_init{last_mined->GetHash()};

        std::vector<std::shared_ptr<const CBlock>> reorg;
        last_mined = GoodBlock(split_hash);
        reorg.push_back(last_mined);
        for (size_t j = COINBASE_MATURITY + txs.size() + 1; j > 0; --j) {
            last_mined = GoodBlock(last_mined->GetHash());
            reorg.push_back(last_mined);
        }

        // Add the txs to the tx pool
        {
            LOCK(cs_main);
            for (const auto& tx : txs) {
                const RelayPoolAcceptResult result = m_node.chainman->ProcessTransaction(tx);
                BOOST_REQUIRE(result.m_result_type == RelayPoolAcceptResult::ResultType::VALID);
            }
        }

        // Check that all txs are in the pool
        {
            BOOST_CHECK_EQUAL(m_node.relaypool->size(), txs.size());
        }

        // Run a thread that simulates an RPC caller that is polling while
        // validation is doing a reorg
        std::atomic<bool> saw_intermediate_size{false};
        std::jthread rpc_thread{[&](std::stop_token stop) {
            // This thread is checking that the relaypool either contains all of
            // the transactions invalidated by the reorg, or none of them, and
            // not some intermediate amount.
            while (!stop.stop_requested()) {
                LOCK(m_node.relaypool->cs);
                if (m_node.relaypool->size() == 0) {
                    break;
                }
                // Internally, we might be in the middle of the reorg, but
                // externally the reorg to the most-proof-of-work chain should
                // be atomic. So the caller assumes that the returned relaypool
                // is consistent. That is, it has all txs that were there
                // before the reorg.
                if (m_node.relaypool->size() != txs.size()) saw_intermediate_size = true;
            }
        }};

        // Submit the reorg in this thread to invalidate and remove the txs from the tx pool
        for (const auto& b : reorg) {
            BOOST_REQUIRE(ProcessBlock(b));
        }
        // Check that the reorg was eventually successful
        BOOST_REQUIRE_EQUAL(last_mined->GetHash(), WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain().Tip()->GetBlockHash()));
        BOOST_CHECK(tip_init != last_mined->GetHash());
        rpc_thread.request_stop();
        rpc_thread.join();
        BOOST_CHECK(!saw_intermediate_size);
        BOOST_CHECK_EQUAL(m_node.relaypool->size(), 0U);
    }
}

BOOST_AUTO_TEST_CASE(witness_commitment_index)
{
    LOCK(Assert(m_node.chainman)->GetMutex());
    BlockAssembler::Options options;
    options.coinbase_output_script = m_spk; // witness v2 (D8, F-726)
    auto ptemplate = BlockAssembler{m_node.chainman->ActiveChainstate(), m_node.relaypool.get(), options}.CreateNewBlock();
    CBlock pblock = ptemplate->block;

    CTxOut witness;
    witness.scriptPubKey.resize(MINIMUM_WITNESS_COMMITMENT);
    witness.scriptPubKey[0] = OP_RETURN;
    witness.scriptPubKey[1] = 0x24;
    witness.scriptPubKey[2] = 0xaa;
    witness.scriptPubKey[3] = 0x21;
    witness.scriptPubKey[4] = 0xa9;
    witness.scriptPubKey[5] = 0xed;

    // A witness larger than the minimum size is still valid
    CTxOut min_plus_one = witness;
    min_plus_one.scriptPubKey.resize(MINIMUM_WITNESS_COMMITMENT + 1);

    CTxOut invalid = witness;
    invalid.scriptPubKey[0] = OP_VERIFY;

    CMutableTransaction txCoinbase(*pblock.vtx[0]);
    txCoinbase.vout.resize(4);
    txCoinbase.vout[0] = witness;
    txCoinbase.vout[1] = witness;
    txCoinbase.vout[2] = min_plus_one;
    txCoinbase.vout[3] = invalid;
    pblock.vtx[0] = MakeTransactionRef(std::move(txCoinbase));

    BOOST_CHECK_EQUAL(GetWitnessCommitmentIndex(pblock), 2);
}
BOOST_AUTO_TEST_SUITE_END()
