// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Witness v2 (SLH-DSA) and the secp256k1 sunset (F-724) on a sandbox chain: relay pool and blocks.

#include <addresstype.h>
#include <arith_uint256.h>
#include <chainparams.h>
#include <chainparamsbase.h>
#include <coins.h>
#include <common/args.h>
#include <consensus/params.h>
#include <crypto/slhdsa/slhdsa.h>
#include <crypto/sha256.h>
#include <crypto/cuckatoo/cuckatoo.h>
#include <key.h>
#include <key_io.h>
#include <node/miner.h>
#include <policy/policy.h>
#include <pow.h>
#include <rpc/util.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <test/util/mining.h>
#include <test/util/pq.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <test/util/transaction_utils.h>
#include <txrelaypool.h>
#include <validation.h>

#include <array>
#include <functional>
#include <limits>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

namespace {
using namespace pq_test;

constexpr int FORK{103};
constexpr int SUNSET{106};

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
        tx.vin[0].scriptWitness.stack = {PQSign(k, SchnorrStyleSighash(tx, spent, hash_type, SigVersion::WITNESS_V2_PQ), hash_type)};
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
} // namespace

namespace {
//! A later fork, so that the coinbases this test spends are mature on both branches.
constexpr int LATE_FORK{106};
struct PQLateForkSetup : public PQChainSetup {
    PQLateForkSetup() : PQChainSetup{{"-testactivationheight=pqfork@106"}} {}
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_chain_tests, PQChainSetup)

BOOST_AUTO_TEST_CASE(pq_relay_and_blocks_around_the_fork)
{
    const PQKey k{MakePQKey(11)};
    const CScript v2spk{V2Script(k)};
    const CScript p2pk{GetScriptForRawPubKey(coinbaseKey.GetPubKey())};
    BOOST_REQUIRE_EQUAL(Height(), 100);

    // Next block 101, before the fork: creating a 32-byte v2 output is not standard.
    CMutableTransaction create{CreateValidTransaction({m_coinbase_txns[0]}, {COutPoint{m_coinbase_txns[0]->GetHash(), 0}}, 1, {coinbaseKey},
                                                      {CTxOut{m_coinbase_txns[0]->vout[0].nValue, v2spk}})};
    const auto pre_fork{Submit(create)};
    BOOST_CHECK(pre_fork.m_result_type == RelayPoolAcceptResult::ResultType::INVALID);
    BOOST_CHECK_EQUAL(pre_fork.m_state.GetRejectReason(), "scriptpubkey");

    // It is valid in a block, though: the output is just unencumbered until the fork.
    ProveAtTip(create);
    CreateAndProcessBlock({create}, CScript() << OP_TRUE);
    BOOST_REQUIRE_EQUAL(Height(), 101);
    const CTxOut v2_out{CTransaction{create}.vout[0]};

    // Before the fork the spend pays P2WPKH (a new v2 output would be refused first); from the fork it
    // pays witness v2, as every output must (D8). Neither has legacy sigops, so the sigop cost below
    // is the v2 input's alone.
    const CScript p2wpkh{GetScriptForDestination(WitnessV0KeyHash(coinbaseKey.GetPubKey()))};
    auto v2_spend = [&](const Bytes& sig, const CScript& to) {
        CMutableTransaction spend;
        spend.version = 2;
        spend.vin = {CTxIn{COutPoint{create.GetHash(), 0}}};
        spend.vout = {CTxOut{v2_out.nValue, to}};
        // Proved at the tip, then signed (F-623).
        if (sig.empty()) {
            ProveThenSignV2(spend, k, v2_out);
        } else {
            spend.vin[0].scriptWitness.stack = {sig};
            ProveAtTip(spend);
        }
        return spend;
    };
    CMutableTransaction good_pre{v2_spend({}, p2wpkh)};

    // Next block 102, before the fork: a v2 spend is refused by policy.
    const auto spend_pre{SubmitProven(good_pre)};
    BOOST_CHECK(spend_pre.m_result_type == RelayPoolAcceptResult::ResultType::INVALID);
    BOOST_CHECK_MESSAGE(spend_pre.m_state.GetRejectReason().find("non-mandatory-script-verify-flag") != std::string::npos, spend_pre.m_state.ToString());

    MineEmpty();
    BOOST_REQUIRE_EQUAL(Height(), FORK - 1);
    // Next block is the fork: a bad v2 spend is refused, a good one accepted. The refusal is
    // non-standard, not a consensus failure, so the peer that relayed it is not punished: a node a
    // block behind the fork, or one without the rule, sees an unencumbered output (F-724 review F1).
    CMutableTransaction bad_spend{v2_spend(Bytes(SLHDSA_SIGNATURE_SIZE, 0x01), v2spk)};
    CMutableTransaction good{v2_spend({}, v2spk)};
    const auto bad{SubmitProven(bad_spend)};
    BOOST_CHECK(bad.m_result_type == RelayPoolAcceptResult::ResultType::INVALID);
    BOOST_CHECK(bad.m_state.GetResult() == TxValidationResult::TX_NOT_STANDARD);
    BOOST_CHECK_EQUAL(bad.m_state.GetRejectReason(), "non-mandatory-script-verify-flag (Invalid SLH-DSA signature)");
    const auto accepted{SubmitProven(good)};
    BOOST_CHECK_MESSAGE(accepted.m_result_type == RelayPoolAcceptResult::ResultType::VALID, accepted.m_state.ToString());
    {
        LOCK(m_node.relaypool->cs);
        const auto entry{m_node.relaypool->GetIter(good.GetHash())};
        BOOST_REQUIRE(entry.has_value());
        BOOST_CHECK_EQUAL((*entry)->GetSigOpCost(), 1);
    }
    // Creating a v2 output is standard too now.
    CMutableTransaction create2{CreateValidTransaction({m_coinbase_txns[1]}, {COutPoint{m_coinbase_txns[1]->GetHash(), 0}}, 2, {coinbaseKey},
                                                       {CTxOut{m_coinbase_txns[1]->vout[0].nValue, v2spk}})};
    const auto create_post{Submit(create2)};
    BOOST_CHECK_MESSAGE(create_post.m_result_type == RelayPoolAcceptResult::ResultType::VALID, create_post.m_state.ToString());
}

BOOST_AUTO_TEST_CASE(secp_sunset_evicts_and_refuses)
{
    // The sunset is above the fork, so every output here is witness v2 (D8); the inputs are secp256k1.
    const CScript v2spk{V2Script(MakePQKey(13))};
    while (Height() < SUNSET - 3) MineEmpty();
    BOOST_REQUIRE_EQUAL(Height(), SUNSET - 3);

    // Accepted while the next block is before the sunset.
    CMutableTransaction ecdsa{CreateValidTransaction({m_coinbase_txns[2]}, {COutPoint{m_coinbase_txns[2]->GetHash(), 0}}, 3, {coinbaseKey},
                                                           {CTxOut{m_coinbase_txns[2]->vout[0].nValue, v2spk}})};
    const auto accepted{Submit(ecdsa)};
    BOOST_REQUIRE_MESSAGE(accepted.m_result_type == RelayPoolAcceptResult::ResultType::VALID, accepted.m_state.ToString());

    MineEmpty();
    BOOST_CHECK_EQUAL(Height(), SUNSET - 2);
    BOOST_CHECK(InPool(ecdsa));
    // The tip reaches SUNSET - 1: the next block is under the sunset, so the transaction goes.
    MineEmpty();
    BOOST_CHECK_EQUAL(Height(), SUNSET - 1);
    BOOST_CHECK(!InPool(ecdsa));
    // So a block template built from the pool is valid (CreateNewBlock checks it and throws if not).
    {
        node::BlockAssembler::Options options;
        options.coinbase_output_script = CScript() << OP_RETURN;
        BOOST_CHECK_NO_THROW(node::BlockAssembler(m_node.chainman->ActiveChainstate(), m_node.relaypool.get(), options).CreateNewBlock());
    }

    // A new secp256k1 spend is refused, as non-standard rather than as a consensus failure: a peer a
    // block behind the sunset, or one without the rule, relays it in good faith (F-724 review F1).
    CMutableTransaction late{CreateValidTransaction({m_coinbase_txns[3]}, {COutPoint{m_coinbase_txns[3]->GetHash(), 0}}, 4, {coinbaseKey},
                                                          {CTxOut{m_coinbase_txns[3]->vout[0].nValue, v2spk}})};
    const auto refused{Submit(late)};
    BOOST_CHECK(refused.m_result_type == RelayPoolAcceptResult::ResultType::INVALID);
    BOOST_CHECK(refused.m_state.GetResult() == TxValidationResult::TX_NOT_STANDARD);
    BOOST_CHECK_EQUAL(refused.m_state.GetRejectReason(), "non-mandatory-script-verify-flag (secp256k1 signatures are not valid after the sunset height)");

    // A block cannot carry it.
    CreateAndProcessBlock({late}, CScript() << OP_RETURN, /*chainstate=*/nullptr, /*require_processed=*/false);
    BOOST_CHECK_EQUAL(Height(), SUNSET - 1);

    MineEmpty();
    BOOST_CHECK_EQUAL(Height(), SUNSET);
}

BOOST_AUTO_TEST_CASE(pq_reorg_below_the_fork_drops_v2)
{
    const PQKey k{MakePQKey(12)};
    const CScript v2spk{V2Script(k)};
    const CScript p2pk{GetScriptForRawPubKey(coinbaseKey.GetPubKey())};

    // A confirmed v2 output (valid in a block before the fork), and a plain one beside it.
    const CAmount half{m_coinbase_txns[0]->vout[0].nValue / 2};
    CMutableTransaction create{CreateValidTransaction({m_coinbase_txns[0]}, {COutPoint{m_coinbase_txns[0]->GetHash(), 0}}, 1, {coinbaseKey},
                                                      {CTxOut{half, v2spk}, CTxOut{m_coinbase_txns[0]->vout[0].nValue - half, p2pk}})};
    ProveAtTip(create);
    CreateAndProcessBlock({create}, CScript() << OP_TRUE);
    while (Height() < FORK - 1) MineEmpty();
    BOOST_REQUIRE_EQUAL(Height(), FORK - 1);

    // Next block is the fork: a v2 spend and a new v2 output are accepted, as is a plain spend.
    // Each is anchored one block down, so that the reorg below leaves its proof of work valid.
    // From the fork every output is witness v2 or OP_RETURN (D8).
    const CTxOut v2_out{CTransaction{create}.vout[0]};
    CMutableTransaction spend;
    spend.version = 2;
    spend.vin = {CTxIn{COutPoint{create.GetHash(), 0}}};
    spend.vout = {CTxOut{v2_out.nValue, v2spk}};
    ProveThenSignV2(spend, k, v2_out, /*anchor_depth=*/1);
    const auto spend_res{SubmitProven(spend)};
    BOOST_REQUIRE_MESSAGE(spend_res.m_result_type == RelayPoolAcceptResult::ResultType::VALID, spend_res.m_state.ToString());
    CMutableTransaction create2{CreateValidTransaction({m_coinbase_txns[1]}, {COutPoint{m_coinbase_txns[1]->GetHash(), 0}}, 2, {coinbaseKey},
                                                       {CTxOut{m_coinbase_txns[1]->vout[0].nValue / 2, v2spk},
                                                        CTxOut{m_coinbase_txns[1]->vout[0].nValue - m_coinbase_txns[1]->vout[0].nValue / 2, v2spk}})};
    const auto create2_res{Submit(create2, /*anchor_depth=*/1)};
    BOOST_REQUIRE_MESSAGE(create2_res.m_result_type == RelayPoolAcceptResult::ResultType::VALID, create2_res.m_state.ToString());
    // A child of create2. From the fork every spendable output it could spend is witness v2, so it is
    // also a v2 spend; it goes with its parent either way.
    const CTxOut create2_out{CTransaction{create2}.vout[1]};
    CMutableTransaction child;
    child.version = 2;
    child.vin = {CTxIn{COutPoint{create2.GetHash(), 1}}};
    child.vout = {CTxOut{create2_out.nValue, v2spk}};
    ProveThenSignV2(child, k, create2_out, /*anchor_depth=*/1);
    const auto child_res{SubmitProven(child)};
    BOOST_REQUIRE_MESSAGE(child_res.m_result_type == RelayPoolAcceptResult::ResultType::VALID, child_res.m_state.ToString());
    // A plain spend of a secp256k1 coin into OP_RETURN, which is allowed on both sides of the fork.
    // (It spends a confirmed non-coinbase output: a coinbase young enough for this window would turn
    // immature again in the reorg.)
    CMutableTransaction plain{CreateValidTransaction({MakeTransactionRef(create)}, {COutPoint{create.GetHash(), 1}}, 4, {coinbaseKey},
                                                     {CTxOut{create.vout[1].nValue, CScript() << OP_RETURN}})};
    const auto plain_res{Submit(plain, /*anchor_depth=*/1)};
    BOOST_REQUIRE_MESSAGE(plain_res.m_result_type == RelayPoolAcceptResult::ResultType::VALID, plain_res.m_state.ToString());

    // Reorg back below the fork: the next block is FORK - 1 again, where neither v2 transaction is standard.
    CBlockIndex* tip{WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip())};
    BlockValidationState state;
    BOOST_REQUIRE(m_node.chainman->ActiveChainstate().InvalidateBlock(state, tip));
    BOOST_REQUIRE_EQUAL(Height(), FORK - 2);
    BOOST_CHECK(!InPool(spend));
    BOOST_CHECK(!InPool(create2));
    BOOST_CHECK(!InPool(child));
    BOOST_CHECK(InPool(plain));
}

// D8: from the fork height a block creates only witness v2 and OP_RETURN outputs, the coinbase included.
BOOST_AUTO_TEST_CASE(pq_only_outputs_from_the_fork)
{
    const CScript v2spk{V2Script(MakePQKey(14))};
    const CScript p2wpkh{GetScriptForDestination(WitnessV0KeyHash(coinbaseKey.GetPubKey()))};
    const CScript p2tr{GetScriptForDestination(WitnessV1Taproot(XOnlyPubKey(coinbaseKey.GetPubKey())))};
    // OP_1 <0x4e73>, the inherited pay-to-anchor form (F-677 removed its type), built from raw bytes.
    const CScript p2a{CScript() << OP_1 << std::vector<unsigned char>{0x4e, 0x73}};
    const CScript data{CScript() << OP_RETURN << std::vector<unsigned char>{0x51, 0x48}};
    auto pay = [&](int coinbase, const CScript& spk) {
        const CTransactionRef& cb{m_coinbase_txns[coinbase]};
        return CreateValidTransaction({cb}, {COutPoint{cb->GetHash(), 0}}, coinbase + 1, {coinbaseKey}, {CTxOut{cb->vout[0].nValue, spk}});
    };

    while (Height() < FORK - 2) MineEmpty();
    BOOST_REQUIRE_EQUAL(Height(), FORK - 2);

    // Next block FORK - 1: a P2WPKH output is accepted by the relay pool, and a block with it, and
    // with a P2WPKH coinbase, is valid.
    CMutableTransaction before{pay(0, p2wpkh)};
    const auto before_res{Submit(before)};
    BOOST_CHECK_MESSAGE(before_res.m_result_type == RelayPoolAcceptResult::ResultType::VALID, before_res.m_state.ToString());
    const CBlock last_before{BuildBlock({before}, p2wpkh)};
    BOOST_CHECK_EQUAL(BlockReject(last_before), "");
    BOOST_REQUIRE(Process(last_before));
    BOOST_REQUIRE_EQUAL(Height(), FORK - 1);

    // Next block FORK: the relay pool refuses a P2WPKH output as non-standard (the peer is not
    // punished), and accepts OP_RETURN and witness v2.
    CMutableTransaction after{pay(1, p2wpkh)};
    const auto after_res{Submit(after)};
    BOOST_CHECK(after_res.m_result_type == RelayPoolAcceptResult::ResultType::INVALID);
    BOOST_CHECK(after_res.m_state.GetResult() == TxValidationResult::TX_NOT_STANDARD);
    BOOST_CHECK_EQUAL(after_res.m_state.GetRejectReason(), "output-not-pq");
    // (Only the coinbases of blocks 1 to 3 are mature for block FORK; the refused ones share one.)
    const CTransactionRef& cb2{m_coinbase_txns[2]};
    CMutableTransaction allowed{CreateValidTransaction({cb2}, {COutPoint{cb2->GetHash(), 0}}, 3, {coinbaseKey},
                                                       {CTxOut{1000, data}, CTxOut{cb2->vout[0].nValue - 1000, v2spk}})};
    const auto allowed_res{Submit(allowed)};
    BOOST_CHECK_MESSAGE(allowed_res.m_result_type == RelayPoolAcceptResult::ResultType::VALID, allowed_res.m_state.ToString());
    for (const CScript& spk : {p2tr, p2a}) {
        CMutableTransaction other{pay(1, spk)};
        const auto other_res{Submit(other)};
        BOOST_CHECK(other_res.m_result_type == RelayPoolAcceptResult::ResultType::INVALID);
        BOOST_CHECK_EQUAL(other_res.m_state.GetRejectReason(), "output-not-pq");
    }

    // A block at FORK: invalid with a P2WPKH, Taproot or P2A output, or a P2WPKH coinbase.
    const CScript op_return{CScript() << OP_RETURN};
    BOOST_CHECK_EQUAL(BlockReject(BuildBlock({after}, op_return)), "bad-txns-output-not-pq");
    for (const CScript& spk : {p2tr, p2a}) {
        CMutableTransaction other{pay(1, spk)};
        ProveAtTip(other);
        BOOST_CHECK_EQUAL(BlockReject(BuildBlock({other}, op_return)), "bad-txns-output-not-pq");
    }
    BOOST_CHECK_EQUAL(BlockReject(BuildBlock({}, p2wpkh)), "bad-txns-output-not-pq");
    // Processed, it is stored but not connected (ProcessNewBlock reports only that it was accepted to disk).
    Process(BuildBlock({}, p2wpkh));
    BOOST_CHECK_EQUAL(Height(), FORK - 1);
    // Valid with an OP_RETURN output and a witness v2 one, and with an OP_RETURN or a witness v2 coinbase.
    BOOST_CHECK_EQUAL(BlockReject(BuildBlock({allowed}, op_return)), "");
    const CBlock at_fork{BuildBlock({allowed}, v2spk)};
    BOOST_CHECK_EQUAL(BlockReject(at_fork), "");
    BOOST_REQUIRE(Process(at_fork));
    BOOST_CHECK_EQUAL(Height(), FORK);
}

// F-677: before the fork height the relay pool takes only P2PKH, P2WPKH and OP_RETURN outputs (witness
// v2 stays non-standard until the fork). Every other kind is refused as non-standard, so the peer is
// not punished, with its own reject reason. Blocks are not affected: this is relay policy only.
BOOST_AUTO_TEST_CASE(only_key_hash_outputs_relayed_before_the_fork)
{
    const CPubKey pubkey{coinbaseKey.GetPubKey()};
    const CScript p2pkh{GetScriptForDestination(PKHash(pubkey))};
    const CScript p2wpkh{GetScriptForDestination(WitnessV0KeyHash(pubkey))};
    const CScript data{CScript() << OP_RETURN << std::vector<unsigned char>{0x51, 0x48}};
    const CScript v2spk{V2Script(MakePQKey(15))};
    const CScript p2tr{GetScriptForDestination(WitnessV1Taproot(XOnlyPubKey(pubkey)))};
    const CScript p2sh{GetScriptForDestination(ScriptHash(CScript() << OP_TRUE))};
    const CScript p2a{CScript() << OP_1 << std::vector<unsigned char>{0x4e, 0x73}};
    const CScript p2wsh{GetScriptForDestination(WitnessV0ScriptHash(CScript() << OP_TRUE))};
    const CScript p2pk{GetScriptForRawPubKey(pubkey)};
    const CScript bare_multisig{GetScriptForMultisig(1, {pubkey})};
    const CScript witness_v3{CScript() << OP_3 << std::vector<unsigned char>(32, 0x01)};
    const CScript other{CScript() << OP_TRUE};

    // The next block, 102, is before the fork; the coinbases of blocks 1 and 2 are mature for it.
    MineEmpty();
    BOOST_REQUIRE_EQUAL(Height(), FORK - 2);
    const CTransactionRef& cb0{m_coinbase_txns[0]};
    const CTransactionRef& cb1{m_coinbase_txns[1]};

    for (const CScript& spk : {p2tr, p2sh, p2a, p2wsh, p2pk, bare_multisig, witness_v3, other}) {
        CMutableTransaction refused{CreateValidTransaction({cb0}, {COutPoint{cb0->GetHash(), 0}}, 1, {coinbaseKey},
                                                           {CTxOut{cb0->vout[0].nValue, spk}})};
        const auto res{Submit(refused)};
        BOOST_CHECK(res.m_result_type == RelayPoolAcceptResult::ResultType::INVALID);
        BOOST_CHECK(res.m_state.GetResult() == TxValidationResult::TX_NOT_STANDARD);
        BOOST_CHECK_EQUAL(res.m_state.GetRejectReason(), "output-type-not-allowed");
        BOOST_CHECK(!InPool(refused));
    }
    // An allowed output does not carry a refused one.
    CMutableTransaction mixed{CreateValidTransaction({cb0}, {COutPoint{cb0->GetHash(), 0}}, 1, {coinbaseKey},
                                                     {CTxOut{1000, p2wpkh}, CTxOut{cb0->vout[0].nValue - 1000, p2tr}})};
    BOOST_CHECK_EQUAL(Submit(mixed).m_state.GetRejectReason(), "output-type-not-allowed");

    // Witness v2 stays refused before the fork, as before (anyone could take it until its rules apply).
    CMutableTransaction v2{CreateValidTransaction({cb0}, {COutPoint{cb0->GetHash(), 0}}, 1, {coinbaseKey},
                                                  {CTxOut{cb0->vout[0].nValue, v2spk}})};
    BOOST_CHECK_EQUAL(Submit(v2).m_state.GetRejectReason(), "scriptpubkey");

    // P2PKH, P2WPKH and OP_RETURN outputs are accepted.
    CMutableTransaction allowed{CreateValidTransaction({cb1}, {COutPoint{cb1->GetHash(), 0}}, 2, {coinbaseKey},
                                                       {CTxOut{1000, p2pkh}, CTxOut{1000, data}, CTxOut{cb1->vout[0].nValue - 2000, p2wpkh}})};
    const auto allowed_res{Submit(allowed)};
    BOOST_CHECK_MESSAGE(allowed_res.m_result_type == RelayPoolAcceptResult::ResultType::VALID, allowed_res.m_state.ToString());
    BOOST_CHECK(InPool(allowed));
}

// D8: a relay-pool transaction with a P2WPKH output, accepted while the next block was before the
// fork, is gone once a reorg brings the next block to the fork or past it.
BOOST_FIXTURE_TEST_CASE(pq_reorg_into_the_fork_drops_non_pq_outputs, PQLateForkSetup)
{
    constexpr int FORK{LATE_FORK};
    const CScript p2wpkh{GetScriptForDestination(WitnessV0KeyHash(coinbaseKey.GetPubKey()))};
    auto pay = [&](int coinbase, const CScript& spk) {
        const CTransactionRef& cb{m_coinbase_txns[coinbase]};
        return CreateValidTransaction({cb}, {COutPoint{cb->GetHash(), 0}}, coinbase + 1, {coinbaseKey}, {CTxOut{cb->vout[0].nValue, spk}});
    };
    while (Height() < FORK - 3) MineEmpty();
    BOOST_REQUIRE_EQUAL(Height(), FORK - 3);
    CBlockIndex* base{WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip())};

    // The longer branch, up to the fork, made first and then set aside.
    MineEmpty();
    CBlockIndex* branch_first{WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip())};
    MineEmpty();
    MineEmpty();
    BOOST_REQUIRE_EQUAL(Height(), FORK);
    {
        BlockValidationState state;
        BOOST_REQUIRE(m_node.chainman->ActiveChainstate().InvalidateBlock(state, branch_first));
    }
    BOOST_REQUIRE_EQUAL(Height(), FORK - 3);

    // The active branch: one block at FORK - 2 confirming a P2WPKH payment, and three more in the
    // pool (next block FORK - 1): one with a P2WPKH output, one with OP_RETURN.
    // All are anchored at the common base, so the reorg leaves their proof of work valid.
    CMutableTransaction confirmed{pay(0, p2wpkh)};
    ProveAtTip(confirmed);
    CreateAndProcessBlock({confirmed}, CScript() << OP_RETURN);
    BOOST_REQUIRE_EQUAL(Height(), FORK - 2);
    CMutableTransaction pooled{pay(1, p2wpkh)};
    const auto pooled_res{Submit(pooled, /*anchor_depth=*/1)};
    BOOST_REQUIRE_MESSAGE(pooled_res.m_result_type == RelayPoolAcceptResult::ResultType::VALID, pooled_res.m_state.ToString());
    CMutableTransaction data{pay(2, CScript() << OP_RETURN)};
    const auto data_res{Submit(data, /*anchor_depth=*/1)};
    BOOST_REQUIRE_MESSAGE(data_res.m_result_type == RelayPoolAcceptResult::ResultType::VALID, data_res.m_state.ToString());
    BOOST_REQUIRE(base == WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip()->pprev));

    // Reorg to the longer branch: the next block is FORK + 1. Neither the pooled transaction nor the
    // one from the disconnected block may stay; the OP_RETURN one does.
    {
        LOCK(cs_main);
        m_node.chainman->ActiveChainstate().ResetBlockFailureFlags(branch_first);
    }
    BlockValidationState state;
    BOOST_REQUIRE(m_node.chainman->ActiveChainstate().ActivateBestChain(state));
    BOOST_REQUIRE_EQUAL(Height(), FORK);
    BOOST_CHECK(!InPool(pooled));
    BOOST_CHECK(!InPool(confirmed));
    BOOST_CHECK(InPool(data));
    {
        node::BlockAssembler::Options options;
        options.coinbase_output_script = CScript() << OP_RETURN;
        BOOST_CHECK_NO_THROW(node::BlockAssembler(m_node.chainman->ActiveChainstate(), m_node.relaypool.get(), options).CreateNewBlock());
    }
}

// F-623: a v2 spend signed DEFAULT commits to its PoW tail. Re-ground by someone without the key, it
// is invalid from the fork, in the relay pool and in a block. (Before the fork a v2 program is an
// unknown witness version, so the tail cannot matter there: pq_tests covers that.)
BOOST_AUTO_TEST_CASE(pq_reground_v2_spend_is_invalid)
{
    const PQKey k{MakePQKey(15)};
    const CScript v2spk{V2Script(k)};
    CMutableTransaction create{CreateValidTransaction({m_coinbase_txns[0]}, {COutPoint{m_coinbase_txns[0]->GetHash(), 0}}, 1, {coinbaseKey},
                                                      {CTxOut{m_coinbase_txns[0]->vout[0].nValue, v2spk}})};
    ProveAtTip(create);
    CreateAndProcessBlock({create}, CScript() << OP_TRUE);
    while (Height() < FORK - 1) MineEmpty();
    BOOST_REQUIRE_EQUAL(Height(), FORK - 1);
    const CTxOut v2_out{CTransaction{create}.vout[0]};

    CMutableTransaction signed_tx;
    signed_tx.version = 2;
    signed_tx.vin = {CTxIn{COutPoint{create.GetHash(), 0}}};
    signed_tx.vout = {CTxOut{v2_out.nValue, v2spk}};
    ProveThenSignV2(signed_tx, k, v2_out);
    // Whoever holds the signed transaction grinds a new tail at another anchor; the witness is unchanged.
    CMutableTransaction reground{signed_tx};
    ProveAtTip(reground, /*anchor_depth=*/1);
    BOOST_REQUIRE(reground.GetHash() != signed_tx.GetHash());
    BOOST_REQUIRE(reground.vin[0].scriptWitness.stack == signed_tx.vin[0].scriptWitness.stack);

    BOOST_CHECK_EQUAL(BlockReject(BuildBlock({reground}, v2spk)), "mandatory-script-verify-flag-failed (Invalid SLH-DSA signature)");
    BOOST_CHECK_EQUAL(BlockReject(BuildBlock({signed_tx}, v2spk)), "");
    const auto refused{SubmitProven(reground)};
    BOOST_CHECK(refused.m_result_type == RelayPoolAcceptResult::ResultType::INVALID);
    BOOST_CHECK_EQUAL(refused.m_state.GetRejectReason(), "non-mandatory-script-verify-flag (Invalid SLH-DSA signature)");
    const auto accepted{SubmitProven(signed_tx)};
    BOOST_CHECK_MESSAGE(accepted.m_result_type == RelayPoolAcceptResult::ResultType::VALID, accepted.m_state.ToString());
}

// F-623 (e): relay policy refuses a replacement that differs from its conflict only in the PoW tail,
// however much more surplus work it carries and whatever its signatures commit to: a secp256k1 spend
// before the fork, and v2 spends signed DEFAULT and ANYONECANPAY|ALL after it. Policy only: a block
// may still carry such a variant where its signatures hold.
BOOST_AUTO_TEST_CASE(tail_only_replacement_is_refused)
{
    // At most half the proof hash of tx: at least twice its work (work is 2^256 / (hash + 1), in
    // integers), so strictly more surplus work at the same size and anchor.
    auto half_hash = [](const CMutableTransaction& tx) {
        return ArithToUint256(((UintToArith256(cuckatoo::CuckatooProofHash(tx.nCycle)) + 1) >> 1) - 1);
    };
    // The same transaction, re-ground at the tip with that: surplus work alone would let it replace the original.
    auto more_work_variant = [&](const CMutableTransaction& original) {
        CMutableTransaction variant{original};
        ProveAtTip(variant, /*anchor_depth=*/0, half_hash(original));
        BOOST_REQUIRE(variant.GetHash() != original.GetHash());
        return variant;
    };
    auto check_refused = [&](const CMutableTransaction& original, const CMutableTransaction& variant, const std::string& what) {
        const auto res{SubmitProven(variant)};
        BOOST_CHECK_MESSAGE(res.m_result_type == RelayPoolAcceptResult::ResultType::INVALID, what + ": accepted");
        BOOST_CHECK_EQUAL(res.m_state.GetRejectReason(), "replacement-pow-tail-only");
        BOOST_CHECK_MESSAGE(InPool(original), what + ": original evicted");
        BOOST_CHECK_MESSAGE(!InPool(variant), what + ": variant pooled");
    };

    const PQKey k{MakePQKey(16)};
    const CScript v2spk{V2Script(k)};
    const CScript p2wpkh{GetScriptForDestination(WitnessV0KeyHash(coinbaseKey.GetPubKey()))};
    BOOST_REQUIRE_EQUAL(Height(), 100);

    // Two v2 outputs, confirmed before the fork (block 101).
    const CAmount half{m_coinbase_txns[0]->vout[0].nValue / 2};
    CMutableTransaction create{CreateValidTransaction({m_coinbase_txns[0]}, {COutPoint{m_coinbase_txns[0]->GetHash(), 0}}, 1, {coinbaseKey},
                                                      {CTxOut{half, v2spk}, CTxOut{m_coinbase_txns[0]->vout[0].nValue - half, v2spk}})};
    ProveAtTip(create);
    CreateAndProcessBlock({create}, CScript() << OP_TRUE);
    // Next block 102, before the fork: a secp256k1 spend, whose signature never covers the tail.
    CMutableTransaction secp{CreateValidTransaction({m_coinbase_txns[1]}, {COutPoint{m_coinbase_txns[1]->GetHash(), 0}}, 2, {coinbaseKey},
                                                    {CTxOut{m_coinbase_txns[1]->vout[0].nValue, p2wpkh}})};
    const auto secp_res{Submit(secp)};
    BOOST_REQUIRE_MESSAGE(secp_res.m_result_type == RelayPoolAcceptResult::ResultType::VALID, secp_res.m_state.ToString());
    check_refused(secp, more_work_variant(secp), "secp256k1");

    // Control: a conflict with another body (a different output) still replaces by surplus work.
    const CScript other_p2wpkh{GetScriptForDestination(WitnessV0KeyHash(GenerateRandomKey().GetPubKey()))};
    CMutableTransaction other{CreateValidTransaction({m_coinbase_txns[1]}, {COutPoint{m_coinbase_txns[1]->GetHash(), 0}}, 2, {coinbaseKey},
                                                     {CTxOut{m_coinbase_txns[1]->vout[0].nValue, other_p2wpkh}})};
    ProveAtTip(other, /*anchor_depth=*/0, half_hash(secp));
    const auto other_res{SubmitProven(other)};
    BOOST_CHECK_MESSAGE(other_res.m_result_type == RelayPoolAcceptResult::ResultType::VALID, other_res.m_state.ToString());
    BOOST_CHECK(InPool(other));
    BOOST_CHECK(!InPool(secp));

    while (Height() < FORK - 1) MineEmpty();
    BOOST_REQUIRE_EQUAL(Height(), FORK - 1);

    for (const uint8_t ht : {uint8_t{SIGHASH_DEFAULT}, uint8_t{SIGHASH_ANYONECANPAY | SIGHASH_ALL}}) {
        const uint32_t n{ht == SIGHASH_DEFAULT ? 0U : 1U};
        const CTxOut spent{CTransaction{create}.vout[n]};
        CMutableTransaction spend;
        spend.version = 2;
        spend.vin = {CTxIn{COutPoint{create.GetHash(), n}}};
        spend.vout = {CTxOut{spent.nValue, v2spk}};
        ProveThenSignV2(spend, k, spent, /*anchor_depth=*/0, ht);
        const auto res{SubmitProven(spend)};
        BOOST_REQUIRE_MESSAGE(res.m_result_type == RelayPoolAcceptResult::ResultType::VALID, res.m_state.ToString());
        const CMutableTransaction variant{more_work_variant(spend)};
        check_refused(spend, variant, strprintf("v2, hash type %#x", int{ht}));
        // The ANYONECANPAY|ALL signature does not commit to the tail, so a miner may still mine the variant.
        if (ht != SIGHASH_DEFAULT) BOOST_CHECK_EQUAL(BlockReject(BuildBlock({variant}, v2spk)), "");
    }
}

BOOST_AUTO_TEST_SUITE_END()
