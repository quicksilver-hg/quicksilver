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
#include <test/util/pq_chain.h>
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
    BOOST_REQUIRE_EQUAL(Height(), 100);

    // Next block 101, before the fork: a 32-byte v2 output is valid in a block.
    CMutableTransaction create{CreateValidTransaction({m_coinbase_txns[0]}, {COutPoint{m_coinbase_txns[0]->GetHash(), 0}}, 1, {coinbaseKey},
                                                      {CTxOut{m_coinbase_txns[0]->vout[0].nValue, v2spk}})};
    ProveAtTip(create);
    CreateAndProcessBlock({create}, CScript() << OP_TRUE);
    BOOST_REQUIRE_EQUAL(Height(), 101);
    const CTxOut v2_out{CTransaction{create}.vout[0]};

    // From the fork the spend pays witness v2, as every output must (D8). That output has no legacy
    // sigops, so the sigop cost below is the v2 input's alone.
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

    MineEmpty();
    BOOST_REQUIRE_EQUAL(Height(), FORK - 1);
    // Next block is the fork: a bad v2 spend is refused, a good one accepted. The refusal is a
    // consensus failure: a 32-byte v2 program is an SLH-DSA key at every height (F-726 Task 10).
    CMutableTransaction bad_spend{v2_spend(Bytes(SLHDSA_SIGNATURE_SIZE, 0x01), v2spk)};
    CMutableTransaction good{v2_spend({}, v2spk)};
    const auto bad{SubmitProven(bad_spend)};
    BOOST_CHECK(bad.m_result_type == RelayPoolAcceptResult::ResultType::INVALID);
    BOOST_CHECK(bad.m_state.GetResult() == TxValidationResult::TX_CONSENSUS);
    BOOST_CHECK_EQUAL(bad.m_state.GetRejectReason(), "mandatory-script-verify-flag-failed (Invalid SLH-DSA signature)");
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

BOOST_AUTO_TEST_CASE(pq_only_outputs_from_the_fork)
{
    const CScript v2spk{V2Script(MakePQKey(14))};
    const CScript p2wpkh{GetScriptForDestination(WitnessV0KeyHash(coinbaseKey.GetPubKey()))};
    // OP_1 <32 bytes>, the inherited Taproot form (F-726 removed it), built from raw bytes.
    const CScript p2tr{CScript() << OP_1 << Bytes(32, 0x5a)};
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
        BOOST_CHECK(other_res.m_state.GetResult() == TxValidationResult::TX_NOT_STANDARD);
        // F-726: the solver no longer knows witness v1 or any version but 0 and 2, so these
        // outputs are non-standard before the post-quantum output rule is reached.
        BOOST_CHECK_EQUAL(other_res.m_state.GetRejectReason(), "scriptpubkey");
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

// Witness v2 with a 32-byte program is an SLH-DSA public key at every height (owner ruling 2026-12-24,
// F-726 Task 10): below the fork a v2 spend must carry a valid SLH-DSA signature, in a block and in
// the relay pool, as it must from the fork.
BOOST_FIXTURE_TEST_CASE(pq_v2_spend_verified_below_the_fork, PQLateForkSetup)
{
    const PQKey k{MakePQKey(16)};
    const CScript v2spk{V2Script(k)};
    const CScript p2wpkh{GetScriptForDestination(WitnessV0KeyHash(coinbaseKey.GetPubKey()))};
    CMutableTransaction create{CreateValidTransaction({m_coinbase_txns[0]}, {COutPoint{m_coinbase_txns[0]->GetHash(), 0}}, 1, {coinbaseKey},
                                                      {CTxOut{m_coinbase_txns[0]->vout[0].nValue, v2spk}})};
    ProveAtTip(create);
    CreateAndProcessBlock({create}, CScript() << OP_RETURN);
    BOOST_REQUIRE_EQUAL(Height(), 101);
    const CTxOut v2_out{CTransaction{create}.vout[0]};
    // The next block, 102, is below the fork.
    BOOST_REQUIRE(!IsPQActiveAt(Height() + 1, m_node.chainman->GetConsensus()));
    BOOST_REQUIRE_LT(Height() + 1, LATE_FORK);

    // A spend of the v2 output to P2WPKH (allowed below the fork) with the given witness stack, proved
    // at the tip; or, with no stack, proved and then signed with k (F-623).
    auto v2_spend = [&](const std::optional<std::vector<Bytes>>& stack) {
        CMutableTransaction spend;
        spend.version = 2;
        spend.vin = {CTxIn{COutPoint{create.GetHash(), 0}}};
        spend.vout = {CTxOut{v2_out.nValue, p2wpkh}};
        if (stack) {
            spend.vin[0].scriptWitness.stack = *stack;
            ProveAtTip(spend);
        } else {
            ProveThenSignV2(spend, k, v2_out);
        }
        return spend;
    };
    const CMutableTransaction no_witness{v2_spend(std::vector<Bytes>{})};
    const CMutableTransaction empty_sig{v2_spend(std::vector<Bytes>{Bytes{}})};
    const CMutableTransaction invalid_sig{v2_spend(std::vector<Bytes>{Bytes(SLHDSA_SIGNATURE_SIZE, 0x01)})};
    const CMutableTransaction good{v2_spend(std::nullopt)};

    BOOST_CHECK_EQUAL(BlockReject(BuildBlock({no_witness}, CScript() << OP_RETURN)), "mandatory-script-verify-flag-failed (Witness program was passed an empty witness)");
    BOOST_CHECK_EQUAL(BlockReject(BuildBlock({empty_sig}, CScript() << OP_RETURN)), "mandatory-script-verify-flag-failed (Invalid SLH-DSA signature size)");
    BOOST_CHECK_EQUAL(BlockReject(BuildBlock({invalid_sig}, CScript() << OP_RETURN)), "mandatory-script-verify-flag-failed (Invalid SLH-DSA signature)");
    BOOST_CHECK_EQUAL(BlockReject(BuildBlock({good}, CScript() << OP_RETURN)), "");

    // The relay pool: an invalid signature is a consensus failure, a valid spend is accepted.
    const auto refused{SubmitProven(invalid_sig)};
    BOOST_CHECK(refused.m_result_type == RelayPoolAcceptResult::ResultType::INVALID);
    BOOST_CHECK(refused.m_state.GetResult() == TxValidationResult::TX_CONSENSUS);
    BOOST_CHECK_EQUAL(refused.m_state.GetRejectReason(), "mandatory-script-verify-flag-failed (Invalid SLH-DSA signature)");
    const auto accepted{SubmitProven(good)};
    BOOST_CHECK_MESSAGE(accepted.m_result_type == RelayPoolAcceptResult::ResultType::VALID, accepted.m_state.ToString());
    {
        LOCK(m_node.relaypool->cs);
        const auto entry{m_node.relaypool->GetIter(good.GetHash())};
        BOOST_REQUIRE(entry.has_value());
        BOOST_CHECK_EQUAL((*entry)->GetSigOpCost(), 1);
    }

    // And the valid spend connects below the fork.
    const CBlock below{BuildBlock({good}, CScript() << OP_RETURN)};
    BOOST_REQUIRE(Process(below));
    BOOST_CHECK_EQUAL(Height(), 102);
}

// F-623: a v2 spend signed DEFAULT commits to its PoW tail. Re-ground by someone without the key, it
// is invalid, in the relay pool and in a block.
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
    BOOST_CHECK_EQUAL(refused.m_state.GetRejectReason(), "mandatory-script-verify-flag-failed (Invalid SLH-DSA signature)");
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
