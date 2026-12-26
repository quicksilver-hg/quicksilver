// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// F-726: fail-closed spent-output types. At every height an input may spend only a P2PKH, a P2WPKH
// or a witness v2 (SLH-DSA) output (Consensus::IsSpendableOutputScript, checked in
// Consensus::CheckTxInputs); every other output type is refused as "bad-txns-spent-output-type",
// however its script would have been satisfied.

#include <addresstype.h>
#include <coins.h>
#include <consensus/amount.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <crypto/sha256.h>
#include <hash.h>
#include <key.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <test/util/pq.h>
#include <test/util/pq_chain.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/string.h>

#include <string>
#include <utility>
#include <vector>

#include <boost/test/unit_test.hpp>

using namespace pq_test;

namespace {

CScript P2SHOf(const CScript& redeem)
{
    const uint160 h{Hash160(redeem)};
    return CScript() << OP_HASH160 << Bytes(h.begin(), h.end()) << OP_EQUAL;
}

CScript P2WSHOf(const CScript& witness_script)
{
    uint256 h;
    CSHA256().Write(witness_script.data(), witness_script.size()).Finalize(h.begin());
    return CScript() << OP_0 << Bytes(h.begin(), h.end());
}

CScript Multisig(int required, const std::vector<CPubKey>& keys)
{
    CScript s;
    s << CScript::EncodeOP_N(required);
    for (const CPubKey& k : keys) s << ToByteVector(k);
    s << CScript::EncodeOP_N(keys.size()) << OP_CHECKMULTISIG;
    return s;
}

CKey KeyFrom(unsigned char tweak, bool compressed = true)
{
    std::vector<unsigned char> secret(32, 0);
    secret[31] = tweak;
    CKey k;
    k.Set(secret.begin(), secret.end(), compressed);
    return k;
}

//! Every removed output type, each with a name for the failure message.
std::vector<std::pair<std::string, CScript>> RemovedTypes()
{
    const CPubKey a{KeyFrom(1).GetPubKey()}, b{KeyFrom(2).GetPubKey()}, c{KeyFrom(3).GetPubKey()};
    const CPubKey u{KeyFrom(4, /*compressed=*/false).GetPubKey()};
    std::vector<std::pair<std::string, CScript>> types{
        {"P2SH", P2SHOf(CScript() << OP_TRUE)},
        {"P2WSH", CScript() << OP_0 << Bytes(32, 0x5a)},
        {"P2TR", CScript() << OP_1 << Bytes(32, 0x5a)},
        {"bare 1-of-1 multisig", Multisig(1, {a})},
        {"bare 2-of-3 multisig", Multisig(2, {a, b, c})},
        {"P2PK compressed", CScript() << ToByteVector(a) << OP_CHECKSIG},
        {"P2PK uncompressed", CScript() << ToByteVector(u) << OP_CHECKSIG},
        {"OP_3 <32>", CScript() << OP_3 << Bytes(32, 0x5a)},
        {"OP_TRUE", CScript() << OP_TRUE},
        {"empty", CScript()},
        // Near misses of the three spendable shapes.
        {"OP_0 <21>", CScript() << OP_0 << Bytes(21, 0x5a)},
        {"P2PKH with a trailing OP_NOP", GetScriptForDestination(PKHash(a)) << OP_NOP},
        {"P2PKH-shaped with OP_EQUAL", CScript() << OP_DUP << OP_HASH160 << Bytes(20, 0x5a) << OP_EQUAL << OP_CHECKSIG},
    };
    for (size_t n = 2; n <= 40; ++n) {
        types.emplace_back("OP_16 <" + util::ToString(n) + ">", CScript() << OP_16 << Bytes(n, 0x5a));
        if (n != 32) types.emplace_back("OP_2 <" + util::ToString(n) + ">", CScript() << OP_2 << Bytes(n, 0x5a));
    }
    return types;
}

//! CheckTxInputs on a transaction spending one non-coinbase output of spk.
TxValidationState CheckSpend(const CScript& spk, int spend_height)
{
    CCoinsView base;
    CCoinsViewCache view{&base};
    const COutPoint prevout{Txid::FromUint256(uint256::ONE), 0};
    const CAmount amount{50 * COIN};
    view.AddCoin(prevout, Coin{CTxOut{amount, spk}, /*nHeightIn=*/0, /*fCoinBaseIn=*/false}, /*possible_overwrite=*/false);
    CMutableTransaction tx;
    tx.vin.emplace_back(prevout);
    tx.vout.emplace_back(amount, GetScriptForDestination(WitnessV0KeyHash(KeyFrom(9).GetPubKey())));
    TxValidationState state;
    (void)Consensus::CheckTxInputs(CTransaction{tx}, state, view, spend_height);
    return state;
}

//! Mainnet: the first block, the last before the fork (27000), the fork, and the first after the
//! secp256k1 sunset (27288). The type check does not depend on the height.
constexpr int HEIGHTS[]{1, 26999, 27000, 27289};

} // namespace

BOOST_FIXTURE_TEST_SUITE(spent_output_type_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(check_tx_inputs_refuses_removed_types)
{
    for (const auto& [name, spk] : RemovedTypes()) {
        BOOST_CHECK_MESSAGE(!Consensus::IsSpendableOutputScript(spk), name);
        for (const int height : HEIGHTS) {
            const TxValidationState state{CheckSpend(spk, height)};
            BOOST_CHECK_MESSAGE(state.IsInvalid(), name << " at " << height);
            BOOST_CHECK_MESSAGE(state.GetResult() == TxValidationResult::TX_CONSENSUS, name << " at " << height);
            BOOST_CHECK_MESSAGE(state.GetRejectReason() == "bad-txns-spent-output-type",
                                name << " at " << height << ": " << state.GetRejectReason());
        }
    }
}

BOOST_AUTO_TEST_CASE(check_tx_inputs_accepts_spendable_types)
{
    const CPubKey key{KeyFrom(5).GetPubKey()};
    const std::vector<std::pair<std::string, CScript>> spendable{
        {"P2PKH", GetScriptForDestination(PKHash(key))},
        {"P2WPKH", GetScriptForDestination(WitnessV0KeyHash(key))},
        {"witness v2", V2Script(MakePQKey(5))},
    };
    for (const auto& [name, spk] : spendable) {
        BOOST_CHECK_MESSAGE(Consensus::IsSpendableOutputScript(spk), name);
        for (const int height : HEIGHTS) {
            const TxValidationState state{CheckSpend(spk, height)};
            BOOST_CHECK_MESSAGE(state.IsValid(), name << " at " << height << ": " << state.ToString());
        }
    }
}

namespace {

constexpr int SOT_FORK{110};

struct SpentOutputTypeChainSetup : public PQChainSetup {
    SpentOutputTypeChainSetup() : PQChainSetup{{"-testactivationheight=pqfork@110", "-testactivationheight=secpsunset@113"}} {}
};

//! A legacy (BASE) signature by key over input in_pos, which spends script_code.
Bytes LegacySig(const CKey& key, const CMutableTransaction& tx, unsigned int in_pos, const CScript& script_code, CAmount amount)
{
    const uint256 hash{SignatureHash(script_code, tx, in_pos, SIGHASH_ALL, amount, SigVersion::BASE)};
    Bytes sig;
    Assert(key.Sign(hash, sig));
    sig.push_back(SIGHASH_ALL);
    return sig;
}

} // namespace

BOOST_FIXTURE_TEST_CASE(blocks_refuse_spends_of_removed_types, SpentOutputTypeChainSetup)
{
    const CKey ka{KeyFrom(11)}, kb{KeyFrom(12)}, kc{KeyFrom(13)};
    const CKey ku{KeyFrom(14, /*compressed=*/false)};
    const PQKey pq{MakePQKey(15)};
    const CScript op_true{CScript() << OP_TRUE};
    const CScript multisig_1of1{Multisig(1, {ka.GetPubKey()})};
    const CScript multisig_2of3{Multisig(2, {ka.GetPubKey(), kb.GetPubKey(), kc.GetPubKey()})};
    const CScript p2pk{CScript() << ToByteVector(ka.GetPubKey()) << OP_CHECKSIG};
    const CScript p2pk_u{CScript() << ToByteVector(ku.GetPubKey()) << OP_CHECKSIG};
    const CScript p2sh{P2SHOf(op_true)};
    const CScript p2wsh{P2WSHOf(op_true)};
    const CScript p2tr{CScript() << OP_1 << Bytes(32, 0x5a)};
    const CScript p2pkh{GetScriptForDestination(PKHash(ka.GetPubKey()))};
    const CScript p2wpkh{GetScriptForDestination(WitnessV0KeyHash(ka.GetPubKey()))};
    const CScript v2spk{V2Script(pq)};
    const CScript op_return{CScript() << OP_RETURN};

    // Block 101: one output of each type, all paid from a mature P2PKH coinbase.
    const std::vector<CScript> removed{op_true, multisig_1of1, multisig_2of3, p2pk, p2pk_u, p2sh, p2wsh, p2tr};
    std::vector<CScript> spks{removed};
    spks.push_back(p2pkh);
    spks.push_back(p2wpkh);
    spks.push_back(v2spk);
    const CTransactionRef& cb{m_coinbase_txns[0]};
    const CAmount each{cb->vout[0].nValue / static_cast<CAmount>(spks.size())};
    std::vector<CTxOut> outs;
    for (const CScript& spk : spks) outs.emplace_back(each, spk);
    outs.back().nValue += cb->vout[0].nValue - each * static_cast<CAmount>(spks.size());
    CMutableTransaction fund{CreateValidTransaction({cb}, {COutPoint{cb->GetHash(), 0}}, 1, {coinbaseKey}, outs)};
    ProveAtTip(fund);
    const CBlock fund_block{BuildBlock({fund}, op_return)};
    BOOST_REQUIRE_EQUAL(BlockReject(fund_block), "");
    BOOST_REQUIRE(Process(fund_block));
    BOOST_REQUIRE_EQUAL(Height(), 101);
    const Txid fund_id{fund.GetHash()};

    // A spend of output n of fund, each satisfying its script as the inherited rules would have
    // required (real signatures where the script checks one), paying out_spk.
    auto spend = [&](size_t n, const CScript& out_spk) {
        const CTxOut& spent{fund.vout[n]};
        CMutableTransaction tx;
        tx.vin.emplace_back(COutPoint{fund_id, static_cast<uint32_t>(n)});
        tx.vout.emplace_back(spent.nValue, out_spk);
        const CScript& spk{spent.scriptPubKey};
        if (spk == op_true) {
            // Nothing to push: OP_TRUE leaves true on the stack.
        } else if (spk == multisig_1of1) {
            tx.vin[0].scriptSig = CScript() << OP_0 << LegacySig(ka, tx, 0, spk, spent.nValue);
        } else if (spk == multisig_2of3) {
            tx.vin[0].scriptSig = CScript() << OP_0 << LegacySig(ka, tx, 0, spk, spent.nValue) << LegacySig(kb, tx, 0, spk, spent.nValue);
        } else if (spk == p2pk) {
            tx.vin[0].scriptSig = CScript() << LegacySig(ka, tx, 0, spk, spent.nValue);
        } else if (spk == p2pk_u) {
            tx.vin[0].scriptSig = CScript() << LegacySig(ku, tx, 0, spk, spent.nValue);
        } else if (spk == p2sh) {
            tx.vin[0].scriptSig = CScript() << Bytes(op_true.begin(), op_true.end());
        } else if (spk == p2wsh) {
            tx.vin[0].scriptWitness.stack = {Bytes(op_true.begin(), op_true.end())};
        } else if (spk == p2tr) {
            // A key-path-shaped witness: a 64-byte signature (the Taproot signer is gone).
            tx.vin[0].scriptWitness.stack = {Bytes(64, 0x01)};
        } else if (spk == p2pkh) {
            tx.vin[0].scriptSig = CScript() << LegacySig(ka, tx, 0, spk, spent.nValue) << ToByteVector(ka.GetPubKey());
        } else if (spk == p2wpkh) {
            const uint256 hash{SignatureHash(p2pkh, tx, 0, SIGHASH_ALL, spent.nValue, SigVersion::WITNESS_V0)};
            Bytes sig;
            Assert(ka.Sign(hash, sig));
            sig.push_back(SIGHASH_ALL);
            tx.vin[0].scriptWitness.stack = {sig, ToByteVector(ka.GetPubKey())};
        }
        if (spk == v2spk) {
            ProveThenSignV2(tx, pq, spent);
        } else {
            ProveAtTip(tx);
        }
        return tx;
    };

    // Below the fork (block 102): every removed type is refused, however its script is satisfied.
    for (size_t n = 0; n < removed.size(); ++n) {
        const std::string reason{BlockReject(BuildBlock({spend(n, p2wpkh)}, op_return))};
        BOOST_CHECK_MESSAGE(reason == "bad-txns-spent-output-type", "output " << n << " below the fork: " << reason);
    }
    // P2PKH and P2WPKH spends are valid below the fork.
    const size_t i_p2pkh{removed.size()}, i_p2wpkh{removed.size() + 1}, i_v2{removed.size() + 2};
    const CMutableTransaction spend_p2pkh{spend(i_p2pkh, p2wpkh)};
    const CMutableTransaction spend_p2wpkh{spend(i_p2wpkh, p2wpkh)};
    const CBlock below{BuildBlock({spend_p2pkh, spend_p2wpkh}, op_return)};
    BOOST_CHECK_EQUAL(BlockReject(below), "");
    BOOST_REQUIRE(Process(below));
    BOOST_REQUIRE_EQUAL(Height(), 102);

    // From the fork: still refused (outputs witness v2 so that the output rule passes).
    while (Height() < SOT_FORK - 1) MineEmpty();
    BOOST_REQUIRE_EQUAL(Height(), SOT_FORK - 1);
    for (size_t n = 0; n < removed.size(); ++n) {
        const std::string reason{BlockReject(BuildBlock({spend(n, v2spk)}, op_return))};
        BOOST_CHECK_MESSAGE(reason == "bad-txns-spent-output-type", "output " << n << " at the fork: " << reason);
    }
    // A witness v2 spend is valid after the fork.
    const CBlock at_fork{BuildBlock({spend(i_v2, v2spk)}, op_return)};
    BOOST_CHECK_EQUAL(BlockReject(at_fork), "");
    BOOST_REQUIRE(Process(at_fork));
    BOOST_CHECK_EQUAL(Height(), SOT_FORK);
}

BOOST_AUTO_TEST_SUITE_END()
