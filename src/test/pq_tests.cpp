// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Witness v2 (SLH-DSA-SHA2-128s) and the secp256k1 sunset (F-724): consensus, policy and types.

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
#include <node/psqt.h>
#include <policy/policy.h>
#include <pow.h>
#include <psqt.h>
#include <rpc/util.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <test/util/pq.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <test/util/transaction_utils.h>
#include <txrelaypool.h>
#include <validation.h>

#include <array>
#include <functional>
#include <limits>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

namespace {

using namespace pq_test;

//! A one-input spend of a fresh output with this scriptPubKey.
struct Spend {
    CTxOut spent;
    CMutableTransaction tx;

    explicit Spend(const CScript& spk, CAmount value = 7 * COIN)
    {
        const CTransaction credit{BuildCreditingTransaction(spk, value)};
        spent = credit.vout[0];
        tx = BuildSpendingTransaction(CScript(), CScriptWitness(), credit);
        tx.version = 2;
        tx.vout[0].scriptPubKey = CScript() << OP_0 << Bytes(20, 0x42);
    }

    bool Verify(unsigned int flags, ScriptError& err) const
    {
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{spent});
        return VerifyScript(tx.vin[0].scriptSig, spent.scriptPubKey, &tx.vin[0].scriptWitness, flags,
                            MutableTransactionSignatureChecker(&tx, 0, spent.nValue, txdata, MissingDataBehavior::ASSERT_FAIL), &err);
    }
};

void CheckResult(const Spend& s, unsigned int flags, ScriptError expected, const std::string& what)
{
    ScriptError err;
    const bool ok{s.Verify(flags, err)};
    BOOST_CHECK_MESSAGE(ok == (expected == SCRIPT_ERR_OK), what + ": " + ScriptErrorString(err));
    BOOST_CHECK_MESSAGE(err == expected, what + ": got " + ScriptErrorString(err) + ", expected " + ScriptErrorString(expected));
}

const std::array<uint8_t, 7> HASH_TYPES{SIGHASH_DEFAULT, SIGHASH_ALL, SIGHASH_NONE, SIGHASH_SINGLE,
                                        SIGHASH_ANYONECANPAY | SIGHASH_ALL, SIGHASH_ANYONECANPAY | SIGHASH_NONE,
                                        SIGHASH_ANYONECANPAY | SIGHASH_SINGLE};

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(pq_constants_and_types)
{
    BOOST_CHECK_EQUAL(SLHDSA_SIGNATURE_SIZE, slhdsa::SIGNATURE_SIZE);
    BOOST_CHECK_EQUAL(WITNESS_V2_SLHDSA_SIZE, slhdsa::PUBLIC_KEY_SIZE);
    BOOST_CHECK_EQUAL(GetTxnOutputType(TxoutType::WITNESS_V2_SLHDSA), "witness_v2_slhdsa");

    const PQKey k{MakePQKey(1)};
    const CScript spk{V2Script(k)};
    std::vector<Bytes> solutions;
    BOOST_CHECK(Solver(spk, solutions) == TxoutType::WITNESS_V2_SLHDSA);
    BOOST_REQUIRE_EQUAL(solutions.size(), 1U);
    BOOST_CHECK(solutions[0] == Bytes(k.pk.begin(), k.pk.end()));

    // Other v2 program lengths, and other witness versions, are no spendable type (F-726).
    const CScript v2_short{CScript() << OP_2 << Bytes(20, 0x11)};
    BOOST_CHECK(Solver(v2_short, solutions) == TxoutType::NONSTANDARD);
    const CScript v3_long{CScript() << OP_3 << Bytes(32, 0x11)};
    BOOST_CHECK(Solver(v3_long, solutions) == TxoutType::NONSTANDARD);

    // Destination: extract, script, validity, address round trip.
    CTxDestination dest;
    BOOST_REQUIRE(ExtractDestination(spk, dest));
    const auto* pq{std::get_if<WitnessV2SLHDSA>(&dest)};
    BOOST_REQUIRE(pq != nullptr);
    BOOST_CHECK(Bytes(pq->begin(), pq->end()) == Bytes(k.pk.begin(), k.pk.end()));
    BOOST_CHECK(GetScriptForDestination(dest) == spk);
    BOOST_CHECK(IsValidDestination(dest));

    const std::string addr{EncodeDestination(dest)};
    // Witness version 2 is the bech32 character 'z'; bech32m; 32-byte program.
    BOOST_CHECK_EQUAL(addr.substr(0, Params().Bech32HRP().size() + 2), Params().Bech32HRP() + "1z");
    BOOST_CHECK(DecodeDestination(addr) == dest);
    // F-726: a witness v2 program of another size is no address.
    CTxDestination short_dest;
    BOOST_CHECK(!ExtractDestination(v2_short, short_dest));
    BOOST_CHECK(std::holds_alternative<CNoDestination>(short_dest));

    const UniValue desc{DescribeAddress(dest)};
    BOOST_CHECK(!desc.exists("isscript"));
    BOOST_CHECK_EQUAL(desc["iswitness"].get_bool(), true);
    BOOST_CHECK_EQUAL(desc["witness_version"].getInt<int>(), 2);
    BOOST_CHECK_EQUAL(desc["witness_program"].get_str(), HexStr(k.pk));
}

BOOST_AUTO_TEST_CASE(pq_sighash_tag)
{
    const PQKey k{MakePQKey(2)};
    const Spend s{V2Script(k)};
    // The tag is "QSPQ/SigHash": the hash is TaggedHash(tag, BIP341-layout key-path message).
    HashWriter pq{TaggedHash("QSPQ/SigHash")};
    BOOST_CHECK(pq.GetSHA256() == HashWriter{HASHER_PQSIGHASH}.GetSHA256());

    // PrecomputedTransactionData fills the v2 data for a witness-bearing v2 spend without being forced.
    Spend with_witness{s};
    with_witness.tx.vin[0].scriptWitness.stack = {Bytes(SLHDSA_SIGNATURE_SIZE, 0)};
    PrecomputedTransactionData txdata;
    txdata.Init(with_witness.tx, std::vector<CTxOut>{with_witness.spent});
    BOOST_CHECK(txdata.m_pq_ready);
    BOOST_CHECK(txdata.m_spent_outputs_ready);
}

BOOST_AUTO_TEST_CASE(pq_valid_spend_each_hash_type)
{
    const PQKey k{MakePQKey(3)};
    for (uint8_t ht : HASH_TYPES) {
        Spend s{V2Script(k)};
        const Bytes sig{PQSign(k, PQSighash(s.tx, s.spent, ht), ht)};
        BOOST_CHECK_EQUAL(sig.size(), ht == SIGHASH_DEFAULT ? SLHDSA_SIGNATURE_SIZE : SLHDSA_SIGNATURE_SIZE + 1);
        s.tx.vin[0].scriptWitness.stack = {sig};
        CheckResult(s, STANDARD_SCRIPT_VERIFY_FLAGS, SCRIPT_ERR_OK, strprintf("hash type %#x, standard", int{ht}));
        CheckResult(s, MANDATORY_SCRIPT_VERIFY_FLAGS, SCRIPT_ERR_OK, strprintf("hash type %#x, consensus", int{ht}));
    }
}

BOOST_AUTO_TEST_CASE(pq_invalid_spends)
{
    const PQKey k{MakePQKey(4)};
    const PQKey other{MakePQKey(5)};
    Spend s{V2Script(k)};
    const uint256 h_default{PQSighash(s.tx, s.spent, SIGHASH_DEFAULT)};
    const uint256 h_all{PQSighash(s.tx, s.spent, SIGHASH_ALL)};
    const Bytes good{PQSign(k, h_default, SIGHASH_DEFAULT)};
    const Bytes good_all{PQSign(k, h_all, SIGHASH_ALL)};

    auto with_stack = [&](std::vector<Bytes> stack) {
        Spend t{s};
        t.tx.vin[0].scriptWitness.stack = std::move(stack);
        return t;
    };
    for (unsigned int flags : {STANDARD_SCRIPT_VERIFY_FLAGS, MANDATORY_SCRIPT_VERIFY_FLAGS}) {
        CheckResult(with_stack({good}), flags, SCRIPT_ERR_OK, "control");
        CheckResult(with_stack({good_all}), flags, SCRIPT_ERR_OK, "control, ALL");

        // Wrong key.
        CheckResult(with_stack({PQSign(other, h_default, SIGHASH_DEFAULT)}), flags, SCRIPT_ERR_SLHDSA_SIG, "wrong key");
        // Wrong sighash: the hash type byte is part of the message.
        Bytes default_as_all{good};
        default_as_all.push_back(SIGHASH_ALL);
        CheckResult(with_stack({default_as_all}), flags, SCRIPT_ERR_SLHDSA_SIG, "DEFAULT signature presented as ALL");
        Bytes all_as_none{good_all};
        all_as_none.back() = SIGHASH_NONE;
        CheckResult(with_stack({all_as_none}), flags, SCRIPT_ERR_SLHDSA_SIG, "ALL signature presented as NONE");
        CheckResult(with_stack({Bytes(good_all.begin(), good_all.end() - 1)}), flags, SCRIPT_ERR_SLHDSA_SIG, "ALL signature without its byte");

        // Sizes and hash-type bytes.
        CheckResult(with_stack({Bytes(good.begin(), good.end() - 1)}), flags, SCRIPT_ERR_SLHDSA_SIG_SIZE, "7,855 bytes");
        Bytes zero_byte{good};
        zero_byte.push_back(0x00);
        CheckResult(with_stack({zero_byte}), flags, SCRIPT_ERR_SLHDSA_SIG_HASHTYPE, "7,857 bytes ending 0x00");
        for (uint8_t bad : {uint8_t{0x04}, uint8_t{0x80}, uint8_t{0x84}, uint8_t{0xff}}) {
            Bytes undefined{good};
            undefined.push_back(bad);
            CheckResult(with_stack({undefined}), flags, SCRIPT_ERR_SLHDSA_SIG_HASHTYPE, strprintf("undefined hash type %#x", int{bad}));
        }
        Bytes too_long{good_all};
        too_long.push_back(SIGHASH_ALL);
        CheckResult(with_stack({too_long}), flags, SCRIPT_ERR_SLHDSA_SIG_SIZE, "7,858 bytes");
        CheckResult(with_stack({Bytes(64, 1)}), flags, SCRIPT_ERR_SLHDSA_SIG_SIZE, "Schnorr-sized");

        // Stack shape.
        CheckResult(with_stack({}), flags, SCRIPT_ERR_WITNESS_PROGRAM_WITNESS_EMPTY, "empty witness");
        CheckResult(with_stack({good, good}), flags, SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH, "two elements");
        CheckResult(with_stack({Bytes{}, good}), flags, SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH, "extra element below");
        CheckResult(with_stack({good, Bytes{0x50, 0x01}}), flags, SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH, "annex-shaped element present");
    }

    // A scriptSig is malleation, as for every witness program.
    Spend with_sig{with_stack({good})};
    with_sig.tx.vin[0].scriptSig = CScript() << OP_1;
    CheckResult(with_sig, MANDATORY_SCRIPT_VERIFY_FLAGS, SCRIPT_ERR_WITNESS_MALLEATED, "scriptSig present");

    // SIGHASH_SINGLE with no matching output is refused, as in BIP341.
    Spend no_out{V2Script(k)};
    no_out.tx.vout.clear();
    {
        PrecomputedTransactionData txdata;
        txdata.Init(no_out.tx, std::vector<CTxOut>{no_out.spent}, /*force=*/true);
        uint256 hash;
        BOOST_CHECK(!SignatureHashPQ(hash, no_out.tx, 0, SIGHASH_SINGLE, txdata, MissingDataBehavior::FAIL));
    }
    Bytes single{good};
    single.push_back(SIGHASH_SINGLE);
    no_out.tx.vin[0].scriptWitness.stack = {single};
    CheckResult(no_out, MANDATORY_SCRIPT_VERIFY_FLAGS, SCRIPT_ERR_SLHDSA_SIG_HASHTYPE, "SINGLE without output");
}

//! The signature rules of a 32-byte witness v2 program apply under the consensus flags alone: there
//! is no flag and no height that leaves it unencumbered (F-726 Task 10).
BOOST_AUTO_TEST_CASE(pq_rules_without_a_flag)
{
    const PQKey k{MakePQKey(7)};
    Spend s{V2Script(k)};
    s.tx.vin[0].scriptWitness.stack = {PQSign(k, PQSighash(s.tx, s.spent, SIGHASH_DEFAULT), SIGHASH_DEFAULT)};
    Spend junk{s};
    junk.tx.vin[0].scriptWitness.stack = {Bytes{0x01}};
    Spend empty{s};
    empty.tx.vin[0].scriptWitness.stack = {};

    CheckResult(s, MANDATORY_SCRIPT_VERIFY_FLAGS, SCRIPT_ERR_OK, "valid signature, consensus");
    CheckResult(s, STANDARD_SCRIPT_VERIFY_FLAGS, SCRIPT_ERR_OK, "valid signature, policy");
    CheckResult(junk, MANDATORY_SCRIPT_VERIFY_FLAGS, SCRIPT_ERR_SLHDSA_SIG_SIZE, "junk witness, consensus");
    CheckResult(empty, MANDATORY_SCRIPT_VERIFY_FLAGS, SCRIPT_ERR_WITNESS_PROGRAM_WITNESS_EMPTY, "empty witness, consensus");

    // F-726: other v2 program lengths are no upgrade path: they fail at every height, by consensus.
    Spend v2_short{CScript() << OP_2 << Bytes(20, 0x11)};
    v2_short.tx.vin[0].scriptWitness.stack = {Bytes{0x01}};
    CheckResult(v2_short, MANDATORY_SCRIPT_VERIFY_FLAGS, SCRIPT_ERR_WITNESS_PROGRAM_UNSUPPORTED, "20-byte v2 program, consensus");
    CheckResult(v2_short, STANDARD_SCRIPT_VERIFY_FLAGS, SCRIPT_ERR_WITNESS_PROGRAM_UNSUPPORTED, "20-byte v2 program, policy");
}

namespace {
//! A ground-looking PoW tail (no proof is checked here, only the signature message).
void SetTail(CMutableTransaction& tx)
{
    tx.nAnchorHeight = 1234;
    tx.nPowNonce = 5678;
    for (uint32_t i = 0; i < tx.nCycle.size(); ++i) tx.nCycle[i] = 1000 + 7 * i;
}

//! Each tail field changed on its own: the anchor height, the nonce, the first and the last cycle edge.
const std::array<std::pair<const char*, std::function<void(CMutableTransaction&)>>, 4> TAIL_TWEAKS{{
    {"nAnchorHeight", [](CMutableTransaction& tx) { ++tx.nAnchorHeight; }},
    {"nPowNonce", [](CMutableTransaction& tx) { ++tx.nPowNonce; }},
    {"nCycle[0]", [](CMutableTransaction& tx) { ++tx.nCycle.front(); }},
    {"nCycle[41]", [](CMutableTransaction& tx) { ++tx.nCycle.back(); }},
}};
} // namespace

// F-623: a witness v2 signature with hash type DEFAULT or ALL (without ANYONECANPAY) commits to the
// transaction's whole PoW tail, so nobody without the key can re-grind a signed spend into a new txid.
// ANYONECANPAY, NONE and SINGLE signatures do not commit to it.
BOOST_AUTO_TEST_CASE(pq_sighash_commits_pow_tail)
{
    const PQKey k{MakePQKey(9)};
    Spend base{V2Script(k)};
    SetTail(base.tx);
    for (uint8_t ht : HASH_TYPES) {
        const bool commits{ht == SIGHASH_DEFAULT || ht == SIGHASH_ALL};
        const uint256 pq{PQSighash(base.tx, base.spent, ht)};
        for (const auto& [field, tweak] : TAIL_TWEAKS) {
            Spend moved{base};
            tweak(moved.tx);
            BOOST_CHECK_MESSAGE((PQSighash(moved.tx, moved.spent, ht) != pq) == commits,
                                strprintf("v2 hash type %#x, %s: digest %s", int{ht}, field, commits ? "must change" : "must not change"));
        }
    }

    // The layout, pinned: BIP341's key-path message for the hash type, then sha_powtail, the SHA256 of
    // nAnchorHeight, nPowNonce and nCycle[0..41], each a little-endian uint32, in that order (the bytes
    // the txid serialization ends with).
    PrecomputedTransactionData txdata;
    txdata.Init(base.tx, std::vector<CTxOut>{base.spent}, /*force=*/true);
    HashWriter tail{};
    tail << base.tx.nAnchorHeight << base.tx.nPowNonce;
    for (const uint32_t edge : base.tx.nCycle) tail << edge;
    const uint256 sha_powtail{tail.GetSHA256()};
    for (const uint8_t ht : {uint8_t{SIGHASH_DEFAULT}, uint8_t{SIGHASH_ALL}}) {
        HashWriter msg{HASHER_PQSIGHASH};
        msg << uint8_t{0} << ht << base.tx.version << base.tx.nLockTime;
        msg << txdata.m_prevouts_single_hash << txdata.m_spent_amounts_single_hash << txdata.m_spent_scripts_single_hash
            << txdata.m_sequences_single_hash << txdata.m_outputs_single_hash;
        msg << uint8_t{0} << uint32_t{0}; // spend_type (key path, no annex), input index
        msg << sha_powtail;
        BOOST_CHECK_MESSAGE(msg.GetSHA256() == PQSighash(base.tx, base.spent, ht),
                            strprintf("hash type %#x: layout", int{ht}));
    }
}

// F-623: re-grinding a signed v2 spend invalidates its DEFAULT/ALL signatures.
BOOST_AUTO_TEST_CASE(pq_regrind_invalidates_committing_signatures)
{
    const PQKey k{MakePQKey(10)};
    for (uint8_t ht : HASH_TYPES) {
        Spend s{V2Script(k)};
        SetTail(s.tx);
        s.tx.vin[0].scriptWitness.stack = {PQSign(k, PQSighash(s.tx, s.spent, ht), ht)};
        CheckResult(s, MANDATORY_SCRIPT_VERIFY_FLAGS, SCRIPT_ERR_OK, strprintf("hash type %#x, signed tail", int{ht}));
        const bool commits{ht == SIGHASH_DEFAULT || ht == SIGHASH_ALL};
        for (const auto& [field, tweak] : TAIL_TWEAKS) {
            Spend reground{s};
            tweak(reground.tx);
            CheckResult(reground, MANDATORY_SCRIPT_VERIFY_FLAGS, commits ? SCRIPT_ERR_SLHDSA_SIG : SCRIPT_ERR_OK,
                        strprintf("hash type %#x, %s re-ground", int{ht}, field));
            CheckResult(reground, STANDARD_SCRIPT_VERIFY_FLAGS, commits ? SCRIPT_ERR_SLHDSA_SIG : SCRIPT_ERR_OK,
                        strprintf("hash type %#x, %s re-ground, policy", int{ht}, field));
        }
    }
}

BOOST_AUTO_TEST_CASE(pq_sigops)
{
    const PQKey k{MakePQKey(8)};
    const CScript spk{V2Script(k)};
    constexpr unsigned int base{SCRIPT_VERIFY_WITNESS};
    BOOST_CHECK_EQUAL(CountWitnessSigOps(spk, base), 1U);
    const CScript v2_short{CScript() << OP_2 << Bytes(20, 0x11)};
    BOOST_CHECK_EQUAL(CountWitnessSigOps(v2_short, base), 0U);
}

BOOST_AUTO_TEST_CASE(pq_policy_standardness)
{
    const PQKey k{MakePQKey(9)};
    const CScript spk{V2Script(k)};
    // A witness v2 output is standard to create at every height (F-726: no pre-fork relay rule).
    TxoutType type;
    BOOST_CHECK(IsStandard(spk, std::nullopt, type));
    BOOST_CHECK(type == TxoutType::WITNESS_V2_SLHDSA);
    // F-726: a v2 program of another size is no spendable type, so no standard output.
    const CScript v2_short{CScript() << OP_2 << Bytes(20, 0x11)};
    BOOST_CHECK(!IsStandard(v2_short, std::nullopt, type));

    CMutableTransaction create;
    create.version = 2;
    create.vin.resize(1);
    create.vin[0].prevout = COutPoint{Txid::FromUint256(uint256::ONE), 0};
    create.vout = {CTxOut{COIN, spk}};
    std::string reason;
    BOOST_CHECK(IsStandardTx(CTransaction{create}, std::nullopt, reason));
    BOOST_CHECK(reason.empty());

    // IsWitnessStandard: one element of 7,856 bytes, or 7,857 with a defined non-zero hash type.
    CCoinsView base;
    CCoinsViewCache coins{&base};
    const COutPoint prevout{Txid::FromUint256(uint256::ONE), 7};
    coins.AddCoin(prevout, Coin{CTxOut{COIN, spk}, 1, false}, false);
    auto witness_standard = [&](std::vector<Bytes> stack) {
        CMutableTransaction spend;
        spend.version = 2;
        spend.vin.resize(1);
        spend.vin[0].prevout = prevout;
        spend.vin[0].scriptWitness.stack = std::move(stack);
        spend.vout = {CTxOut{COIN, CScript() << OP_0 << Bytes(20, 0x42)}};
        return IsWitnessStandard(CTransaction{spend}, coins);
    };
    const Bytes sig(SLHDSA_SIGNATURE_SIZE, 0x5a);
    BOOST_CHECK(witness_standard({sig}));
    for (uint8_t ht : HASH_TYPES) {
        if (ht == SIGHASH_DEFAULT) continue;
        Bytes with_type{sig};
        with_type.push_back(ht);
        BOOST_CHECK_MESSAGE(witness_standard({with_type}), strprintf("hash type %#x", int{ht}));
    }
    for (uint8_t bad : {uint8_t{0x00}, uint8_t{0x04}, uint8_t{0x80}, uint8_t{0xff}}) {
        Bytes with_type{sig};
        with_type.push_back(bad);
        BOOST_CHECK_MESSAGE(!witness_standard({with_type}), strprintf("hash type %#x", int{bad}));
    }
    BOOST_CHECK(!witness_standard({Bytes(SLHDSA_SIGNATURE_SIZE - 1, 0x5a)}));
    BOOST_CHECK(!witness_standard({Bytes(SLHDSA_SIGNATURE_SIZE + 2, 0x5a)}));
    BOOST_CHECK(!witness_standard({sig, sig}));
    BOOST_CHECK(!witness_standard({sig, Bytes{0x50}}));
}

BOOST_AUTO_TEST_CASE(pq_policy_flags_by_height)
{
    Consensus::Params params;
    params.nPQForkHeight = 10;
    params.nSecpSunsetHeight = 20;
    BOOST_CHECK_EQUAL(GetStandardScriptVerifyFlags(9, params), STANDARD_SCRIPT_VERIFY_FLAGS);
    BOOST_CHECK_EQUAL(GetStandardScriptVerifyFlags(10, params), STANDARD_SCRIPT_VERIFY_FLAGS);
    BOOST_CHECK_EQUAL(GetStandardScriptVerifyFlags(19, params), STANDARD_SCRIPT_VERIFY_FLAGS);
    BOOST_CHECK_EQUAL(GetStandardScriptVerifyFlags(20, params), STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_NO_SECP);
    BOOST_CHECK(!IsPQActiveAt(9, params));
    BOOST_CHECK(IsPQActiveAt(10, params));
}

//! The secp256k1 sunset fails every non-empty secp256k1 signature check, whichever path makes it.
BOOST_AUTO_TEST_CASE(secp_sunset_every_path)
{
    constexpr unsigned int flags{STANDARD_SCRIPT_VERIFY_FLAGS};
    constexpr unsigned int sunset{flags | SCRIPT_VERIFY_NO_SECP};
    const CKey key1{GenerateRandomKey()};

    auto sign_legacy = [&](Spend& s, FillableSigningProvider& provider) {
        SignatureData sigdata;
        BOOST_REQUIRE(ProduceSignature(provider, MutableTransactionSignatureCreator(s.tx, 0, s.spent.nValue, SIGHASH_ALL), s.spent.scriptPubKey, sigdata));
        UpdateInput(s.tx.vin[0], sigdata);
    };
    {
        FillableSigningProvider provider;
        provider.AddKey(key1);
        Spend p2pkh{GetScriptForDestination(PKHash(key1.GetPubKey()))};
        sign_legacy(p2pkh, provider);
        CheckResult(p2pkh, flags, SCRIPT_ERR_OK, "P2PKH");
        CheckResult(p2pkh, sunset, SCRIPT_ERR_SECP_SUNSET, "P2PKH after the sunset");

        Spend p2wpkh{GetScriptForDestination(WitnessV0KeyHash(key1.GetPubKey()))};
        sign_legacy(p2wpkh, provider);
        CheckResult(p2wpkh, flags, SCRIPT_ERR_OK, "P2WPKH");
        CheckResult(p2wpkh, sunset, SCRIPT_ERR_SECP_SUNSET, "P2WPKH after the sunset");
    }
    {
        // Legacy CHECKSIG with an empty signature evaluates to false without verifying.
        Spend s{CScript() << ToByteVector(key1.GetPubKey()) << OP_CHECKSIG << OP_NOT};
        s.tx.vin[0].scriptSig = CScript() << OP_0;
        CheckResult(s, sunset, SCRIPT_ERR_OK, "bare CHECKSIG NOT with an empty signature after the sunset");
        // Without NULLFAIL (consensus flags only), a non-empty wrong signature used to give false too:
        // after the sunset it fails the script instead. (A valid DER signature over another message.)
        Bytes wrong_sig;
        BOOST_REQUIRE(key1.Sign(uint256::ONE, wrong_sig));
        wrong_sig.push_back(SIGHASH_ALL);
        s.tx.vin[0].scriptSig = CScript() << wrong_sig;
        CheckResult(s, MANDATORY_SCRIPT_VERIFY_FLAGS, SCRIPT_ERR_OK, "bare CHECKSIG NOT with a junk signature");
        CheckResult(s, MANDATORY_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_NO_SECP, SCRIPT_ERR_SECP_SUNSET, "bare CHECKSIG NOT with a junk signature after the sunset");
    }
    {
        // Witness v2 spends are unaffected by the sunset.
        const PQKey k{MakePQKey(10)};
        Spend s{V2Script(k)};
        s.tx.vin[0].scriptWitness.stack = {PQSign(k, PQSighash(s.tx, s.spent, SIGHASH_DEFAULT), SIGHASH_DEFAULT)};
        CheckResult(s, sunset, SCRIPT_ERR_OK, "witness v2 after the sunset");
    }
}

namespace {
std::unique_ptr<const CChainParams> SandboxWith(const std::vector<std::string>& heights)
{
    ArgsManager args;
    SetupChainParamsBaseOptions(args);
    std::vector<std::string> argv_s{"test"};
    for (const auto& h : heights) argv_s.push_back("-testactivationheight=" + h);
    std::vector<const char*> argv;
    for (const auto& a : argv_s) argv.push_back(a.c_str());
    std::string error;
    BOOST_REQUIRE_MESSAGE(args.ParseParameters(argv.size(), argv.data(), error), error);
    return CreateChainParams(args, ChainType::SANDBOX);
}
} // namespace

BOOST_AUTO_TEST_CASE(secp_sunset_params)
{
    // Main: fork at 27,000 and sunset one day (288 blocks) later, fixed in 1.0 (owner, 2026-12-14).
    const auto main_params{CreateChainParams(ArgsManager{}, ChainType::MAIN)};
    BOOST_CHECK_EQUAL(main_params->GetConsensus().nPQForkHeight, 27'000);
    BOOST_CHECK_EQUAL(main_params->GetConsensus().nSecpSunsetHeight, 27'288);
    // Publictest and sandbox (with neither height given): fork at 1, sunset at 2 (F-726).
    const auto pt_params{CreateChainParams(ArgsManager{}, ChainType::PUBLIC_TEST)};
    BOOST_CHECK_EQUAL(pt_params->GetConsensus().nPQForkHeight, 1);
    BOOST_CHECK_EQUAL(pt_params->GetConsensus().nSecpSunsetHeight, 2);
    BOOST_CHECK_EQUAL(SandboxWith({})->GetConsensus().nPQForkHeight, 1);
    BOOST_CHECK_EQUAL(SandboxWith({})->GetConsensus().nSecpSunsetHeight, 2);
    const auto both{SandboxWith({"pqfork@10", "secpsunset@11"})};
    BOOST_CHECK_EQUAL(both->GetConsensus().nPQForkHeight, 10);
    BOOST_CHECK_EQUAL(both->GetConsensus().nSecpSunsetHeight, 11);
    // A sunset at or below the fork, or without one, is refused at startup.
    BOOST_CHECK_THROW(SandboxWith({"secpsunset@11"}), std::runtime_error);
    BOOST_CHECK_THROW(SandboxWith({"pqfork@10", "secpsunset@10"}), std::runtime_error);
    BOOST_CHECK_THROW(SandboxWith({"pqfork@10", "secpsunset@9"}), std::runtime_error);

    // The same rule holds for sandbox options built in code, which bypass the argument check.
    CChainParams::SandboxOptions opts;
    BOOST_CHECK_NO_THROW(CChainParams::Sandbox(opts));
    BOOST_CHECK_EQUAL(CChainParams::Sandbox(opts)->GetConsensus().nPQForkHeight, 1);
    BOOST_CHECK_EQUAL(CChainParams::Sandbox(opts)->GetConsensus().nSecpSunsetHeight, 2);
    opts.pq_fork_height = 10;
    BOOST_CHECK_NO_THROW(CChainParams::Sandbox(opts));
    opts.secp_sunset_height = 11;
    BOOST_CHECK_NO_THROW(CChainParams::Sandbox(opts));
    for (const int sunset : {10, 9}) {
        opts.secp_sunset_height = sunset;
        BOOST_CHECK_THROW(CChainParams::Sandbox(opts), std::runtime_error);
    }
    opts.pq_fork_height.reset();
    opts.secp_sunset_height = 11;
    BOOST_CHECK_THROW(CChainParams::Sandbox(opts), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(pq_heights_by_chain)
{
    // F-726: the fork and sunset heights each chain starts with, and what the sandbox options make of them.
    const auto heights{[](const std::unique_ptr<const CChainParams>& params) {
        return std::pair{params->GetConsensus().nPQForkHeight, params->GetConsensus().nSecpSunsetHeight};
    }};
    using Heights = std::pair<int, int>;
    constexpr int NEVER{std::numeric_limits<int>::max()};
    BOOST_CHECK(heights(CreateChainParams(ArgsManager{}, ChainType::MAIN)) == (Heights{27'000, 27'288}));
    BOOST_CHECK(heights(CreateChainParams(ArgsManager{}, ChainType::PUBLIC_TEST)) == (Heights{1, 2}));
    BOOST_CHECK(heights(SandboxWith({})) == (Heights{1, 2}));
    BOOST_CHECK(heights(SandboxWith({"pqfork@50", "secpsunset@60"})) == (Heights{50, 60}));
    BOOST_CHECK(heights(SandboxWith({"pqfork@50"})) == (Heights{50, NEVER}));
    BOOST_CHECK(heights(SandboxWith({"pqfork@never"})) == (Heights{NEVER, NEVER}));
}

BOOST_AUTO_TEST_CASE(pq_psqt_analysis_names_missing_slhdsa_signature)
{
    // F-736: a witness v2 input that has its UTXO and lacks only its signature is the signer's, and the
    // analysis names the SLH-DSA public key (the witness program) whose signature is missing, as it
    // names the key ID for a secp key.
    const PQKey k{MakePQKey(0x36)};
    const uint256 pubkey{Span<const unsigned char>{k.pk}};
    {
        Spend s{V2Script(k)};
        SignatureData sigdata;
        BOOST_CHECK(!ProduceSignature(FlatSigningProvider{}, MutableTransactionSignatureCreator(s.tx, 0, s.spent.nValue, SIGHASH_DEFAULT), s.spent.scriptPubKey, sigdata));
        BOOST_CHECK(sigdata.missing_sigs.empty());
        BOOST_CHECK(sigdata.missing_pubkeys.empty());
        BOOST_REQUIRE_EQUAL(sigdata.missing_slhdsa_sigs.size(), 1U);
        BOOST_CHECK(sigdata.missing_slhdsa_sigs[0] == pubkey);

        PartiallySignedQuicksilverTransaction psqtx{s.tx};
        psqtx.inputs[0].witness_utxo = s.spent;
        const node::PSQTAnalysis analysis{node::AnalyzePSQT(psqtx)};
        BOOST_REQUIRE_EQUAL(analysis.inputs.size(), 1U);
        const node::PSQTInputAnalysis& in{analysis.inputs[0]};
        BOOST_CHECK(in.has_utxo);
        BOOST_CHECK(!in.is_final);
        BOOST_CHECK(in.next == PSQTRole::SIGNER);
        BOOST_CHECK(analysis.next == PSQTRole::SIGNER);
        BOOST_CHECK(in.missing_sigs.empty());
        BOOST_CHECK(in.missing_pubkeys.empty());
        BOOST_REQUIRE_EQUAL(in.missing_slhdsa_sigs.size(), 1U);
        BOOST_CHECK(in.missing_slhdsa_sigs[0] == pubkey);
        BOOST_CHECK_EQUAL(HexStr(in.missing_slhdsa_sigs[0]), HexStr(k.pk));
    }
    {
        // The secp case names the key ID, and nothing under SLH-DSA. Pay-to-pubkey, which named its
        // pubkey itself, is no spendable type (F-726); a P2PKH input names its key ID as a missing
        // pubkey, as a PSQT carries no CPubKey derivation paths.
        const CKey key{GenerateRandomKey()};
        const CScript p2pkh{GetScriptForDestination(PKHash(key.GetPubKey()))};
        Spend s{p2pkh};
        PartiallySignedQuicksilverTransaction psqtx{s.tx};
        psqtx.inputs[0].non_witness_utxo = MakeTransactionRef(BuildCreditingTransaction(p2pkh, s.spent.nValue));
        const node::PSQTAnalysis analysis{node::AnalyzePSQT(psqtx)};
        BOOST_REQUIRE_EQUAL(analysis.inputs.size(), 1U);
        const node::PSQTInputAnalysis& in{analysis.inputs[0]};
        BOOST_CHECK(in.next == PSQTRole::UPDATER);
        BOOST_CHECK(in.missing_sigs.empty());
        BOOST_REQUIRE_EQUAL(in.missing_pubkeys.size(), 1U);
        BOOST_CHECK(in.missing_pubkeys[0] == key.GetPubKey().GetID());
        BOOST_CHECK(in.missing_slhdsa_sigs.empty());
    }
}

BOOST_AUTO_TEST_CASE(never_token)
{
    // pqfork@never keeps the fork (and so the sunset) off, as on a chain with no pqfork option (F-726).
    const auto never{SandboxWith({"pqfork@never"})};
    BOOST_CHECK_EQUAL(never->GetConsensus().nPQForkHeight, std::numeric_limits<int>::max());
    BOOST_CHECK_EQUAL(never->GetConsensus().nSecpSunsetHeight, std::numeric_limits<int>::max());
    // A sunset needs a fork below it: never leaves none.
    BOOST_CHECK_THROW(SandboxWith({"pqfork@never", "secpsunset@11"}), std::runtime_error);
    // The token is for the fork only, and only the exact word.
    BOOST_CHECK_THROW(SandboxWith({"secpsunset@never"}), std::runtime_error);
    BOOST_CHECK_THROW(SandboxWith({"pqfork@Never"}), std::runtime_error);
    BOOST_CHECK_THROW(SandboxWith({"pqfork@2147483647"}), std::runtime_error);
    // secpsunset@M alone stays refused.
    BOOST_CHECK_THROW(SandboxWith({"secpsunset@2"}), std::runtime_error);
}

// F-726: the unit-test fixtures run post-quantum from block 1 unless they set the heights themselves.
namespace {
struct SandboxSetup : BasicTestingSetup {
    SandboxSetup() : BasicTestingSetup{ChainType::SANDBOX} {}
};
struct OwnForkSetup : BasicTestingSetup {
    OwnForkSetup() : BasicTestingSetup{ChainType::SANDBOX, {.extra_args = {"-testactivationheight=pqfork@77"}}} {}
};
struct NeverSetup : BasicTestingSetup {
    NeverSetup() : BasicTestingSetup{ChainType::SANDBOX, {.extra_args = {"-testactivationheight=pqfork@never"}}} {}
};
struct ChainDefaultSetup : BasicTestingSetup {
    ChainDefaultSetup() : BasicTestingSetup{ChainType::SANDBOX, {.pq_activation = std::nullopt}} {}
};
struct OtherHeightsSetup : BasicTestingSetup {
    OtherHeightsSetup() : BasicTestingSetup{ChainType::SANDBOX, {.pq_activation = std::pair{30, 40}}} {}
};
void CheckHeights(int fork, int sunset)
{
    BOOST_CHECK_EQUAL(Params().GetConsensus().nPQForkHeight, fork);
    BOOST_CHECK_EQUAL(Params().GetConsensus().nSecpSunsetHeight, sunset);
}
constexpr int OFF{std::numeric_limits<int>::max()};
} // namespace

BOOST_FIXTURE_TEST_CASE(fixture_pq_activation_default, SandboxSetup) { CheckHeights(1, 2); }
// A fixture's own pqfork@ gets no injected sunset.
BOOST_FIXTURE_TEST_CASE(fixture_pq_activation_own_fork, OwnForkSetup) { CheckHeights(77, OFF); }
BOOST_FIXTURE_TEST_CASE(fixture_pq_activation_never, NeverSetup) { CheckHeights(OFF, OFF); }
BOOST_FIXTURE_TEST_CASE(fixture_pq_activation_chain_default, ChainDefaultSetup)
{
    const auto sandbox{CChainParams::Sandbox({})};
    CheckHeights(sandbox->GetConsensus().nPQForkHeight, sandbox->GetConsensus().nSecpSunsetHeight);
}
BOOST_FIXTURE_TEST_CASE(fixture_pq_activation_other_heights, OtherHeightsSetup) { CheckHeights(30, 40); }

// F-726: TestChain100Setup mines its 100 blocks to coinbasePQKey's witness v2 script, and its
// CreateValidRelayPoolTransaction signs such a coinbase with SLH-DSA after the PoW tail is set.
BOOST_FIXTURE_TEST_CASE(fixture_mines_and_spends_v2, TestChain100Setup)
{
    BOOST_CHECK_EQUAL(m_coinbase_txns.size(), 100U);
    for (const auto& coinbase : m_coinbase_txns) {
        BOOST_CHECK(coinbase->vout[0].scriptPubKey == V2Script(coinbasePQKey));
    }
    BOOST_CHECK_EQUAL(m_coinbase_txns[0]->GetValueOut(), 5 * COIN);

    const PQKey dest{MakePQKey(42)};
    const CAmount amount{m_coinbase_txns[0]->vout[0].nValue};
    const CMutableTransaction spend{CreateValidRelayPoolTransaction(m_coinbase_txns[0], /*input_vout=*/0, /*input_height=*/1,
                                                                    coinbaseKey, V2Script(dest), amount, /*submit=*/true)};
    BOOST_CHECK_EQUAL(spend.vin[0].scriptWitness.stack.size(), 1U);
    BOOST_CHECK_EQUAL(spend.vin[0].scriptWitness.stack[0].size(), SLHDSA_SIGNATURE_SIZE);
    BOOST_CHECK(m_node.relaypool->exists(GenTxid::Txid(spend.GetHash())));
}

BOOST_AUTO_TEST_SUITE_END()
