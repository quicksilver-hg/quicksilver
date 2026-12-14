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
#include <policy/policy.h>
#include <pow.h>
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

Bytes SchnorrSign(const CKey& key, const uint256& hash, uint8_t hash_type = SIGHASH_DEFAULT)
{
    Bytes sig(64);
    BOOST_REQUIRE(key.SignSchnorr(hash, sig, /*merkle_root=*/nullptr, uint256::ZERO));
    if (hash_type != SIGHASH_DEFAULT) sig.push_back(hash_type);
    return sig;
}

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

constexpr unsigned int PQ_STANDARD{STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_PQ};
constexpr unsigned int PQ_CONSENSUS{MANDATORY_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_PQ};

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

    // Other v2 program lengths stay unknown witness programs.
    const CScript v2_short{CScript() << OP_2 << Bytes(20, 0x11)};
    BOOST_CHECK(Solver(v2_short, solutions) == TxoutType::WITNESS_UNKNOWN);
    const CScript v3_long{CScript() << OP_3 << Bytes(32, 0x11)};
    BOOST_CHECK(Solver(v3_long, solutions) == TxoutType::WITNESS_UNKNOWN);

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
    CTxDestination short_dest;
    BOOST_REQUIRE(ExtractDestination(v2_short, short_dest));
    BOOST_CHECK(std::holds_alternative<WitnessUnknown>(short_dest));
    BOOST_CHECK(std::holds_alternative<WitnessUnknown>(DecodeDestination(EncodeDestination(short_dest))));

    const UniValue desc{DescribeAddress(dest)};
    BOOST_CHECK_EQUAL(desc["isscript"].get_bool(), false);
    BOOST_CHECK_EQUAL(desc["iswitness"].get_bool(), true);
    BOOST_CHECK_EQUAL(desc["witness_version"].getInt<int>(), 2);
    BOOST_CHECK_EQUAL(desc["witness_program"].get_str(), HexStr(k.pk));
}

BOOST_AUTO_TEST_CASE(pq_sighash_is_not_taproot)
{
    const PQKey k{MakePQKey(2)};
    const Spend s{V2Script(k)};
    for (uint8_t ht : HASH_TYPES) {
        BOOST_CHECK(SchnorrStyleSighash(s.tx, s.spent, ht, SigVersion::WITNESS_V2_PQ) !=
                    SchnorrStyleSighash(s.tx, s.spent, ht, SigVersion::TAPROOT));
    }
    // The tag is "QSPQ/SigHash": the hash is TaggedHash(tag, BIP341 key-path message).
    HashWriter pq{TaggedHash("QSPQ/SigHash")};
    HashWriter tap{TaggedHash("TapSighash")};
    BOOST_CHECK(pq.GetSHA256() == HashWriter{HASHER_PQSIGHASH}.GetSHA256());
    BOOST_CHECK(tap.GetSHA256() == HashWriter{HASHER_TAPSIGHASH}.GetSHA256());

    // PrecomputedTransactionData fills the BIP341 data for a witness-bearing v2 spend without being forced.
    Spend with_witness{s};
    with_witness.tx.vin[0].scriptWitness.stack = {Bytes(SLHDSA_SIGNATURE_SIZE, 0)};
    PrecomputedTransactionData txdata;
    txdata.Init(with_witness.tx, std::vector<CTxOut>{with_witness.spent});
    BOOST_CHECK(txdata.m_bip341_taproot_ready);
    BOOST_CHECK(txdata.m_spent_outputs_ready);
}

BOOST_AUTO_TEST_CASE(pq_valid_spend_each_hash_type)
{
    const PQKey k{MakePQKey(3)};
    for (uint8_t ht : HASH_TYPES) {
        Spend s{V2Script(k)};
        const Bytes sig{PQSign(k, SchnorrStyleSighash(s.tx, s.spent, ht, SigVersion::WITNESS_V2_PQ), ht)};
        BOOST_CHECK_EQUAL(sig.size(), ht == SIGHASH_DEFAULT ? SLHDSA_SIGNATURE_SIZE : SLHDSA_SIGNATURE_SIZE + 1);
        s.tx.vin[0].scriptWitness.stack = {sig};
        CheckResult(s, PQ_STANDARD, SCRIPT_ERR_OK, strprintf("hash type %#x, standard", int{ht}));
        CheckResult(s, PQ_CONSENSUS, SCRIPT_ERR_OK, strprintf("hash type %#x, consensus", int{ht}));
    }
}

BOOST_AUTO_TEST_CASE(pq_invalid_spends)
{
    const PQKey k{MakePQKey(4)};
    const PQKey other{MakePQKey(5)};
    Spend s{V2Script(k)};
    const uint256 h_default{SchnorrStyleSighash(s.tx, s.spent, SIGHASH_DEFAULT, SigVersion::WITNESS_V2_PQ)};
    const uint256 h_all{SchnorrStyleSighash(s.tx, s.spent, SIGHASH_ALL, SigVersion::WITNESS_V2_PQ)};
    const Bytes good{PQSign(k, h_default, SIGHASH_DEFAULT)};
    const Bytes good_all{PQSign(k, h_all, SIGHASH_ALL)};

    auto with_stack = [&](std::vector<Bytes> stack) {
        Spend t{s};
        t.tx.vin[0].scriptWitness.stack = std::move(stack);
        return t;
    };
    for (unsigned int flags : {PQ_STANDARD, PQ_CONSENSUS}) {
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
        CheckResult(with_stack({good, Bytes{ANNEX_TAG, 0x01}}), flags, SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH, "annex present");
    }

    // A scriptSig is malleation, as for every witness program.
    Spend with_sig{with_stack({good})};
    with_sig.tx.vin[0].scriptSig = CScript() << OP_1;
    CheckResult(with_sig, PQ_CONSENSUS, SCRIPT_ERR_WITNESS_MALLEATED, "scriptSig present");

    // SIGHASH_SINGLE with no matching output is refused, as in BIP341.
    Spend no_out{V2Script(k)};
    no_out.tx.vout.clear();
    {
        PrecomputedTransactionData txdata;
        txdata.Init(no_out.tx, std::vector<CTxOut>{no_out.spent}, /*force=*/true);
        ScriptExecutionData execdata;
        execdata.m_annex_init = true;
        execdata.m_annex_present = false;
        uint256 hash;
        BOOST_CHECK(!SignatureHashSchnorr(hash, execdata, no_out.tx, 0, SIGHASH_SINGLE, SigVersion::WITNESS_V2_PQ, txdata, MissingDataBehavior::FAIL));
    }
    Bytes single{good};
    single.push_back(SIGHASH_SINGLE);
    no_out.tx.vin[0].scriptWitness.stack = {single};
    CheckResult(no_out, PQ_CONSENSUS, SCRIPT_ERR_SLHDSA_SIG_HASHTYPE, "SINGLE without output");
}

BOOST_AUTO_TEST_CASE(pq_taproot_signatures_do_not_cross)
{
    // An SLH-DSA signature over the Taproot sighash does not spend witness v2.
    const PQKey k{MakePQKey(6)};
    Spend v2{V2Script(k)};
    v2.tx.vin[0].scriptWitness.stack = {PQSign(k, SchnorrStyleSighash(v2.tx, v2.spent, SIGHASH_DEFAULT, SigVersion::TAPROOT), SIGHASH_DEFAULT)};
    CheckResult(v2, PQ_CONSENSUS, SCRIPT_ERR_SLHDSA_SIG, "SLH-DSA over the Taproot sighash");

    // A Schnorr signature over the witness v2 sighash does not spend Taproot.
    const CKey key{GenerateRandomKey()};
    const XOnlyPubKey xonly{key.GetPubKey()};
    Spend tap{GetScriptForDestination(WitnessV1Taproot{xonly})};
    tap.tx.vin[0].scriptWitness.stack = {SchnorrSign(key, SchnorrStyleSighash(tap.tx, tap.spent, SIGHASH_DEFAULT, SigVersion::WITNESS_V2_PQ))};
    CheckResult(tap, PQ_CONSENSUS, SCRIPT_ERR_SCHNORR_SIG, "Schnorr over the witness v2 sighash");
    // Control: the Taproot sighash does spend it.
    tap.tx.vin[0].scriptWitness.stack = {SchnorrSign(key, SchnorrStyleSighash(tap.tx, tap.spent, SIGHASH_DEFAULT, SigVersion::TAPROOT))};
    CheckResult(tap, PQ_CONSENSUS, SCRIPT_ERR_OK, "Schnorr over the Taproot sighash");
}

BOOST_AUTO_TEST_CASE(pq_before_and_after_activation)
{
    const PQKey k{MakePQKey(7)};
    Spend s{V2Script(k)};
    s.tx.vin[0].scriptWitness.stack = {PQSign(k, SchnorrStyleSighash(s.tx, s.spent, SIGHASH_DEFAULT, SigVersion::WITNESS_V2_PQ), SIGHASH_DEFAULT)};

    // Without SCRIPT_VERIFY_PQ: anyone can spend by consensus; discouraged by policy.
    CheckResult(s, MANDATORY_SCRIPT_VERIFY_FLAGS, SCRIPT_ERR_OK, "valid signature, pre-fork consensus");
    CheckResult(s, STANDARD_SCRIPT_VERIFY_FLAGS, SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM, "valid signature, pre-fork policy");
    Spend junk{s};
    junk.tx.vin[0].scriptWitness.stack = {Bytes{0x01}};
    CheckResult(junk, MANDATORY_SCRIPT_VERIFY_FLAGS, SCRIPT_ERR_OK, "junk witness, pre-fork consensus");
    CheckResult(junk, STANDARD_SCRIPT_VERIFY_FLAGS, SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM, "junk witness, pre-fork policy");
    Spend empty{s};
    empty.tx.vin[0].scriptWitness.stack = {};
    CheckResult(empty, MANDATORY_SCRIPT_VERIFY_FLAGS, SCRIPT_ERR_OK, "empty witness, pre-fork consensus");

    // With it: the signature rules apply.
    CheckResult(s, PQ_CONSENSUS, SCRIPT_ERR_OK, "valid signature, post-fork consensus");
    CheckResult(s, PQ_STANDARD, SCRIPT_ERR_OK, "valid signature, post-fork policy");
    CheckResult(junk, PQ_CONSENSUS, SCRIPT_ERR_SLHDSA_SIG_SIZE, "junk witness, post-fork consensus");
    CheckResult(empty, PQ_CONSENSUS, SCRIPT_ERR_WITNESS_PROGRAM_WITNESS_EMPTY, "empty witness, post-fork consensus");

    // Other v2 program lengths stay an upgrade path either way.
    Spend v2_short{CScript() << OP_2 << Bytes(20, 0x11)};
    v2_short.tx.vin[0].scriptWitness.stack = {Bytes{0x01}};
    CheckResult(v2_short, PQ_CONSENSUS, SCRIPT_ERR_OK, "20-byte v2 program, post-fork consensus");
    CheckResult(v2_short, PQ_STANDARD, SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM, "20-byte v2 program, post-fork policy");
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
// ANYONECANPAY, NONE and SINGLE signatures do not commit to it, and neither does any Taproot signature.
BOOST_AUTO_TEST_CASE(pq_sighash_commits_pow_tail)
{
    const PQKey k{MakePQKey(9)};
    Spend base{V2Script(k)};
    SetTail(base.tx);
    for (uint8_t ht : HASH_TYPES) {
        const bool commits{ht == SIGHASH_DEFAULT || ht == SIGHASH_ALL};
        const uint256 pq{SchnorrStyleSighash(base.tx, base.spent, ht, SigVersion::WITNESS_V2_PQ)};
        const uint256 tap{SchnorrStyleSighash(base.tx, base.spent, ht, SigVersion::TAPROOT)};
        for (const auto& [field, tweak] : TAIL_TWEAKS) {
            Spend moved{base};
            tweak(moved.tx);
            BOOST_CHECK_MESSAGE((SchnorrStyleSighash(moved.tx, moved.spent, ht, SigVersion::WITNESS_V2_PQ) != pq) == commits,
                                strprintf("v2 hash type %#x, %s: digest %s", int{ht}, field, commits ? "must change" : "must not change"));
            BOOST_CHECK_MESSAGE(SchnorrStyleSighash(moved.tx, moved.spent, ht, SigVersion::TAPROOT) == tap,
                                strprintf("Taproot hash type %#x, %s: digest must not change", int{ht}, field));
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
        BOOST_CHECK_MESSAGE(msg.GetSHA256() == SchnorrStyleSighash(base.tx, base.spent, ht, SigVersion::WITNESS_V2_PQ),
                            strprintf("hash type %#x: layout", int{ht}));
    }
}

// F-623: re-grinding a signed v2 spend invalidates its DEFAULT/ALL signatures once the fork is active.
// Before it, a v2 program is an unknown witness version, so the tail does not matter.
BOOST_AUTO_TEST_CASE(pq_regrind_invalidates_committing_signatures)
{
    const PQKey k{MakePQKey(10)};
    for (uint8_t ht : HASH_TYPES) {
        Spend s{V2Script(k)};
        SetTail(s.tx);
        s.tx.vin[0].scriptWitness.stack = {PQSign(k, SchnorrStyleSighash(s.tx, s.spent, ht, SigVersion::WITNESS_V2_PQ), ht)};
        CheckResult(s, PQ_CONSENSUS, SCRIPT_ERR_OK, strprintf("hash type %#x, signed tail", int{ht}));
        const bool commits{ht == SIGHASH_DEFAULT || ht == SIGHASH_ALL};
        for (const auto& [field, tweak] : TAIL_TWEAKS) {
            Spend reground{s};
            tweak(reground.tx);
            CheckResult(reground, PQ_CONSENSUS, commits ? SCRIPT_ERR_SLHDSA_SIG : SCRIPT_ERR_OK,
                        strprintf("hash type %#x, %s re-ground, post-fork", int{ht}, field));
            CheckResult(reground, PQ_STANDARD, commits ? SCRIPT_ERR_SLHDSA_SIG : SCRIPT_ERR_OK,
                        strprintf("hash type %#x, %s re-ground, post-fork policy", int{ht}, field));
            CheckResult(reground, MANDATORY_SCRIPT_VERIFY_FLAGS, SCRIPT_ERR_OK,
                        strprintf("hash type %#x, %s re-ground, pre-fork", int{ht}, field));
        }
    }
}

BOOST_AUTO_TEST_CASE(pq_sigops)
{
    const PQKey k{MakePQKey(8)};
    const CScript spk{V2Script(k)};
    CScriptWitness witness;
    witness.stack = {Bytes(SLHDSA_SIGNATURE_SIZE, 0)};
    constexpr unsigned int base{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS};
    BOOST_CHECK_EQUAL(CountWitnessSigOps(CScript(), spk, &witness, base | SCRIPT_VERIFY_PQ), 1U);
    BOOST_CHECK_EQUAL(CountWitnessSigOps(CScript(), spk, &witness, base), 0U);
    const CScript v2_short{CScript() << OP_2 << Bytes(20, 0x11)};
    BOOST_CHECK_EQUAL(CountWitnessSigOps(CScript(), v2_short, &witness, base | SCRIPT_VERIFY_PQ), 0U);
}

BOOST_AUTO_TEST_CASE(pq_policy_standardness)
{
    const PQKey k{MakePQKey(9)};
    const CScript spk{V2Script(k)};
    TxoutType type;
    BOOST_CHECK(!IsStandard(spk, std::nullopt, type, /*pq_active=*/false));
    BOOST_CHECK(type == TxoutType::WITNESS_V2_SLHDSA);
    BOOST_CHECK(IsStandard(spk, std::nullopt, type, /*pq_active=*/true));
    BOOST_CHECK(type == TxoutType::WITNESS_V2_SLHDSA);
    // Other v2 lengths are unaffected: standard to create before and after.
    const CScript v2_short{CScript() << OP_2 << Bytes(20, 0x11)};
    BOOST_CHECK(IsStandard(v2_short, std::nullopt, type, /*pq_active=*/false));
    BOOST_CHECK(IsStandard(v2_short, std::nullopt, type, /*pq_active=*/true));

    CMutableTransaction create;
    create.version = 2;
    create.vin.resize(1);
    create.vin[0].prevout = COutPoint{Txid::FromUint256(uint256::ONE), 0};
    create.vout = {CTxOut{COIN, spk}};
    std::string reason;
    BOOST_CHECK(!IsStandardTx(CTransaction{create}, std::nullopt, /*pq_active=*/false, reason));
    BOOST_CHECK_EQUAL(reason, "scriptpubkey");
    reason.clear();
    BOOST_CHECK(IsStandardTx(CTransaction{create}, std::nullopt, /*pq_active=*/true, reason));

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
    BOOST_CHECK(!witness_standard({sig, Bytes{ANNEX_TAG}}));
}

BOOST_AUTO_TEST_CASE(pq_policy_flags_by_height)
{
    Consensus::Params params;
    params.nPQForkHeight = 10;
    params.nSecpSunsetHeight = 20;
    BOOST_CHECK_EQUAL(GetStandardScriptVerifyFlags(9, params), STANDARD_SCRIPT_VERIFY_FLAGS);
    BOOST_CHECK_EQUAL(GetStandardScriptVerifyFlags(10, params), STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_PQ);
    BOOST_CHECK_EQUAL(GetStandardScriptVerifyFlags(19, params), STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_PQ);
    BOOST_CHECK_EQUAL(GetStandardScriptVerifyFlags(20, params), STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_NO_SECP);
    BOOST_CHECK(!IsPQActiveAt(9, params));
    BOOST_CHECK(IsPQActiveAt(10, params));
}

//! The secp256k1 sunset fails every non-empty secp256k1 signature check, whichever path makes it.
BOOST_AUTO_TEST_CASE(secp_sunset_every_path)
{
    constexpr unsigned int flags{STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_PQ};
    constexpr unsigned int sunset{flags | SCRIPT_VERIFY_NO_SECP};
    const CKey key1{GenerateRandomKey()};
    const CKey key2{GenerateRandomKey()};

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

        const CScript redeem{GetScriptForMultisig(1, {key2.GetPubKey(), key1.GetPubKey()})};
        provider.AddCScript(redeem);
        Spend p2sh_multi{GetScriptForDestination(ScriptHash(redeem))};
        sign_legacy(p2sh_multi, provider);
        CheckResult(p2sh_multi, flags, SCRIPT_ERR_OK, "P2SH multisig");
        CheckResult(p2sh_multi, sunset, SCRIPT_ERR_SECP_SUNSET, "P2SH multisig after the sunset");
    }

    const XOnlyPubKey x1{key1.GetPubKey()};
    const XOnlyPubKey x2{key2.GetPubKey()};
    {
        Spend keypath{GetScriptForDestination(WitnessV1Taproot{x1})};
        keypath.tx.vin[0].scriptWitness.stack = {SchnorrSign(key1, SchnorrStyleSighash(keypath.tx, keypath.spent, SIGHASH_DEFAULT, SigVersion::TAPROOT))};
        CheckResult(keypath, flags, SCRIPT_ERR_OK, "Taproot key path");
        CheckResult(keypath, sunset, SCRIPT_ERR_SECP_SUNSET, "Taproot key path after the sunset");
    }

    // Tapscript spends: witness = stack items, leaf script, control block.
    auto tapscript_spend = [&](const CScript& leaf, const std::function<std::vector<Bytes>(const Spend&, const uint256&)>& items) {
        TaprootBuilder builder;
        builder.Add(/*depth=*/0, leaf, TAPROOT_LEAF_TAPSCRIPT);
        builder.Finalize(XOnlyPubKey::NUMS_H);
        const TaprootSpendData spenddata{builder.GetSpendData()};
        const Bytes control{*spenddata.scripts.at({Bytes(leaf.begin(), leaf.end()), TAPROOT_LEAF_TAPSCRIPT}).begin()};
        Spend s{GetScriptForDestination(builder.GetOutput())};
        const uint256 leaf_hash{ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, leaf)};
        std::vector<Bytes> stack{items(s, leaf_hash)};
        stack.emplace_back(leaf.begin(), leaf.end());
        stack.push_back(control);
        s.tx.vin[0].scriptWitness.stack = std::move(stack);
        return s;
    };
    {
        const CScript leaf{CScript() << ToByteVector(x1) << OP_CHECKSIG};
        const Spend s{tapscript_spend(leaf, [&](const Spend& sp, const uint256& lh) {
            return std::vector<Bytes>{SchnorrSign(key1, SchnorrStyleSighash(sp.tx, sp.spent, SIGHASH_DEFAULT, SigVersion::TAPSCRIPT, &lh))};
        })};
        CheckResult(s, flags, SCRIPT_ERR_OK, "tapscript CHECKSIG");
        CheckResult(s, sunset, SCRIPT_ERR_SECP_SUNSET, "tapscript CHECKSIG after the sunset");
    }
    {
        // 1-of-2 with CHECKSIGADD: key1's signature empty, key2's real.
        const CScript leaf{CScript() << ToByteVector(x1) << OP_CHECKSIG << ToByteVector(x2) << OP_CHECKSIGADD << OP_1 << OP_NUMEQUAL};
        const Spend s{tapscript_spend(leaf, [&](const Spend& sp, const uint256& lh) {
            return std::vector<Bytes>{SchnorrSign(key2, SchnorrStyleSighash(sp.tx, sp.spent, SIGHASH_DEFAULT, SigVersion::TAPSCRIPT, &lh)), Bytes{}};
        })};
        CheckResult(s, flags, SCRIPT_ERR_OK, "tapscript CHECKSIGADD");
        CheckResult(s, sunset, SCRIPT_ERR_SECP_SUNSET, "tapscript CHECKSIGADD after the sunset");
    }
    {
        // Empty signatures are never verified: a script that wants none still runs.
        const CScript leaf{CScript() << ToByteVector(x1) << OP_CHECKSIG << ToByteVector(x2) << OP_CHECKSIGADD << OP_0 << OP_NUMEQUAL};
        const Spend s{tapscript_spend(leaf, [&](const Spend&, const uint256&) { return std::vector<Bytes>{Bytes{}, Bytes{}}; })};
        CheckResult(s, flags, SCRIPT_ERR_OK, "tapscript, empty signatures");
        CheckResult(s, sunset, SCRIPT_ERR_OK, "tapscript, empty signatures, after the sunset");
    }
    {
        // A hash lock needs no signature at all.
        const Bytes preimage{'q', 's'};
        uint256 digest;
        CSHA256().Write(preimage.data(), preimage.size()).Finalize(digest.begin());
        const CScript lock{CScript() << OP_SHA256 << ToByteVector(digest) << OP_EQUAL};
        Spend s{GetScriptForDestination(WitnessV0ScriptHash(lock))};
        s.tx.vin[0].scriptWitness.stack = {preimage, Bytes(lock.begin(), lock.end())};
        CheckResult(s, flags, SCRIPT_ERR_OK, "P2WSH hash lock");
        CheckResult(s, sunset, SCRIPT_ERR_OK, "P2WSH hash lock after the sunset");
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
        s.tx.vin[0].scriptWitness.stack = {PQSign(k, SchnorrStyleSighash(s.tx, s.spent, SIGHASH_DEFAULT, SigVersion::WITNESS_V2_PQ), SIGHASH_DEFAULT)};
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
    const auto pt_params{CreateChainParams(ArgsManager{}, ChainType::PUBLIC_TEST)};
    BOOST_CHECK_EQUAL(pt_params->GetConsensus().nSecpSunsetHeight, std::numeric_limits<int>::max());
    BOOST_CHECK_EQUAL(pt_params->GetConsensus().nPQForkHeight, std::numeric_limits<int>::max());
    BOOST_CHECK_EQUAL(SandboxWith({})->GetConsensus().nSecpSunsetHeight, std::numeric_limits<int>::max());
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

BOOST_AUTO_TEST_SUITE_END()
