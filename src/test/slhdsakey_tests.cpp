// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// F-724: the vault's SLH-DSA keys, the slh() descriptor and witness v2 signing.

#include <addresstype.h>
#include <key.h>
#include <key_io.h>
#include <outputtype.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <script/descriptor.h>
#include <script/interpreter.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <slhdsakey.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <string>
#include <vector>

namespace {

//! The BIP32 seed of the derivation vector in doc/design/slhdsa-key-derivation.md.
CExtKey VectorMaster()
{
    const std::vector<unsigned char> seed{ParseHex("000102030405060708090a0b0c0d0e0f")};
    CExtKey master;
    master.SetSeed(MakeByteSpan(seed));
    return master;
}

constexpr uint32_t H{0x80000000U};
const std::string VECTOR_CHILD_KEY{"5e84766b80dd02240d34ec6694476af7c56e63727c17d7ab84968d333fada90e"};
const std::string VECTOR_CHILD_CHAINCODE{"018f7882cbaad26ade32fff658fe1cca1da12c0b8090aebe4dde42a55295b19b"};
const std::string VECTOR_PUBKEY{"65707f672498194c14aaa0f0b5e0043dc6711f84f1d1c6b104278300302e5a74"};

std::string HexOf(const uint256& v) { return HexStr(Span{v.begin(), v.end()}); }

//! The vault's receive descriptor for the vector seed on coin type 1.
std::string VectorRangeDescriptor() { return "slh(" + EncodeExtKey(VectorMaster()) + "/360h/1h/0h/0h/*h)"; }

std::unique_ptr<Descriptor> ParseOne(const std::string& str, FlatSigningProvider& keys, std::string& error)
{
    auto descs{Parse(str, keys, error, /*require_checksum=*/false)};
    if (descs.empty()) return nullptr;
    BOOST_REQUIRE_EQUAL(descs.size(), 1U);
    return std::move(descs.at(0));
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(slhdsakey_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(derivation_vector)
{
    CExtKey child{VectorMaster()};
    for (uint32_t step : {360 | H, 1 | H, 0 | H, 0 | H, 0 | H}) BOOST_REQUIRE(child.Derive(child, step));
    BOOST_CHECK_EQUAL(HexStr(Span{UCharCast(child.key.begin()), child.key.size()}), VECTOR_CHILD_KEY);
    BOOST_CHECK_EQUAL(HexStr(child.chaincode), VECTOR_CHILD_CHAINCODE);

    const SLHDSAKey key{SLHDSAKey::FromExtKey(child)};
    BOOST_REQUIRE(key.IsValid());
    BOOST_CHECK_EQUAL(HexOf(key.GetPubKey()), VECTOR_PUBKEY);

    // A copy is the same key; a key without a private key derives nothing.
    const SLHDSAKey copy{key};
    BOOST_CHECK(copy.GetPubKey() == key.GetPubKey());
    BOOST_CHECK(!SLHDSAKey::FromExtKey(CExtKey{}).IsValid());

    // Signing is deterministic, with the empty context the consensus check uses.
    const uint256 msg{uint256::ONE};
    std::vector<unsigned char> sig1, sig2;
    BOOST_REQUIRE(key.Sign(msg, sig1));
    BOOST_REQUIRE(key.Sign(msg, sig2));
    BOOST_CHECK_EQUAL(sig1.size(), slhdsa::SIGNATURE_SIZE);
    BOOST_CHECK(sig1 == sig2);
    const uint256 pk{key.GetPubKey()};
    BOOST_CHECK(slhdsa::Verify(Span{pk.begin(), pk.size()}, Span{msg.begin(), msg.size()}, /*ctx=*/{}, sig1));
    const std::vector<unsigned char> other_ctx{'x'};
    BOOST_CHECK(!slhdsa::Verify(Span{pk.begin(), pk.size()}, Span{msg.begin(), msg.size()}, other_ctx, sig1));
}

BOOST_AUTO_TEST_CASE(descriptor_range_round_trip)
{
    FlatSigningProvider keys;
    std::string error;
    const auto desc{ParseOne(VectorRangeDescriptor(), keys, error)};
    BOOST_REQUIRE_MESSAGE(desc, error);
    BOOST_CHECK(desc->IsRange());
    BOOST_CHECK(desc->IsSolvable());
    BOOST_CHECK(desc->IsSingleType());
    BOOST_CHECK(desc->GetOutputType() == OutputType::SLHDSA);
    BOOST_CHECK_EQUAL(*desc->ScriptSize(), 34);
    BOOST_CHECK_EQUAL(*desc->MaxSatisfactionWeight(/*use_max_sig=*/false), 3 + 7856);
    BOOST_CHECK_EQUAL(*desc->MaxSatisfactionElems(), 1);

    // Public and private strings, with checksums that parse back to the same descriptor.
    const std::string pub{desc->ToString()};
    BOOST_CHECK(pub.starts_with("slh(" + EncodeExtPubKey(VectorMaster().Neuter()) + "/360h/1h/0h/0h/*h)#"));
    std::string priv;
    BOOST_REQUIRE(desc->ToPrivateString(keys, priv));
    BOOST_CHECK(priv.starts_with(VectorRangeDescriptor() + "#"));
    FlatSigningProvider keys2;
    const auto reparsed{Parse(priv, keys2, error, /*require_checksum=*/true)};
    BOOST_REQUIRE_EQUAL(reparsed.size(), 1U);
    BOOST_CHECK_EQUAL(reparsed.at(0)->ToString(), pub);

    // Expanding index 0 gives the vector's key, records its origin and caches its public key.
    std::vector<CScript> scripts;
    FlatSigningProvider out;
    DescriptorCache cache;
    BOOST_REQUIRE(desc->Expand(0, keys, scripts, out, &cache));
    BOOST_REQUIRE_EQUAL(scripts.size(), 1U);
    CTxDestination dest;
    BOOST_REQUIRE(ExtractDestination(scripts[0], dest));
    const auto* v2{std::get_if<WitnessV2SLHDSA>(&dest)};
    BOOST_REQUIRE(v2);
    BOOST_CHECK_EQUAL(HexOf(v2->GetPubKey()), VECTOR_PUBKEY);
    KeyOriginInfo origin;
    BOOST_REQUIRE(out.GetSLHDSAKeyOrigin(v2->GetPubKey(), origin));
    BOOST_CHECK(origin.path == (std::vector<uint32_t>{360 | H, 1 | H, 0 | H, 0 | H, 0 | H}));
    uint256 cached;
    BOOST_REQUIRE(cache.GetCachedDerivedSLHDSAPubKey(0, 0, cached));
    BOOST_CHECK(cached == v2->GetPubKey());

    // The cache alone expands index 0, not index 1.
    std::vector<CScript> from_cache;
    FlatSigningProvider out2;
    BOOST_CHECK(desc->ExpandFromCache(0, cache, from_cache, out2));
    BOOST_CHECK(from_cache == scripts);
    BOOST_CHECK(!desc->ExpandFromCache(1, cache, from_cache, out2));

    // ExpandPrivate gives the signing key.
    FlatSigningProvider priv_out;
    desc->ExpandPrivate(0, keys, priv_out);
    SLHDSAKey key;
    BOOST_REQUIRE(priv_out.GetSLHDSAKey(v2->GetPubKey(), key));
    BOOST_CHECK(key.GetPubKey() == v2->GetPubKey());

    // The public form of the range derives nothing without the private key: only cached keys can be watched.
    FlatSigningProvider no_keys;
    const auto watch{ParseOne(pub, no_keys, error)};
    BOOST_REQUIRE(watch);
    std::vector<CScript> watch_scripts;
    FlatSigningProvider watch_out;
    BOOST_CHECK(!watch->Expand(0, no_keys, watch_scripts, watch_out));
    BOOST_CHECK(watch->ExpandFromCache(0, cache, watch_scripts, watch_out));
    BOOST_CHECK(watch_scripts == scripts);
    std::string watch_priv;
    BOOST_CHECK(!watch->ToPrivateString(no_keys, watch_priv));
}

BOOST_AUTO_TEST_CASE(descriptor_single_key_and_inference)
{
    const std::string single{"slh(" + VECTOR_PUBKEY + ")"};
    FlatSigningProvider keys;
    std::string error;
    const auto desc{ParseOne(single, keys, error)};
    BOOST_REQUIRE_MESSAGE(desc, error);
    BOOST_CHECK(!desc->IsRange());
    BOOST_CHECK(desc->GetOutputType() == OutputType::SLHDSA);
    BOOST_CHECK_EQUAL(desc->ToString(), (single + "#" + GetDescriptorChecksum(single)));
    std::vector<CScript> scripts;
    FlatSigningProvider out;
    BOOST_REQUIRE(desc->Expand(0, keys, scripts, out));
    BOOST_REQUIRE_EQUAL(scripts.size(), 1U);
    BOOST_CHECK_EQUAL(HexStr(scripts[0]), "5220" + VECTOR_PUBKEY);
    BOOST_CHECK(OutputTypeFromDestination(DecodeDestination(EncodeDestination(WitnessV2SLHDSA{uint256{Span{ParseHex(VECTOR_PUBKEY)}}}))) == OutputType::SLHDSA);

    // A witness v2 script infers back to the single-key form.
    BOOST_CHECK_EQUAL(InferDescriptor(scripts[0], FlatSigningProvider{})->ToString(), (single + "#" + GetDescriptorChecksum(single)));
}

BOOST_AUTO_TEST_CASE(descriptor_refusals)
{
    const std::string xprv{EncodeExtKey(VectorMaster())};
    const std::string inner{"slh(" + xprv + "/360h/1h/0h/0h/*h)"};
    const auto refused = [](const std::string& str, const std::string& expected) {
        FlatSigningProvider keys;
        std::string error;
        BOOST_CHECK_MESSAGE(Parse(str, keys, error, /*require_checksum=*/false).empty(), str);
        BOOST_CHECK_MESSAGE(error.find(expected) != std::string::npos, str + " -> " + error);
    };
    // Top level only.
    refused("wsh(" + inner + ")", "Can only have slh() at top level");
    refused("sh(" + inner + ")", "Can only have slh() at top level");
    refused("tr(" + EncodeExtKey(VectorMaster()) + "/86h/1h/0h/0/*," + inner + ")", "Can only have slh() at top level");
    // Every derivation step hardened, ending in a hardened range.
    refused("slh(" + xprv + "/360h/1h/0h/0/*h)", "every derivation step must be hardened");
    refused("slh(" + xprv + "/360h/1h/0h/0h/*)", "every derivation step must be hardened");
    refused("slh(" + xprv + "/360h/1h/0h/0h/0h)", "every derivation step must be hardened");
    // Only an extended key or a 32-byte public key.
    refused("slh(" + HexStr(VectorMaster().key.GetPubKey()) + ")", "key must be a 32-byte hex SLH-DSA public key or an extended key");
    refused("slh(" + EncodeSecret(VectorMaster().key) + ")", "key must be a 32-byte hex SLH-DSA public key or an extended key");
    refused("slh(" + VECTOR_PUBKEY + "," + VECTOR_PUBKEY + ")", "only one key expected");
}

BOOST_AUTO_TEST_CASE(sign_through_produce_signature)
{
    FlatSigningProvider keys;
    std::string error;
    const auto desc{ParseOne(VectorRangeDescriptor(), keys, error)};
    BOOST_REQUIRE(desc);
    std::vector<CScript> scripts;
    FlatSigningProvider provider;
    BOOST_REQUIRE(desc->Expand(3, keys, scripts, provider));
    desc->ExpandPrivate(3, keys, provider);
    const CScript& spk{scripts.at(0)};

    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 1});
    // Two outputs, so SIGHASH_SINGLE has a matching output for each input.
    tx.vout.emplace_back(3 * COIN, spk);
    tx.vout.emplace_back(2 * COIN, spk);
    const std::vector<CTxOut> spent{CTxOut{3 * COIN, spk}, CTxOut{2 * COIN, spk}};
    // As every signer does (SignTransaction, PSQT): the inputs carry no witness yet, so the
    // precomputation is forced rather than inferred from the witnesses.
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{spent}, /*force=*/true);

    for (const int hash_type : {int{SIGHASH_DEFAULT}, int{SIGHASH_ALL}, int{SIGHASH_SINGLE | SIGHASH_ANYONECANPAY}}) {
        for (unsigned int i = 0; i < tx.vin.size(); ++i) {
            SignatureData sigdata;
            MutableTransactionSignatureCreator creator{tx, i, spent[i].nValue, &txdata, hash_type};
            BOOST_REQUIRE_MESSAGE(ProduceSignature(provider, creator, spk, sigdata), "hash_type " << hash_type << " input " << i);
            BOOST_CHECK(sigdata.witness);
            BOOST_CHECK(sigdata.scriptSig.empty());
            BOOST_REQUIRE_EQUAL(sigdata.scriptWitness.stack.size(), 1U);
            BOOST_CHECK_EQUAL(sigdata.scriptWitness.stack[0].size(), SLHDSA_SIGNATURE_SIZE + (hash_type == SIGHASH_DEFAULT ? 0 : 1));
            const MutableTransactionSignatureChecker checker{&tx, i, spent[i].nValue, txdata, MissingDataBehavior::FAIL};
            ScriptError serror;
            BOOST_CHECK(VerifyScript(CScript{}, spk, &sigdata.scriptWitness, STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_PQ, checker, &serror));
            BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_OK);
        }
    }

    // Without the key, or without the spent outputs, nothing is signed.
    SignatureData no_key;
    MutableTransactionSignatureCreator creator{tx, 0, spent[0].nValue, &txdata, SIGHASH_DEFAULT};
    BOOST_CHECK(!ProduceSignature(FlatSigningProvider{}, creator, spk, no_key));
    SignatureData no_txdata;
    MutableTransactionSignatureCreator bare_creator{tx, 0, spent[0].nValue, SIGHASH_DEFAULT};
    BOOST_CHECK(!ProduceSignature(provider, bare_creator, spk, no_txdata));

    // The dummy creator sizes a v2 spend as one 7,856-byte element.
    SignatureData dummy;
    BOOST_CHECK(ProduceSignature(provider, DUMMY_SIGNATURE_CREATOR, spk, dummy));
    BOOST_REQUIRE_EQUAL(dummy.scriptWitness.stack.size(), 1U);
    BOOST_CHECK_EQUAL(dummy.scriptWitness.stack[0].size(), SLHDSA_SIGNATURE_SIZE);
    BOOST_CHECK(SignerVerifyFlags(spk) & SCRIPT_VERIFY_PQ);
    BOOST_CHECK(!(SignerVerifyFlags(GetScriptForDestination(WitnessV0KeyHash{VectorMaster().key.GetPubKey()})) & SCRIPT_VERIFY_PQ));
}

BOOST_AUTO_TEST_SUITE_END()
